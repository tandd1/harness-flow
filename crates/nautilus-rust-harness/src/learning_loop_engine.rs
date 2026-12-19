//! @module: NAUTILUS_RUST_NODE
//! @pillar: P3_PERSISTENCE_AND_STATE_STORAGE
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Closed-Loop Factory Learning Engine owning PG :5442 json_agg export, fail-closed JIT injection, ledger scoring, Trace->ledger sync, defect logging, graduation, and fast CLI learning dispatch
//! @q2_coupling: Upstream(main.rs, lifecycle.rs, learning_release.rs) -> Downstream(config.rs, domain.rs, git_worktree.rs, pg_store.rs, telemetry_soak_gate.rs, universal_gates.rs, vault_crypto.rs, PostgreSQL :5442)
//! @q3_bounds: jit_lessons <= 1,400 B; task_contract.json <= 5,800 B; rubric 4x25=100; missing `TRACE_WT*.md` fails closed `TRACE_NOT_FOUND`; single-ledger repo parity
//! @q4_test: crates/nautilus-rust-harness/src/learning_loop_engine.rs::test_wt60a_single_owner_consolidation_and_fast_cli

use crate::config::{HarnessRuntimeConfig, RepoContext, StateBackend, get_arg_value};
use crate::domain::DefectRegistryEntry;
use crate::git_worktree::{resolve_main_root, resolve_worktree_git_dir};
use crate::learning_release::{
    append_harness_escalation_ticket, collect_intra_project_targets, count_open_harness_escalations,
};
use crate::pg_store::{
    StateStore, build_sync_defect_registry_sql, build_sync_session_handover_sql,
    normalize_wt_id_parts, save_defect_registry, try_load_defect_registry,
};
use crate::vault_crypto::compute_fnv1a64_hex;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_TMP_NONCE: AtomicU64 = AtomicU64::new(0);

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    let nonce = ATOMIC_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("System clock precedes UNIX_EPOCH during atomic write")?
        .as_nanos();
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("Invalid non-UTF8 target filename `{}`", target.display()))?;
    let tmp_path = target.with_file_name(format!(
        ".{base}.{}.{nonce}.{nanos}.tmp",
        std::process::id()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("Failed creating atomic temp `{}`", tmp_path.display()))?;
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _cleaned = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(f);
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _cleaned = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("Failed replacing `{}`", target.display()));
    }
    Ok(())
}

/// Maximum serialized byte budget for `task_contract.json.jit_lessons` (`SPEC_WT60` R4.2).
pub const MAX_JIT_LESSONS_BYTES: usize = 1_400;

/// Maximum serialized byte budget for total `task_contract.json` (`< 6 KB` C3 inline limit).
pub const MAX_TASK_CONTRACT_BYTES: usize = 5_800;

/// Maximum candidate lessons fetched per JIT query (`SPEC_WT60` R4.2).
pub const MAX_JIT_CANDIDATES: usize = 10;

/// Compact JIT lesson entry injected into `task_contract.json.jit_lessons` (`L4_JSON_WIRE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JitLessonEntry {
    /// Canonical lesson identifier (`HL-*`, `L-*`, `LC-*`, or `REC-*`).
    pub lesson_id: String,
    /// Concise title (`<= 72` chars after compaction).
    pub title: String,
    /// Actionable guardrail summary (`<= 180` chars after compaction).
    pub rule_summary: String,
    /// Concrete file or symbol anchors bound to this lesson (`<= 3`).
    #[serde(default)]
    pub anchors: Vec<String>,
}

/// Strict row deserialized from `json_agg(row_to_json(t))` when exporting active lessons (`R3.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedLessonRow {
    /// Lesson identifier (`VARCHAR(64)`).
    pub lesson_id: String,
    /// Lesson category (`HARNESS_OS`, `RUST_CORE`, etc.).
    pub category: String,
    /// Severity level (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
    pub severity: String,
    /// Lesson title.
    pub title: String,
    /// Symptom / root-cause summary.
    pub summary: String,
    /// Enforceable guardrail rule text.
    pub rule_text: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct JitQueryRow {
    lesson_id: String,
    title: String,
    rule_text: String,
    #[serde(default)]
    source_anchors: Vec<String>,
}

/// Returns the single canonical Markdown ledger filename for the repository plane (`R3.2`).
pub fn canonical_ledger_filename(is_harness_flow: bool) -> &'static str {
    if is_harness_flow {
        "HARNESS_OS_LESSONS_LEDGER.md"
    } else {
        "ENGINEERING_LESSONS_LEDGER.md"
    }
}

fn sql_escape(raw: &str) -> String {
    raw.replace('\'', "''")
}

fn sql_text_array(items: &[String]) -> String {
    if items.is_empty() {
        return "ARRAY[]::text[]".to_string();
    }
    let joined = items
        .iter()
        .map(|s| format!("'{}'", sql_escape(s)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("ARRAY[{joined}]::text[]")
}

fn escape_markdown_cell(raw: &str) -> String {
    raw.replace('\r', "")
        .replace('\n', " ")
        .replace('|', "\\|")
        .trim()
        .to_string()
}

/// Splits a Markdown table row into cells while preserving escaped `\|` sequences (`R3.1`).
pub fn split_markdown_table_cells(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') {
        return Vec::new();
    }
    let body = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let inner = body.strip_suffix('|').unwrap_or(body);
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'|') {
            chars.next();
            cur.push('|');
        } else if ch == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

/// Builds the canonical `json_agg` SQL query for exporting active (`VALID`) lessons (`R3.1`).
pub fn build_export_ledger_query_sql(project_id: &str) -> String {
    let esc_proj = sql_escape(project_id);
    format!(
        "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text \
         FROM (SELECT lesson_id, category, severity, title, summary, rule_text \
         FROM harness.lessons_learned \
         WHERE (project_id = '{esc_proj}' OR project_id = 'shared') AND validity_state = 'VALID' \
         ORDER BY lesson_id) t;"
    )
}

/// Renders structured [`ExportedLessonRow`] items to Markdown, escaping `|` only in cell output (`R3.1`).
pub fn render_exported_ledger_markdown(rows: &[ExportedLessonRow]) -> Result<String> {
    let mut md = String::from(
        "# SỔ CÁI BÀI HỌC KỸ THUẬT (Exported from PostgreSQL :5442 SSOT)\n\n\
         | Mã Bài Học | Phân Loại | Mức Độ | Tiêu Đề | Hiện Tượng / Tóm Tắt | Quy Tắc Phòng Tránh |\n\
         | :---: | :---: | :---: | :--- | :--- | :--- |\n",
    );
    for row in rows {
        crate::telemetry_soak_gate::validate_lesson_title_and_summary(&row.title, &row.summary)
            .map_err(anyhow::Error::msg)?;
        md.push_str(&format!(
            "| **`{}`** | `{}` | `{}` | {} | {} | {} |\n",
            escape_markdown_cell(&row.lesson_id),
            escape_markdown_cell(&row.category),
            escape_markdown_cell(&row.severity),
            escape_markdown_cell(&row.title),
            escape_markdown_cell(&row.summary),
            escape_markdown_cell(&row.rule_text),
        ));
    }
    Ok(md)
}

fn resolve_export_ledger_path(main_root: &Path, project_id: &str) -> PathBuf {
    main_root
        .join("docs")
        .join("traces")
        .join(canonical_ledger_filename(project_id == "harness-flow"))
}

fn parse_and_verify_pg_update_count(raw: &str, expected: usize, tag: &str) -> Result<usize> {
    let updated: usize = raw.trim().parse().with_context(|| {
        format!(
            "[{tag}_PARSE_FAILED] Unexpected PostgreSQL update count response: `{}`",
            raw.trim()
        )
    })?;
    if updated != expected {
        anyhow::bail!(
            "[{tag}_MISMATCH] Expected {expected} affected row(s), PostgreSQL updated {updated}."
        );
    }
    Ok(updated)
}

fn write_exported_ledger_from_json(
    main_root: &Path,
    project_id: &str,
    raw: &str,
) -> Result<PathBuf> {
    let rows: Vec<ExportedLessonRow> = serde_json::from_str(raw.trim()).with_context(|| {
        format!(
            "Failed parsing json_agg export payload for `{project_id}` (empty/malformed response)"
        )
    })?;
    let md = render_exported_ledger_markdown(&rows)?;
    let target_path = resolve_export_ledger_path(main_root, project_id);
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_file_atomic(&target_path, md.as_bytes())?;
    println!(
        "📄 [EXPORT LEDGER SUCCESS] Exported {} active lesson(s) to {}",
        rows.len(),
        target_path.display()
    );
    Ok(target_path)
}

/// Exports all active (`VALID`) lessons from PostgreSQL `:5442` via `json_agg` to the canonical Markdown ledger (`R3.1`).
pub fn export_ledger_to_markdown(store: &StateStore, project_id: &str) -> Result<PathBuf> {
    if store.backend == StateBackend::FileOnly {
        anyhow::bail!(
            "[EXPORT_LEDGER_FILE_ONLY] `export-ledger` requires PostgreSQL :5442 backend."
        );
    }
    let raw = store
        .pg
        .exec_sql(&build_export_ledger_query_sql(project_id))?;
    write_exported_ledger_from_json(&store.repo.main_root, project_id, &raw)
}

fn compact_jit_entry(entry: &JitLessonEntry) -> JitLessonEntry {
    JitLessonEntry {
        lesson_id: entry.lesson_id.trim().to_string(),
        title: entry.title.trim().chars().take(72).collect(),
        rule_summary: entry.rule_summary.trim().chars().take(180).collect(),
        anchors: entry
            .anchors
            .iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .take(3)
            .collect(),
    }
}

fn load_file_only_jit_lessons(repo: &RepoContext, limit: usize) -> Result<Vec<JitLessonEntry>> {
    let ledger_path = repo
        .main_root
        .join("docs")
        .join("traces")
        .join(canonical_ledger_filename(repo.is_harness_flow));
    let raw = match fs::read_to_string(&ledger_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "[JIT_LESSONS_FILE_READ_FAILED] Fail-closed: unable to read FileOnly ledger `{}`",
                    ledger_path.display()
                )
            });
        }
    };
    let mut entries = Vec::new();
    for line in raw.lines() {
        let cols = split_markdown_table_cells(line);
        if cols.len() < 4 {
            continue;
        }
        let lid = cols[0].replace(['*', '`'], "");
        let lid_trimmed = lid.trim();
        if !(lid_trimmed.starts_with("HL-")
            || lid_trimmed.starts_with("L-")
            || lid_trimmed.starts_with("LC-")
            || lid_trimmed.starts_with("REC-"))
        {
            continue;
        }
        // Fail-closed validity guard on metadata columns (0..3) so prose mentioning DEPRECATED is kept.
        if cols.iter().take(3).any(|c| {
            let u = c.to_ascii_uppercase();
            u.contains("SUPERSEDED") || u.contains("DEPRECATED") || u.contains("GRADUATED_TO_GATE")
        }) {
            continue;
        }
        let (title, rule) = if cols.len() >= 6 {
            (cols[3].clone(), cols[5].clone())
        } else {
            (cols[2].clone(), cols[3].clone())
        };
        entries.push(compact_jit_entry(&JitLessonEntry {
            lesson_id: lid_trimmed.to_string(),
            title,
            rule_summary: rule,
            anchors: Vec::new(),
        }));
        if entries.len() >= limit {
            break;
        }
    }
    Ok(entries)
}

fn build_jit_lessons_query_sql(
    project_id: &str,
    allowed_crate_prefix: &str,
    limit: usize,
) -> String {
    let capped_limit = limit.min(MAX_JIT_CANDIDATES);
    let esc_proj = sql_escape(project_id);
    let crate_tokens: Vec<String> = allowed_crate_prefix
        .split(',')
        .filter_map(|p| {
            let norm = p.trim().replace('\\', "/");
            norm.strip_prefix("crates/")
                .and_then(|rest| rest.split('/').next())
                .filter(|c| !c.is_empty() && *c != "**" && *c != "*")
                .map(sql_escape)
        })
        .collect();
    let crate_boost = if crate_tokens.is_empty() {
        "0".to_string()
    } else {
        let pg_arr = crate_tokens
            .iter()
            .map(|c| format!("'{c}'"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "CASE WHEN COALESCE(e.affected_crates, ARRAY[]::text[]) && ARRAY[{pg_arr}]::text[] THEN 1 ELSE 0 END"
        )
    };
    format!(
        "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text FROM (\
            SELECT l.lesson_id, l.title, l.rule_text, COALESCE(l.source_anchors, ARRAY[]::text[]) AS source_anchors \
            FROM harness.lessons_learned l \
            LEFT JOIN harness.lesson_engineering_details e ON l.lesson_id = e.lesson_id \
            WHERE l.validity_state = 'VALID' AND (l.project_id = '{esc_proj}' OR l.project_id = 'shared') \
            ORDER BY {crate_boost} DESC, l.effectiveness_score DESC, \
                     (COALESCE(l.bayesian_skill_mu, 1500.0) - 2.0 * COALESCE(l.bayesian_uncertainty_sigma, 350.0)) DESC, \
                     CASE l.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END DESC, \
                     l.hit_count DESC, l.lesson_id ASC \
            LIMIT {capped_limit}\
         ) t;"
    )
}

/// Fetches Top-K active (`VALID`) lessons for JIT injection (`R4.1`, clamped to `MAX_JIT_CANDIDATES`).
/// Fails closed (`Err`) on DB/parse error in `StateBackend::Postgres` (zero synthetic `LESSON-01..03` fallback).
pub fn fetch_jit_lessons(
    store: &StateStore,
    project_id: &str,
    allowed_crate_prefix: &str,
    limit: usize,
) -> Result<Vec<JitLessonEntry>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let capped_limit = limit.min(MAX_JIT_CANDIDATES);
    if store.backend == StateBackend::FileOnly {
        return load_file_only_jit_lessons(&store.repo, capped_limit);
    }
    let sql = build_jit_lessons_query_sql(project_id, allowed_crate_prefix, capped_limit);
    let raw = store.pg.exec_sql(&sql).with_context(|| {
        format!(
            "[JIT_LESSONS_DB_FAILED] Fail-closed: unable to query active JIT lessons from PostgreSQL :{} for `{project_id}`",
            store.pg.cfg.port
        )
    })?;
    let rows: Vec<JitQueryRow> = serde_json::from_str(raw.trim()).with_context(|| {
        format!(
            "[JIT_LESSONS_PARSE_FAILED] Empty or corrupt json_agg payload from PostgreSQL :{}",
            store.pg.cfg.port
        )
    })?;
    Ok(rows
        .into_iter()
        .map(|r| {
            compact_jit_entry(&JitLessonEntry {
                lesson_id: r.lesson_id,
                title: r.title,
                rule_summary: r.rule_text,
                anchors: r.source_anchors,
            })
        })
        .collect())
}

/// Injects top-K active JIT lessons into `task_contract.json.jit_lessons`, strictly capping
/// `jit_lessons <= 1,400 B` AND total `task_contract.json <= 5,800 B` (`R4.2`).
pub fn inject_jit_lessons_into_contract(
    contract_path: &Path,
    lessons: &[JitLessonEntry],
) -> Result<Vec<JitLessonEntry>> {
    let raw = fs::read_to_string(contract_path)
        .with_context(|| format!("Failed reading contract at `{}`", contract_path.display()))?;
    let mut val: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("Corrupt JSON in `{}`", contract_path.display()))?;
    let Some(obj) = val.as_object_mut() else {
        anyhow::bail!(
            "[CONTRACT_NOT_OBJECT] `{}` root is not a JSON object.",
            contract_path.display()
        );
    };
    if let Some(existing_jit) = obj.get("jit_lessons") {
        let _validated: Vec<JitLessonEntry> =
            serde_json::from_value(existing_jit.clone()).with_context(|| {
                format!(
                    "[CONTRACT_INVALID_JIT_FIELD] Existing `jit_lessons` in `{}` violates JitLessonEntry wire schema",
                    contract_path.display()
                )
            })?;
    }
    obj.remove("jit_lessons");

    let mut chosen: Vec<JitLessonEntry> = Vec::new();
    for candidate in lessons {
        let compacted = compact_jit_entry(candidate);
        let mut trial = chosen.clone();
        trial.push(compacted.clone());
        if serde_json::to_string(&trial)?.len() > MAX_JIT_LESSONS_BYTES {
            continue;
        }
        obj.insert("jit_lessons".to_string(), serde_json::to_value(&trial)?);
        let total_serialized = format!("{}\n", serde_json::to_string_pretty(&obj)?);
        if total_serialized.len() > MAX_TASK_CONTRACT_BYTES {
            continue;
        }
        chosen.push(compacted);
    }

    obj.insert("jit_lessons".to_string(), serde_json::to_value(&chosen)?);
    let final_serialized = format!("{}\n", serde_json::to_string_pretty(&obj)?);
    if final_serialized.len() > MAX_TASK_CONTRACT_BYTES {
        anyhow::bail!(
            "[CONTRACT_BUDGET_EXCEEDED] Base contract `{}` exceeds {MAX_TASK_CONTRACT_BYTES} bytes ({} B) even with empty `jit_lessons`.",
            contract_path.display(),
            final_serialized.len()
        );
    }
    write_file_atomic(contract_path, final_serialized.as_bytes())?;
    Ok(chosen)
}

/// Atomically increments `hit_count = hit_count + 1` in `harness.lessons_learned` and returns the
/// verified affected row count from PostgreSQL (`0` with zero DB I/O in `StateBackend::FileOnly`) (`R4.2`).
pub fn increment_jit_lesson_hit_counts(store: &StateStore, lesson_ids: &[String]) -> Result<usize> {
    if lesson_ids.is_empty() || store.backend == StateBackend::FileOnly {
        return Ok(0);
    }
    let arr = sql_text_array(lesson_ids);
    let sql = format!(
        "WITH updated AS (\
             UPDATE harness.lessons_learned SET hit_count = hit_count + 1, updated_at = NOW() \
             WHERE lesson_id = ANY({arr}) AND validity_state = 'VALID' \
             RETURNING lesson_id\
         ) SELECT COUNT(*) FROM updated;"
    );
    let raw = store.pg.exec_sql(&sql)?;
    parse_and_verify_pg_update_count(&raw, lesson_ids.len(), "JIT_HIT_COUNT")
}

/// Marks an engineering lesson as graduated to a deterministic gate (`validity_state = 'SUPERSEDED'`) (`R1.3`).
pub fn mark_lesson_graduated(store: &StateStore, lesson_id: &str, rule_id: &str) -> Result<()> {
    let lid = lesson_id.trim();
    let rid = rule_id.trim();
    if lid.is_empty() || rid.is_empty() {
        anyhow::bail!("[GRADUATE_INVALID] Both lesson_id and rule_id must be non-empty.");
    }
    if store.backend == StateBackend::FileOnly {
        anyhow::bail!(
            "[GRADUATE_FILE_ONLY] `mark-lesson-graduated` requires PostgreSQL :5442 backend."
        );
    }
    let esc_lid = sql_escape(lid);
    let esc_reason = sql_escape(&format!("GRADUATED_TO_GATE:{rid}"));
    let sql = format!(
        "WITH updated AS (\
             UPDATE harness.lessons_learned SET validity_state = 'SUPERSEDED', \
             deprecation_reason = '{esc_reason}', deprecated_at = COALESCE(deprecated_at, NOW()), \
             updated_at = NOW() WHERE lesson_id = '{esc_lid}' RETURNING lesson_id\
         ) SELECT COUNT(*) FROM updated;"
    );
    let raw = store.pg.exec_sql(&sql)?;
    let _ = parse_and_verify_pg_update_count(&raw, 1, "GRADUATE_ROW")?;
    Ok(())
}

fn finalize_jit_injection_with<F, I>(
    contract_path: &Path,
    fetch_fn: F,
    increment_fn: I,
) -> Result<Vec<JitLessonEntry>>
where
    F: FnOnce() -> Result<Vec<JitLessonEntry>>,
    I: FnOnce(&[String]) -> Result<usize>,
{
    if !contract_path.is_file() {
        anyhow::bail!(
            "[JIT_CONTRACT_MISSING] Fail-closed: cannot inject JIT lessons because `{}` does not exist.",
            contract_path.display()
        );
    }
    let original_contract = fs::read(contract_path).with_context(|| {
        format!(
            "[JIT_CONTRACT_READ_FAILED] Unable to snapshot `{}` before JIT injection",
            contract_path.display()
        )
    })?;
    let candidates = fetch_fn()?;
    let injected = inject_jit_lessons_into_contract(contract_path, &candidates)?;
    let ids: Vec<String> = injected.iter().map(|e| e.lesson_id.clone()).collect();
    if let Err(err) = increment_fn(&ids) {
        if let Err(rb_err) = write_file_atomic(contract_path, &original_contract) {
            return Err(err.context(format!(
                "[JIT_ROLLBACK_FAILED] Additionally failed restoring `{}`: {rb_err}",
                contract_path.display()
            )));
        }
        return Err(err);
    }
    println!(
        "📚 [JIT LESSONS FROM SSOT] (injected {} into task_contract.json):",
        injected.len()
    );
    for entry in &injected {
        println!(
            "   • [{}] ({}): {}",
            entry.lesson_id, entry.title, entry.rule_summary
        );
    }
    Ok(injected)
}

/// Executes Stage 1 `--prepare-wt` JIT fetch, fail-closed contract injection (`<= 1,400 B`), and `hit_count += 1` (`R4.2`).
pub fn finalize_prepare_wt_jit_injection(
    store: &StateStore,
    project_id: &str,
    allowed_crate_prefix: &str,
    contract_path: &Path,
) -> Result<Vec<JitLessonEntry>> {
    finalize_jit_injection_with(
        contract_path,
        || fetch_jit_lessons(store, project_id, allowed_crate_prefix, MAX_JIT_CANDIDATES),
        |ids| increment_jit_lesson_hit_counts(store, ids),
    )
}

/// Lesson rubric score (`4 x 25 = 100`) (`R1.1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LessonScoreItem {
    /// ID.
    pub lesson_id: String,
    /// Scope.
    pub scope: String,
    /// Root cause.
    pub root_cause_score: u32,
    /// Guard.
    pub actionable_guard_score: u32,
    /// Artifact.
    pub artifact_binding_score: u32,
    /// Recurrence.
    pub recurrence_prevention_score: u32,
    /// Total.
    pub total_score: u32,
    /// Tier.
    pub grade_tier: String,
}

/// Per-plane Learning Loop Scorecard (`R1.1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningLoopScorecard {
    /// Plane.
    pub plane_owner: String,
    /// Root.
    pub repository_root: String,
    /// Ledger.
    pub ledger_file: String,
    /// Count.
    pub total_lessons_count: usize,
    /// Mean score.
    pub average_score: f64,
    /// Tier-A count.
    pub tier_a_hardened_count: usize,
    /// Open items.
    pub open_escalations_or_defects: usize,
    /// Status.
    pub loop_status: String,
    /// Rows.
    pub lessons: Vec<LessonScoreItem>,
}

/// Recurring defect class eligible for gate graduation (`R1.1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleGraduationCandidate {
    /// Rule ID.
    pub proposed_rule_id: String,
    /// Class.
    pub defect_class: String,
    /// WTs.
    pub distinct_wt_ids: Vec<String>,
    /// Count.
    pub occurrence_count: usize,
    /// Symptom.
    pub sample_symptom: String,
    /// Remedy.
    pub sample_remedy: String,
    /// Gate type.
    pub recommended_gate_type: String,
    /// Lessons.
    #[serde(default)]
    pub linked_lesson_ids: Vec<String>,
}

const LESSON_PREFIXES: [&str; 4] = ["L-", "HL-", "LC-", "REC-"];

/// Evaluates a single Markdown ledger row on the `4 x 25 = 100` rubric (`R1.1`).
pub fn score_single_lesson_row(line: &str, penalty: u32) -> Option<LessonScoreItem> {
    let c = split_markdown_table_cells(line);
    let id = c.first()?.replace(['*', '`'], "").trim().to_string();
    if c.len() < 4 || !LESSON_PREFIXES.iter().any(|p| id.starts_with(p)) {
        return None;
    }
    let scope = c[1].replace('`', "").trim().to_string();
    let (ca, gu, bt) = if c.len() >= 6 {
        let ok = crate::telemetry_soak_gate::validate_lesson_title_and_summary(&c[3], &c[4]);
        (c[4].as_str(), c[5].as_str(), ok.is_err())
    } else {
        (c[2].as_str(), c[3].as_str(), false)
    };
    let has = |s: &str, ks: &str| ks.split('|').any(|k| s.contains(k));
    let rc = if bt {
        0
    } else if ca.len() >= 45 && has(ca, "Nguyên nhân|lỗi|Do |Trích xuất|Symptom|Root") {
        25
    } else if ca.len() >= 20 {
        20
    } else {
        12
    };
    let ag = if bt {
        0
    } else if gu.len() >= 35
        && has(
            gu,
            "Luôn|Bắt buộc|Chuyển|Dùng|Áp dụng|Cấm|Gán|Lưu|Thiết lập",
        )
    {
        25
    } else if gu.len() >= 20 {
        20
    } else {
        12
    };
    let ab = if bt {
        0
    } else if has(ca, "`|.rs|.md|.json|--") || has(gu, "`|.rs|.md|.json|--") {
        25
    } else {
        15
    };
    let rp = 25u32.saturating_sub(penalty.min(25));
    let tot = rc + ag + ab + rp;
    let tier = if tot >= 85 {
        "TIER_A_HARDENED"
    } else if tot >= 70 {
        "TIER_B_VERIFIED"
    } else {
        "TIER_C_ADVISORY"
    };
    Some(LessonScoreItem {
        lesson_id: id,
        scope,
        root_cause_score: rc,
        actionable_guard_score: ag,
        artifact_binding_score: ab,
        recurrence_prevention_score: rp,
        total_score: tot,
        grade_tier: tier.into(),
    })
}

fn build_scorecard(
    pl: &str,
    root: &Path,
    rel: &str,
    pen: u32,
    open: usize,
) -> Result<LearningLoopScorecard> {
    let p = root.join(rel);
    let exists = p.is_file();
    let mut ls = Vec::new();
    if exists {
        for l in fs::read_to_string(&p)?.lines() {
            if let Some(it) = score_single_lesson_row(l, pen) {
                ls.push(it);
            }
        }
    }
    let n = ls.len();
    let sum: f64 = ls.iter().map(|i| f64::from(i.total_score)).sum();
    let (avg, st) = if !exists {
        (0.0, "LEDGER_MISSING")
    } else if n == 0 {
        (0.0, "EMPTY_LEDGER")
    } else {
        let a = (sum / n as f64 * 100.0).round() / 100.0;
        let s = if a >= 90.0 && open == 0 {
            "EXEMPLARY_SSOT"
        } else if a >= 75.0 {
            "HEALTHY"
        } else {
            "NEEDS_REFINEMENT"
        };
        (a, s)
    };
    let ta = ls
        .iter()
        .filter(|i| i.grade_tier == "TIER_A_HARDENED")
        .count();
    Ok(LearningLoopScorecard {
        plane_owner: pl.into(),
        repository_root: root.to_string_lossy().replace('\\', "/"),
        ledger_file: rel.into(),
        total_lessons_count: n,
        average_score: avg,
        tier_a_hardened_count: ta,
        open_escalations_or_defects: open,
        loop_status: st.into(),
        lessons: ls,
    })
}

fn save_sc_file(root: &Path, name: &str, sc: &LearningLoopScorecard) -> Result<()> {
    let d = root.join("docs/reports");
    fs::create_dir_all(&d)?;
    write_file_atomic(&d.join(name), serde_json::to_string_pretty(sc)?.as_bytes())
}

/// Evaluates and persists Learning Loop Scorecards with single-ledger repo parity (`R1.1`, `R1.3`).
pub fn evaluate_and_save_learning_scorecards(repo: &RepoContext) -> Result<(f64, Option<f64>)> {
    let hr = &repo.harness_flow_root;
    let (oe, _) = count_open_harness_escalations(repo);
    let h_rel = format!("docs/traces/{}", canonical_ledger_filename(true));
    let pen = |ds: &[DefectRegistryEntry]| {
        (ds.iter().filter(|d| d.attempt_count > 1).count() as u32)
            .saturating_mul(5)
            .min(25)
    };
    let h_pen = pen(&try_load_defect_registry(hr)?);
    if repo.is_harness_flow {
        let hs = build_scorecard("CENTRAL_HARNESS_OS", hr, &h_rel, h_pen, oe)?;
        save_sc_file(hr, "harness_learning_scorecard.json", &hs)?;
        return Ok((hs.average_score, None));
    }
    let h_avg = if hr.join(&h_rel).is_file() {
        let hs = build_scorecard("CENTRAL_HARNESS_OS", hr, &h_rel, h_pen, oe)?;
        save_sc_file(hr, "harness_learning_scorecard.json", &hs)?;
        hs.average_score
    } else {
        0.0
    };
    let defs = try_load_defect_registry(&repo.repo_root)?;
    let od = defs.iter().filter(|d| d.attempt_count > 2).count();
    let p_rel = format!("docs/traces/{}", canonical_ledger_filename(false));
    let mut ps = build_scorecard("TARGET_PROJECT", &repo.repo_root, &p_rel, pen(&defs), od)?;
    ps.repository_root = resolve_main_root(&repo.repo_root)
        .to_string_lossy()
        .replace('\\', "/");
    for t in collect_intra_project_targets(&repo.repo_root) {
        save_sc_file(&t, "learning_loop_scorecard.json", &ps)?;
    }
    Ok((h_avg, Some(ps.average_score)))
}

/// Returns `true` only when a `[HARNESS_OS]` lesson should auto-escalate (downstream repos only) (`R1.1`).
pub fn should_auto_escalate_harness_lesson(clean_item: &str, is_harness_flow: bool) -> bool {
    !is_harness_flow && clean_item.contains("[HARNESS_OS]")
}

fn parse_trace_lesson_row(
    trimmed: &str,
    clean: &str,
    wt: &str,
    slug: &str,
) -> Result<Option<(String, String)>> {
    let Some(start) = ["`HL-", "`LC-", "`L-"]
        .iter()
        .filter_map(|p| trimmed.find(p))
        .min()
    else {
        return Ok(None);
    };
    let Some(end) = trimmed[start + 1..].find('`') else {
        return Ok(None);
    };
    let id = trimmed[start + 1..start + 1 + end].trim().to_string();
    if id.is_empty() {
        return Ok(None);
    }
    crate::telemetry_soak_gate::validate_trace_lesson_candidate(clean)?;
    let scope = if trimmed.contains("[HARNESS_OS]") {
        "[HARNESS_OS]".to_string()
    } else if trimmed.contains("[ALL]") {
        "[ALL]".to_string()
    } else {
        format!("[{wt}]")
    };
    let row = format!(
        "| **`{id}`** | `{scope}` | Trích xuất tự động từ `TRACE_{slug}.md`: {clean} | Áp dụng bắt buộc từ `{wt}` trở đi (Auto-Synced by `NRH` Learning Loop). |"
    );
    Ok(Some((id, row)))
}

fn merge_rows(
    tgts: &[PathBuf],
    rel: &str,
    pfx: &str,
    wrap: fn(&str) -> String,
    init: Vec<(String, String)>,
    upsert_init: bool,
) -> Result<usize> {
    let init_keys: BTreeSet<String> = init.iter().map(|(k, _)| k.clone()).collect();
    let mut seen = init_keys.clone();
    let (mut union, mut files) = (init, Vec::new());
    for root in tgts {
        let p = root.join(rel);
        if !p.exists() {
            continue;
        }
        let txt = fs::read_to_string(&p)?;
        for l in txt.lines().map(str::trim) {
            if l.starts_with(pfx)
                && let Some(r) = l.strip_prefix("| **`")
                && let Some(e) = r.find("`**")
            {
                let k = r[..e].trim().to_string();
                if !k.is_empty() && seen.insert(k.clone()) {
                    union.push((k, l.to_string()));
                }
            }
        }
        files.push((p, txt));
    }
    let mut added = 0;
    for (p, mut txt) in files {
        let mut dirty = false;
        for (k, row) in &union {
            let needle = wrap(k);
            if !txt.contains(&needle) {
                if !txt.ends_with('\n') {
                    txt.push('\n');
                }
                txt.push_str(row);
                txt.push('\n');
                dirty = true;
                added += 1;
            } else if upsert_init && init_keys.contains(k) {
                let mut changed = false;
                let lines: Vec<String> = txt
                    .lines()
                    .map(|l| {
                        if l.trim_start().starts_with(&needle) && l != row.as_str() {
                            changed = true;
                            row.clone()
                        } else {
                            l.to_string()
                        }
                    })
                    .collect();
                if changed {
                    txt = format!("{}\n", lines.join("\n"));
                    dirty = true;
                }
            }
        }
        if dirty {
            write_file_atomic(&p, txt.as_bytes())?;
        }
    }
    Ok(added)
}

/// Extracts `HL-*`/`L-*`/`LC-*` from `TRACE_<WT>.md`, updates ledgers/handover additively, and fails closed when trace is missing (`R1.1`, `R1.3`).
pub fn sync_lessons_and_handover_from_trace(
    config: &HarnessRuntimeConfig,
    wt_id: &str,
    tier3: usize,
    defects: usize,
    c_h: f64,
) -> Result<usize> {
    let (_, wt, slug) = normalize_wt_id_parts(wt_id);
    let tr_rel = format!("docs/traces/TRACE_{slug}.md");
    let wt_tr = config.repo.repo_root.join(&tr_rel);
    let tr_path = if wt_tr.exists() {
        wt_tr
    } else {
        config.repo.main_root.join(&tr_rel)
    };
    if !tr_path.exists() {
        anyhow::bail!(
            "[TRACE_NOT_FOUND] Missing `{}` for `{wt}`.",
            tr_path.display()
        );
    }
    let (mut sec, mut lrows, mut dirs, mut escs) = (0u8, Vec::new(), Vec::new(), Vec::new());
    for t in fs::read_to_string(&tr_path)?.lines().map(str::trim) {
        if t.starts_with("## [") {
            sec = if t.starts_with("## [LESSON_CANDIDATES]") {
                1
            } else if t.starts_with("## [HARNESS_ESCALATION]") {
                2
            } else {
                0
            };
        } else if sec == 2 && (t.starts_with("- ") || t.starts_with("* ")) {
            let item = t[2..].trim();
            if !item.is_empty() && !item.eq_ignore_ascii_case("NONE") {
                escs.push(item.to_string());
            }
        } else if sec == 1 && (t.starts_with("- **") || t.starts_with("* **")) {
            let clean = t[2..].replace('|', "\\|");
            if should_auto_escalate_harness_lesson(&clean, config.repo.is_harness_flow) {
                escs.push(clean.clone());
            }
            dirs.push(clean.clone());
            if let Some(pair) = parse_trace_lesson_row(t, &clean, &wt, &slug)? {
                lrows.push(pair);
            }
        }
    }
    // Validate PostgreSQL card lookup before any local mutation (fail-closed pre-check).
    let lrel = format!(
        "docs/traces/{}",
        canonical_ledger_filename(config.repo.is_harness_flow)
    );
    let pg_card = if config.state_backend == StateBackend::Postgres {
        let st = StateStore::new(config);
        Some((find_card(&st, &wt, "HANDOVER_CARD_MISSING")?, st))
    } else {
        None
    };
    let mr = resolve_main_root(&config.repo.repo_root);
    let pn = mr.file_name().and_then(|n| n.to_str()).unwrap_or("project");
    for e in &escs {
        append_harness_escalation_ticket(&config.repo, &format!("{pn} / {wt}"), e)?;
    }
    let tgts = collect_intra_project_targets(&config.repo.repo_root);
    let app = merge_rows(&tgts, &lrel, "| **`", |k| format!("`{k}`"), lrows, false)?;
    let dirs_s = if dirs.is_empty() {
        "NO_NEW_LESSON_CANDIDATES".into()
    } else {
        dirs.join("<br>")
    };
    let hrow = format!(
        "| **`{wt}`** | `{defects}` defects (`TRACE_{slug}.md`). | `0` lạ (`{tier3}` Tier-3). | `C_h={c_h:.4}`. | {dirs_s} |"
    );
    let _ha = merge_rows(
        &tgts,
        "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md",
        "| **`WT-",
        |k| format!("| **`{k}`**"),
        vec![(wt.clone(), hrow)],
        true,
    )?;
    if wt == "WT-6" {
        let bl = format!(
            "# POST_RELEASE_MAINTENANCE_BACKLOG\n\n| **`WT-6`** | {dirs_s} | `OWNER_FINAL_ACCEPTANCE` |\n"
        );
        for r in &tgts {
            let d = r.join("docs/plans");
            fs::create_dir_all(&d)?;
            write_file_atomic(
                &d.join("POST_RELEASE_MAINTENANCE_BACKLOG.md"),
                bl.as_bytes(),
            )?;
        }
    }
    if let Some((card, st)) = pg_card {
        let _s = st
            .pg
            .exec_sql(&build_sync_session_handover_sql(&card, tier3, c_h, &dirs_s))?;
    }
    evaluate_and_save_learning_scorecards(&config.repo)?;
    Ok(app)
}

/// Analyzes `defect_and_bug_registry.json` for recurring defect classes (`>= 2` WTs) (`R1.1`, `R1.3`).
pub fn analyze_rule_graduation_candidates(
    repo: &RepoContext,
) -> Result<Vec<RuleGraduationCandidate>> {
    let mut ex = BTreeSet::new();
    if let Some((_, m)) = crate::universal_gates::load_repo_invariant_manifest(&repo.repo_root)? {
        for r in m.forbidden_patterns.iter().map(|x| &x.rule_id) {
            ex.insert(r.to_ascii_uppercase());
        }
        for r in m.required_call_edges.iter().map(|x| &x.rule_id) {
            ex.insert(r.to_ascii_uppercase());
        }
    }
    type Grp = (BTreeSet<String>, usize, String, String, BTreeSet<String>);
    let mut grp: BTreeMap<String, Grp> = BTreeMap::new();
    for d in &try_load_defect_registry(&repo.repo_root)? {
        let k = extract_defect_class_key(&d.symptom, &d.root_cause, &d.failure_signature_hash);
        let e = grp.entry(k).or_insert_with(|| {
            (
                BTreeSet::new(),
                0,
                d.symptom.clone(),
                d.lesson_candidate.clone(),
                BTreeSet::new(),
            )
        });
        e.0.insert(d.wt_id.clone());
        e.1 += d.attempt_count.max(1);
        for tok in format!("{} {}", d.symptom, d.lesson_candidate)
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        {
            if tok.len() >= 4 && LESSON_PREFIXES.iter().any(|p| tok.starts_with(p)) {
                e.4.insert(tok.into());
            }
        }
    }
    let mut cands = Vec::new();
    for (ck, (wts, cnt, sym, rem, lk)) in grp {
        if wts.len() < 2 {
            continue;
        }
        let s: String = ck
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '-'
                }
            })
            .collect();
        let rid = format!(
            "GRAD-{}",
            s.trim_matches('-').chars().take(36).collect::<String>()
        );
        if ex.contains(&rid) {
            continue;
        }
        let lo = sym.to_ascii_lowercase();
        let gt = if "unwrap fallback hardcod python"
            .split_whitespace()
            .any(|k| lo.contains(k))
        {
            "harness_invariants.json::forbidden_patterns"
        } else if lo.contains("unwired") || lo.contains("call") {
            "harness_invariants.json::required_call_edges"
        } else {
            "semantic_gates_or_structural_test"
        };
        cands.push(RuleGraduationCandidate {
            proposed_rule_id: rid,
            defect_class: ck,
            distinct_wt_ids: wts.into_iter().collect(),
            occurrence_count: cnt,
            sample_symptom: sym,
            sample_remedy: rem,
            recommended_gate_type: gt.into(),
            linked_lesson_ids: lk.into_iter().collect(),
        });
    }
    let d = repo.repo_root.join("docs/reports");
    fs::create_dir_all(&d)?;
    let pay = serde_json::json!({"schema_version":"1.0.0","project_id":repo.project_id,"candidate_count":cands.len(),"candidates":cands});
    write_file_atomic(
        &d.join("rule_graduation_candidates.json"),
        serde_json::to_string_pretty(&pay)?.as_bytes(),
    )?;
    Ok(cands)
}

/// Extracts a normalized defect class key from bracketed tags, root cause tokens, or signature hash (`R1.1`).
pub fn extract_defect_class_key(sym: &str, rc: &str, sig: &str) -> String {
    if let Some(s) = sym.find('[')
        && let Some(e) = sym[s + 1..].find(']')
    {
        let tag = sym[s + 1..s + 1 + e].trim();
        let ok = tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-' | ' '));
        if tag.len() >= 4 && ok {
            return tag.replace([' ', ':'], "_");
        }
    }
    let cleaned: String = rc
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ')
        .collect();
    let norm = cleaned
        .split_whitespace()
        .take(5)
        .collect::<Vec<_>>()
        .join("_");
    if norm.len() >= 8 { norm } else { sig.into() }
}

/// Prints ledger highlights, handover brief, escalations, and scorecards for `--prepare-wt` (`R1.2`).
pub fn print_prepare_wt_learning_context(repo: &RepoContext, wt_id: &str) {
    let lf = canonical_ledger_filename(repo.is_harness_flow);
    if let Ok(raw) = fs::read_to_string(repo.main_root.join("docs/traces").join(lf)) {
        let tag = format!("[{wt_id}]");
        for r in raw
            .lines()
            .filter(|l| l.contains("[ALL]") || l.contains(&tag))
            .take(12)
        {
            println!("   {r}");
        }
    }
    if let Ok(br) = fs::read_to_string(
        repo.main_root
            .join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"),
    ) {
        for r in br.lines().filter(|l| l.starts_with("| **")).take(8) {
            println!("   {r}");
        }
    }
    let (cnt, rows) = count_open_harness_escalations(repo);
    if cnt > 0 {
        println!("🚨 [OPEN_HARNESS_ESCALATION_DETECTED]: {cnt}");
        rows.iter().for_each(|r| println!("   {r}"));
    }
    match evaluate_and_save_learning_scorecards(repo) {
        Ok((h, Some(p))) => println!("📈 [DUAL SCORECARDS] Harness: {h:.2} | Proj: {p:.2}"),
        Ok((h, None)) => println!("📈 [HARNESS SCORECARD] Harness: {h:.2}"),
        Err(e) => eprintln!("⚠️ [SCORECARD_WARN] {e}"),
    }
}

/// Logs a structured defect entry into `defect_and_bug_registry.json` and PG `:5442` (`R1.2`, `R1.3`).
pub fn handle_log_defect(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    args: &[String],
) -> Result<()> {
    let req = |k: &str| -> Result<String> {
        let v = get_arg_value(args, k).unwrap_or_default();
        let t = v.trim();
        if t.is_empty() {
            anyhow::bail!("[DEFECT_FIELD_MISSING] Required non-empty `{k}` for --log-defect.");
        }
        Ok(t.to_string())
    };
    let (sym, rc, fix, lc) = (
        req("--symptom")?,
        req("--cause")?,
        req("--fix")?,
        req("--lesson")?,
    );
    let sig = compute_fnv1a64_hex(format!("{wt_id}|{sym}|{rc}").as_bytes());
    let root = find_wt_dir(config, store, wt_id, "DEFECT_CARD_MISSING")?;
    let mut es = try_load_defect_registry(&root)?;
    let upd = if let Some(ex) = es
        .iter_mut()
        .find(|e| e.wt_id == wt_id && e.failure_signature_hash == sig)
    {
        ex.attempt_count += 1;
        ex.fix_applied = fix;
        ex.lesson_candidate = lc;
        ex.clone()
    } else {
        let e = DefectRegistryEntry {
            wt_id: wt_id.into(),
            failure_signature_hash: sig.clone(),
            attempt_count: 1,
            symptom: sym,
            root_cause: rc,
            fix_applied: fix,
            lesson_candidate: lc,
            detected_stage: None,
            root_cause_bucket: None,
        };
        es.push(e.clone());
        e
    };
    save_defect_registry(&root, &es)?;
    if config.state_backend == StateBackend::Postgres {
        let _u = store.pg.exec_sql(&build_sync_defect_registry_sql(
            &config.repo.project_id,
            &upd,
        ))?;
    }
    println!(
        "📝 [DEFECT_LOGGED] `{wt_id}` sig=`{sig}` attempts={}",
        upd.attempt_count
    );
    Ok(())
}

fn read_json_field(path: &Path) -> Result<serde_json::Value> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("[SYNC_LESSONS_TELEMETRY_MISSING] `{}`", path.display()))?;
    serde_json::from_str(&raw).context("[SYNC_LESSONS_TELEMETRY_INVALID]")
}

fn find_card(
    st: &StateStore,
    wt: &str,
    tag: &str,
) -> Result<crate::domain::WorktreeHarnessCardState> {
    st.load_cards()?
        .into_iter()
        .find(|c| c.wt_id == wt)
        .ok_or_else(|| anyhow::anyhow!("[{tag}] `{wt}`"))
}

fn find_wt_dir(
    cfg: &HarnessRuntimeConfig,
    st: &StateStore,
    wt: &str,
    tag: &str,
) -> Result<PathBuf> {
    let c = find_card(st, wt, tag)?;
    Ok(resolve_worktree_git_dir(
        &cfg.repo.repo_root,
        &c.worktree_dir_name,
    ))
}

fn resolve_sync_lessons_telemetry(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    args: &[String],
) -> Result<(usize, usize, f64)> {
    let (_, wt, slug) = normalize_wt_id_parts(wt_id);
    let wd = find_wt_dir(config, store, &wt, "SYNC_LESSONS_CARD_MISSING")?;
    let defects = try_load_defect_registry(&wd)?
        .into_iter()
        .filter(|d| d.wt_id == wt)
        .count();
    let tier3 = match get_arg_value(args, "--tier3") {
        Some(r) => r
            .trim()
            .parse()
            .context("[SYNC_LESSONS_TELEMETRY_INVALID]")?,
        None => {
            let v = read_json_field(&wd.join("docs/reports/migration_audit_summary.json"))?;
            let n = v
                .get("tier3_verified_files_count")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| anyhow::anyhow!("[SYNC_LESSONS_TELEMETRY_INVALID]"))?;
            usize::try_from(n).context("[SYNC_LESSONS_TELEMETRY_INVALID]")?
        }
    };
    let c_h: f64 = match get_arg_value(args, "--c-h") {
        Some(r) => r
            .trim()
            .parse()
            .context("[SYNC_LESSONS_TELEMETRY_INVALID]")?,
        None => {
            let p = wd.join(format!(
                "docs/reports/watchdog_cognitive_report_{}.json",
                slug.to_ascii_lowercase()
            ));
            read_json_field(&p)?
                .get("c_h_score")
                .and_then(serde_json::Value::as_f64)
                .ok_or_else(|| anyhow::anyhow!("[SYNC_LESSONS_TELEMETRY_INVALID]"))?
        }
    };
    if !c_h.is_finite() || c_h < 0.0 {
        anyhow::bail!("[SYNC_LESSONS_TELEMETRY_INVALID] `{c_h}`");
    }
    Ok((tier3, defects, c_h))
}

fn primary_learning_command(args: &[String]) -> Result<Option<&str>> {
    const VAL_FLAGS: &str =
        "--repo-root --state-backend --symptom --cause --fix --lesson --rule-id --wt --tier3 --c-h";
    const CMDS: &str = "--score-learning --export-ledger --log-defect --graduate-lessons --mark-lesson-graduated --sync-lessons";
    let (mut found, mut skip) = (None, false);
    for a in args.iter().skip(1) {
        if skip {
            skip = false;
            continue;
        }
        let s = a.as_str();
        if VAL_FLAGS.split_whitespace().any(|f| f == s) {
            skip = true;
        } else if CMDS.split_whitespace().any(|c| c == s) {
            if found.is_some() {
                anyhow::bail!("[CLI_AMBIGUOUS_COMMAND] Multiple learning commands supplied.");
            }
            found = Some(s);
            skip = matches!(s, "--log-defect" | "--mark-lesson-graduated");
        }
    }
    Ok(found)
}

fn try_handle_learning_cli_with<E, G>(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    args: &[String],
    export_fn: E,
    graduate_fn: G,
) -> Result<bool>
where
    E: FnOnce(&StateStore, &str) -> Result<PathBuf>,
    G: FnOnce(&StateStore, &str, &str) -> Result<()>,
{
    match primary_learning_command(args)? {
        Some("--score-learning") => match evaluate_and_save_learning_scorecards(&config.repo)? {
            (h, Some(p)) => println!("📈 [SCORECARDS] Harness: {h:.2} | Proj: {p:.2}"),
            (h, None) => println!("📈 [HARNESS_SCORECARD] Harness: {h:.2}"),
        },
        Some("--export-ledger") => {
            let p = export_fn(store, &config.repo.project_id)?;
            println!("✅ [EXPORT_LEDGER] {}", p.display());
        }
        Some("--log-defect") => {
            let wt = get_arg_value(args, "--log-defect")
                .ok_or_else(|| anyhow::anyhow!("[DEFECT_WT_REQUIRED]"))?;
            handle_log_defect(config, store, &wt, args)?;
        }
        Some("--graduate-lessons") => {
            let n = analyze_rule_graduation_candidates(&config.repo)?.len();
            println!("🎓 [GRAD] {n}");
        }
        Some("--mark-lesson-graduated") => {
            let lid = get_arg_value(args, "--mark-lesson-graduated")
                .ok_or_else(|| anyhow::anyhow!("[GRADUATE_INVALID]"))?;
            let rid = get_arg_value(args, "--rule-id")
                .ok_or_else(|| anyhow::anyhow!("[GRADUATE_INVALID] Missing --rule-id"))?;
            graduate_fn(store, &lid, &rid)?;
        }
        Some("--sync-lessons") => {
            let wt = get_arg_value(args, "--sync-lessons")
                .or_else(|| get_arg_value(args, "--wt"))
                .ok_or_else(|| anyhow::anyhow!("[SYNC_LESSONS_WT_REQUIRED]"))?;
            let (tier3, defects, c_h) = resolve_sync_lessons_telemetry(config, store, &wt, args)?;
            let n = sync_lessons_and_handover_from_trace(config, &wt, tier3, defects, c_h)?;
            println!("🔄 [SYNC_LESSONS] `{wt}` (+{n}).");
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Dispatches all fast-path closed-loop learning CLI commands (`R1.2`, `R1.4`).
pub fn try_handle_learning_cli_command(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    args: &[String],
) -> Result<bool> {
    try_handle_learning_cli_with(
        config,
        store,
        args,
        export_ledger_to_markdown,
        mark_lesson_graduated,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HarnessRuntimeConfig, PgConnectionConfig};

    fn mk_repo(root: &Path, is_hf: bool) -> RepoContext {
        let (hf, nr) = (root.join("harness-flow"), root.join("nautilus-rust-v2"));
        let active = if is_hf { hf.clone() } else { nr.clone() };
        RepoContext {
            repo_root: active.clone(),
            main_root: active,
            project_id: if is_hf {
                "harness-flow"
            } else {
                "nautilus-rust-v2"
            }
            .into(),
            is_harness_flow: is_hf,
            is_worktree: false,
            legacy_python_root: root.join("nautilus-v2"),
            harness_flow_root: hf,
            nautilus_rust_root: nr,
            vault_root: root.join("vault"),
        }
    }

    fn mk_e(id: &str, t: &str, r: &str, a: Vec<String>) -> JitLessonEntry {
        JitLessonEntry {
            lesson_id: id.into(),
            title: t.into(),
            rule_summary: r.into(),
            anchors: a,
        }
    }

    #[test]
    fn test_wt60_json_agg_export_fail_closed_jit_and_graduation() -> Result<()> {
        assert_eq!(
            canonical_ledger_filename(true),
            "HARNESS_OS_LESSONS_LEDGER.md"
        );
        assert_eq!(
            canonical_ledger_filename(false),
            "ENGINEERING_LESSONS_LEDGER.md"
        );
        let q = build_export_ledger_query_sql("o'harness");
        assert!(q.contains("json_agg(row_to_json(t))"));
        assert!(q.contains("o''harness"));
        assert!(q.contains("AND validity_state = 'VALID'"));
        assert_eq!(sql_escape("a'b"), "a''b");
        assert_eq!(sql_text_array(&[]), "ARRAY[]::text[]");
        assert_eq!(
            sql_text_array(&["a'b".into(), "c".into()]),
            "ARRAY['a''b', 'c']::text[]"
        );
        let jq = build_jit_lessons_query_sql(
            "harness-flow",
            "crates/nautilus-rust-harness/**,crates/**,crates/*,crates/",
            99,
        );
        assert!(jq.contains("ARRAY['nautilus-rust-harness']::text[]"));
        assert!(jq.contains("l.hit_count DESC, l.lesson_id ASC"));
        assert!(jq.contains("LIMIT 10"));
        assert!(!jq.contains("'**'"));
        assert!(!jq.contains("'*'"));
        assert!(!jq.contains("''"));
        assert!(build_jit_lessons_query_sql("harness-flow", "crates/**", 5).contains("ORDER BY 0"));

        let row = ExportedLessonRow {
            lesson_id: "L-038".into(),
            category: "QUANT_MATH".into(),
            severity: "HIGH".into(),
            title: "Preserve |e| absolute error pipe".into(),
            summary: "Nguyên nhân: Lỗi tách cột |e| khi export pipe thô.".into(),
            rule_text: "Luôn dùng `json_agg` và escape `|` khi in bảng Markdown.".into(),
        };
        let md = render_exported_ledger_markdown(std::slice::from_ref(&row))?;
        assert!(md.contains("\\|e\\|"));
        let dl = md.lines().find(|l| l.contains("L-038")).context("L-038")?;
        let cells = split_markdown_table_cells(dl);
        assert_eq!(cells.len(), 6);
        assert!(cells[3].contains("|e|"));
        assert!(split_markdown_table_cells("not a table").is_empty());
        let mut bad_row = row;
        bad_row.title = "HIGH".into();
        assert!(render_exported_ledger_markdown(&[bad_row]).is_err());

        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = std::env::temp_dir().join(format!("wt60_s1_{}_{ns}", std::process::id()));
        fs::create_dir_all(&tmp)?;
        let hf_repo = mk_repo(&tmp, true);
        fs::create_dir_all(hf_repo.repo_root.join("docs/traces"))?;
        fs::write(
            hf_repo
                .repo_root
                .join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
            format!(
                "# Ledger\n{dl}\n| **`HL-008`** | `HARNESS` | `DEPRECATED` | StaleTitle | StaleSum | StaleRule |\n| **`HL-010`** | `HARNESS` | CompactTitle | CompactRule |\n| **`LC-001`** | `TRADE` | `HIGH` | ThirdTitle | ThirdSum | ThirdRule |\n"
            ),
        )?;
        let mut bad_pg = PgConnectionConfig::from_env();
        bad_pg.docker_container = "nonexistent_pg_wt60".into();
        bad_pg.port = 1;
        let mk_cfg = |r, b| HarnessRuntimeConfig {
            repo: r,
            pg: bad_pg.clone(),
            state_backend: b,
            config_errors: Vec::new(),
        };
        let pg_cfg = mk_cfg(hf_repo.clone(), StateBackend::Postgres);
        let pg_st = StateStore::new(&pg_cfg);
        assert!(
            fetch_jit_lessons(&pg_st, "harness-flow", "crates/nautilus-rust-harness/**", 5)
                .is_err()
        );
        assert!(fetch_jit_lessons(&pg_st, "harness-flow", "crates/**", 0)?.is_empty());
        assert!(
            !export_ledger_to_markdown(&pg_st, "harness-flow")
                .err()
                .context("pg")?
                .to_string()
                .contains("EXPORT_LEDGER_FILE_ONLY")
        );
        assert!(increment_jit_lesson_hit_counts(&pg_st, &["HL-001".into()]).is_err());
        assert_eq!(increment_jit_lesson_hit_counts(&pg_st, &[])?, 0);

        let fo_cfg = mk_cfg(hf_repo.clone(), StateBackend::FileOnly);
        let fo_st = StateStore::new(&fo_cfg);
        assert!(
            export_ledger_to_markdown(&fo_st, "harness-flow")
                .err()
                .context("fo")?
                .to_string()
                .contains("EXPORT_LEDGER_FILE_ONLY")
        );
        let fl = fetch_jit_lessons(&fo_st, "harness-flow", "crates/**", 2)?;
        assert_eq!(fl.len(), 2);
        assert_eq!(fl[0].lesson_id, "L-038");
        assert_eq!(fl[0].title, "Preserve |e| absolute error pipe");
        assert_eq!(fl[1].lesson_id, "HL-010");
        assert_eq!(fl[1].title, "CompactTitle");
        assert_eq!(fl[1].rule_summary, "CompactRule");
        assert_eq!(
            compact_jit_entry(&mk_e(
                " HL-1 ",
                " T ",
                " R ",
                vec![" ".into(), "src/a.rs".into()]
            ))
            .anchors,
            vec!["src/a.rs".to_string()]
        );

        let cp = hf_repo.repo_root.join("task_contract.json");
        fs::write(&cp, r#"{"task_id":"WT-60"}"#)?;
        let many: Vec<JitLessonEntry> = (1..=20)
            .map(|i| {
                mk_e(
                    &format!("HL-{i:03}"),
                    &format!("Guardrail title number {i} with sufficient bytes for cap test"),
                    &format!(
                        "Always enforce deterministic fail-closed validation #{i} in production."
                    ),
                    vec![format!("crates/nautilus-rust-harness/src/mod_{i}.rs")],
                )
            })
            .collect();
        let inj = inject_jit_lessons_into_contract(&cp, &many)?;
        assert!(!inj.is_empty());
        assert!(inj.len() < many.len());
        assert!(serde_json::to_string(&inj)?.len() <= MAX_JIT_LESSONS_BYTES);
        assert!(fs::read_to_string(&cp)?.len() <= MAX_TASK_CONTRACT_BYTES);
        let big_cp = tmp.join("big.json");
        fs::write(
            &big_cp,
            serde_json::json!({"task_id": "WT-60", "pad": "a".repeat(5_450)}).to_string(),
        )?;
        assert!(inject_jit_lessons_into_contract(&big_cp, &many)?.len() <= 2);
        assert!(fs::read_to_string(&big_cp)?.len() <= MAX_TASK_CONTRACT_BYTES);

        let ej_cp = tmp.join("ej.json");
        fs::write(&ej_cp, r#"{"task_id":"WT-60"}"#)?;
        let mut exact = Vec::new();
        let mut pe = mk_e(
            "HL-900",
            &"B".repeat(72),
            &"R".repeat(180),
            vec!["a".repeat(20)],
        );
        while serde_json::to_string(&exact)?.len() + 420 <= MAX_JIT_LESSONS_BYTES {
            exact.push(pe.clone());
        }
        pe.title = "T".into();
        pe.rule_summary = "R".into();
        pe.anchors = Vec::new();
        let mut probe = exact.clone();
        probe.push(pe.clone());
        let rem = MAX_JIT_LESSONS_BYTES
            .checked_sub(serde_json::to_string(&probe)?.len())
            .context("rem")?;
        pe.anchors = vec!["x".repeat(rem.checked_sub(2).context("q")?)];
        exact.push(pe);
        let exact_len = exact.len();
        assert_eq!(serde_json::to_string(&exact)?.len(), MAX_JIT_LESSONS_BYTES);
        assert_eq!(
            inject_jit_lessons_into_contract(&ej_cp, &exact)?.len(),
            exact_len
        );
        let mut over = exact;
        if let Some(last) = over.last_mut() {
            last.anchors[0].push('z');
        }
        assert_eq!(
            serde_json::to_string(&over)?.len(),
            MAX_JIT_LESSONS_BYTES + 1
        );
        assert_eq!(
            inject_jit_lessons_into_contract(&ej_cp, &over)?.len(),
            exact_len - 1
        );
        over.push(mk_e("HL-902", "S", "R", Vec::new()));
        let over_cont = inject_jit_lessons_into_contract(&ej_cp, &over)?;
        assert_eq!(over_cont.len(), exact_len);
        assert_eq!(
            over_cont.last().map(|e| e.lesson_id.as_str()),
            Some("HL-902")
        );

        let et_cp = tmp.join("et.json");
        let one = vec![mk_e("HL-901", "T", "R", Vec::new())];
        fs::write(&et_cp, r#"{"task_id":"WT-60","pad":""}"#)?;
        let _ = inject_jit_lessons_into_contract(&et_cp, &one)?;
        let pn = MAX_TASK_CONTRACT_BYTES
            .checked_sub(fs::read_to_string(&et_cp)?.len())
            .context("pad")?;
        fs::write(
            &et_cp,
            serde_json::json!({"task_id": "WT-60", "pad": "p".repeat(pn)}).to_string(),
        )?;
        assert_eq!(inject_jit_lessons_into_contract(&et_cp, &one)?.len(), 1);
        assert_eq!(fs::read_to_string(&et_cp)?.len(), MAX_TASK_CONTRACT_BYTES);
        fs::write(
            &et_cp,
            serde_json::json!({"task_id": "WT-60", "pad": "p".repeat(pn + 1)}).to_string(),
        )?;
        assert!(inject_jit_lessons_into_contract(&et_cp, &one)?.is_empty());

        let arr_cp = tmp.join("arr.json");
        fs::write(&arr_cp, "[]")?;
        assert!(inject_jit_lessons_into_contract(&arr_cp, &many).is_err());
        assert!(
            finalize_prepare_wt_jit_injection(
                &fo_st,
                "harness-flow",
                "crates/**",
                &tmp.join("no.json")
            )
            .is_err()
        );
        let io_repo = mk_repo(&tmp.join("io_err"), true);
        fs::create_dir_all(
            io_repo
                .repo_root
                .join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
        )?;
        let io_cfg = mk_cfg(io_repo, StateBackend::FileOnly);
        assert!(
            fetch_jit_lessons(&StateStore::new(&io_cfg), "harness-flow", "crates/**", 5).is_err()
        );
        let abs_cfg = mk_cfg(mk_repo(&tmp.join("abs"), true), StateBackend::FileOnly);
        assert!(
            fetch_jit_lessons(&StateStore::new(&abs_cfg), "harness-flow", "crates/**", 5)?
                .is_empty()
        );
        assert_eq!(
            finalize_prepare_wt_jit_injection(&fo_st, "harness-flow", "crates/**", &cp)?.len(),
            3
        );
        assert_eq!(
            increment_jit_lesson_hit_counts(&fo_st, &["HL-001".into()])?,
            0
        );
        let bad_jit_cp = tmp.join("bad_jit.json");
        fs::write(&bad_jit_cp, r#"{"task_id":"WT-60","jit_lessons":"bad"}"#)?;
        assert!(inject_jit_lessons_into_contract(&bad_jit_cp, &one).is_err());
        assert!(
            mark_lesson_graduated(&fo_st, "", "R1")
                .err()
                .context("empty lid")?
                .to_string()
                .contains("GRADUATE_INVALID")
        );
        assert!(
            mark_lesson_graduated(&fo_st, "HL-001", "")
                .err()
                .context("empty rid")?
                .to_string()
                .contains("GRADUATE_INVALID")
        );
        assert!(
            mark_lesson_graduated(&fo_st, "HL-001", "R1")
                .err()
                .context("grad fo")?
                .to_string()
                .contains("GRADUATE_FILE_ONLY")
        );
        // Pure helper seams: export path parity, PG update count verification, base budget exceeded, atomic rollback
        assert!(
            resolve_export_ledger_path(&tmp, "harness-flow")
                .ends_with("HARNESS_OS_LESSONS_LEDGER.md")
        );
        assert!(
            resolve_export_ledger_path(&tmp, "nautilus-rust-v2")
                .ends_with("ENGINEERING_LESSONS_LEDGER.md")
        );
        assert_eq!(parse_and_verify_pg_update_count(" 2 \n", 2, "T")?, 2);
        assert!(parse_and_verify_pg_update_count("1", 2, "T").is_err());
        assert!(parse_and_verify_pg_update_count("bad", 1, "T").is_err());
        let huge_cp = tmp.join("huge.json");
        fs::write(
            &huge_cp,
            serde_json::json!({"task_id": "WT-60", "pad": "x".repeat(MAX_TASK_CONTRACT_BYTES)})
                .to_string(),
        )?;
        assert!(
            inject_jit_lessons_into_contract(&huge_cp, &one)
                .err()
                .context("huge")?
                .to_string()
                .contains("CONTRACT_BUDGET_EXCEEDED")
        );
        let rb_cp = tmp.join("rb.json");
        let orig_body = r#"{"task_id":"WT-60"}"#;
        fs::write(&rb_cp, orig_body)?;
        assert!(
            finalize_jit_injection_with(
                &rb_cp,
                || Ok(one.clone()),
                |_| anyhow::bail!("[JIT_HIT_COUNT_MISMATCH] simulated")
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(&rb_cp)?, orig_body);

        fs::remove_dir_all(&tmp)?;
        Ok(())
    }

    #[test]
    fn test_wt60a_single_owner_consolidation_and_fast_cli() -> Result<()> {
        let good = "| **`LC-001`** | `QUANT` | `HIGH` | Clean | Nguyên nhân: lỗi trượt giá `order_router.rs` khi thị trường biến động mạnh | Luôn kiểm tra giới hạn trượt giá trong `order_router.rs` |";
        let med = "| **`L-10`** | `ALL` | Generic cause text >= 20 | Generic guard text >= 20 |";
        let low = "| **`L-11`** | `ALL` | Short cause | Short guard |";
        let bad_t = "| **`HL-90`** | `H` | `HIGH` | `HIGH` | `HIGH` | Luôn dùng `a.rs` |";
        assert!(score_single_lesson_row("| bad | row |", 0).is_none());
        assert!(score_single_lesson_row("| **`OTHER-1`** | `ALL` | c | g |", 0).is_none());
        let sg = score_single_lesson_row(good, 0).context("good")?;
        let sm = score_single_lesson_row(med, 10).context("med")?;
        let sl = score_single_lesson_row(low, 25).context("low")?;
        let sb = score_single_lesson_row(bad_t, 0).context("bad_t")?;
        assert_eq!(sg.lesson_id, "LC-001");
        assert_eq!(sg.total_score, 100);
        assert_eq!(sg.grade_tier, "TIER_A_HARDENED");
        assert_eq!(sm.root_cause_score, 20);
        assert_eq!(sm.actionable_guard_score, 20);
        assert_eq!(sm.artifact_binding_score, 15);
        assert_eq!(sm.recurrence_prevention_score, 15);
        assert_eq!(sm.grade_tier, "TIER_B_VERIFIED");
        assert_eq!(sl.root_cause_score, 12);
        assert_eq!(sl.actionable_guard_score, 12);
        assert_eq!(sl.recurrence_prevention_score, 0);
        assert_eq!(sl.grade_tier, "TIER_C_ADVISORY");
        assert_eq!(sb.root_cause_score, 0);
        assert_eq!(sb.actionable_guard_score, 0);
        assert_eq!(sb.artifact_binding_score, 0);
        assert!(sb.total_score <= 25);
        assert_eq!(sb.grade_tier, "TIER_C_ADVISORY");
        assert!(parse_trace_lesson_row("- **`HL-01", "x", "WT-60A", "WT60A")?.is_none());
        assert!(parse_trace_lesson_row("- plain note", "x", "WT-60A", "WT60A")?.is_none());
        assert!(
            parse_trace_lesson_row(
                "- **`HL-99`**: **HIGH**: HIGH",
                "**`HL-99`**: **HIGH**: HIGH",
                "WT-60A",
                "WT60A"
            )
            .is_err()
        );

        assert!(should_auto_escalate_harness_lesson("[HARNESS_OS] x", false));
        assert!(!should_auto_escalate_harness_lesson("[HARNESS_OS] x", true));
        assert!(!should_auto_escalate_harness_lesson("[ALL] x", false));

        assert_eq!(
            extract_defect_class_key("[FAIL_OPEN:SQL] bad", "cause", "sig"),
            "FAIL_OPEN_SQL"
        );
        assert_eq!(
            extract_defect_class_key("no tag", "Missing panic guard on parse", "sig"),
            "missing_panic_guard_on_parse"
        );
        assert_eq!(extract_defect_class_key("no", "tiny", "sig99"), "sig99");

        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt60a_r1_{}_{ns}", std::process::id()));
        let (hf, nr) = (mk_repo(&tmp, true), mk_repo(&tmp, false));
        let wr = |r: &RepoContext, p: &str, s: &str| fs::write(r.repo_root.join(p), s);
        for r in [&hf, &nr] {
            fs::create_dir_all(r.repo_root.join("docs/traces"))?;
            fs::create_dir_all(r.repo_root.join("docs/reports"))?;
        }
        let (hm, nm) = (
            "docs/traces/HARNESS_OS_LESSONS_LEDGER.md",
            "docs/traces/ENGINEERING_LESSONS_LEDGER.md",
        );
        let hb = "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md";
        wr(&hf, hm, &format!("# H\n{good}\n"))?;
        wr(&nr, nm, &format!("# E\n{med}\n"))?;
        wr(&hf, hb, "# B\n| **`WT-60`** | ok |\n")?;
        wr(&nr, hb, "# B\n")?;

        print_prepare_wt_learning_context(&hf, "WT-60A");
        assert!(
            hf.repo_root
                .join("docs/reports/harness_learning_scorecard.json")
                .is_file()
        );
        assert!(
            !hf.repo_root
                .join("docs/reports/learning_loop_scorecard.json")
                .exists()
        );
        let (hf_h, hf_p) = evaluate_and_save_learning_scorecards(&hf)?;
        assert!((hf_h - 100.0).abs() < 1e-6 && hf_p.is_none());
        let (h_avg, p_avg) = evaluate_and_save_learning_scorecards(&nr)?;
        assert!((h_avg - 100.0).abs() < 1e-6 && (p_avg.context("nr")? - 80.0).abs() < 1e-6);
        assert!(
            nr.repo_root
                .join("docs/reports/learning_loop_scorecard.json")
                .is_file()
        );

        let mut pg = PgConnectionConfig::from_env();
        pg.docker_container = "no_pg_60a".into();
        let mk_cfg = |r| HarnessRuntimeConfig {
            repo: r,
            pg: pg.clone(),
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        let (hf_cfg, nr_cfg) = (mk_cfg(hf.clone()), mk_cfg(nr.clone()));
        let hf_st = StateStore::new(&hf_cfg);
        let me = sync_lessons_and_handover_from_trace(&hf_cfg, "WT-60A", 1, 0, 0.1)
            .err()
            .context("missing")?;
        assert!(me.to_string().contains("TRACE_NOT_FOUND"));

        wr(
            &hf,
            "docs/traces/TRACE_WT60A.md",
            "# T\n## [LESSON_CANDIDATES]\n- **`HL-099`** [ALL]: Guard `main.rs` fast dispatch.\n## [HARNESS_ESCALATION]\n- NONE\n",
        )?;
        assert_eq!(
            sync_lessons_and_handover_from_trace(&hf_cfg, "WT-60A", 19, 0, 0.12)?,
            1
        );
        assert_eq!(
            sync_lessons_and_handover_from_trace(&hf_cfg, "WT-60A", 19, 0, 0.12)?,
            0
        );
        assert!(fs::read_to_string(hf.repo_root.join(hm))?.contains("HL-099"));
        assert!(fs::read_to_string(hf.repo_root.join(hb))?.contains("WT-60A"));

        wr(
            &nr,
            "docs/traces/TRACE_WT6.md",
            "# T\n## [LESSON_CANDIDATES]\n- **`L-099`** [HARNESS_OS]: Escalate `lifecycle.rs` issue.\n## [HARNESS_ESCALATION]\n- Explicit escalation item\n",
        )?;
        assert_eq!(
            sync_lessons_and_handover_from_trace(&nr_cfg, "WT-6", 5, 1, 0.05)?,
            1
        );
        assert!(
            nr.repo_root
                .join("docs/plans/POST_RELEASE_MAINTENANCE_BACKLOG.md")
                .is_file()
        );
        assert_eq!(count_open_harness_escalations(&nr).0, 2);

        let d = |wt: &str, sym: &str, lc: &str| DefectRegistryEntry {
            wt_id: wt.into(),
            failure_signature_hash: "h".into(),
            attempt_count: 2,
            symptom: sym.into(),
            root_cause: "rc".into(),
            fix_applied: "fx".into(),
            lesson_candidate: lc.into(),
            detected_stage: None,
            root_cause_bucket: None,
        };
        let defs = vec![
            d("WT-60", "[UNWRAP_ERR] unwrap panic", "See HL-099"),
            d("WT-61", "[UNWRAP_ERR] unwrap panic", "See HL-099"),
            d("WT-60", "[UNWIRED_HOOK] call missing", "See L-010"),
            d("WT-61", "[UNWIRED_HOOK] call missing", "See L-010"),
            d("WT-60", "[OTHER_BUG] misc failure", "See L-020"),
            d("WT-61", "[OTHER_BUG] misc failure", "See L-020"),
            d("WT-60", "[SINGLE_WT] only once", "None"),
        ];
        wr(
            &hf,
            "docs/reports/defect_and_bug_registry.json",
            &serde_json::to_string(&defs)?,
        )?;
        let cands = analyze_rule_graduation_candidates(&hf)?;
        assert_eq!(cands.len(), 3);
        assert!(cands.iter().any(|c| {
            c.proposed_rule_id == "GRAD-UNWRAP-ERR"
                && c.recommended_gate_type == "harness_invariants.json::forbidden_patterns"
                && c.linked_lesson_ids == vec!["HL-099".to_string()]
        }));
        assert!(cands.iter().any(|c| {
            c.proposed_rule_id == "GRAD-UNWIRED-HOOK"
                && c.recommended_gate_type == "harness_invariants.json::required_call_edges"
        }));
        assert!(cands.iter().any(|c| {
            c.proposed_rule_id == "GRAD-OTHER-BUG"
                && c.recommended_gate_type == "semantic_gates_or_structural_test"
        }));
        assert!(
            hf.repo_root
                .join("docs/reports/rule_graduation_candidates.json")
                .is_file()
        );
        let bad_reg_repo = mk_repo(&tmp.join("corrupt_reg"), true);
        fs::create_dir_all(bad_reg_repo.repo_root.join("docs/reports"))?;
        fs::write(
            bad_reg_repo
                .repo_root
                .join("docs/reports/defect_and_bug_registry.json"),
            "{corrupt",
        )?;
        assert!(analyze_rule_graduation_candidates(&bad_reg_repo).is_err());
        assert!(evaluate_and_save_learning_scorecards(&bad_reg_repo).is_err());
        let bad_inv_repo = mk_repo(&tmp.join("corrupt_inv"), true);
        fs::create_dir_all(bad_inv_repo.repo_root.join("configs/gates"))?;
        fs::write(
            bad_inv_repo
                .repo_root
                .join("configs/gates/harness_invariants.json"),
            "{corrupt",
        )?;
        assert!(analyze_rule_graduation_candidates(&bad_inv_repo).is_err());

        let av = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        assert!(
            handle_log_defect(
                &hf_cfg,
                &hf_st,
                "WT-MISSING",
                &av("b --symptom s --cause c --fix f --lesson l")
            )
            .err()
            .context("missing card")?
            .to_string()
            .contains("DEFECT_CARD_MISSING")
        );
        assert!(
            handle_log_defect(&hf_cfg, &hf_st, "WT-60A", &av("b --symptom s"))
                .err()
                .context("missing field")?
                .to_string()
                .contains("DEFECT_FIELD_MISSING")
        );
        hf_st.save_cards(&[crate::domain::WorktreeHarnessCardState {
            wt_id: "WT-60A".into(),
            project_id: "harness-flow".into(),
            ..Default::default()
        }])?;
        assert!(
            try_handle_learning_cli_command(&hf_cfg, &hf_st, &av("b --sync-lessons WT-60A"))
                .err()
                .context("missing telemetry")?
                .to_string()
                .contains("SYNC_LESSONS_TELEMETRY_MISSING")
        );
        fs::write(
            hf.repo_root
                .join("docs/reports/migration_audit_summary.json"),
            r#"{"tier3_verified_files_count":19}"#,
        )?;
        fs::write(
            hf.repo_root
                .join("docs/reports/watchdog_cognitive_report_wt60a.json"),
            r#"{"c_h_score":0.12}"#,
        )?;

        for cmd in [
            "b --score-learning",
            "b --log-defect WT-60A --symptom [T] --cause c --fix f --lesson HL-099",
            "b --log-defect WT-60A --symptom [T] --cause c --fix f --lesson HL-099",
            "b --sync-lessons WT-60A",
            "b --graduate-lessons",
        ] {
            assert!(try_handle_learning_cli_command(&hf_cfg, &hf_st, &av(cmd))?);
        }
        assert!(!try_handle_learning_cli_command(
            &hf_cfg,
            &hf_st,
            &av("b export-ledger")
        )?);
        assert!(
            try_handle_learning_cli_command(
                &hf_cfg,
                &hf_st,
                &av("b --score-learning --graduate-lessons")
            )
            .is_err()
        );
        assert!(
            try_load_defect_registry(&hf.repo_root)?
                .iter()
                .any(|e| e.wt_id == "WT-60A" && e.attempt_count == 2)
        );
        let lrel = "docs/traces/HARNESS_OS_LESSONS_LEDGER.md";
        let msc = build_scorecard("CENTRAL_HARNESS_OS", &tmp.join("abs"), lrel, 0, 0)?;
        assert_eq!(msc.loop_status, "LEDGER_MISSING");
        assert!(msc.average_score.abs() < 1e-6);
        assert_eq!(
            sync_lessons_and_handover_from_trace(&hf_cfg, "WT-60A", 20, 1, 0.25)?,
            0
        );
        let brief_upd = fs::read_to_string(
            hf.repo_root
                .join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"),
        )?;
        assert!(brief_upd.contains("C_h=0.2500"));
        assert!(!brief_upd.contains("C_h=0.1200"));
        let edir = tmp.join("empty_l");
        fs::create_dir_all(edir.join("docs/traces"))?;
        fs::write(edir.join(lrel), "# Header\n")?;
        let esc = build_scorecard("CENTRAL_HARNESS_OS", &edir, lrel, 0, 0)?;
        assert_eq!(esc.loop_status, "EMPTY_LEDGER");
        assert!(esc.average_score.abs() < 1e-6);

        let ej = r#"[{"lesson_id":"HL-077","category":"HARNESS_OS","severity":"HIGH","title":"Escape |pipe| cleanly","summary":"Nguyên nhân: lỗi tách cột |pipe| khi export","rule_text":"Luôn dùng `json_agg` và escape `|`."}]"#;
        let er = mk_repo(&tmp.join("exp_ok"), true);
        let ec = mk_cfg(er.clone());
        let es = StateStore::new(&ec);
        assert!(try_handle_learning_cli_with(
            &ec,
            &es,
            &av("b --export-ledger"),
            |s, pid| write_exported_ledger_from_json(&s.repo.main_root, pid, ej),
            |_, _, _| Ok(()),
        )?);
        let emd = fs::read_to_string(er.main_root.join(lrel))?;
        assert!(emd.contains("HL-077"));
        assert!(emd.contains("\\|pipe\\|"));
        let mut gs: Option<(String, String)> = None;
        assert!(try_handle_learning_cli_with(
            &ec,
            &es,
            &av("b --mark-lesson-graduated HL-077 --rule-id GRAD-PIPE"),
            |_, _| unreachable!(),
            |_, l, r| {
                gs = Some((l.into(), r.into()));
                Ok(())
            },
        )?);
        assert_eq!(gs, Some(("HL-077".into(), "GRAD-PIPE".into())));
        assert!(
            try_handle_learning_cli_command(&hf_cfg, &hf_st, &av("b --export-ledger")).is_err()
        );
        assert!(
            try_handle_learning_cli_command(
                &hf_cfg,
                &hf_st,
                &av("b --mark-lesson-graduated HL-001")
            )
            .is_err()
        );
        assert!(try_handle_learning_cli_command(&hf_cfg, &hf_st, &av("b --sync-lessons")).is_err());
        assert!(!try_handle_learning_cli_command(
            &hf_cfg,
            &hf_st,
            &av("b --wt-status")
        )?);
        fs::remove_dir_all(&tmp)?;
        Ok(())
    }
}
