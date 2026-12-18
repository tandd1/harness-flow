//! @module: NAUTILUS_RUST_NODE
//! @pillar: P3_PERSISTENCE_AND_STATE_STORAGE
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Closed-Loop Factory Learning Engine owning PG :5442 json_agg export, Trace->PG upsert, anti-truncation rubric, stale-lesson pruning, Bayesian feedback, JIT injection, graduation, and REC-* gate
//! @q2_coupling: Upstream(main.rs, lifecycle.rs, learning_release.rs) -> Downstream(config.rs, domain.rs, git_worktree.rs, pg_store.rs, telemetry_soak_gate.rs, universal_gates.rs, vault_crypto.rs, syn, PostgreSQL :5442)
//! @q3_bounds: jit_lessons <= 1,400 B; task_contract.json <= 5,800 B; effectiveness & regret finite in [0.0, 1.0]; truncated/unbalanced rubric <= 40 (NEEDS_REPAIR); zero DELETE on harness.lessons_learned
//! @q4_test: crates/nautilus-rust-harness/src/learning_loop_engine.rs::test_wt60a_rubric_trace_pg_pruning_bayesian_and_trade_rec

use crate::config::{HarnessRuntimeConfig, RepoContext, StateBackend, get_arg_value};
use crate::domain::{DefectRegistryEntry, WorktreeHarnessCardState};
use crate::git_worktree::{resolve_main_root, resolve_worktree_git_dir};
use crate::learning_release::{
    append_harness_escalation_ticket, collect_intra_project_targets, count_open_harness_escalations,
};
use crate::pg_store::{
    StateStore, build_sync_defect_registry_sql, build_sync_session_handover_sql,
    load_defect_registry, normalize_wt_id_parts, save_defect_registry, try_load_defect_registry,
};
use crate::vault_crypto::compute_fnv1a64_hex;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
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
    let rows: Vec<ExportedLessonRow> = serde_json::from_str(raw.trim()).with_context(|| {
        format!(
            "Failed parsing json_agg export payload for `{project_id}` (empty/malformed response)"
        )
    })?;
    let md = render_exported_ledger_markdown(&rows)?;
    let target_path = resolve_export_ledger_path(&store.repo.main_root, project_id);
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

/// Lesson rubric score (`0..100`, `<= 40`/`NEEDS_REPAIR` on integrity defects).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LessonScoreItem {
    /// ID.
    pub lesson_id: String,
    /// Scope.
    pub scope: String,
    /// Root cause (`0..25`).
    pub root_cause_score: u32,
    /// Guard (`0..25`).
    pub actionable_guard_score: u32,
    /// Artifact (`0..25`).
    pub artifact_binding_score: u32,
    /// Recurrence (`0..25`).
    pub recurrence_prevention_score: u32,
    /// Total (`0..100`).
    pub total_score: u32,
    /// Tier.
    pub grade_tier: String,
}

/// Per-plane Learning Loop Scorecard.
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
    /// Average.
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

/// Recurring defect class eligible for gate graduation (`R1`, `R3.2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleGraduationCandidate {
    /// Rule ID.
    pub proposed_rule_id: String,
    /// Class key.
    pub defect_class: String,
    /// Distinct WTs.
    pub distinct_wt_ids: Vec<String>,
    /// Occurrences.
    pub occurrence_count: usize,
    /// Symptom.
    pub sample_symptom: String,
    /// Remedy.
    pub sample_remedy: String,
    /// Gate type.
    pub recommended_gate_type: String,
    /// Linked lesson IDs.
    #[serde(default)]
    pub linked_lesson_ids: Vec<String>,
}

/// Active lesson row for stale-anchor pruning (`R3.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneCandidateLesson {
    /// ID.
    pub lesson_id: String,
    /// Title.
    pub title: String,
    /// Summary.
    pub summary: String,
    /// Rule text.
    pub rule_text: String,
    /// Authoritative explicit anchors.
    #[serde(default)]
    pub source_anchors: Vec<String>,
}

/// Staleness verdict from `--prune-stale-lessons` (`R3.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleLessonDecision {
    /// ID.
    pub lesson_id: String,
    /// Checked anchors.
    pub checked_anchors: Vec<String>,
    /// Missing anchors.
    pub missing_anchors: Vec<String>,
    /// True iff all missing.
    pub is_stale: bool,
    /// Reason (`STALE_ANCHOR:...`).
    pub deprecation_reason: Option<String>,
}

/// Post-audit closed-loop summary (`R3.2`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PostAuditLearningSummary {
    /// Appended ledger rows.
    pub appended_lessons: usize,
    /// Bayesian updates.
    pub effectiveness_updates: usize,
    /// Graduation candidates.
    pub graduation_candidates: usize,
}

/// Strict wire contract matching `public.hsm8_recommendations` (`R4`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TradeRecommendationWire {
    /// PK (`1..=64`).
    pub recommendation_id: String,
    /// Strategy (`1..=16`).
    pub strategy_id: String,
    /// Symbol (`1..=32`).
    pub symbol: String,
    /// Severity allowlist.
    pub severity: String,
    /// Category (`1..=32`).
    pub category: String,
    /// Title (`1..=128`).
    pub title: String,
    /// Non-empty body.
    pub recommendation: String,
    /// Status allowlist.
    pub status: String,
    /// Finite regret in `[0.0, 1.0]`.
    #[serde(default)]
    pub regret_score: Option<f64>,
    /// Evidence.
    #[serde(default)]
    pub evidence: Option<String>,
    /// Intent (`1..=64`).
    #[serde(default)]
    pub intent_id: Option<String>,
    /// Version (`1..=32`).
    #[serde(default)]
    pub strategy_version: Option<String>,
}

/// 3-source anchor index over disk, Graphify, and `syn` AST (`R3.1`).
#[derive(Debug, Clone, Default)]
pub struct AnchorIndex {
    /// Root.
    pub repo_root: PathBuf,
    /// Relative files.
    pub rel_files: BTreeSet<String>,
    /// Basenames.
    pub file_basenames: BTreeSet<String>,
    /// `syn` AST symbols.
    pub ast_symbols: BTreeSet<String>,
    /// Graphify symbols.
    pub graph_symbols: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BayesRow {
    lesson_id: String,
    bayesian_skill_mu: f64,
    bayesian_uncertainty_sigma: f64,
    volatility_decay: f64,
}

struct TraceRec {
    id: String,
    cat: &'static str,
    sev: &'static str,
    title: String,
    body: String,
    anc: Vec<String>,
    cr: Vec<String>,
    rc: String,
    row: String,
}

const LP: [&str; 4] = ["L-", "HL-", "LC-", "REC-"];

fn pg_json_agg<T: DeserializeOwned>(store: &StateStore, inner: &str, tag: &str) -> Result<Vec<T>> {
    let q = format!("SELECT COALESCE(json_agg(row_to_json(t)),'[]'::json)::text FROM ({inner}) t;");
    let raw = store.pg.exec_sql(&q)?;
    serde_json::from_str(raw.trim()).with_context(|| format!("[{tag}_PARSE_FAILED]"))
}

/// Evaluates a ledger row on the anti-truncation `4 x 25 = 100` rubric (`R2.2`).
pub fn score_single_lesson_row(line: &str, penalty: u32) -> Option<LessonScoreItem> {
    let cols = split_markdown_table_cells(line);
    if cols.len() < 4 {
        return None;
    }
    let id = cols[0].replace(['*', '`'], "").trim().to_string();
    if !LP.iter().any(|p| id.starts_with(p)) {
        return None;
    }
    let scope = cols[1].replace('`', "").trim().to_string();
    let (ti, ca, gu, bad_t) = if cols.len() >= 6 {
        let b = crate::telemetry_soak_gate::validate_lesson_title_and_summary(&cols[3], &cols[4])
            .is_err();
        (cols[3].as_str(), cols[4].as_str(), cols[5].as_str(), b)
    } else {
        ("", cols[2].as_str(), cols[3].as_str(), false)
    };
    let unbal = [ti, ca, gu]
        .iter()
        .any(|s| s.chars().filter(|c| *c == '`').count() % 2 == 1);
    let trunc = |s: &str| {
        let t = s.trim();
        let n = |ch| t.chars().filter(|x| *x == ch).count();
        t.chars().count() < 15
            || t.ends_with("...")
            || t.ends_with('…')
            || n('(') != n(')')
            || n('[') != n(']')
    };
    let nw = |s: &str| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase()
    };
    let nc = nw(ca);
    let dup = !nc.is_empty() && nc == nw(gu);
    let rep = bad_t || unbal || dup || trunc(ca) || trunc(gu);
    let ck = ["Nguyên nhân", "lỗi", "Do ", "Trích xuất", "Symptom", "Root"];
    let gk = [
        "Luôn",
        "Bắt buộc",
        "Chuyển",
        "Dùng",
        "Áp dụng",
        "Cấm",
        "Gán",
        "Lưu",
        "Thiết lập",
    ];
    let rc = if bad_t || unbal || dup {
        0
    } else if ca.len() >= 45 && ck.iter().any(|k| ca.contains(k)) {
        25
    } else if ca.len() >= 20 {
        20
    } else {
        12
    };
    let ag = if unbal || dup {
        0
    } else if gu.len() >= 35 && gk.iter().any(|k| gu.contains(k)) {
        25
    } else if gu.len() >= 20 {
        20
    } else {
        12
    };
    let ab = if unbal {
        0
    } else if ["`", ".rs", ".md", ".json", "--"]
        .iter()
        .any(|k| ca.contains(k) || gu.contains(k))
    {
        25
    } else {
        15
    };
    let rp = 25u32.saturating_sub(penalty.min(25));
    let raw = rc + ag + ab + rp;
    let (tot, tier) = if rep {
        (raw.min(40), "NEEDS_REPAIR")
    } else if raw >= 85 {
        (raw, "TIER_A_HARDENED")
    } else if raw >= 70 {
        (raw, "TIER_B_VERIFIED")
    } else {
        (raw, "TIER_C_ADVISORY")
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

/// Computes per-lesson scoped recurrence penalty from defects + live `escape_rate_pct` (`R2.2`).
pub fn compute_scoped_defect_penalty(
    id: &str,
    scope: &str,
    row: &str,
    defs: &[DefectRegistryEntry],
    esc: f64,
) -> u32 {
    let (lid, sc) = (
        id.trim().to_ascii_lowercase(),
        scope.trim().trim_matches(['[', ']']).to_ascii_lowercase(),
    );
    let ancs: Vec<String> = extract_source_anchors_from_text(row)
        .into_iter()
        .map(|a| a.to_ascii_lowercase())
        .collect();
    let mut pen = 0u32;
    for d in defs.iter().filter(|d| d.attempt_count > 1) {
        let b =
            format!("{} {} {}", d.symptom, d.root_cause, d.lesson_candidate).to_ascii_lowercase();
        let hit = (!lid.is_empty() && b.contains(&lid))
            || (sc.starts_with("wt-") && d.wt_id.trim().eq_ignore_ascii_case(&sc))
            || ancs.iter().any(|a| a.len() >= 6 && b.contains(a));
        if hit {
            pen = pen.saturating_add(((d.attempt_count - 1) as u32).saturating_mul(10));
        }
    }
    if esc.is_finite() && esc > 0.0 {
        pen = pen.saturating_add((esc / 5.0).ceil().clamp(0.0, 15.0) as u32);
    }
    pen.min(25)
}

fn fetch_escape_pct(store: &StateStore, pid: &str) -> Result<f64> {
    if store.backend == StateBackend::FileOnly {
        return Ok(0.0);
    }
    let ep = sql_escape(pid);
    let raw = store.pg.exec_sql(&format!("SELECT COALESCE(escape_rate_pct::text,'0') FROM harness.v_defect_escape_scorecard WHERE project_id='{ep}' LIMIT 1;"))?;
    let t = raw.trim();
    if t.is_empty() {
        return Ok(0.0);
    }
    let v: f64 = t
        .parse()
        .with_context(|| format!("[ESCAPE_RATE_PARSE_FAILED] `{t}`"))?;
    if !v.is_finite() || v < 0.0 {
        anyhow::bail!("[L5_FAIL_CLOSED] bad escape_rate_pct `{v}`");
    }
    Ok(v)
}

fn build_scorecard(
    plane: &str,
    root: &Path,
    rel: &str,
    defs: &[DefectRegistryEntry],
    open: usize,
    esc: f64,
) -> Result<LearningLoopScorecard> {
    let mut ls = Vec::new();
    let p = root.join(rel);
    if p.exists() {
        for l in fs::read_to_string(&p)?.lines() {
            let c = split_markdown_table_cells(l);
            if c.len() < 4 {
                continue;
            }
            let pen = compute_scoped_defect_penalty(
                &c[0].replace(['*', '`'], ""),
                &c[1].replace('`', ""),
                l,
                defs,
                esc,
            );
            if let Some(it) = score_single_lesson_row(l, pen) {
                ls.push(it);
            }
        }
    }
    let n = ls.len();
    let sum: f64 = ls.iter().map(|i| f64::from(i.total_score)).sum();
    let avg = if n > 0 {
        (sum / (n as f64) * 100.0).round() / 100.0
    } else {
        100.0
    };
    let st = if ls.iter().any(|i| i.grade_tier == "NEEDS_REPAIR") {
        "NEEDS_REFINEMENT"
    } else if avg >= 90.0 && open == 0 {
        "EXEMPLARY_SSOT"
    } else {
        "HEALTHY"
    };
    let ta = ls
        .iter()
        .filter(|i| i.grade_tier == "TIER_A_HARDENED")
        .count();
    Ok(LearningLoopScorecard {
        plane_owner: plane.into(),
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

fn eval_scorecards(repo: &RepoContext, h_esc: f64, p_esc: f64) -> Result<(f64, f64)> {
    let hr = &repo.harness_flow_root;
    let (oe, _) = count_open_harness_escalations(repo);
    let hs = build_scorecard(
        "CENTRAL_HARNESS_OS",
        hr,
        &format!("docs/traces/{}", canonical_ledger_filename(true)),
        &load_defect_registry(hr),
        oe,
        h_esc,
    )?;
    if hr.exists() {
        let d = hr.join("docs/reports");
        fs::create_dir_all(&d)?;
        write_file_atomic(
            &d.join("harness_learning_scorecard.json"),
            serde_json::to_string_pretty(&hs)?.as_bytes(),
        )?;
    }
    if repo.is_harness_flow {
        return Ok((hs.average_score, hs.average_score));
    }
    let defs = load_defect_registry(&repo.repo_root);
    let op = defs.iter().filter(|d| d.attempt_count > 2).count();
    let mut ps = build_scorecard(
        "TARGET_PROJECT",
        &repo.repo_root,
        &format!("docs/traces/{}", canonical_ledger_filename(false)),
        &defs,
        op,
        p_esc,
    )?;
    ps.repository_root = resolve_main_root(&repo.repo_root)
        .to_string_lossy()
        .replace('\\', "/");
    let js = serde_json::to_string_pretty(&ps)?;
    for t in collect_intra_project_targets(&repo.repo_root) {
        let d = t.join("docs/reports");
        fs::create_dir_all(&d)?;
        write_file_atomic(&d.join("learning_loop_scorecard.json"), js.as_bytes())?;
    }
    Ok((hs.average_score, ps.average_score))
}

/// Evaluates Learning Loop Scorecards respecting single-ledger repo parity (`R2.2`).
pub fn evaluate_and_save_learning_scorecards(repo: &RepoContext) -> Result<(f64, f64)> {
    eval_scorecards(repo, 0.0, 0.0)
}

/// Evaluates scorecards enriched with live `harness.v_defect_escape_scorecard` (`R2.2`).
pub fn evaluate_and_save_learning_scorecards_with_store(store: &StateStore) -> Result<(f64, f64)> {
    let h = fetch_escape_pct(store, "harness-flow")?;
    let p = if store.repo.is_harness_flow {
        h
    } else {
        fetch_escape_pct(store, &store.repo.project_id)?
    };
    eval_scorecards(&store.repo, h, p)
}

/// Returns `true` only when a `[HARNESS_OS]` lesson should auto-escalate (downstream repos only).
pub fn should_auto_escalate_harness_lesson(clean_item: &str, is_harness_flow: bool) -> bool {
    !is_harness_flow && clean_item.contains("[HARNESS_OS]")
}

fn is_file_anchor(t: &str) -> bool {
    let lo = t.to_ascii_lowercase();
    [
        ".rs", ".sql", ".json", ".jsonl", ".toml", ".md", ".ps1", ".yaml", ".yml", ".cmd",
    ]
    .iter()
    .any(|e| lo.ends_with(e))
        || (t.contains('/') && !t.starts_with("http"))
}

/// Extracts concrete file path and Rust symbol anchors from backticked spans (`R2.1`, `R3.1`).
pub fn extract_source_anchors_from_text(text: &str) -> Vec<String> {
    let (mut out, mut seen, mut it) = (Vec::new(), BTreeSet::new(), text.char_indices());
    while let Some((i, ch)) = it.next() {
        if ch != '`' {
            continue;
        }
        let Some((end, _)) = it.find(|(_, c)| *c == '`') else {
            break;
        };
        let w = text[i + 1..end].split_whitespace().next().unwrap_or("");
        let r = w
            .trim_matches([',', ';', ':', '(', ')', '[', ']'])
            .replace('\\', "/");
        if r.is_empty() || r.contains('*') || r.contains('<') {
            continue;
        }
        let n = if is_file_anchor(&r) {
            r.trim_start_matches("./").split(':').next().unwrap_or(&r)
        } else {
            let skip = r.len() < 4
                || r.starts_with('-')
                || LP.iter().any(|p| r.starts_with(p))
                || r.starts_with("WT-")
                || r.starts_with("NRH-");
            let c = r.trim_end_matches("()").rsplit("::").next().unwrap_or(&r);
            let lo = c.chars().any(|x| x.is_ascii_lowercase());
            let camel = c.chars().next().is_some_and(|x| x.is_ascii_uppercase())
                && lo
                && c.chars().skip(1).any(|x| x.is_ascii_uppercase());
            if skip
                || c.len() < 4
                || !c.chars().all(|x| x.is_ascii_alphanumeric() || x == '_')
                || !((lo && c.contains('_')) || camel)
            {
                continue;
            }
            c
        };
        if !n.is_empty() && seen.insert(n.to_string()) {
            out.push(n.to_string());
        }
    }
    out
}

fn parse_trace_bullet(
    tr: &str,
    cl: &str,
    wt_up: &str,
    slug: &str,
    is_hf: bool,
) -> Result<Option<TraceRec>> {
    let Some(s) = ["`HL-", "`LC-", "`L-"]
        .iter()
        .filter_map(|p| tr.find(p))
        .min()
    else {
        return Ok(None);
    };
    let rest = &tr[s + 1..];
    let Some(e) = rest.find('`') else {
        return Ok(None);
    };
    let id = rest[..e].trim().to_string();
    if id.is_empty() {
        return Ok(None);
    }
    crate::telemetry_soak_gate::validate_trace_lesson_candidate(cl)?;
    let sc = if tr.contains("[HARNESS_OS]") {
        "[HARNESS_OS]".into()
    } else if tr.contains("[ALL]") {
        "[ALL]".into()
    } else {
        format!("[{wt_up}]")
    };
    let cat = if is_hf || id.starts_with("HL-") || sc == "[HARNESS_OS]" {
        "HARNESS_OS"
    } else if id.starts_with("LC-") {
        "QUANT_STRATEGY"
    } else {
        "RUST_CORE"
    };
    let sev = ["CRITICAL", "MEDIUM", "LOW"]
        .iter()
        .find(|k| tr.contains(&format!("[{k}]")))
        .copied()
        .unwrap_or("HIGH");
    let (t_raw, body): (String, String) = match cl.split_once("**:").or_else(|| cl.split_once(':'))
    {
        Some((l, r)) => (l.replace(['*', '`'], ""), r.trim().to_string()),
        None => (id.clone(), cl.to_string()),
    };
    let tt = t_raw.trim();
    let title: String = if tt.len() >= 4
        && !matches!(
            tt.to_ascii_uppercase().as_str(),
            "HIGH" | "MEDIUM" | "LOW" | "CRITICAL"
        ) {
        tt.chars().take(120).collect()
    } else {
        format!("{id} Guardrail")
    };
    let anc = extract_source_anchors_from_text(cl);
    let mut cr: BTreeSet<String> = anc
        .iter()
        .filter_map(|a| a.strip_prefix("crates/").and_then(|r| r.split('/').next()))
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    if cr.is_empty() && is_hf {
        cr.insert("nautilus-rust-harness".into());
    }
    let row = format!(
        "| **`{id}`** | `{sc}` | Trích xuất tự động từ `TRACE_{slug}.md`: {cl} | Áp dụng bắt buộc từ `{wt_up}` trở đi (Auto-Synced by `NRH` Learning Loop). |"
    );
    let rc = extract_defect_class_key(cl, &body, &id)
        .chars()
        .take(48)
        .collect();
    Ok(Some(TraceRec {
        id,
        cat,
        sev,
        title,
        body,
        anc,
        cr: cr.into_iter().collect(),
        rc,
        row,
    }))
}

fn build_upsert_trace_sql(pid: &str, wt_up: &str, slug: &str, ls: &[TraceRec]) -> String {
    if ls.is_empty() {
        return String::new();
    }
    let p = if matches!(pid, "harness-flow" | "nautilus-rust-v2" | "shared") {
        pid
    } else {
        "shared"
    };
    let (ep, ew, et) = (
        sql_escape(p),
        sql_escape(wt_up),
        sql_escape(&format!("TRACE_{slug}")),
    );
    let mut sql = String::from("BEGIN;\n");
    for l in ls {
        let dom = if l.id.starts_with("LC-") {
            "QUANT_STRATEGY"
        } else {
            "ENGINEERING"
        };
        let (eid, ti) = (sql_escape(&l.id), sql_escape(&l.title));
        let sm = sql_escape(&format!(
            "Nguyên nhân (trích từ `TRACE_{slug}.md`): {}",
            l.body
        ));
        let ru = sql_escape(&format!("Áp dụng bắt buộc từ `{wt_up}` trở đi: {}", l.body));
        let (an, cr, rc) = (
            sql_text_array(&l.anc),
            sql_text_array(&l.cr),
            sql_escape(&l.rc),
        );
        sql.push_str(&format!("INSERT INTO harness.lessons_learned (lesson_id,domain,project_id,category,severity,title,summary,rule_text,validity_state,lesson_tier,effectiveness_score,source_anchors) VALUES ('{eid}','{dom}','{ep}','{}','{}','{ti}','{sm}','{ru}','VALID','TIER_A_HARDENED',0.90,{an}) ON CONFLICT (lesson_id) DO UPDATE SET domain=EXCLUDED.domain,project_id=EXCLUDED.project_id,category=EXCLUDED.category,severity=EXCLUDED.severity,title=EXCLUDED.title,summary=EXCLUDED.summary,rule_text=EXCLUDED.rule_text,validity_state=CASE WHEN harness.lessons_learned.validity_state='VALID' THEN EXCLUDED.validity_state ELSE harness.lessons_learned.validity_state END,source_anchors=CASE WHEN COALESCE(array_length(EXCLUDED.source_anchors,1),0)>0 THEN EXCLUDED.source_anchors ELSE harness.lessons_learned.source_anchors END,updated_at=NOW();\nINSERT INTO harness.lesson_engineering_details (lesson_id,affected_crates,task_id,trace_id,root_cause_class,remedy_recipe) VALUES ('{eid}',{cr},'{ew}','{et}','{rc}','{ru}') ON CONFLICT (lesson_id) DO UPDATE SET affected_crates=EXCLUDED.affected_crates,task_id=EXCLUDED.task_id,trace_id=EXCLUDED.trace_id,root_cause_class=EXCLUDED.root_cause_class,remedy_recipe=EXCLUDED.remedy_recipe;\n", l.cat, l.sev));
    }
    sql.push_str("COMMIT;");
    sql
}

fn merge_table_rows(
    tgts: &[PathBuf],
    rel: &str,
    pfx: &str,
    wrap: fn(&str) -> String,
    init: Vec<(String, String)>,
) -> Result<usize> {
    let mut seen: BTreeSet<String> = init.iter().map(|(k, _)| k.clone()).collect();
    let mut union = init;
    let mut texts = Vec::new();
    for r in tgts {
        let p = r.join(rel);
        if !p.exists() {
            continue;
        }
        let txt = fs::read_to_string(&p)?;
        for l in txt.lines().map(str::trim) {
            if l.starts_with(pfx)
                && let Some(rest) = l.strip_prefix("| **`")
                && let Some(e) = rest.find("`**")
            {
                let k = rest[..e].trim().to_string();
                if !k.is_empty() && seen.insert(k.clone()) {
                    union.push((k, l.to_string()));
                }
            }
        }
        texts.push((p, txt));
    }
    let mut added = 0;
    for (p, mut txt) in texts {
        let mut dirty = false;
        for (k, row) in &union {
            if !txt.contains(&wrap(k)) {
                if !txt.ends_with('\n') {
                    txt.push('\n');
                }
                txt.push_str(row);
                txt.push('\n');
                dirty = true;
                added += 1;
            }
        }
        if dirty {
            fs::write(&p, &txt)?;
        }
    }
    Ok(added)
}

/// Extracts `HL-*`/`L-*`/`LC-*` from `TRACE_<WT>.md`, updates ledgers additively, and upserts PG `:5442` (`R2.1`).
pub fn sync_lessons_and_handover_from_trace(
    config: &HarnessRuntimeConfig,
    wt_id: &str,
    tier3: usize,
    defects: usize,
    c_h: f64,
) -> Result<usize> {
    let (_, wt_up, slug) = normalize_wt_id_parts(wt_id);
    let tr_rel = format!("docs/traces/TRACE_{slug}.md");
    let wt_tr = config.repo.repo_root.join(&tr_rel);
    let tr_p = if wt_tr.exists() {
        wt_tr
    } else {
        config.repo.main_root.join(&tr_rel)
    };
    if !tr_p.exists() {
        return Ok(0);
    }
    let (mut sec, mut parsed, mut dirs, mut escs) = (0u8, Vec::new(), Vec::new(), Vec::new());
    for t in fs::read_to_string(&tr_p)?.lines().map(str::trim) {
        if t.starts_with("## [LESSON_CANDIDATES]") {
            sec = 1;
        } else if t.starts_with("## [HARNESS_ESCALATION]") {
            sec = 2;
        } else if t.starts_with("## [") {
            sec = 0;
        } else if sec == 2 && (t.starts_with("- ") || t.starts_with("* ")) {
            let c = t[2..].trim();
            if !c.is_empty() && !c.eq_ignore_ascii_case("NONE") {
                escs.push(c.to_string());
            }
        } else if sec == 1 && (t.starts_with("- **") || t.starts_with("* **")) {
            let c = t[2..].replace('|', "\\|");
            if should_auto_escalate_harness_lesson(&c, config.repo.is_harness_flow) {
                escs.push(c.clone());
            }
            dirs.push(c.clone());
            if let Some(p) = parse_trace_bullet(t, &c, &wt_up, &slug, config.repo.is_harness_flow)?
            {
                parsed.push(p);
            }
        }
    }
    let mr = resolve_main_root(&config.repo.repo_root);
    let pn = mr.file_name().and_then(|n| n.to_str()).unwrap_or("project");
    for e in &escs {
        append_harness_escalation_ticket(&config.repo, &format!("{pn} / {wt_up}"), e)?;
    }
    let tgts = collect_intra_project_targets(&config.repo.repo_root);
    let lrel = format!(
        "docs/traces/{}",
        canonical_ledger_filename(config.repo.is_harness_flow)
    );
    let app = merge_table_rows(
        &tgts,
        &lrel,
        "| **`",
        |k| format!("`{k}`"),
        parsed
            .iter()
            .map(|l| (l.id.clone(), l.row.clone()))
            .collect(),
    )?;
    let joined = if dirs.is_empty() {
        "Tuân thủ 4 Red Lines và `--pipeline`.".into()
    } else {
        dirs.join("<br>")
    };
    let hrow = format!(
        "| **`{wt_up}`** | `{defects}` defects (`TRACE_{slug}.md`). | `0` lạ (`{tier3}` Tier-3). | `C_h={c_h:.4}`. | {joined} |"
    );
    let _ha = merge_table_rows(
        &tgts,
        "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md",
        "| **`WT-",
        |k| format!("| **`{k}`**"),
        vec![(wt_up.clone(), hrow)],
    )?;
    if wt_up == "WT-6" {
        let bl = format!(
            "# POST_RELEASE_MAINTENANCE_BACKLOG\n\n| **`WT-6`** | {joined} | `OWNER_FINAL_ACCEPTANCE` |\n"
        );
        for r in &tgts {
            let d = r.join("docs/plans");
            fs::create_dir_all(&d)?;
            fs::write(d.join("POST_RELEASE_MAINTENANCE_BACKLOG.md"), &bl)?;
        }
    }
    let st = StateStore::new(config);
    if config.state_backend == StateBackend::Postgres {
        let up = build_upsert_trace_sql(&config.repo.project_id, &wt_up, &slug, &parsed);
        if !up.is_empty() {
            let _u = st.pg.exec_sql(&up)?;
        }
        let fb = WorktreeHarnessCardState {
            wt_id: wt_up.clone(),
            project_id: config.repo.project_id.clone(),
            defects_logged: defects,
            trace_path: tr_rel,
            ..Default::default()
        };
        let card = st
            .load_cards()
            .ok()
            .and_then(|cs| cs.into_iter().find(|c| c.wt_id == wt_up))
            .unwrap_or(fb);
        let _h = st
            .pg
            .exec_sql(&build_sync_session_handover_sql(&card, tier3, c_h, &joined))?;
        evaluate_and_save_learning_scorecards_with_store(&st)?;
    } else {
        evaluate_and_save_learning_scorecards(&config.repo)?;
    }
    Ok(app)
}

#[allow(clippy::wildcard_enum_match_arm)]
fn collect_syn_symbols(items: &[syn::Item], out: &mut BTreeSet<String>) {
    for it in items {
        let id = match it {
            syn::Item::Fn(i) => Some(&i.sig.ident),
            syn::Item::Struct(i) => Some(&i.ident),
            syn::Item::Enum(i) => Some(&i.ident),
            syn::Item::Trait(i) => Some(&i.ident),
            syn::Item::Const(i) => Some(&i.ident),
            syn::Item::Type(i) => Some(&i.ident),
            syn::Item::Mod(i) => {
                if let Some((_, s)) = &i.content {
                    collect_syn_symbols(s, out);
                }
                Some(&i.ident)
            }
            syn::Item::Impl(i) => {
                for m in &i.items {
                    if let Some(mi) = match m {
                        syn::ImplItem::Fn(f) => Some(&f.sig.ident),
                        syn::ImplItem::Const(c) => Some(&c.ident),
                        syn::ImplItem::Type(t) => Some(&t.ident),
                        _ => None,
                    } {
                        out.insert(mi.to_string());
                    }
                }
                None
            }
            _ => None,
        };
        if let Some(i) = id {
            out.insert(i.to_string());
        }
    }
}

fn walk_index(dir: &Path, root: &Path, idx: &mut AnchorIndex) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for p in rd.flatten().map(|e| e.path()) {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.is_dir() {
            if ![
                ".git",
                "target",
                ".worktrees",
                "node_modules",
                "graphify-out",
                ".codegraph",
            ]
            .contains(&name)
            {
                walk_index(&p, root, idx);
            }
            continue;
        }
        if !p.is_file() {
            continue;
        }
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        idx.rel_files.insert(rel.clone());
        if !name.is_empty() {
            idx.file_basenames.insert(name.into());
        }
        if rel.starts_with("crates/")
            && p.extension().and_then(|x| x.to_str()) == Some("rs")
            && let Ok(src) = fs::read_to_string(&p)
            && let Ok(ast) = syn::parse_file(&src)
        {
            collect_syn_symbols(&ast.items, &mut idx.ast_symbols);
        }
    }
}

impl AnchorIndex {
    /// Builds 3-source anchor index over disk, Graphify, and `syn` AST (`R3.1`).
    pub fn build(repo_root: &Path) -> Self {
        let mut idx = Self {
            repo_root: repo_root.to_path_buf(),
            ..Self::default()
        };
        walk_index(repo_root, repo_root, &mut idx);
        if let Ok(raw) = fs::read_to_string(repo_root.join("graphify-out/graph.json"))
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(nodes) = val.get("nodes").and_then(|n| n.as_array())
        {
            for n in nodes {
                if let Some(l) = n.get("label").and_then(|v| v.as_str()).map(str::trim)
                    && !l.is_empty()
                {
                    idx.graph_symbols.insert(l.into());
                }
                if let Some(sf) = n
                    .get("source_file")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().replace('\\', "/"))
                    && !sf.is_empty()
                    && repo_root.join(&sf).is_file()
                {
                    idx.rel_files.insert(sf);
                }
            }
        }
        idx
    }

    /// Returns `true` iff `anchor` resolves on disk, in `syn` AST, or in Graphify (`R3.1`).
    pub fn contains_anchor(&self, anchor: &str) -> bool {
        let n = anchor.trim().replace('\\', "/");
        if n.is_empty() {
            return false;
        }
        if is_file_anchor(&n) {
            return self.repo_root.join(&n).exists()
                || self.rel_files.contains(&n)
                || (!n.contains('/') && self.file_basenames.contains(&n));
        }
        let sym = n.trim_end_matches("()").rsplit("::").next().unwrap_or(&n);
        self.ast_symbols.contains(sym) || self.graph_symbols.contains(sym)
    }
}

/// Evaluates explicit `row.source_anchors` authoritatively (C3 P2 #2), else prose (`R3.1`).
pub fn resolve_authoritative_anchors(row: &PruneCandidateLesson) -> Vec<String> {
    let ex: Vec<String> = row
        .source_anchors
        .iter()
        .map(|s| s.trim().replace('\\', "/"))
        .filter(|s| !s.is_empty())
        .collect();
    if !ex.is_empty() {
        ex
    } else {
        extract_source_anchors_from_text(&format!(
            "{} {} {}",
            row.title, row.summary, row.rule_text
        ))
    }
}

/// Evaluates whether ALL anchors of a lesson are missing from the codebase (`R3.1`).
pub fn evaluate_stale_lesson(row: &PruneCandidateLesson, idx: &AnchorIndex) -> StaleLessonDecision {
    let checked = resolve_authoritative_anchors(row);
    let missing: Vec<String> = checked
        .iter()
        .filter(|a| !idx.contains_anchor(a))
        .cloned()
        .collect();
    let is_stale = !checked.is_empty() && missing.len() == checked.len();
    StaleLessonDecision {
        lesson_id: row.lesson_id.clone(),
        deprecation_reason: is_stale.then(|| format!("STALE_ANCHOR:{}", missing.join(","))),
        checked_anchors: checked,
        missing_anchors: missing,
        is_stale,
    }
}

/// Builds soft-deprecation SQL (`validity_state = 'DEPRECATED'`, zero `DELETE`) (`R3.1`).
pub fn build_soft_deprecate_lesson_sql(lesson_id: &str, reason: &str, head_sha: &str) -> String {
    let sha: String = head_sha.trim().chars().take(40).collect();
    let (er, es, el) = (
        sql_escape(reason.trim()),
        sql_escape(&sha),
        sql_escape(lesson_id.trim()),
    );
    format!(
        "WITH updated AS (UPDATE harness.lessons_learned SET validity_state='DEPRECATED',deprecation_reason='{er}',deprecated_at=COALESCE(deprecated_at,NOW()),last_verified_sha='{es}',updated_at=NOW() WHERE lesson_id='{el}' AND validity_state='VALID' RETURNING lesson_id) SELECT COUNT(*) FROM updated;"
    )
}

/// Verifies `VALID` lessons in PG `:5442` against disk/Graphify/`syn` AST and soft-deprecates stale rows (`R3.1`).
pub fn prune_stale_lessons(store: &StateStore, pid: &str) -> Result<Vec<StaleLessonDecision>> {
    if store.backend == StateBackend::FileOnly {
        anyhow::bail!("[PRUNE_FILE_ONLY] requires PG :5442.");
    }
    let ep = sql_escape(pid);
    let rows: Vec<PruneCandidateLesson> = pg_json_agg(
        store,
        &format!(
            "SELECT lesson_id,title,summary,rule_text,COALESCE(source_anchors,ARRAY[]::text[]) AS source_anchors FROM harness.lessons_learned WHERE validity_state='VALID' AND (project_id='{ep}' OR project_id='shared') ORDER BY lesson_id"
        ),
        "PRUNE",
    )?;
    let idx = AnchorIndex::build(&store.repo.main_root);
    let g = Command::new("git")
        .arg("-C")
        .arg(&store.repo.main_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success());
    let sha: String = g
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().chars().take(40).collect())
        .filter(|s: &String| !s.is_empty())
        .unwrap_or_else(|| "0".repeat(40));
    let es = sql_escape(&sha);
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let dec = evaluate_stale_lesson(row, &idx);
        if let Some(ref r) = dec.deprecation_reason {
            let _n = parse_and_verify_pg_update_count(
                &store
                    .pg
                    .exec_sql(&build_soft_deprecate_lesson_sql(&dec.lesson_id, r, &sha))?,
                1,
                "PRUNE_STALE_ROW",
            )?;
        } else {
            let el = sql_escape(&dec.lesson_id);
            let _t = store.pg.exec_sql(&format!("UPDATE harness.lessons_learned SET last_verified_sha='{es}',updated_at=NOW() WHERE lesson_id='{el}' AND validity_state='VALID';"))?;
        }
        out.push(dec);
    }
    Ok(out)
}

/// Computes bounded Glicko-2 effectiveness update (`[0.0, 1.0]`, fail-closed on `NaN`/`Inf`) (`R3.2`).
pub fn compute_bayesian_effectiveness_update(
    mu: f64,
    sigma: f64,
    vol: f64,
    clean: bool,
) -> Result<(f64, f64, f64)> {
    if !(mu.is_finite() && sigma.is_finite() && vol.is_finite() && sigma > 0.0 && vol > 0.0) {
        anyhow::bail!("[L5_FAIL_CLOSED] Invalid Bayesian params.");
    }
    const S: f64 = 173.7178;
    let (op, phi) = (350.0 / S, sigma / S);
    let g = 1.0 / (1.0 + 3.0 * op * op / (std::f64::consts::PI * std::f64::consts::PI)).sqrt();
    let exp = 1.0 / (1.0 + (-g * (mu - 1500.0) / S).exp());
    let v = 1.0 / (g * g * exp * (1.0 - exp)).max(1e-6);
    let ps = (phi * phi + vol * vol).sqrt();
    let np = 1.0 / (1.0 / (ps * ps) + 1.0 / v).sqrt();
    let nmu = (mu + S * np * np * g * (if clean { 1.0 } else { 0.0 } - exp)).clamp(500.0, 2500.0);
    let nsg = (np * S).clamp(30.0, 350.0);
    let eff = (1.0 / (1.0 + (-(nmu - 1500.0) / 300.0).exp())).clamp(0.0, 1.0);
    if !(nmu.is_finite() && nsg.is_finite() && eff.is_finite()) {
        anyhow::bail!("[L5_FAIL_CLOSED]");
    }
    Ok((nmu, nsg, eff))
}

/// Builds fail-closed SQL updating Bayesian effectiveness on `harness.lessons_learned` (`R3.2`).
pub fn build_update_lesson_effectiveness_sql(
    lid: &str,
    mu: f64,
    sg: f64,
    eff: f64,
) -> Result<String> {
    let id = lid.trim();
    if id.is_empty()
        || !mu.is_finite()
        || !sg.is_finite()
        || !eff.is_finite()
        || !(0.0..=1.0).contains(&eff)
    {
        anyhow::bail!("[L5_FAIL_CLOSED] Invalid update `{id}`.");
    }
    let eid = sql_escape(id);
    Ok(format!(
        "UPDATE harness.lessons_learned SET bayesian_skill_mu={mu:.6},bayesian_uncertainty_sigma={sg:.6},effectiveness_score={eff:.6},last_scored_at=NOW(),updated_at=NOW() WHERE lesson_id='{eid}' AND validity_state='VALID';"
    ))
}

fn apply_bayesian_feedback(store: &StateStore, cp: &Path, clean: bool) -> Result<usize> {
    if store.backend == StateBackend::FileOnly {
        return Ok(0);
    }
    let Ok(raw) = fs::read_to_string(cp) else {
        return Ok(0);
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Ok(0);
    };
    let entries: Vec<JitLessonEntry> = serde_json::from_value(
        val.get("jit_lessons")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .unwrap_or_default();
    let ids: Vec<String> = entries.into_iter().map(|i| i.lesson_id).collect();
    if ids.is_empty() {
        return Ok(0);
    }
    let rows: Vec<BayesRow> = pg_json_agg(
        store,
        &format!(
            "SELECT lesson_id,bayesian_skill_mu,bayesian_uncertainty_sigma,volatility_decay FROM harness.lessons_learned WHERE lesson_id=ANY({}) AND validity_state='VALID'",
            sql_text_array(&ids)
        ),
        "BAYESIAN",
    )?;
    for r in &rows {
        let (m, s, e) = compute_bayesian_effectiveness_update(
            r.bayesian_skill_mu,
            r.bayesian_uncertainty_sigma,
            r.volatility_decay,
            clean,
        )?;
        let _u = store.pg.exec_sql(&build_update_lesson_effectiveness_sql(
            &r.lesson_id,
            m,
            s,
            e,
        )?)?;
    }
    Ok(rows.len())
}

fn analyze_graduation_with_roots(
    scan: &Path,
    out: &Path,
    pid: &str,
) -> Result<Vec<RuleGraduationCandidate>> {
    let mut ex = BTreeSet::new();
    if let Ok(Some((_, m))) = crate::universal_gates::load_repo_invariant_manifest(out) {
        m.forbidden_patterns.iter().for_each(|r| {
            ex.insert(r.rule_id.to_ascii_uppercase());
        });
        m.required_call_edges.iter().for_each(|r| {
            ex.insert(r.rule_id.to_ascii_uppercase());
        });
    }
    type Grp = (BTreeSet<String>, usize, String, String, BTreeSet<String>);
    let mut grp: BTreeMap<String, Grp> = BTreeMap::new();
    for d in &load_defect_registry(scan) {
        let key = extract_defect_class_key(&d.symptom, &d.root_cause, &d.failure_signature_hash);
        let e = grp.entry(key).or_insert_with(|| {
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
            if tok.len() >= 4 && LP.iter().any(|p| tok.starts_with(p)) {
                e.4.insert(tok.into());
            }
        }
    }
    let mut cands = Vec::new();
    for (ck, (wts, cnt, sym, rem, linked)) in grp {
        if wts.len() < 2 {
            continue;
        }
        let rs: String = ck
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
            rs.trim_matches('-').chars().take(36).collect::<String>()
        );
        if ex.contains(&rid) {
            continue;
        }
        let lo = sym.to_ascii_lowercase();
        let gate = if ["unwrap", "fallback", "hardcod", "python"]
            .iter()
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
            recommended_gate_type: gate.into(),
            linked_lesson_ids: linked.into_iter().collect(),
        });
    }
    let dir = out.join("docs/reports");
    fs::create_dir_all(&dir)?;
    let pay = serde_json::json!({"schema_version":"1.0.0","project_id":pid,"candidate_count":cands.len(),"candidates":cands});
    write_file_atomic(
        &dir.join("rule_graduation_candidates.json"),
        serde_json::to_string_pretty(&pay)?.as_bytes(),
    )?;
    Ok(cands)
}

/// Analyzes `defect_and_bug_registry.json` for recurring defect classes (`>= 2` WTs) (`R1`, `R3.2`).
pub fn analyze_rule_graduation_candidates(
    repo: &RepoContext,
) -> Result<Vec<RuleGraduationCandidate>> {
    analyze_graduation_with_roots(&repo.repo_root, &repo.repo_root, &repo.project_id)
}

/// Auto-wired post-audit closed-loop hook invoked by `--close-prepare` & `--complete-seal` (`R3.2`).
#[allow(clippy::too_many_arguments)]
pub fn run_post_audit_learning_loop(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    wt_dir: &Path,
    tier3: usize,
    defects: usize,
    c_h: f64,
    clean: bool,
) -> Result<PostAuditLearningSummary> {
    let app = sync_lessons_and_handover_from_trace(config, wt_id, tier3, defects, c_h)?;
    let eff = apply_bayesian_feedback(
        store,
        &wt_dir.join("task_contract.json"),
        clean && defects == 0,
    )
    .unwrap_or_else(|e| {
        eprintln!("⚠️ [BAYESIAN_WARN] {e}");
        0
    });
    let mr = &config.repo.main_root;
    let grad = analyze_graduation_with_roots(mr, mr, &config.repo.project_id)
        .map(|c| c.len())
        .unwrap_or_else(|e| {
            eprintln!("⚠️ [GRAD_WARN] {e}");
            0
        });
    Ok(PostAuditLearningSummary {
        appended_lessons: app,
        effectiveness_updates: eff,
        graduation_candidates: grad,
    })
}

fn extract_defect_class_key(sym: &str, rc: &str, sig: &str) -> String {
    if let Some(s) = sym.find('[')
        && let Some(e) = sym[s + 1..].find(']')
    {
        let tag = sym[s + 1..s + 1 + e].trim();
        if tag.len() >= 4
            && tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-' | ' '))
        {
            return tag.replace([' ', ':'], "_");
        }
    }
    let cl: String = rc
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ')
        .collect();
    let norm = cl.split_whitespace().take(5).collect::<Vec<_>>().join("_");
    if norm.len() >= 8 { norm } else { sig.into() }
}

/// Validates [`TradeRecommendationWire`] against `public.hsm8_recommendations` bounds (`R4`).
pub fn validate_trade_recommendation_wire(rec: &TradeRecommendationWire) -> Result<()> {
    let chk = |f: &str, v: &str, max: usize| -> Result<()> {
        let t = v.trim();
        let n = t.chars().count();
        if n == 0 || n > max || t.chars().any(|c| c.is_control()) {
            anyhow::bail!("[TRADE_REC_INVALID] `{f}`");
        }
        Ok(())
    };
    for (f, v, m) in [
        ("recommendation_id", &rec.recommendation_id, 64),
        ("strategy_id", &rec.strategy_id, 16),
        ("symbol", &rec.symbol, 32),
        ("category", &rec.category, 32),
        ("title", &rec.title, 128),
    ] {
        chk(f, v, m)?;
    }
    if rec.recommendation.trim().is_empty() {
        anyhow::bail!("[TRADE_REC_INVALID] recommendation");
    }
    if !["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].contains(&rec.severity.trim()) {
        anyhow::bail!("[TRADE_REC_INVALID] severity");
    }
    if ![
        "PENDING_REVIEW",
        "QUEUED",
        "IN_TESTING",
        "APPLIED",
        "REJECTED",
        "SUPERSEDED",
        "DEPRECATED",
    ]
    .contains(&rec.status.trim())
    {
        anyhow::bail!("[TRADE_REC_INVALID] status");
    }
    if let Some(s) = rec.regret_score
        && (!s.is_finite() || !(0.0..=1.0).contains(&s))
    {
        anyhow::bail!("[TRADE_REC_INVALID] regret_score");
    }
    if let Some(ref i) = rec.intent_id {
        chk("intent_id", i, 64)?;
    }
    if let Some(ref v) = rec.strategy_version {
        chk("strategy_version", v, 32)?;
    }
    Ok(())
}

/// Parses and validates a JSON object or non-empty JSON array of [`TradeRecommendationWire`] (`R4`).
pub fn validate_trade_rec_json_str(raw: &str) -> Result<Vec<TradeRecommendationWire>> {
    let t = raw.trim();
    if t.is_empty() {
        anyhow::bail!("[TRADE_REC_INVALID] empty");
    }
    let recs: Vec<TradeRecommendationWire> = if t.starts_with('[') {
        let l: Vec<TradeRecommendationWire> =
            serde_json::from_str(t).map_err(|e| anyhow::anyhow!("[TRADE_REC_INVALID] {e}"))?;
        if l.is_empty() {
            anyhow::bail!("[TRADE_REC_INVALID] empty array");
        }
        l
    } else {
        vec![serde_json::from_str(t).map_err(|e| anyhow::anyhow!("[TRADE_REC_INVALID] {e}"))?]
    };
    for r in &recs {
        validate_trade_recommendation_wire(r)?;
    }
    Ok(recs)
}

/// Prints ledger highlights, handover brief, escalations, and scorecards for `--prepare-wt` (`R1.2`).
pub fn print_prepare_wt_learning_context(repo: &RepoContext, wt_id: &str) {
    let lp = repo
        .main_root
        .join("docs/traces")
        .join(canonical_ledger_filename(repo.is_harness_flow));
    if let Ok(raw) = fs::read_to_string(&lp) {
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
        Ok((h, p)) => println!("📈 [DUAL LEARNING LOOP SCORECARDS] Harness: {h:.2} | Proj: {p:.2}"),
        Err(e) => eprintln!("⚠️ [SCORECARD_WARN] {e}"),
    }
}

/// Logs a structured defect entry into `defect_and_bug_registry.json` and PG `:5442` (`R1.2`).
pub fn handle_log_defect(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    args: &[String],
) -> Result<()> {
    let arg = |k: &str, d: &str| get_arg_value(args, k).unwrap_or_else(|| d.into());
    let (sym, rc, fix, lc) = (
        arg("--symptom", "Unspecified symptom"),
        arg("--cause", "Unspecified cause"),
        arg("--fix", "Pending fix"),
        arg("--lesson", "Document in TRACE_WT*.md"),
    );
    let sig = compute_fnv1a64_hex(format!("{wt_id}|{sym}|{rc}").as_bytes());
    let root = store
        .load_cards()
        .ok()
        .and_then(|cs| cs.into_iter().find(|c| c.wt_id == wt_id))
        .map(|c| resolve_worktree_git_dir(&config.repo.repo_root, &c.worktree_dir_name))
        .unwrap_or_else(|| config.repo.repo_root.clone());
    let mut entries = try_load_defect_registry(&root)?;
    let upd = if let Some(ex) = entries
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
        entries.push(e.clone());
        e
    };
    save_defect_registry(&root, &entries)?;
    if config.state_backend == StateBackend::Postgres
        && let Err(e) = store.pg.exec_sql(&build_sync_defect_registry_sql(
            &config.repo.project_id,
            &upd,
        ))
    {
        eprintln!("⚠️ [DEFECT_PG_SYNC_WARN] {e}");
    }
    println!(
        "📝 [DEFECT_LOGGED] `{wt_id}` sig=`{sig}` attempts={}",
        upd.attempt_count
    );
    Ok(())
}

/// Dispatches all fast-path closed-loop learning CLI commands (`R1.2`, `R1.3`).
pub fn try_handle_learning_cli_command(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    args: &[String],
) -> Result<bool> {
    let has = |f: &str| args.iter().any(|a| a == f);
    if has("--score-learning") {
        let (h, p) = evaluate_and_save_learning_scorecards_with_store(store)?;
        println!("📈 [SCORECARDS] {h:.2} | {p:.2}");
    } else if has("export-ledger") || has("--export-ledger") {
        println!(
            "✅ [EXPORT_LEDGER] {}",
            export_ledger_to_markdown(store, &config.repo.project_id)?.display()
        );
    } else if let Some(wt) = get_arg_value(args, "--log-defect") {
        handle_log_defect(config, store, &wt, args)?;
    } else if has("--graduate-lessons") {
        println!(
            "🎓 [GRAD] {}",
            analyze_rule_graduation_candidates(&config.repo)?.len()
        );
    } else if let Some(lid) = get_arg_value(args, "--mark-lesson-graduated") {
        let rid = get_arg_value(args, "--rule-id")
            .ok_or_else(|| anyhow::anyhow!("[GRADUATE_INVALID]"))?;
        mark_lesson_graduated(store, &lid, &rid)?;
    } else if has("--sync-lessons") {
        let wt = get_arg_value(args, "--sync-lessons")
            .or_else(|| get_arg_value(args, "--wt"))
            .ok_or_else(|| anyhow::anyhow!("[SYNC_LESSONS_WT_REQUIRED]"))?;
        println!(
            "🔄 [SYNC_LESSONS] `{wt}` (+{}).",
            sync_lessons_and_handover_from_trace(config, &wt, 0, 0, 0.0)?
        );
    } else if has("--prune-stale-lessons") {
        let ds = prune_stale_lessons(store, &config.repo.project_id)?;
        println!(
            "🧹 [PRUNE] eval={} dep={}",
            ds.len(),
            ds.iter().filter(|d| d.is_stale).count()
        );
    } else if has("--validate-trade-rec") {
        let fp = get_arg_value(args, "--file")
            .or_else(|| get_arg_value(args, "--validate-trade-rec"))
            .ok_or_else(|| anyhow::anyhow!("[TRADE_REC_INVALID]"))?;
        let n = validate_trade_rec_json_str(
            &fs::read_to_string(&fp).with_context(|| format!("[TRADE_REC_INVALID] `{fp}`"))?,
        )?
        .len();
        println!("✅ [TRADE_REC_VALID] {n}");
    } else {
        return Ok(false);
    }
    Ok(true)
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
    fn test_wt60a_rubric_trace_pg_pruning_bayesian_and_trade_rec() -> Result<()> {
        let (sc, cp, tr) = (
            score_single_lesson_row,
            compute_scoped_defect_penalty,
            validate_trade_rec_json_str,
        );
        for b in [
            "| **`HL-90`** | `H` | `HIGH` | Ok | Nguyên nhân: `unclosed | Luôn đóng `a.rs` |",
            "| **`HL-91`** | `H` | `HIGH` | Ok | Luôn kiểm tra `main.rs` nhé | Luôn kiểm tra `main.rs` nhé |",
            "| **`HL-92`** | `H` | `HIGH` | Ok | Nguyên nhân: cắt ngang... | Luôn giữ đủ trong `main.rs` |",
            "| **`HL-93`** | `H` | `HIGH` | Ok | Nguyên nhân: thiếu (ngoặc | Luôn đóng trong `main.rs` |",
        ] {
            let s = sc(b, 0).context("b")?;
            assert!(s.total_score <= 40 && s.grade_tier == "NEEDS_REPAIR");
        }
        let ok = "| **`LC-001`** | `QUANT` | `HIGH` | Ok | Nguyên nhân: lỗi trượt giá `order_router.rs` khi thị trường biến động mạnh | Luôn kiểm tra giới hạn trượt giá trong `order_router.rs` |";
        assert_eq!(
            (
                sc(ok, 0).context("ok")?.total_score,
                sc(
                    "| **`L-10`** | `ALL` | Generic cause text >= 20 | Generic guard text >= 20 |",
                    10
                )
                .context("m")?
                .grade_tier
                .as_str(),
                sc(
                    "| **`L-11`** | `ALL` | Short cause OK! | Short guard OK! |",
                    25
                )
                .context("l")?
                .grade_tier
                .as_str()
            ),
            (100, "TIER_B_VERIFIED", "TIER_C_ADVISORY")
        );
        let d0 = DefectRegistryEntry {
            wt_id: "WT-60".into(),
            failure_signature_hash: "s1".into(),
            attempt_count: 3,
            symptom: "[FAIL_OPEN] HL-099 `order_router.rs`".into(),
            root_cause: "missing check".into(),
            fix_applied: "ok".into(),
            lesson_candidate: "Guard `HL-099`".into(),
            detected_stage: None,
            root_cause_bucket: None,
        };
        let ds = vec![d0.clone()];
        assert_eq!(
            (
                cp("HL-099", "[ALL]", "", &ds, 0.0),
                cp("HL-8", "[WT-60]", "", &ds, 0.0),
                cp("HL-7", "[WT-1]", "x", &ds, 10.0),
                cp("HL-7", "[WT-1]", "x", &ds, f64::NAN)
            ),
            (20, 20, 2, 0)
        );
        assert_eq!(
            extract_source_anchors_from_text(
                "Fix `crates/a/src/m.rs` & `run_preflight_wt()` not `HL-001`"
            ),
            vec!["crates/a/src/m.rs", "run_preflight_wt"]
        );
        let b = "**`LC-010`** [CRITICAL]: Guard `crates/m/src/r.rs` via `check_slippage`.";
        let pl =
            parse_trace_bullet(&format!("- {b}"), b, "WT-60A", "WT60A", false)?.context("lc")?;
        let up = build_upsert_trace_sql("nautilus-rust-v2", "WT-60A", "WT60A", &[pl]);
        assert!(
            up.starts_with("BEGIN;")
                && up.ends_with("COMMIT;")
                && up.contains("lesson_engineering_details")
                && build_upsert_trace_sql("harness-flow", "WT-60A", "WT60A", &[]).is_empty()
        );

        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt60a_{}_{ns}", std::process::id()));
        let hf = mk_repo(&tmp, true);
        for d in [
            "crates/demo/src",
            "graphify-out",
            "docs/traces",
            "docs/reports",
        ] {
            fs::create_dir_all(hf.repo_root.join(d))?;
        }
        fs::write(
            hf.repo_root.join("crates/demo/src/live.rs"),
            "pub fn live_fn() {}\npub struct LiveS;\npub enum LiveE { A }\npub trait LiveT {}\npub const LC: u8 = 1;\npub type LT = u8;\nimpl LiveS { pub fn lm(&self) {} }\n",
        )?;
        fs::write(
            hf.repo_root.join("graphify-out/graph.json"),
            r#"{"nodes":[{"label":"GraphSym","source_file":"crates/demo/src/live.rs"}]}"#,
        )?;
        let idx = AnchorIndex::build(&hf.repo_root);
        for a in [
            "crates/demo/src/live.rs",
            "live.rs",
            "live_fn",
            "LiveS",
            "LiveE",
            "LiveT",
            "LC",
            "LT",
            "lm",
            "GraphSym",
        ] {
            assert!(idx.contains_anchor(a));
        }
        assert!(!idx.contains_anchor("") && !idx.contains_anchor("arch_doc_sync.rs"));
        let mc = |id: &str, r: &str, a: Vec<&str>| PruneCandidateLesson {
            lesson_id: id.into(),
            title: "T".into(),
            summary: "S".into(),
            rule_text: r.into(),
            source_anchors: a.into_iter().map(Into::into).collect(),
        };
        for (id, r, a, exp) in [
            (
                "HL-001",
                "Use `crates/demo/src/live.rs`",
                vec!["arch_doc_sync.rs"],
                true,
            ),
            (
                "HL-004",
                "Fix",
                vec!["execute_pipeline_ssot", "save_worktree_states"],
                true,
            ),
            (
                "HL-008",
                "Split",
                vec![
                    "worktree_active_state.json",
                    "worktree_archive_ledger.jsonl",
                ],
                true,
            ),
            (
                "HL-010",
                "Keep",
                vec!["crates/demo/src/live.rs", "gone"],
                false,
            ),
            (
                "HL-011",
                "Calls `live_fn` in `crates/demo/src/live.rs`",
                vec![],
                false,
            ),
            ("HL-012", "No anchors", vec![], false),
        ] {
            assert_eq!(evaluate_stale_lesson(&mc(id, r, a), &idx).is_stale, exp);
        }
        let dsql = build_soft_deprecate_lesson_sql(
            "HL-001",
            "STALE_ANCHOR:arch_doc_sync.rs",
            &"a".repeat(40),
        );
        assert!(
            dsql.contains("DEPRECATED")
                && dsql.contains("STALE_ANCHOR:")
                && !dsql.contains("DELETE")
        );
        fs::write(
            hf.repo_root
                .join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
            format!("# L\n{ok}\n"),
        )?;
        print_prepare_wt_learning_context(&hf, "WT-60A");
        assert!(
            hf.repo_root
                .join("docs/reports/harness_learning_scorecard.json")
                .is_file()
                && !hf
                    .repo_root
                    .join("docs/reports/learning_loop_scorecard.json")
                    .exists()
        );

        let (mu_u, sg_u, ef_u) = compute_bayesian_effectiveness_update(1500.0, 350.0, 0.06, true)?;
        let (mu_d, _, ef_d) = compute_bayesian_effectiveness_update(1500.0, 350.0, 0.06, false)?;
        assert!(
            mu_u > 1500.0
                && mu_d < 1500.0
                && sg_u < 350.0
                && (0.0..=1.0).contains(&ef_u)
                && ef_u > ef_d
        );
        for (m, s, v) in [
            (f64::NAN, 100.0, 0.06),
            (1500.0, f64::INFINITY, 0.06),
            (1500.0, 0.0, 0.06),
            (1500.0, 100.0, 0.0),
        ] {
            assert!(compute_bayesian_effectiveness_update(m, s, v, true).is_err());
        }
        assert!(
            build_update_lesson_effectiveness_sql("HL-010", mu_u, sg_u, ef_u)?
                .contains("effectiveness_score")
                && build_update_lesson_effectiveness_sql("HL-010", 1500.0, 100.0, 1.5).is_err()
                && build_update_lesson_effectiveness_sql("", 1500.0, 100.0, 0.5).is_err()
        );

        let wt_sub = tmp.join("wt_iso");
        fs::create_dir_all(&wt_sub)?;
        fs::write(
            hf.main_root
                .join("docs/reports/defect_and_bug_registry.json"),
            serde_json::to_string(&vec![
                d0.clone(),
                DefectRegistryEntry {
                    wt_id: "WT-61".into(),
                    ..d0
                },
            ])?,
        )?;
        let mut pg = PgConnectionConfig::from_env();
        pg.docker_container = "no_pg_60a".into();
        let cfg = HarnessRuntimeConfig {
            repo: hf.clone(),
            pg,
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        let st = StateStore::new(&cfg);
        assert_eq!(
            run_post_audit_learning_loop(&cfg, &st, "WT-60A", &wt_sub, 1, 0, 0.1, true)?
                .graduation_candidates,
            1
        );
        assert!(
            hf.main_root
                .join("docs/reports/rule_graduation_candidates.json")
                .is_file()
                && !wt_sub
                    .join("docs/reports/rule_graduation_candidates.json")
                    .exists()
        );
        assert!(
            prune_stale_lessons(&st, "harness-flow")
                .err()
                .context("fo")?
                .to_string()
                .contains("PRUNE_FILE_ONLY")
        );

        let vj = r#"{"recommendation_id":"REC-ADVERSE_EXCURSION_EXCEEDED-SOLUSDT","strategy_id":"v11","symbol":"SOLUSDT","severity":"HIGH","category":"RISK","title":"Tighten stop","recommendation":"Reduce MAE threshold by 15%.","status":"PENDING_REVIEW","regret_score":0.42}"#;
        let recs = tr(vj)?;
        assert_eq!(
            (
                recs.len(),
                recs[0].recommendation_id.len(),
                tr(&format!("[{vj}]"))?.len()
            ),
            (1, 38, 1)
        );
        for bad in [
            "",
            "[]",
            &vj.replace("}", r#","extra":1}"#),
            &vj.replace("REC-ADVERSE_EXCURSION_EXCEEDED-SOLUSDT", &"R".repeat(65)),
            &vj.replace(r#""v11""#, &format!("\"{}\"", "s".repeat(17))),
            &vj.replace(r#""SOLUSDT""#, &format!("\"{}\"", "S".repeat(33))),
            &vj.replace(r#""RISK""#, &format!("\"{}\"", "C".repeat(33))),
            &vj.replace(r#""Tighten stop""#, &format!("\"{}\"", "T".repeat(129))),
            &vj.replace(r#""HIGH""#, r#""BAD""#),
            &vj.replace(r#""PENDING_REVIEW""#, r#""BAD""#),
            &vj.replace("0.42", "1.01"),
            &vj.replace("0.42", "-0.01"),
            &vj.replace("Reduce MAE threshold by 15%.", " "),
        ] {
            assert!(tr(bad).is_err());
        }
        let mut nr = recs[0].clone();
        nr.regret_score = Some(f64::NAN);
        assert!(validate_trade_recommendation_wire(&nr).is_err());
        nr.regret_score = Some(0.0);
        nr.intent_id = Some("I".repeat(65));
        assert!(validate_trade_recommendation_wire(&nr).is_err());
        nr.intent_id = Some("I".repeat(64));
        nr.strategy_version = Some("V".repeat(33));
        assert!(validate_trade_recommendation_wire(&nr).is_err());
        nr.strategy_version = Some("V".repeat(32));
        assert!(validate_trade_recommendation_wire(&nr).is_ok());

        let rf = tmp.join("rec.json");
        fs::write(&rf, vj)?;
        let rfs = rf.to_str().context("rf")?;
        for argv in [
            vec!["b", "--validate-trade-rec", "--file", rfs],
            vec!["b", "--score-learning"],
            vec!["b", "--log-defect", "WT-60A", "--symptom", "[T] x"],
            vec!["b", "--log-defect", "WT-60A", "--symptom", "[T] x"],
            vec!["b", "--sync-lessons", "WT-60A"],
            vec!["b", "--graduate-lessons"],
        ] {
            let a: Vec<String> = argv.into_iter().map(Into::into).collect();
            assert!(try_handle_learning_cli_command(&cfg, &st, &a)?);
        }
        assert!(
            load_defect_registry(&hf.repo_root)
                .iter()
                .any(|d| d.wt_id == "WT-60A" && d.attempt_count == 2)
                && !try_handle_learning_cli_command(
                    &cfg,
                    &st,
                    &["b".into(), "--wt-status".into()]
                )?
        );
        fs::remove_dir_all(&tmp)?;
        Ok(())
    }
}
