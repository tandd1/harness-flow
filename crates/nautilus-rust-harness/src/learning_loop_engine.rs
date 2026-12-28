//! @module: NAUTILUS_RUST_NODE
//! @pillar: P3_PERSISTENCE_AND_STATE_STORAGE
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Closed-Loop Factory Learning Engine owning CLI dispatch, PG :5442 json_agg export, fail-closed JIT injection, anti-truncation DB-parity rubric, transactional Trace->PG sync, repo-scoped stale-lesson pruning, Glicko-2 feedback, and REC-* trade gate
//! @q2_coupling: Upstream(main.rs, lifecycle.rs, learning_release.rs) -> Downstream(config.rs, domain.rs, git_worktree.rs, pg_store.rs, telemetry_soak_gate.rs, universal_gates.rs, vault_crypto.rs, syn, PostgreSQL :5442)
//! @q3_bounds: jit_lessons <= 1,400 B; task_contract.json <= 5,800 B; rubric 4x25=100 (TIER_A/B/C_CANDIDATE); Glicko-2 & regret_score finite in [0.0, 1.0]; zero row DELETEs; main_root-scoped learning writes
//! @q4_test: crates/nautilus-rust-harness/src/learning_loop_engine.rs::test_wt60a2_closed_loop_cli_pruning_feedback_and_trade_gate

use crate::architecture_db_sync as arch;
use crate::config::{HarnessRuntimeConfig, RepoContext, StateBackend, get_arg_value};
use crate::domain::DefectRegistryEntry;
use crate::git_worktree::resolve_worktree_git_dir;
use crate::learning_release::{append_harness_escalation_ticket, count_open_harness_escalations};
use crate::pg_store::{
    StateStore, build_sync_defect_registry_sql, build_sync_session_handover_sql,
    normalize_wt_id_parts, save_defect_registry, try_load_defect_registry,
};
pub use crate::telemetry_soak_gate::{
    build_backfill_lesson_anchors_sql, derive_affected_crates,
    print_rule_graduation_candidates_summary,
};
use crate::telemetry_soak_gate::{parse_canonical_defect_bucket, parse_canonical_defect_stage};
use crate::vault_crypto::compute_fnv1a64_hex;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_TMP_NONCE: AtomicU64 = AtomicU64::new(0);

pub(crate) fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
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
    let crate_boost_prefix = if crate_tokens.is_empty() {
        String::new()
    } else {
        let pg_arr = crate_tokens
            .iter()
            .map(|c| format!("'{c}'"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "CASE WHEN COALESCE(e.affected_crates, ARRAY[]::text[]) && ARRAY[{pg_arr}]::text[] THEN 1 ELSE 0 END DESC, "
        )
    };
    format!(
        "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text FROM (\
            SELECT l.lesson_id, l.title, l.rule_text, COALESCE(l.source_anchors, ARRAY[]::text[]) AS source_anchors \
            FROM harness.lessons_learned l \
            LEFT JOIN harness.lesson_engineering_details e ON l.lesson_id = e.lesson_id \
            WHERE l.validity_state = 'VALID' AND (l.project_id = '{esc_proj}' OR l.project_id = 'shared') \
            ORDER BY {crate_boost_prefix}l.effectiveness_score DESC, \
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
    /// Tier (strictly matches PG `lessons_learned_lesson_tier_check`).
    pub grade_tier: String,
    /// True when anti-truncation or integrity checks fail (`NEEDS_REPAIR`).
    #[serde(default)]
    pub needs_repair: bool,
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
    /// Target Left Stage (`STAGE_1_PRE_COMMIT`, `STAGE_2_LOCAL_AUDIT`, `STAGE_3_MUTATION_GATE`).
    #[serde(default)]
    pub target_left_stage: String,
    /// DO-178C PDI-vs-EOC upgrade lane (`HOT_POLICY_NOW` or `COMPILED_ENGINE_NEXT`).
    #[serde(default)]
    pub upgrade_lane: String,
    /// Actionable fail-closed remediation hint.
    #[serde(default)]
    pub remediation_hint: String,
    /// Lessons.
    #[serde(default)]
    pub linked_lesson_ids: Vec<String>,
}

const LESSON_PREFIXES: [&str; 4] = ["L-", "HL-", "LC-", "REC-"];

/// Extracts sorted unique file/symbol anchors from backtick-delimited prose (`R2.3`, `R3.1`).
pub fn extract_anchors_from_text(text: &str) -> Vec<String> {
    let mut anchors = BTreeSet::new();
    let mut rest = text;
    while let Some(s) = rest.find('`') {
        let after = &rest[s + 1..];
        let Some(e) = after.find('`') else {
            break;
        };
        let raw = after[..e].trim();
        rest = &after[e + 1..];
        if raw.len() < 4 || raw.contains(' ') || raw.starts_with("--") || raw.starts_with('[') {
            continue;
        }
        let norm = raw.replace('\\', "/");
        if LESSON_PREFIXES.iter().any(|p| norm.starts_with(p))
            || norm.starts_with("WT-")
            || norm.starts_with("NRH-")
            || norm.contains('*')
            || norm.contains('?')
        {
            continue;
        }
        let fname = norm.rsplit('/').next().unwrap_or(&norm);
        let is_file = [
            ".rs", ".md", ".json", ".toml", ".sql", ".ps1", ".cmd", ".yml", ".yaml",
        ]
        .iter()
        .any(|ext| fname.ends_with(ext) && !fname.starts_with('.'));
        let is_sym = !norm.contains('/')
            && (norm.contains('_') || norm.contains("::"))
            && norm.chars().any(|c| c.is_ascii_lowercase())
            && norm
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':'));
        if is_file || is_sym {
            anchors.insert(norm);
        }
    }
    anchors.into_iter().collect()
}

/// Computes a per-lesson scoped recurrence penalty (`0..=25`) from defect registry & escape rate (`R2.2`).
pub fn compute_scoped_lesson_penalty(
    lesson_id: &str,
    row_text: &str,
    defects: &[DefectRegistryEntry],
    escape_rate_pct: f64,
) -> u32 {
    let lid_up = lesson_id.trim().to_ascii_uppercase();
    let anchors: Vec<String> = extract_anchors_from_text(row_text)
        .into_iter()
        .map(|a| a.to_ascii_lowercase())
        .collect();
    let matched_recurring = defects
        .iter()
        .filter(|d| d.attempt_count > 1)
        .filter(|d| {
            let hay = format!("{} {} {}", d.symptom, d.root_cause, d.lesson_candidate);
            let hay_up = hay.to_ascii_uppercase();
            if !lid_up.is_empty() && hay_up.contains(&lid_up) {
                return true;
            }
            let hay_lo = hay.to_ascii_lowercase();
            anchors.iter().any(|a| hay_lo.contains(a))
        })
        .count() as u32;
    let esc_pen = if escape_rate_pct.is_finite() {
        ((escape_rate_pct.clamp(0.0, 100.0) / 20.0).floor() as u32).min(5)
    } else {
        0
    };
    matched_recurring
        .saturating_mul(5)
        .saturating_add(esc_pen)
        .min(25)
}

fn parse_defect_escape_rate_pct(raw: &str) -> Result<f64> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(0.0);
    }
    let v: f64 = t.parse().with_context(|| {
        format!("[ESCAPE_RATE_PARSE_FAILED] Invalid escape_rate_pct from PG: `{t}`")
    })?;
    if !v.is_finite() || !(0.0..=100.0).contains(&v) {
        anyhow::bail!("[L5_FAIL_CLOSED] Non-finite or out-of-range escape_rate_pct `{v}`");
    }
    Ok(v)
}

/// Evaluates a single Markdown ledger row on the `4 x 25 = 100` anti-truncation rubric (`R2.2`).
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
    let unbalanced_bt = ca.bytes().filter(|&b| b == b'`').count() % 2 != 0
        || gu.bytes().filter(|&b| b == b'`').count() % 2 != 0;
    let norm_ws = |s: &str| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    let dup_prose = !ca.trim().is_empty() && norm_ws(ca) == norm_ws(gu);
    let truncated = ca.trim_end().ends_with("...")
        || ca.trim_end().ends_with('…')
        || gu.trim_end().ends_with("...")
        || gu.trim_end().ends_with('…');
    let needs_repair = bt || unbalanced_bt || dup_prose || truncated;

    let has = |s: &str, ks: &str| ks.split('|').any(|k| s.contains(k));
    let rc = if needs_repair {
        0
    } else if ca.len() >= 45 && has(ca, "Nguyên nhân|lỗi|Do |Trích xuất|Symptom|Root") {
        25
    } else if ca.len() >= 20 {
        20
    } else {
        12
    };
    let ag = if needs_repair {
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
    let ab = if needs_repair {
        0
    } else if has(ca, "`|.rs|.md|.json|--") || has(gu, "`|.rs|.md|.json|--") {
        25
    } else {
        15
    };
    let rp = 25u32.saturating_sub(penalty.min(25));
    let tot = rc + ag + ab + rp;
    let tier = if !needs_repair && tot >= 85 {
        "TIER_A_HARDENED"
    } else if !needs_repair && tot >= 70 {
        "TIER_B_VERIFIED"
    } else {
        "TIER_C_CANDIDATE"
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
        needs_repair,
    })
}

fn build_scorecard_with_pen<F>(
    pl: &str,
    root: &Path,
    rel: &str,
    open: usize,
    mut pen_fn: F,
) -> Result<LearningLoopScorecard>
where
    F: FnMut(&str, &str) -> u32,
{
    let p = root.join(rel);
    if !p.is_file() {
        anyhow::bail!("[LEDGER_MISSING] `{}`", p.display());
    }
    let mut ls = Vec::new();
    for l in fs::read_to_string(&p)?.lines() {
        let cells = split_markdown_table_cells(l);
        let id = cells
            .first()
            .map(|c| c.replace(['*', '`'], "").trim().to_string())
            .unwrap_or_default();
        let pen = pen_fn(&id, l);
        if let Some(it) = score_single_lesson_row(l, pen) {
            ls.push(it);
        }
    }
    let n = ls.len();
    let sum: f64 = ls.iter().map(|i| f64::from(i.total_score)).sum();
    let (avg, st) = if n == 0 {
        (0.0, "EMPTY_LEDGER")
    } else {
        let a = (sum / n as f64 * 100.0).round() / 100.0;
        let any_repair = ls.iter().any(|i| i.needs_repair);
        let s = if !any_repair && a >= 90.0 && open == 0 {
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

/// Evaluates and persists Learning Loop Scorecards with `main_root`-scoped writes & scoped defect penalties (`R2.2`, `G6`).
pub fn evaluate_and_save_learning_scorecards(
    repo: &RepoContext,
) -> Result<(Option<f64>, Option<f64>)> {
    evaluate_and_save_learning_scorecards_with_escape(repo, 0.0)
}

fn evaluate_and_save_learning_scorecards_with_escape(
    repo: &RepoContext,
    escape_rate_pct: f64,
) -> Result<(Option<f64>, Option<f64>)> {
    let hr = &repo.harness_flow_root;
    let (oe, _) = count_open_harness_escalations(repo);
    let h_rel = format!("docs/traces/{}", canonical_ledger_filename(true));
    let h_defs = try_load_defect_registry(hr)?;
    if repo.is_harness_flow {
        let hs = build_scorecard_with_pen("CENTRAL_HARNESS_OS", hr, &h_rel, oe, |id, row| {
            compute_scoped_lesson_penalty(id, row, &h_defs, escape_rate_pct)
        })?;
        save_sc_file(hr, "harness_learning_scorecard.json", &hs)?;
        return Ok((Some(hs.average_score), None));
    }
    let h_avg = if hr.join(&h_rel).is_file() {
        let hs = build_scorecard_with_pen("CENTRAL_HARNESS_OS", hr, &h_rel, oe, |id, row| {
            compute_scoped_lesson_penalty(id, row, &h_defs, 0.0)
        })?;
        save_sc_file(hr, "harness_learning_scorecard.json", &hs)?;
        Some(hs.average_score)
    } else {
        None
    };
    let main_root = &repo.main_root;
    let defs = try_load_defect_registry(main_root)?;
    let od = defs.iter().filter(|d| d.attempt_count > 2).count();
    let p_rel = format!("docs/traces/{}", canonical_ledger_filename(false));
    let mut ps = build_scorecard_with_pen("TARGET_PROJECT", main_root, &p_rel, od, |id, row| {
        compute_scoped_lesson_penalty(id, row, &defs, escape_rate_pct)
    })?;
    ps.repository_root = main_root.to_string_lossy().replace('\\', "/");
    save_sc_file(main_root, "learning_loop_scorecard.json", &ps)?;
    Ok((h_avg, Some(ps.average_score)))
}

fn fetch_escape_rate_pct(store: &StateStore, project_id: &str) -> Result<f64> {
    if store.backend == StateBackend::FileOnly {
        return Ok(0.0);
    }
    let esc_proj = sql_escape(project_id);
    let sql = format!(
        "SELECT COALESCE(escape_rate_pct, 0.0)::text FROM harness.v_defect_escape_scorecard WHERE project_id = '{esc_proj}' LIMIT 1;"
    );
    let raw = store.pg.exec_sql(&sql)?;
    parse_defect_escape_rate_pct(&raw)
}

/// Returns `true` only when a `[HARNESS_OS]` lesson should auto-escalate (downstream repos only) (`R1.1`).
pub fn should_auto_escalate_harness_lesson(clean_item: &str, is_harness_flow: bool) -> bool {
    !is_harness_flow && clean_item.contains("[HARNESS_OS]")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTraceLesson {
    lesson_id: String,
    scope_cell: String,
    pg_category: String,
    severity: String,
    title: String,
    summary: String,
    rule_text: String,
    source_anchors: Vec<String>,
}

fn parse_trace_lesson_structured(
    tr: &str,
    cl: &str,
    wt: &str,
    sl: &str,
) -> Result<Option<ParsedTraceLesson>> {
    let Some(s) = ["`HL-", "`LC-", "`L-"]
        .iter()
        .filter_map(|p| tr.find(p))
        .min()
    else {
        return Ok(None);
    };
    let Some(e) = tr[s + 1..].find('`') else {
        return Ok(None);
    };
    let id = tr[s + 1..s + 1 + e].trim().to_string();
    if id.is_empty() {
        return Ok(None);
    }
    crate::telemetry_soak_gate::validate_trace_lesson_candidate(cl)?;
    let (scope_cell, pg_category) = if tr.contains("[HARNESS_OS]") {
        ("[HARNESS_OS]".to_string(), "HARNESS_OS".to_string())
    } else if tr.contains("`HARNESS_OS`") {
        ("HARNESS_OS".to_string(), "HARNESS_OS".to_string())
    } else if tr.contains("[ALL]") {
        ("[ALL]".to_string(), "ALL".to_string())
    } else {
        (format!("[{wt}]"), wt.replace('-', "_"))
    };
    let severity = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        .iter()
        .find(|&&sev| tr.contains(&format!("`{sev}`")) || tr.contains(&format!("**{sev}**")))
        .copied()
        .unwrap_or("HIGH")
        .to_string();
    let after_id = tr[s + 1 + e + 1..].trim();
    let body = after_id
        .split_once(':')
        .map(|(_, rhs)| rhs.trim())
        .unwrap_or(cl)
        .trim();
    let (title_raw, rest_body) = if let Some((lhs, rhs)) = body.split_once('—') {
        (lhs.replace("**", "").trim().to_string(), rhs.trim())
    } else {
        (
            body.replace("**", "")
                .chars()
                .take(72)
                .collect::<String>()
                .trim()
                .to_string(),
            body,
        )
    };
    let title = if title_raw.len() >= 8 {
        title_raw
    } else {
        format!("Guardrail from TRACE_{sl}.md ({id})")
    };
    let (summary, rule_text) = if let Some((sm, rl)) = rest_body.split_once(" | ") {
        (sm.trim().to_string(), rl.trim().to_string())
    } else {
        (
            format!("Trích xuất tự động từ `TRACE_{sl}.md`: {rest_body}"),
            format!("Luôn tuân thủ quy tắc từ `{wt}`: {rest_body}"),
        )
    };
    let source_anchors = extract_anchors_from_text(body);
    Ok(Some(ParsedTraceLesson {
        lesson_id: id,
        scope_cell,
        pg_category: pg_category.chars().take(32).collect(),
        severity,
        title: title.chars().take(255).collect(),
        summary,
        rule_text,
        source_anchors,
    }))
}

fn format_canonical_6col_ledger_row(l: &ParsedTraceLesson) -> String {
    format!(
        "| **`{}`** | `{}` | `{}` | {} | {} | {} |",
        escape_markdown_cell(&l.lesson_id),
        escape_markdown_cell(&l.scope_cell),
        escape_markdown_cell(&l.severity),
        escape_markdown_cell(&l.title),
        escape_markdown_cell(&l.summary),
        escape_markdown_cell(&l.rule_text),
    )
}

/// Builds transactional idempotent SQL upserting parsed Trace lessons into `harness.lessons_learned`
/// and `harness.lesson_engineering_details` with real `affected_crates` (`R2.3`, `REQ-WT70-03`).
pub fn build_upsert_trace_lessons_sql(
    project_id: &str,
    wt_id: &str,
    trace_slug: &str,
    lessons: &[ExportedLessonRow],
    anchors_by_id: &BTreeMap<String, Vec<String>>,
    default_affected_crates: &[String],
) -> String {
    let mut sql = String::from("BEGIN;\n");
    let esc_proj = sql_escape(project_id);
    let esc_wt = sql_escape(wt_id);
    let esc_trace = sql_escape(&format!("TRACE_{trace_slug}"));
    for l in lessons {
        let esc_id = sql_escape(&l.lesson_id);
        let esc_cat = sql_escape(&l.category);
        let esc_sev = sql_escape(&l.severity);
        let esc_title = sql_escape(&l.title);
        let esc_sum = sql_escape(&l.summary);
        let esc_rule = sql_escape(&l.rule_text);
        let anchors = anchors_by_id
            .get(&l.lesson_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let arr_sql = sql_text_array(anchors);
        let crates = derive_affected_crates(anchors, default_affected_crates);
        let crates_sql = sql_text_array(&crates);
        sql.push_str(&format!(
            "INSERT INTO harness.lessons_learned \
             (lesson_id, domain, project_id, category, severity, title, summary, rule_text, validity_state, lesson_tier, source_anchors) \
             VALUES ('{esc_id}', 'ENGINEERING', '{esc_proj}', '{esc_cat}', '{esc_sev}', '{esc_title}', '{esc_sum}', '{esc_rule}', 'VALID', 'TIER_A_HARDENED', {arr_sql}) \
             ON CONFLICT (lesson_id) DO UPDATE SET \
             category = EXCLUDED.category, severity = EXCLUDED.severity, title = EXCLUDED.title, \
             summary = EXCLUDED.summary, rule_text = EXCLUDED.rule_text, \
             source_anchors = CASE WHEN cardinality(EXCLUDED.source_anchors) > 0 THEN EXCLUDED.source_anchors ELSE harness.lessons_learned.source_anchors END, \
             updated_at = NOW();\n"
        ));
        sql.push_str(&format!(
            "INSERT INTO harness.lesson_engineering_details \
             (lesson_id, affected_crates, task_id, trace_id, root_cause_class, remedy_recipe) \
             VALUES ('{esc_id}', {crates_sql}, '{esc_wt}', '{esc_trace}', '{esc_cat}', '{esc_rule}') \
             ON CONFLICT (lesson_id) DO UPDATE SET \
             affected_crates = CASE WHEN cardinality(EXCLUDED.affected_crates) > 0 THEN EXCLUDED.affected_crates ELSE harness.lesson_engineering_details.affected_crates END, \
             task_id = EXCLUDED.task_id, trace_id = EXCLUDED.trace_id, remedy_recipe = EXCLUDED.remedy_recipe;\n"
        ));
    }
    sql.push_str("COMMIT;");
    sql
}

const CANONICAL_HANDOVER_BRIEF_HEADER: &str = "\
# NEXT AGENT HANDOVER BRIEF (SSOT)\n\n\
| Milestone Đã Đóng | 1. Lỗi / Bug & Ma Sát (`Defects & Nuances`) | 2. Kiểm Soát Độ Lệch SSOT (`SSOT Drift & Bridges`) | 3. Hiệu Suất Token & Context (`C_h`, `S_churn`) | 4. Đề Xuất Cải Tiến Bắt Buộc Chuyển Giao Cho Agent Kế Tiếp (`Actionable Handover Directives`) |\n\
| :--- | :--- | :--- | :--- | :--- |\n";

type StagedWrite = (PathBuf, Vec<u8>, Option<Vec<u8>>);

fn plan_merge_rows(
    tgts: &[PathBuf],
    rel: &str,
    pfx: &str,
    wrap: fn(&str) -> String,
    init: Vec<(String, String)>,
    upsert_init: bool,
    bootstrap_header: Option<&str>,
) -> Result<(usize, Vec<StagedWrite>)> {
    let init_keys: BTreeSet<String> = init.iter().map(|(k, _)| k.clone()).collect();
    let mut seen = init_keys.clone();
    let (mut union, mut files) = (init, Vec::new());
    for root in tgts {
        let p = root.join(rel);
        if !p.exists() {
            if let Some(hdr) = bootstrap_header {
                files.push((p, hdr.to_string(), false));
            }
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
        files.push((p, txt, true));
    }
    let (mut added, mut staged) = (0, Vec::new());
    for (p, orig, existed) in files {
        let mut txt = orig.clone();
        let mut dirty = !existed;
        for (k, row) in &union {
            let nd = wrap(k);
            if !txt.contains(&nd) {
                if !txt.ends_with('\n') {
                    txt.push('\n');
                }
                txt.push_str(row);
                txt.push('\n');
                dirty = true;
                added += 1;
            } else if upsert_init && init_keys.contains(k) {
                let mut ch = false;
                let ls: Vec<&str> = txt
                    .lines()
                    .map(|l| {
                        if l.trim_start().starts_with(&nd) && l != row.as_str() {
                            ch = true;
                            row.as_str()
                        } else {
                            l
                        }
                    })
                    .collect();
                if ch {
                    txt = format!("{}\n", ls.join("\n"));
                    dirty = true;
                }
            }
        }
        if dirty {
            staged.push((p, txt.into_bytes(), existed.then(|| orig.into_bytes())));
        }
    }
    Ok((added, staged))
}

fn commit_staged_files(staged: &[StagedWrite]) -> Result<()> {
    let mut applied: Vec<&StagedWrite> = Vec::with_capacity(staged.len());
    for item in staged {
        if let Some(parent) = item.0.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            rollback_staged_files(&applied);
            return Err(err.into());
        }
        if let Err(err) = write_file_atomic(&item.0, &item.1) {
            rollback_staged_files(&applied);
            return Err(err);
        }
        applied.push(item);
    }
    Ok(())
}

fn rollback_staged_files(applied: &[&StagedWrite]) {
    for item in applied.iter().rev() {
        match &item.2 {
            Some(orig) => {
                if let Err(err) = write_file_atomic(&item.0, orig) {
                    eprintln!(
                        "⚠️ [ROLLBACK_RESTORE_ERR] Failed restoring `{}`: {err}",
                        item.0.display()
                    );
                }
            }
            None => {
                if let Err(err) = fs::remove_file(&item.0) {
                    eprintln!(
                        "⚠️ [ROLLBACK_REMOVE_ERR] Failed removing `{}`: {err}",
                        item.0.display()
                    );
                }
            }
        }
    }
}

/// Extracts `HL-*`/`L-*`/`LC-*` from `TRACE_<WT>.md`, syncs ledger/handover/PG fail-closed (`R1.1`, `R1.3`).
pub fn sync_lessons_and_handover_from_trace(
    cfg: &HarnessRuntimeConfig,
    wt_id: &str,
    tier3: usize,
    defects: usize,
    c_h: f64,
) -> Result<usize> {
    sync_lessons_and_handover_from_trace_in_dir(cfg, wt_id, None, tier3, defects, c_h)
}

pub(crate) fn sync_lessons_and_handover_from_trace_in_dir(
    cfg: &HarnessRuntimeConfig,
    wt_id: &str,
    trace_search_dir: Option<&Path>,
    tier3: usize,
    defects: usize,
    c_h: f64,
) -> Result<usize> {
    let (_, wt, slug) = normalize_wt_id_parts(wt_id);
    let tr_rel = format!("docs/traces/TRACE_{slug}.md");
    let tr_p = trace_search_dir
        .map(|d| d.join(&tr_rel))
        .filter(|p| p.is_file())
        .or_else(|| {
            let wt_tr = cfg.repo.repo_root.join(&tr_rel);
            wt_tr.is_file().then_some(wt_tr)
        })
        .unwrap_or_else(|| cfg.repo.main_root.join(&tr_rel));
    if !tr_p.is_file() {
        anyhow::bail!("[TRACE_NOT_FOUND] `{}`", tr_p.display());
    }
    let raw = fs::read_to_string(&tr_p)?;
    if raw.trim().is_empty() || !raw.lines().any(|l| l.trim_start().starts_with('#')) {
        anyhow::bail!("[TRACE_MALFORMED] `{}`", tr_p.display());
    }
    let (mut sec, mut lrows, mut parsed_lessons, mut dirs, mut escs) =
        (0u8, Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for t in raw.lines().map(str::trim) {
        if t.starts_with("## [") {
            sec = if t.starts_with("## [LESSON_CANDIDATES]") {
                1
            } else if t.starts_with("## [HARNESS_ESCALATION]") {
                2
            } else {
                0
            };
        } else if sec == 2 && (t.starts_with("- ") || t.starts_with("* ")) {
            let it = t[2..].trim();
            if !it.is_empty() && !it.eq_ignore_ascii_case("NONE") {
                escs.push(it.into());
            }
        } else if sec == 1 && (t.starts_with("- **") || t.starts_with("* **")) {
            let cl = t[2..].replace('|', "\\|");
            if should_auto_escalate_harness_lesson(&cl, cfg.repo.is_harness_flow) {
                escs.push(cl.clone());
            }
            dirs.push(cl.clone());
            if let Some(pl) = parse_trace_lesson_structured(t, &cl, &wt, &slug)? {
                lrows.push((pl.lesson_id.clone(), format_canonical_6col_ledger_row(&pl)));
                parsed_lessons.push(pl);
            }
        }
    }
    let lrel = format!(
        "docs/traces/{}",
        canonical_ledger_filename(cfg.repo.is_harness_flow)
    );
    let pg_card = if cfg.state_backend == StateBackend::Postgres {
        let st = StateStore::new(cfg);
        Some((find_card(&st, &wt, "HANDOVER_CARD_MISSING")?, st))
    } else {
        None
    };
    let mr = cfg.repo.main_root.clone();
    let pn = mr
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("[REPO_ROOT_INVALID] `{}`", mr.display()))?;
    let dirs_s = if dirs.is_empty() {
        "NO_NEW_LESSON_CANDIDATES".into()
    } else {
        dirs.join("<br>")
    };
    let tgts = vec![mr.clone()];
    let (app, mut staged) = plan_merge_rows(
        &tgts,
        &lrel,
        "| **`",
        |k| format!("`{k}`"),
        lrows,
        false,
        None,
    )?;
    let hrow = format!(
        "| **`{wt}`** | `{defects}` defects (`TRACE_{slug}.md`). | `0` lạ (`{tier3}` Tier-3). | `C_h={c_h:.4}`. | {dirs_s} |"
    );
    let (_, handover_staged) = plan_merge_rows(
        &tgts,
        "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md",
        "| **`WT-",
        |k| format!("| **`{k}`**"),
        vec![(wt.clone(), hrow)],
        true,
        Some(CANONICAL_HANDOVER_BRIEF_HEADER),
    )?;
    staged.extend(handover_staged);
    if wt == "WT-6" && !cfg.repo.is_harness_flow {
        let bl = format!(
            "# POST_RELEASE_MAINTENANCE_BACKLOG\n\n| **`WT-6`** | {dirs_s} | `OWNER_FINAL_ACCEPTANCE` |\n"
        );
        let bp = mr.join("docs/plans/POST_RELEASE_MAINTENANCE_BACKLOG.md");
        let prev = bp.is_file().then(|| fs::read(&bp)).transpose()?;
        staged.push((bp, bl.as_bytes().to_vec(), prev));
    }
    let contract_allowed_paths = crate::telemetry_soak_gate::resolve_contract_allowed_paths(
        trace_search_dir,
        &cfg.repo.repo_root,
    )?;
    let pg_dirs_s = arch::sync_handoff(
        &mr,
        (&wt, &slug, &raw, &dirs_s),
        pg_card.as_ref().map(|(c, _)| c),
        (tier3, defects, c_h),
        &dirs,
    )?;
    let mut escape_rate_pct = 0.0;
    if let Some((card, st)) = pg_card {
        if !parsed_lessons.is_empty() {
            let exported: Vec<ExportedLessonRow> = parsed_lessons
                .iter()
                .map(|p| ExportedLessonRow {
                    lesson_id: p.lesson_id.clone(),
                    category: p.pg_category.clone(),
                    severity: p.severity.clone(),
                    title: p.title.clone(),
                    summary: p.summary.clone(),
                    rule_text: p.rule_text.clone(),
                })
                .collect();
            let anchors_map: BTreeMap<String, Vec<String>> = parsed_lessons
                .iter()
                .map(|p| (p.lesson_id.clone(), p.source_anchors.clone()))
                .collect();
            let upsert_sql = build_upsert_trace_lessons_sql(
                &cfg.repo.project_id,
                &wt,
                &slug,
                &exported,
                &anchors_map,
                &contract_allowed_paths,
            );
            let _u = st.pg.exec_sql(&upsert_sql)?;
        }
        let _s = st.pg.exec_sql(&build_sync_session_handover_sql(
            &card, tier3, c_h, &pg_dirs_s,
        ))?;
        escape_rate_pct = fetch_escape_rate_pct(&st, &cfg.repo.project_id)?;
    }
    commit_staged_files(&staged)?;
    if !escs.is_empty() {
        let esc_path = cfg.repo.escalations_inbox_path();
        let esc_orig = esc_path
            .is_file()
            .then(|| fs::read(&esc_path))
            .transpose()?;
        for e in &escs {
            if let Err(err) =
                append_harness_escalation_ticket(&cfg.repo, &format!("{pn} / {wt}"), e)
            {
                match &esc_orig {
                    Some(b) => {
                        if let Err(rb_err) = write_file_atomic(&esc_path, b) {
                            eprintln!(
                                "⚠️ [ESCALATION_ROLLBACK_ERR] Failed restoring `{}`: {rb_err}",
                                esc_path.display()
                            );
                        }
                    }
                    None => {
                        if esc_path.is_file()
                            && let Err(rb_err) = fs::remove_file(&esc_path)
                        {
                            eprintln!(
                                "⚠️ [ESCALATION_ROLLBACK_ERR] Failed removing `{}`: {rb_err}",
                                esc_path.display()
                            );
                        }
                    }
                }
                let refs: Vec<&StagedWrite> = staged.iter().collect();
                rollback_staged_files(&refs);
                return Err(err);
            }
        }
    }
    let pl = if cfg.repo.is_harness_flow {
        cfg.repo.harness_flow_root.join(&lrel)
    } else {
        cfg.repo.main_root.join(&lrel)
    };
    if pl.is_file() {
        evaluate_and_save_learning_scorecards_with_escape(&cfg.repo, escape_rate_pct)?;
    }
    Ok(app)
}

/// Analyzes `defect_and_bug_registry.json` for recurring defect classes (`>= 2` WTs) (`R1.1`, `R1.3`).
pub fn analyze_rule_graduation_candidates(
    repo: &RepoContext,
) -> Result<Vec<RuleGraduationCandidate>> {
    let scope_root = &repo.repo_root;
    let mut ex = BTreeSet::new();
    if let Some((_, m)) = crate::universal_gates::load_repo_invariant_manifest(scope_root)? {
        for r in m.forbidden_patterns.iter().map(|x| &x.rule_id) {
            ex.insert(r.to_ascii_uppercase());
        }
        for r in m.required_call_edges.iter().map(|x| &x.rule_id) {
            ex.insert(r.to_ascii_uppercase());
        }
    }
    type Grp = (
        BTreeSet<String>,
        usize,
        String,
        String,
        BTreeSet<String>,
        Option<String>,
    );
    let mut grp: BTreeMap<String, Grp> = BTreeMap::new();
    let defects = try_load_defect_registry(scope_root)?;
    let shift_left_metrics = crate::telemetry_soak_gate::compute_shift_left_metrics(&defects);
    for d in &defects {
        let k = extract_defect_class_key(&d.symptom, &d.root_cause, &d.failure_signature_hash);
        let e = grp.entry(k).or_insert_with(|| {
            (
                BTreeSet::new(),
                0,
                d.symptom.clone(),
                d.lesson_candidate.clone(),
                BTreeSet::new(),
                d.root_cause_bucket.clone(),
            )
        });
        if e.5.is_none() && d.root_cause_bucket.is_some() {
            e.5 = d.root_cause_bucket.clone();
        }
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
    let ledger_path = scope_root
        .join("docs/traces")
        .join(canonical_ledger_filename(repo.is_harness_flow));
    let ledger_raw = match fs::read_to_string(&ledger_path) {
        Ok(raw) => Some(raw),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "[GRADUATION_LEDGER_READ_ERR] Failed reading canonical ledger `{}`",
                    ledger_path.display()
                )
            });
        }
    };
    let ledger_rows: Vec<(String, String)> = ledger_raw
        .map(|raw| {
            raw.lines()
                .filter_map(|l| {
                    let t = l.trim();
                    let r = t.strip_prefix("| **`")?;
                    let end = r.find("`**")?;
                    let id = r[..end].trim();
                    (id.len() >= 4 && LESSON_PREFIXES.iter().any(|p| id.starts_with(p)))
                        .then(|| (id.to_string(), t.to_ascii_lowercase()))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut cands = Vec::new();
    for (ck, (wts, cnt, sym, rem, mut lk, bkt)) in grp {
        if wts.len() < 2 {
            continue;
        }
        const STOP: [&str; 6] = ["audit", "error", "failed", "check", "harness", "worktree"];
        let ck_lo = ck.to_ascii_lowercase();
        let ck_toks: Vec<&str> = ck_lo
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| t.len() >= 6 && !STOP.contains(t))
            .collect();
        for (lid, row_lo) in &ledger_rows {
            let wt_hit = wts.iter().any(|w| {
                let w_lo = w.to_ascii_lowercase();
                row_lo
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                    .any(|tok| tok == w_lo)
            });
            let tok_hit = ck_toks.iter().any(|t| {
                row_lo
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|tok| tok == *t)
            });
            let class_hit = ck_lo.len() >= 8
                && row_lo
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|tok| tok == ck_lo);
            if (wt_hit && tok_hit) || class_hit {
                lk.insert(lid.clone());
            }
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
        let (gt, tls) =
            crate::telemetry_soak_gate::recommend_shift_left_gate(&sym, &rem, bkt.as_deref());
        let (lane, hint) =
            harness_core_pure::policy_graduation::classify_upgrade_lane(gt, tls, &sym, &rem);
        cands.push(RuleGraduationCandidate {
            proposed_rule_id: rid,
            defect_class: ck,
            distinct_wt_ids: wts.into_iter().collect(),
            occurrence_count: cnt,
            sample_symptom: sym,
            sample_remedy: rem,
            recommended_gate_type: gt.into(),
            target_left_stage: tls.into(),
            upgrade_lane: lane.as_str().into(),
            remediation_hint: hint,
            linked_lesson_ids: lk.into_iter().collect(),
        });
    }
    let d = scope_root.join("docs/reports");
    fs::create_dir_all(&d)?;
    let pay = serde_json::json!({"schema_version":"1.0.0","project_id":repo.project_id,"candidate_count":cands.len(),"shift_left_metrics":shift_left_metrics,"candidates":cands});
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
        let t = sym[s + 1..s + 1 + e].trim();
        let ok = t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-' | ' '));
        if t.len() >= 4 && ok {
            return t.replace([' ', ':'], "_");
        }
    }
    let cl: String = rc
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ')
        .collect();
    let v: Vec<&str> = cl.split_whitespace().take(5).collect();
    let nm = v.join("_");
    if nm.len() >= 8 { nm } else { sig.into() }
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

// ============================================================================
// Stage 2b (WT-60A2): Repo-Scoped Stale-Lesson Pruning, Glicko-2 Feedback,
// Cross-Repo Trade Recommendation Gate (`REC-*`), and Single-Owner Learning CLI
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PruneCandidateRow {
    lesson_id: String,
    title: String,
    summary: String,
    rule_text: String,
    #[serde(default)]
    source_anchors: Vec<String>,
}

/// Deterministic pruning decision for a single engineering lesson (`R3.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StaleLessonDecision {
    /// Lesson identifier (`HL-*`, `L-*`, `LC-*`).
    pub lesson_id: String,
    /// Authoritative anchors evaluated for this lesson.
    pub checked_anchors: Vec<String>,
    /// True only when `checked_anchors` is non-empty and 0 anchors exist live.
    pub stale: bool,
}

/// Builds the repo- & domain-isolated SQL query for `--prune-stale-lessons` (`R3.1`, `G5`).
pub fn build_prune_candidates_query_sql(project_id: &str) -> String {
    let esc_proj = sql_escape(project_id);
    format!(
        "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text FROM (\
            SELECT lesson_id, title, summary, rule_text, \
                   COALESCE(source_anchors, ARRAY[]::text[]) AS source_anchors \
            FROM harness.lessons_learned \
            WHERE domain = 'ENGINEERING' AND project_id = '{esc_proj}' AND validity_state = 'VALID' \
            ORDER BY lesson_id\
         ) t;"
    )
}

/// Builds soft-deprecation SQL (`DEPRECATED`, zero `DELETE`) for a stale lesson (`R3.1`).
pub fn build_deprecate_stale_lesson_sql(
    lesson_id: &str,
    anchors: &[String],
    head_sha: &str,
) -> String {
    let esc_id = sql_escape(lesson_id);
    let esc_reason = sql_escape(&format!("STALE_ANCHOR:{}", anchors.join(",")));
    let sha_trunc: String = head_sha.trim().chars().take(40).collect();
    let esc_sha = sql_escape(&sha_trunc);
    format!(
        "WITH updated AS (\
             UPDATE harness.lessons_learned \
             SET validity_state = 'DEPRECATED', deprecation_reason = '{esc_reason}', \
                 deprecated_at = COALESCE(deprecated_at, NOW()), \
                 last_verified_sha = '{esc_sha}', updated_at = NOW() \
             WHERE lesson_id = '{esc_id}' AND validity_state = 'VALID' \
             RETURNING lesson_id\
         ) SELECT COUNT(*) FROM updated;"
    )
}

fn collect_syn_item_names(items: &[syn::Item], out: &mut BTreeSet<String>) {
    for item in items {
        let ident = match item {
            syn::Item::Fn(f) => Some(&f.sig.ident),
            syn::Item::Struct(s) => Some(&s.ident),
            syn::Item::Enum(e) => Some(&e.ident),
            syn::Item::Trait(t) => Some(&t.ident),
            syn::Item::Const(c) => Some(&c.ident),
            syn::Item::Type(t) => Some(&t.ident),
            syn::Item::Static(s) => Some(&s.ident),
            syn::Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_syn_item_names(inner, out);
                }
                Some(&m.ident)
            }
            syn::Item::Impl(imp) => {
                for impl_item in &imp.items {
                    if let syn::ImplItem::Fn(m) = impl_item {
                        out.insert(m.sig.ident.to_string());
                    }
                }
                None
            }
            syn::Item::Macro(mac) => mac.ident.as_ref(),
            syn::Item::ExternCrate(_)
            | syn::Item::ForeignMod(_)
            | syn::Item::TraitAlias(_)
            | syn::Item::Union(_)
            | syn::Item::Use(_)
            | syn::Item::Verbatim(_)
            | _ => None,
        };
        if let Some(id) = ident {
            out.insert(id.to_string());
        }
    }
}

fn walk_repo_files(
    dir: &Path,
    root: &Path,
    out: &mut BTreeSet<String>,
    rs_files: &mut Vec<PathBuf>,
) -> Result<()> {
    let entries = fs::read_dir(dir).with_context(|| {
        format!(
            "[PRUNE_WALK_ERR] Failed reading directory `{}`",
            dir.display()
        )
    })?;
    for entry_res in entries {
        let entry = entry_res.with_context(|| {
            format!(
                "[PRUNE_WALK_ERR] Failed reading directory entry under `{}`",
                dir.display()
            )
        })?;
        let p = entry.path();
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | "target" | ".worktrees" | "node_modules" | ".codegraph" | "bin"
        ) {
            continue;
        }
        if p.is_dir() {
            walk_repo_files(&p, root, out, rs_files)?;
        } else {
            if let Ok(rel) = p.strip_prefix(root) {
                let norm = rel.to_string_lossy().replace('\\', "/");
                out.insert(norm);
            }
            out.insert(name_s.into_owned());
            if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                rs_files.push(p);
            }
        }
    }
    Ok(())
}

/// Collects live repo paths, `syn` AST symbol names (`crates/**/*.rs`), and `graphify-out/graph.json` nodes (`R3.1`).
pub fn collect_repo_live_symbols(repo_root: &Path) -> Result<BTreeSet<String>> {
    let mut live = BTreeSet::new();
    let mut rs_files = Vec::new();
    walk_repo_files(repo_root, repo_root, &mut live, &mut rs_files)?;
    for rs in rs_files {
        let rel = rs
            .strip_prefix(repo_root)
            .unwrap_or(&rs)
            .to_string_lossy()
            .replace('\\', "/");
        if !rel.starts_with("crates/") {
            continue;
        }
        let src = fs::read_to_string(&rs)
            .with_context(|| format!("[PRUNE_READ_ERR] Failed reading `{}`", rs.display()))?;
        let parsed = syn::parse_file(&src)
            .with_context(|| format!("[PRUNE_SYN_PARSE_ERR] Failed parsing `{}`", rs.display()))?;
        collect_syn_item_names(&parsed.items, &mut live);
    }
    let graph_path = repo_root.join("graphify-out").join("graph.json");
    if graph_path.is_file() {
        let raw = fs::read_to_string(&graph_path).with_context(|| {
            format!(
                "[PRUNE_GRAPH_READ_ERR] Failed reading `{}`",
                graph_path.display()
            )
        })?;
        let val: serde_json::Value = serde_json::from_str(&raw).with_context(|| {
            format!(
                "[PRUNE_GRAPH_CORRUPT] Invalid JSON in `{}`",
                graph_path.display()
            )
        })?;
        if let Some(nodes) = val.get("nodes").and_then(|v| v.as_array()) {
            for node in nodes {
                for key in ["label", "id", "source_file"] {
                    if let Some(s) = node.get(key).and_then(|v| v.as_str()) {
                        let clean = s.trim().trim_end_matches("()").replace('\\', "/");
                        if !clean.is_empty() {
                            live.insert(clean);
                        }
                    }
                }
            }
        }
    }
    Ok(live)
}

/// Returns `true` when an anchor resolves on disk, in `syn` AST symbols, or in Graphify nodes (`R3.1`).
pub fn is_anchor_live(repo_root: &Path, anchor: &str, live_symbols: &BTreeSet<String>) -> bool {
    let norm = anchor.trim().trim_end_matches("()").replace('\\', "/");
    if norm.is_empty() {
        return false;
    }
    if repo_root.join(&norm).exists() || live_symbols.contains(&norm) {
        return true;
    }
    if let Some(tail) = norm.rsplit("::").next()
        && tail != norm
        && live_symbols.contains(tail)
    {
        return true;
    }
    false
}

fn evaluate_stale_lesson_candidates(
    repo_root: &Path,
    rows: &[PruneCandidateRow],
    live_symbols: &BTreeSet<String>,
) -> Vec<StaleLessonDecision> {
    rows.iter()
        .map(|row| {
            let checked: Vec<String> = if !row.source_anchors.is_empty() {
                row.source_anchors
                    .iter()
                    .map(|a| a.trim().replace('\\', "/"))
                    .filter(|a| !a.is_empty())
                    .collect()
            } else {
                extract_anchors_from_text(&format!(
                    "{} {} {}",
                    row.title, row.summary, row.rule_text
                ))
            };
            let stale = !checked.is_empty()
                && checked
                    .iter()
                    .all(|a| !is_anchor_live(repo_root, a, live_symbols));
            StaleLessonDecision {
                lesson_id: row.lesson_id.clone(),
                checked_anchors: checked,
                stale,
            }
        })
        .collect()
}

fn parse_git_head_sha_output(
    stdout: &[u8],
    stderr: &[u8],
    success: bool,
    repo_root: &Path,
) -> Result<String> {
    if !success {
        anyhow::bail!(
            "[PRUNE_GIT_HEAD_FAILED] `git rev-parse HEAD` failed in `{}`: {}",
            repo_root.display(),
            String::from_utf8_lossy(stderr).trim()
        );
    }
    let sha = String::from_utf8_lossy(stdout).trim().to_string();
    if sha.is_empty() {
        anyhow::bail!(
            "[PRUNE_GIT_HEAD_FAILED] Empty HEAD SHA returned in `{}`",
            repo_root.display()
        );
    }
    Ok(sha)
}

fn resolve_git_head_sha(repo_root: &Path) -> Result<String> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .with_context(|| {
            format!(
                "[PRUNE_GIT_HEAD_FAILED] Unable to spawn `git rev-parse HEAD` in `{}`",
                repo_root.display()
            )
        })?;
    parse_git_head_sha_output(&out.stdout, &out.stderr, out.status.success(), repo_root)
}

fn apply_stale_pruning_plan<H, D>(
    decisions: &[StaleLessonDecision],
    dry_run: bool,
    head_sha_fn: H,
    mut deprecate_fn: D,
) -> Result<usize>
where
    H: FnOnce() -> Result<String>,
    D: FnMut(&StaleLessonDecision, &str) -> Result<()>,
{
    if dry_run {
        return Ok(0);
    }
    let stale_items: Vec<&StaleLessonDecision> = decisions.iter().filter(|d| d.stale).collect();
    if stale_items.is_empty() {
        return Ok(0);
    }
    let head_sha = head_sha_fn()?;
    for dec in &stale_items {
        deprecate_fn(dec, &head_sha)?;
    }
    Ok(stale_items.len())
}

fn apply_backfill_lesson_anchors_plan<F>(
    raw_json: &str,
    project_id: &str,
    dry_run: bool,
    mut exec_update_sql: F,
) -> Result<(usize, usize)>
where
    F: FnMut(&str) -> Result<()>,
{
    let rows: Vec<PruneCandidateRow> =
        serde_json::from_str(raw_json.trim()).with_context(|| {
            format!("[BACKFILL_PARSE_FAILED] Empty or corrupt json_agg payload for `{project_id}`")
        })?;
    let empty_rows: Vec<&PruneCandidateRow> = rows
        .iter()
        .filter(|r| r.source_anchors.is_empty())
        .collect();
    let updates: Vec<(String, Vec<String>)> = empty_rows
        .iter()
        .filter_map(|r| {
            let anchors =
                extract_anchors_from_text(&format!("{} {} {}", r.title, r.summary, r.rule_text));
            (!anchors.is_empty()).then(|| (r.lesson_id.clone(), anchors))
        })
        .collect();
    if !dry_run && !updates.is_empty() {
        let sql = build_backfill_lesson_anchors_sql(project_id, &updates);
        exec_update_sql(&sql)?;
    }
    Ok((empty_rows.len(), updates.len()))
}

/// Backfills empty `harness.lessons_learned.source_anchors` from prose/backticks (`REQ-WT70-03`).
pub fn backfill_lesson_anchors(store: &StateStore, dry_run: bool) -> Result<(usize, usize)> {
    if store.backend == StateBackend::FileOnly {
        anyhow::bail!(
            "[BACKFILL_FILE_ONLY] `--backfill-lesson-anchors` requires PostgreSQL :5442 backend."
        );
    }
    let raw = store
        .pg
        .exec_sql(&build_prune_candidates_query_sql(&store.repo.project_id))?;
    apply_backfill_lesson_anchors_plan(&raw, &store.repo.project_id, dry_run, |sql| {
        let _sql_out = store.pg.exec_sql(sql)?;
        Ok(())
    })
}

/// Soft-deprecates stale engineering lessons whose authoritative anchors no longer exist in the current repo (`R3.1`).
pub fn prune_stale_lessons(store: &StateStore, dry_run: bool) -> Result<Vec<StaleLessonDecision>> {
    if store.backend == StateBackend::FileOnly {
        anyhow::bail!(
            "[PRUNE_FILE_ONLY] `--prune-stale-lessons` requires PostgreSQL :5442 backend."
        );
    }
    let raw = store
        .pg
        .exec_sql(&build_prune_candidates_query_sql(&store.repo.project_id))?;
    let rows: Vec<PruneCandidateRow> = serde_json::from_str(raw.trim()).with_context(|| {
        format!(
            "[PRUNE_PARSE_FAILED] Empty or corrupt json_agg payload for `{}`",
            store.repo.project_id
        )
    })?;
    let live = collect_repo_live_symbols(&store.repo.main_root)?;
    let base_dec = evaluate_stale_lesson_candidates(&store.repo.main_root, &rows, &live);
    let decisions = arch::merge_tombstone_stale_decisions(store, base_dec)?;
    let _deprecated = apply_stale_pruning_plan(
        &decisions,
        dry_run,
        || resolve_git_head_sha(&store.repo.main_root),
        |dec, head_sha| {
            let sql = arch::pick_prune_sql(dec, head_sha, || {
                build_deprecate_stale_lesson_sql(&dec.lesson_id, &dec.checked_anchors, head_sha)
            });
            let res = store.pg.exec_sql(&sql)?;
            let _ = parse_and_verify_pg_update_count(&res, 1, "PRUNE_STALE")?;
            Ok(())
        },
    )?;
    Ok(decisions)
}

/// Computes a bounded, fail-closed Glicko-2 update `(mu, sigma, volatility, effectiveness_score)` (`R3.2`, `L5_FAIL_CLOSED`).
pub fn compute_glicko2_lesson_update(
    mu: f64,
    sigma: f64,
    volatility: f64,
    outcome_score: f64,
) -> Result<(f64, f64, f64, f64)> {
    if !mu.is_finite()
        || !sigma.is_finite()
        || !volatility.is_finite()
        || !outcome_score.is_finite()
    {
        anyhow::bail!("[L5_FAIL_CLOSED] Non-finite Glicko-2 parameter rejected.");
    }
    if sigma <= 0.0 || volatility <= 0.0 || volatility > 1.0 {
        anyhow::bail!(
            "[L5_FAIL_CLOSED] Glicko-2 bounds violated: sigma={sigma} (>0), volatility={volatility} in (0,1]."
        );
    }
    if !(0.0..=1.0).contains(&outcome_score) {
        anyhow::bail!(
            "[L5_FAIL_CLOSED] Glicko-2 outcome_score `{outcome_score}` outside [0.0, 1.0]."
        );
    }
    const SCALE: f64 = 173.7178;
    let phi = sigma / SCALE;
    let phi_star = phi.hypot(volatility);
    let g = 1.0
        / (1.0 + 3.0 * phi_star * phi_star / (std::f64::consts::PI * std::f64::consts::PI)).sqrt();
    let expected = 1.0 / (1.0 + (-g * (mu - 1500.0) / SCALE).exp());
    let variance = 1.0 / (g * g * expected * (1.0 - expected)).max(1e-6);
    let phi_new = (1.0 / (1.0 / (phi_star * phi_star) + 1.0 / variance)).sqrt();
    let mu_new =
        (mu + SCALE * phi_new * phi_new * g * (outcome_score - expected)).clamp(100.0, 3000.0);
    let sigma_new = (phi_new * SCALE).clamp(30.0, 500.0);
    let effectiveness = (1.0 / (1.0 + (-(mu_new - 1500.0) / 400.0).exp())).clamp(0.0, 1.0);
    Ok((mu_new, sigma_new, volatility, effectiveness))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LessonBayesianRow {
    lesson_id: String,
    bayesian_skill_mu: f64,
    bayesian_uncertainty_sigma: f64,
    volatility_decay: f64,
}

use crate::telemetry_soak_gate::read_contract_jit_lesson_ids;

fn build_glicko2_batch_update_sql(
    rows: &[LessonBayesianRow],
    outcome_score: f64,
) -> Result<String> {
    let mut upd_sql = String::from("BEGIN;\n");
    for r in rows {
        let (mu_n, sig_n, vol_n, eff_n) = compute_glicko2_lesson_update(
            r.bayesian_skill_mu,
            r.bayesian_uncertainty_sigma,
            r.volatility_decay,
            outcome_score,
        )?;
        let esc_id = sql_escape(&r.lesson_id);
        upd_sql.push_str(&format!(
            "UPDATE harness.lessons_learned SET bayesian_skill_mu = {mu_n:.6}, \
             bayesian_uncertainty_sigma = {sig_n:.6}, volatility_decay = {vol_n:.6}, \
             effectiveness_score = {eff_n:.6}, last_scored_at = NOW(), updated_at = NOW() \
             WHERE lesson_id = '{esc_id}' AND validity_state = 'VALID';\n"
        ));
    }
    upd_sql.push_str("COMMIT;");
    Ok(upd_sql)
}

fn main_root_scoped_repo(repo: &RepoContext) -> RepoContext {
    let mut scoped = repo.clone();
    scoped.repo_root = repo.main_root.clone();
    scoped.is_worktree = false;
    scoped
}

/// Runs post-audit closed-loop learning: Trace->PG sync, Glicko-2 feedback for injected JIT lessons,
/// and `main_root`-scoped graduation candidate analysis (`R3.2`, `G6`, `G7`).
#[allow(clippy::too_many_arguments)]
pub fn run_post_audit_learning_loop(
    cfg: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    wt_dir: &Path,
    tier3: usize,
    defects: usize,
    c_h: f64,
    audit_passed: bool,
) -> Result<usize> {
    let new_lessons =
        sync_lessons_and_handover_from_trace_in_dir(cfg, wt_id, Some(wt_dir), tier3, defects, c_h)?;
    let outcome_score = if audit_passed && defects == 0 {
        1.0
    } else if audit_passed {
        0.7
    } else {
        0.25
    };
    if cfg.state_backend == StateBackend::Postgres {
        let jit_ids = read_contract_jit_lesson_ids(wt_dir)?;
        if !jit_ids.is_empty() {
            let arr = sql_text_array(&jit_ids);
            let q = format!(
                "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text FROM (\
                 SELECT lesson_id, bayesian_skill_mu, bayesian_uncertainty_sigma, volatility_decay \
                 FROM harness.lessons_learned WHERE lesson_id = ANY({arr}) AND validity_state = 'VALID') t;"
            );
            let raw = store.pg.exec_sql(&q)?;
            let rows: Vec<LessonBayesianRow> = serde_json::from_str(raw.trim()).with_context(
                || "[GLICKO2_PARSE_FAILED] Invalid json_agg Bayesian state from PostgreSQL",
            )?;
            if !rows.is_empty() {
                let _ = store
                    .pg
                    .exec_sql(&build_glicko2_batch_update_sql(&rows, outcome_score)?)?;
            }
        }
    }
    let _cands = analyze_rule_graduation_candidates(&main_root_scoped_repo(&cfg.repo))?;
    Ok(new_lessons)
}

/// Cross-repo wire schema matching live `public.hsm8_recommendations` & `Hsm8Recommendation` 1:1 (`R4.1`, `G2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TradeRecommendationWire {
    /// Recommendation identifier (`VARCHAR(64)`).
    pub recommendation_id: String,
    /// Strategy identifier (`VARCHAR(16)`).
    pub strategy_id: String,
    /// Trading symbol (`VARCHAR(32)`).
    pub symbol: String,
    /// Severity level (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `INFO`).
    pub severity: String,
    /// Recommendation category (`VARCHAR(32)`).
    pub category: String,
    /// Concise title (`VARCHAR(128)`).
    pub title: String,
    /// Actionable recommendation body (non-empty).
    pub recommendation: String,
    /// Lifecycle status (`PENDING_REVIEW`, `QUEUED`, `IN_TESTING`, `APPLIED`, `REJECTED`, `DISMISSED`).
    pub status: String,
    /// Optional order/intent linkage (`VARCHAR(64)`).
    #[serde(default)]
    pub intent_id: Option<String>,
    /// Optional strategy version (`VARCHAR(32)`).
    #[serde(default)]
    pub strategy_version: Option<String>,
    /// Optional structured evidence text.
    #[serde(default)]
    pub evidence: Option<String>,
    /// Optional parameter delta JSON object/payload.
    #[serde(default)]
    pub param_changes: Option<serde_json::Value>,
    /// Optional market context JSON object/payload.
    #[serde(default)]
    pub market_context: Option<serde_json::Value>,
    /// Optional finite regret score in `[0.0, 1.0]`.
    #[serde(default)]
    pub regret_score: Option<f64>,
}

const VALID_TRADE_REC_SEVERITIES: [&str; 5] = ["LOW", "MEDIUM", "HIGH", "CRITICAL", "INFO"];
const VALID_TRADE_REC_STATUSES: [&str; 6] = [
    "PENDING_REVIEW",
    "QUEUED",
    "IN_TESTING",
    "APPLIED",
    "REJECTED",
    "DISMISSED",
];

fn validate_bounded_str(field: &str, val: &str, max_chars: usize) -> Result<()> {
    let trimmed = val.trim();
    let len = trimmed.chars().count();
    if len == 0 || len > max_chars {
        anyhow::bail!("[TRADE_REC_INVALID] Field `{field}` length {len} outside 1..={max_chars}.");
    }
    Ok(())
}

/// Validates a [`TradeRecommendationWire`] against live `public.hsm8_recommendations` bounds (`R4.2`).
pub fn validate_trade_recommendation_wire(rec: &TradeRecommendationWire) -> Result<()> {
    for (field, val, max) in [
        ("recommendation_id", rec.recommendation_id.as_str(), 64),
        ("strategy_id", rec.strategy_id.as_str(), 16),
        ("symbol", rec.symbol.as_str(), 32),
        ("category", rec.category.as_str(), 32),
        ("title", rec.title.as_str(), 128),
    ] {
        validate_bounded_str(field, val, max)?;
    }
    if rec.recommendation.trim().is_empty() {
        anyhow::bail!("[TRADE_REC_INVALID] Field `recommendation` must be non-empty.");
    }
    if !VALID_TRADE_REC_SEVERITIES.contains(&rec.severity.as_str()) {
        anyhow::bail!(
            "[TRADE_REC_INVALID] Unsupported severity `{}`.",
            rec.severity
        );
    }
    if !VALID_TRADE_REC_STATUSES.contains(&rec.status.as_str()) {
        anyhow::bail!("[TRADE_REC_INVALID] Unsupported status `{}`.", rec.status);
    }
    if let Some(intent_id) = &rec.intent_id {
        validate_bounded_str("intent_id", intent_id, 64)?;
    }
    if let Some(sv) = &rec.strategy_version {
        validate_bounded_str("strategy_version", sv, 32)?;
    }
    if let Some(rs) = rec.regret_score
        && (!rs.is_finite() || !(0.0..=1.0).contains(&rs))
    {
        anyhow::bail!("[TRADE_REC_INVALID] `regret_score` outside [0.0, 1.0]: `{rs}`.");
    }
    Ok(())
}

/// Parses and validates a JSON string representing a [`TradeRecommendationWire`] (`R4.2`).
pub fn validate_trade_rec_json_str(raw: &str) -> Result<TradeRecommendationWire> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("[TRADE_REC_INVALID] Empty trade recommendation JSON payload.");
    }
    let rec: TradeRecommendationWire = serde_json::from_str(trimmed)
        .map_err(|err| anyhow::anyhow!("[TRADE_REC_INVALID] JSON wire schema violation: {err}"))?;
    validate_trade_recommendation_wire(&rec)?;
    Ok(rec)
}

fn print_scorecard_summary(scores: (Option<f64>, Option<f64>)) {
    match scores {
        (Some(h), Some(p)) => println!(
            "📈 [DUAL LEARNING LOOP SCORECARDS] Harness OS: {h:.2}/100.0 | Project: {p:.2}/100.0"
        ),
        (Some(h), None) => println!("📈 [HARNESS LEARNING SCORECARD] Harness OS: {h:.2}/100.0"),
        (None, Some(p)) => println!("📈 [PROJECT LEARNING SCORECARD] Project: {p:.2}/100.0"),
        (None, None) => {}
    }
}

/// Prints the `--prepare-wt` local ledger highlights, handover brief, escalations, and scorecard (`R1.1`).
pub fn print_prepare_wt_learning_summary(config: &HarnessRuntimeConfig, wt_id: &str) -> Result<()> {
    let lp = config
        .repo
        .main_root
        .join("docs/traces")
        .join(canonical_ledger_filename(config.repo.is_harness_flow));
    if let Ok(ledger) = fs::read_to_string(&lp) {
        let matched: Vec<&str> = ledger
            .lines()
            .filter(|l| l.contains("[ALL]") || l.contains(&format!("[{wt_id}]")))
            .take(12)
            .collect();
        if !matched.is_empty() {
            println!("📖 [LOCAL LESSONS LEDGER HIGHLIGHTS]:");
            matched.iter().for_each(|l| println!("   {l}"));
        }
    }
    if let Ok(brief) = fs::read_to_string(
        config
            .repo
            .main_root
            .join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"),
    ) {
        let rows: Vec<&str> = brief
            .lines()
            .filter(|l| l.starts_with("| **"))
            .take(8)
            .collect();
        if !rows.is_empty() {
            println!("🤝 [NEXT AGENT HANDOVER BRIEF]:");
            rows.iter().for_each(|r| println!("   {r}"));
        }
    }
    let (open_cnt, open_rows) = count_open_harness_escalations(&config.repo);
    if open_cnt > 0 {
        println!(
            "🚨 [OPEN_HARNESS_ESCALATION_DETECTED]: {open_cnt} open ticket(s) in `{}`:",
            config.repo.escalations_inbox_path().display()
        );
        open_rows.iter().for_each(|r| println!("   {r}"));
    }
    let _ = print_rule_graduation_candidates_summary(&config.repo.main_root, 5);
    match evaluate_and_save_learning_scorecards(&config.repo) {
        Ok(scores) => print_scorecard_summary(scores),
        Err(err) if err.to_string().contains("[LEDGER_MISSING]") => {
            eprintln!("⚠️ [SCORECARD_SKIP] Missing ledger during prepare-wt: {err}");
        }
        Err(err) => return Err(err),
    }
    Ok(())
}

/// Logs a structured defect entry into `defect_and_bug_registry.json` and PostgreSQL (when online) (`R1.1`, `REQ-WT70-05`).
pub fn handle_log_defect(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    args: &[String],
) -> Result<()> {
    let parse_opt =
        |flag: &str, parse: fn(&str) -> Result<&'static str>| -> Result<Option<String>> {
            let mut parsed = None;
            for (idx, arg) in args.iter().enumerate() {
                if arg == flag {
                    let raw = args.get(idx + 1).map(String::as_str).unwrap_or("");
                    parsed = Some(parse(raw)?.to_string());
                }
            }
            Ok(parsed)
        };
    let stage = parse_opt("--stage", parse_canonical_defect_stage)?;
    let bucket = parse_opt("--bucket", parse_canonical_defect_bucket)?;
    let arg_or = |flag, def: &str| get_arg_value(args, flag).unwrap_or_else(|| def.to_string());
    let (symptom, root_cause, fix_applied, lesson_candidate) = (
        arg_or("--symptom", "Unspecified symptom"),
        arg_or("--cause", "Unspecified root cause"),
        arg_or("--fix", "Pending fix"),
        arg_or("--lesson", "Document root cause in TRACE_WT*.md"),
    );
    let sig_hash = compute_fnv1a64_hex(format!("{wt_id}|{symptom}|{root_cause}").as_bytes());
    let cards = store
        .load_cards()
        .context("[DEFECT_CARD_LOAD_FAILED] Fail-closed: unable to load worktree cards")?;
    let defect_root = match cards.into_iter().find(|c| c.wt_id == wt_id) {
        Some(c) => {
            let candidate = resolve_worktree_git_dir(&config.repo.repo_root, &c.worktree_dir_name);
            if candidate.is_dir() {
                candidate
            } else {
                config.repo.main_root.clone()
            }
        }
        None if config.repo.repo_root.is_dir() => config.repo.repo_root.clone(),
        None => config.repo.main_root.clone(),
    };
    let mut entries = try_load_defect_registry(&defect_root)?;
    let updated = if let Some(ex) = entries
        .iter_mut()
        .find(|e| e.wt_id == wt_id && e.failure_signature_hash == sig_hash)
    {
        ex.attempt_count += 1;
        ex.fix_applied = fix_applied;
        ex.lesson_candidate = lesson_candidate;
        ex.detected_stage = stage.or_else(|| ex.detected_stage.take());
        ex.root_cause_bucket = bucket.or_else(|| ex.root_cause_bucket.take());
        crate::telemetry_soak_gate::stamp_missing_defect_classification(ex);
        ex.clone()
    } else {
        let mut entry = DefectRegistryEntry {
            wt_id: wt_id.into(),
            failure_signature_hash: sig_hash.clone(),
            attempt_count: 1,
            symptom,
            root_cause,
            fix_applied,
            lesson_candidate,
            detected_stage: stage,
            root_cause_bucket: bucket,
        };
        crate::telemetry_soak_gate::stamp_missing_defect_classification(&mut entry);
        entries.push(entry.clone());
        entry
    };
    save_defect_registry(&defect_root, &entries)?;
    if config.state_backend == StateBackend::Postgres {
        let _ = store
            .pg
            .exec_sql(&build_sync_defect_registry_sql(
                &config.repo.project_id,
                &updated,
            ))
            .with_context(
                || "[DEFECT_PG_SYNC_FAILED] Fail-closed: unable to sync defect to PostgreSQL",
            )?;
    }
    let (eff_stage, eff_bucket) =
        crate::telemetry_soak_gate::classify_defect_stage_and_bucket(&updated);
    println!(
        "📝 [DEFECT_LOGGED] `{wt_id}` sig=`{sig_hash}` attempts={} stage={eff_stage} bucket={eff_bucket}",
        updated.attempt_count
    );
    Ok(())
}

/// Single canonical fast-CLI dispatcher for all learning-loop commands (`R1.1`, `R2`, `R3`, `R4`).
pub fn try_handle_learning_cli_command(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    args: &[String],
) -> Result<bool> {
    let has_flag = |f: &str| args.iter().any(|a| a == f);
    if has_flag("--score-learning") {
        let esc = fetch_escape_rate_pct(store, &config.repo.project_id)?;
        print_scorecard_summary(evaluate_and_save_learning_scorecards_with_escape(
            &config.repo,
            esc,
        )?);
    } else if has_flag("export-ledger") || has_flag("--export-ledger") {
        let out = export_ledger_to_markdown(store, &config.repo.project_id)?;
        println!(
            "✅ [EXPORT_LEDGER] Exported lessons ledger to {}",
            out.display()
        );
    } else if let Some(wt_id) = get_arg_value(args, "--log-defect") {
        handle_log_defect(config, store, &wt_id, args)?;
    } else if let Some(grad_id) = get_arg_value(args, "--promote-policy") {
        let _ = crate::ast_policy_gate::handle_promote_policy_cli(
            &main_root_scoped_repo(&config.repo),
            &grad_id,
            get_arg_value(args, "--rule-file").as_deref(),
            has_flag("--dry-run"),
        )?;
    } else if has_flag("--graduate-lessons") {
        let cands = analyze_rule_graduation_candidates(&main_root_scoped_repo(&config.repo))?;
        println!(
            "🎓 [RULE_GRADUATION] Detected {} candidate(s) eligible for graduation.",
            cands.len()
        );
    } else if let Some(lid) = get_arg_value(args, "--mark-lesson-graduated") {
        let rid = get_arg_value(args, "--rule-id")
            .ok_or_else(|| anyhow::anyhow!("[GRADUATE_INVALID] Missing `--rule-id <RULE_ID>`."))?;
        mark_lesson_graduated(store, &lid, &rid)?;
        println!("🎓 [LESSON_GRADUATED] Marked `{lid}` SUPERSEDED (GRADUATED_TO_GATE:{rid}).");
    } else if let Some(wt_id) = get_arg_value(args, "--sync-lessons") {
        let added = sync_lessons_and_handover_from_trace(config, &wt_id, 0, 0, 0.0)?;
        println!("📚 [SYNC_LESSONS] `{wt_id}` synced +{added} lesson(s) to SSOT.");
    } else if has_flag("--prune-stale-lessons") {
        let dry_run = has_flag("--dry-run");
        let decs = prune_stale_lessons(store, dry_run)?;
        println!(
            "🧹 [PRUNE_STALE_LESSONS] Checked {} lesson(s) -> {} stale (dry_run={dry_run}).",
            decs.len(),
            decs.iter().filter(|d| d.stale).count()
        );
    } else if has_flag("--backfill-lesson-anchors") {
        let dry_run = has_flag("--dry-run");
        let (empty_cnt, updated_cnt) = backfill_lesson_anchors(store, dry_run)?;
        println!(
            "⚓ [BACKFILL_LESSON_ANCHORS] Scanned {empty_cnt} anchorless lesson(s) -> {updated_cnt} backfilled (dry_run={dry_run})."
        );
    } else if has_flag("--validate-trade-rec") {
        let fp = get_arg_value(args, "--file")
            .ok_or_else(|| anyhow::anyhow!("[TRADE_REC_INVALID] Missing `--file <PATH>`."))?;
        let raw = fs::read_to_string(&fp)
            .with_context(|| format!("[TRADE_REC_INVALID] Unable to read `{fp}`"))?;
        let rec = validate_trade_rec_json_str(&raw)?;
        println!(
            "✅ [TRADE_REC_VALID] `{}` ({}/{}/{}) passed wire gate.",
            rec.recommendation_id, rec.strategy_id, rec.symbol, rec.severity
        );
    } else {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HarnessRuntimeConfig, PgConnectionConfig};

    fn build_scorecard(
        pl: &str,
        root: &Path,
        rel: &str,
        pen: u32,
        open: usize,
    ) -> Result<LearningLoopScorecard> {
        build_scorecard_with_pen(pl, root, rel, open, |_, _| pen)
    }

    fn parse_trace_lesson_row(
        tr: &str,
        cl: &str,
        wt: &str,
        sl: &str,
    ) -> Result<Option<(String, String)>> {
        Ok(parse_trace_lesson_structured(tr, cl, wt, sl)?
            .map(|l| (l.lesson_id.clone(), format_canonical_6col_ledger_row(&l))))
    }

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
        let wildcard_q = build_jit_lessons_query_sql("harness-flow", "crates/**", 5);
        assert!(!wildcard_q.contains("ORDER BY 0"));
        assert!(wildcard_q.contains("ORDER BY l.effectiveness_score DESC"));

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
    fn test_wt60a_single_owner_learning_consolidation() -> Result<()> {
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
        assert_eq!(sl.grade_tier, "TIER_C_CANDIDATE");
        assert_eq!(sb.root_cause_score, 0);
        assert_eq!(sb.actionable_guard_score, 0);
        assert_eq!(sb.artifact_binding_score, 0);
        assert!(sb.total_score <= 25);
        assert_eq!(sb.grade_tier, "TIER_C_CANDIDATE");
        assert!(sb.needs_repair);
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

        let (hf_h, hf_p) = evaluate_and_save_learning_scorecards(&hf)?;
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
        assert!((hf_h.context("hf")? - 100.0).abs() < 1e-6 && hf_p.is_none());
        let (h_avg, p_avg) = evaluate_and_save_learning_scorecards(&nr)?;
        assert!(
            (h_avg.context("h")? - 100.0).abs() < 1e-6
                && (p_avg.context("nr")? - 80.0).abs() < 1e-6
        );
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
        let (br, bi) = (
            mk_repo(&tmp.join("c_r"), true),
            mk_repo(&tmp.join("c_i"), true),
        );
        fs::create_dir_all(br.repo_root.join("docs/reports"))?;
        wr(&br, "docs/reports/defect_and_bug_registry.json", "{bad")?;
        assert!(analyze_rule_graduation_candidates(&br).is_err());
        assert!(evaluate_and_save_learning_scorecards(&br).is_err());
        fs::create_dir_all(bi.repo_root.join("configs/gates"))?;
        wr(&bi, "configs/gates/harness_invariants.json", "{bad")?;
        assert!(analyze_rule_graduation_candidates(&bi).is_err());

        let lrel = "docs/traces/HARNESS_OS_LESSONS_LEDGER.md";
        let ml = build_scorecard("CENTRAL_HARNESS_OS", &tmp.join("abs"), lrel, 0, 0)
            .err()
            .context("ml")?;
        assert!(ml.to_string().contains("LEDGER_MISSING"));
        assert!(evaluate_and_save_learning_scorecards(&mk_repo(&tmp.join("abs"), true)).is_err());

        // Malformed / non-heading trace fails closed [TRACE_MALFORMED]
        wr(
            &hf,
            "docs/traces/TRACE_WTBAD.md",
            "plain text without heading",
        )?;
        let mal_err = sync_lessons_and_handover_from_trace(&hf_cfg, "WT-BAD", 1, 0, 0.0)
            .err()
            .context("mal")?;
        assert!(mal_err.to_string().contains("TRACE_MALFORMED"));
        wr(&hf, "docs/traces/TRACE_WTEMPTY.md", "   \n")?;
        assert!(sync_lessons_and_handover_from_trace(&hf_cfg, "WT-EMPTY", 1, 0, 0.0).is_err());

        // In-place handover row upsert updates telemetry while preserving other WT rows
        assert_eq!(
            sync_lessons_and_handover_from_trace(&hf_cfg, "WT-60A", 20, 1, 0.25)?,
            0
        );
        let bu = fs::read_to_string(hf.repo_root.join(hb))?;
        assert!(bu.contains("C_h=0.2500"));
        assert!(!bu.contains("C_h=0.1200"));
        assert!(bu.contains("| **`WT-60`** |"));

        // Empty ledger returns EMPTY_LEDGER with 0.0 (zero synthetic 100.0)
        let edir = tmp.join("empty_l");
        fs::create_dir_all(edir.join("docs/traces"))?;
        fs::write(edir.join(lrel), "# Header\n")?;
        let esc = build_scorecard("CENTRAL_HARNESS_OS", &edir, lrel, 0, 0)?;
        assert_eq!(esc.loop_status, "EMPTY_LEDGER");
        assert!(esc.average_score.abs() < 1e-6);

        // Downstream repo with absent central harness ledger returns (None, Some(project_avg))
        let iso_nr = mk_repo(&tmp.join("iso_nr"), false);
        fs::create_dir_all(iso_nr.repo_root.join("docs/traces"))?;
        wr(
            &iso_nr,
            "docs/traces/ENGINEERING_LESSONS_LEDGER.md",
            &format!("# E\n{low}\n"),
        )?;
        let (iso_h, iso_p) = evaluate_and_save_learning_scorecards(&iso_nr)?;
        assert!(iso_h.is_none());
        assert!((iso_p.context("iso_p")? - 64.0).abs() < 1e-6);
        let iso_sc: LearningLoopScorecard = serde_json::from_str(&fs::read_to_string(
            iso_nr
                .repo_root
                .join("docs/reports/learning_loop_scorecard.json"),
        )?)?;
        assert_eq!(iso_sc.loop_status, "NEEDS_REFINEMENT");
        assert_eq!(iso_sc.tier_a_hardened_count, 0);

        // Penalty boundary & HEALTHY status check
        let healthy_sc = build_scorecard("CENTRAL_HARNESS_OS", &hf.repo_root, lrel, 15, 0)?;
        assert_eq!(healthy_sc.loop_status, "HEALTHY");
        assert!(healthy_sc.average_score >= 75.0 && healthy_sc.average_score < 90.0);
        let pen_cap = score_single_lesson_row(good, 99).context("cap")?;
        assert_eq!(pen_cap.recurrence_prevention_score, 0);
        assert_eq!(pen_cap.total_score, 75);
        assert_eq!(pen_cap.grade_tier, "TIER_B_VERIFIED");

        // Scope tagging & export writer seam
        let sc_h = parse_trace_lesson_row(
            "- **`HL-55`** [HARNESS_OS]: Guard `a.rs`.",
            "**`HL-55`** [HARNESS_OS]: Guard `a.rs`.",
            "WT-60A",
            "WT60A",
        )?
        .context("sc_h")?;
        assert_eq!(sc_h.0, "HL-55");
        assert!(sc_h.1.contains("`[HARNESS_OS]`"));
        let sc_w = parse_trace_lesson_row(
            "- **`L-55`**: Guard `b.rs`.",
            "**`L-55`**: Guard `b.rs`.",
            "WT-60A",
            "WT60A",
        )?
        .context("sc_w")?;
        assert!(sc_w.1.contains("`[WT-60A]`"));

        // Existing invariant rule skips duplicate graduation candidate
        fs::create_dir_all(hf.repo_root.join("configs/gates"))?;
        wr(
            &hf,
            "configs/gates/harness_invariants.json",
            r#"{"schema_version":"1.0.0","forbidden_patterns":[{"rule_id":"GRAD-UNWRAP-ERR","path_glob":"crates/**","pattern":"x","message":"m"}],"required_call_edges":[{"rule_id":"GRAD-UNWIRED-HOOK","source_path":"a.rs","target_symbols":["x"],"mode":"all","message":"m"}],"config_bounds":[]}"#,
        )?;
        let filtered = analyze_rule_graduation_candidates(&hf)?;
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].proposed_rule_id, "GRAD-OTHER-BUG");

        // Export JSON-to-Markdown writer preserves escaped pipes
        let ej = r#"[{"lesson_id":"HL-077","category":"HARNESS_OS","severity":"HIGH","title":"Escape |pipe| cleanly","summary":"Nguyên nhân: lỗi tách cột |pipe| khi export","rule_text":"Luôn dùng `json_agg` và escape `|`."}]"#;
        let er = mk_repo(&tmp.join("exp_ok"), true);
        let out_p = write_exported_ledger_from_json(&er.main_root, "harness-flow", ej)?;
        let emd = fs::read_to_string(&out_p)?;
        assert!(emd.contains("HL-077"));
        assert!(emd.contains("\\|pipe\\|"));
        assert!(write_exported_ledger_from_json(&er.main_root, "harness-flow", "{bad").is_err());

        // find_card error & match behavior in FileOnly store
        let st_c = StateStore::new(&hf_cfg);
        assert!(find_card(&st_c, "WT-NOPE", "CARD_MISS").is_err());
        st_c.save_cards(&[crate::domain::WorktreeHarnessCardState {
            wt_id: "WT-60A".into(),
            project_id: "harness-flow".into(),
            ..Default::default()
        }])?;
        assert_eq!(find_card(&st_c, "WT-60A", "CARD_MISS")?.wt_id, "WT-60A");

        // Staged commit rolls back earlier file writes if a later target fails
        let rb_dir = tmp.join("staged_rb");
        fs::create_dir_all(&rb_dir)?;
        let f1 = rb_dir.join("a.md");
        let f2_dir = rb_dir.join("dir_as_file");
        fs::write(&f1, b"orig_a")?;
        fs::create_dir_all(&f2_dir)?;
        let staged_fail = vec![
            (f1.clone(), b"mutated_a".to_vec(), Some(b"orig_a".to_vec())),
            (f2_dir, b"cannot_write".to_vec(), None),
        ];
        assert!(commit_staged_files(&staged_fail).is_err());
        assert_eq!(fs::read_to_string(&f1)?, "orig_a");

        // Escalation append failure rolls back staged ledger/handover and leaves canonical inbox intact
        let esc_rb_repo = mk_repo(&tmp.join("esc_rb"), false);
        fs::create_dir_all(esc_rb_repo.repo_root.join("docs/traces"))?;
        wr(
            &esc_rb_repo,
            "docs/traces/ENGINEERING_LESSONS_LEDGER.md",
            "# E\n",
        )?;
        wr(
            &esc_rb_repo,
            "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md",
            "# B\n",
        )?;
        wr(
            &esc_rb_repo,
            "docs/traces/TRACE_WTRB.md",
            "# T\n## [LESSON_CANDIDATES]\n- **`L-555`** [ALL]: Rollback test `a.rs`.\n## [HARNESS_ESCALATION]\n- Force escalation write error\n",
        )?;
        // Block canonical escalations_inbox_path() with a directory so append_harness_escalation_ticket fails
        fs::create_dir_all(esc_rb_repo.escalations_inbox_path())?;
        let esc_rb_cfg = mk_cfg(esc_rb_repo.clone());
        assert!(sync_lessons_and_handover_from_trace(&esc_rb_cfg, "WT-RB", 1, 0, 0.0).is_err());
        assert_eq!(
            fs::read_to_string(
                esc_rb_repo
                    .repo_root
                    .join("docs/traces/ENGINEERING_LESSONS_LEDGER.md")
            )?,
            "# E\n"
        );
        assert_eq!(
            fs::read_to_string(
                esc_rb_repo
                    .repo_root
                    .join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md")
            )?,
            "# B\n"
        );

        fs::remove_dir_all(&tmp)?;
        Ok(())
    }

    #[test]
    fn test_wt60a2_closed_loop_cli_pruning_feedback_and_trade_gate() -> Result<()> {
        // 1. Anti-truncation rubric: unbalanced backticks, duplicate prose, ellipsis truncation -> <=40 & TIER_C_CANDIDATE
        let unbal = "| **`HL-701`** | `HARNESS_OS` | `HIGH` | Good title here | Nguyên nhân: lỗi `unclosed.rs thiếu dấu | Luôn kiểm tra `unclosed.rs` kỹ lưỡng trước khi đóng |";
        let dup = "| **`HL-702`** | `HARNESS_OS` | `HIGH` | Good title here | Nguyên nhân: cùng một câu lặp lại cho đủ độ dài | Nguyên nhân: cùng một câu lặp lại cho đủ độ dài |";
        let ellip = "| **`HL-703`** | `HARNESS_OS` | `HIGH` | Good title here | Nguyên nhân: nội dung bị cắt cụt giữa chừng... | Luôn kiểm tra đầy đủ không cắt cụt |";
        for row in [unbal, dup, ellip] {
            let sc = score_single_lesson_row(row, 0).context("anti-trunc")?;
            assert!(sc.needs_repair);
            assert!(sc.total_score <= 40);
            assert_eq!(sc.grade_tier, "TIER_C_CANDIDATE");
        }
        let unbal_gu = "| **`HL-701B`** | `HARNESS_OS` | `HIGH` | Good title here | Nguyên nhân: lỗi rõ ràng trong `ok.rs` khi chạy test | Luôn kiểm tra `unclosed_gu thiếu dấu |";
        let ellip_gu = "| **`HL-704`** | `HARNESS_OS` | `HIGH` | Good title here | Nguyên nhân: lỗi đầy đủ rõ ràng trong `a.rs` khi chạy | Luôn kiểm tra kỹ càng trước khi… |";
        let dup_ci = "| **`HL-705`** | `HARNESS_OS` | `HIGH` | Good title here | Nguyên nhân: Cùng   Một  Câu Lặp Lại Cho Đủ Độ Dài | nguyên nhân: cùng một câu lặp lại cho đủ độ dài |";
        for row in [unbal_gu, ellip_gu, dup_ci] {
            let sc = score_single_lesson_row(row, 0).context("anti-trunc2")?;
            assert!(sc.needs_repair && sc.total_score <= 40 && sc.grade_tier == "TIER_C_CANDIDATE");
        }
        let good_row = "| **`HL-710`** | `HARNESS_OS` | `HIGH` | Good title here | Nguyên nhân: lỗi rõ ràng trong `ok.rs` khi chạy test | Luôn kiểm tra `ok.rs` kỹ lưỡng trước khi đóng |";
        let t85 = score_single_lesson_row(good_row, 15).context("t85")?;
        assert!(!t85.needs_repair && t85.total_score == 85 && t85.grade_tier == "TIER_A_HARDENED");
        let t84 = score_single_lesson_row(good_row, 16).context("t84")?;
        assert!(!t84.needs_repair && t84.total_score == 84 && t84.grade_tier == "TIER_B_VERIFIED");
        let med_row =
            "| **`L-711`** | `ALL` | Generic cause text >= 20 | Generic guard text >= 20 |";
        let t70 = score_single_lesson_row(med_row, 10).context("t70")?;
        assert_eq!(
            (t70.total_score, t70.grade_tier.as_str()),
            (70, "TIER_B_VERIFIED")
        );
        let t69 = score_single_lesson_row(med_row, 11).context("t69")?;
        assert_eq!(
            (t69.total_score, t69.grade_tier.as_str()),
            (69, "TIER_C_CANDIDATE")
        );

        // 2. Anchor extraction exact boundaries + scoped per-lesson recurrence penalty + escape_rate_pct parsing
        let anchors = extract_anchors_from_text(
            "`a_b` `a_bc` `foo bar.rs` `--dry-run` `[TAG]` `HL-001` `L-001` `LC-001` `REC-1` `WT-60` `NRH-1` `dir/bad_sym` `bad_sym!` `crates/nautilus-rust-harness/src/main.rs` `prune_stale_lessons` `mod::fn_x`",
        );
        assert_eq!(
            anchors,
            vec![
                "a_bc".to_string(),
                "crates/nautilus-rust-harness/src/main.rs".to_string(),
                "mod::fn_x".to_string(),
                "prune_stale_lessons".to_string(),
            ]
        );
        assert!(extract_anchors_from_text("`unclosed_tail").is_empty());

        let defects = vec![
            DefectRegistryEntry {
                wt_id: "WT-60A2".into(),
                failure_signature_hash: "s1".into(),
                attempt_count: 2,
                symptom: "[SQL_ERR] regression in main.rs".into(),
                root_cause: "HL-010 missed".into(),
                fix_applied: "fixed".into(),
                lesson_candidate: "HL-010".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
            DefectRegistryEntry {
                wt_id: "WT-60A2".into(),
                failure_signature_hash: "s2".into(),
                attempt_count: 3,
                symptom: "anchor hit".into(),
                root_cause: "bug in target_mod.rs".into(),
                fix_applied: "fixed".into(),
                lesson_candidate: "fix".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
            DefectRegistryEntry {
                wt_id: "WT-60A2".into(),
                failure_signature_hash: "s3".into(),
                attempt_count: 1,
                symptom: "single attempt".into(),
                root_cause: "HL-010".into(),
                fix_applied: "fixed".into(),
                lesson_candidate: "HL-010".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
        ];
        assert_eq!(
            compute_scoped_lesson_penalty("HL-010", "touches `other.rs`", &defects, 20.0),
            6
        );
        assert_eq!(
            compute_scoped_lesson_penalty("HL-888", "touches `target_mod.rs`", &defects, 0.0),
            5
        );
        assert_eq!(
            compute_scoped_lesson_penalty("HL-999", "touches `unrelated.rs`", &defects, 0.0),
            0
        );
        assert_eq!(
            compute_scoped_lesson_penalty("HL-999", "touches `unrelated.rs`", &defects, -10.0),
            0
        );
        assert_eq!(
            compute_scoped_lesson_penalty("HL-999", "touches `unrelated.rs`", &defects, f64::NAN),
            0
        );
        assert_eq!(
            compute_scoped_lesson_penalty(
                "HL-999",
                "touches `unrelated.rs`",
                &defects,
                f64::INFINITY
            ),
            0
        );
        assert_eq!(
            compute_scoped_lesson_penalty("HL-999", "touches `unrelated.rs`", &defects, 100.0),
            5
        );
        assert!((parse_defect_escape_rate_pct("")? - 0.0).abs() < 1e-9);
        assert!((parse_defect_escape_rate_pct("0.0")? - 0.0).abs() < 1e-9);
        assert!((parse_defect_escape_rate_pct(" 12.5 ")? - 12.5).abs() < 1e-9);
        assert!((parse_defect_escape_rate_pct("100.0")? - 100.0).abs() < 1e-9);
        assert!(parse_defect_escape_rate_pct("-0.1").is_err());
        assert!(parse_defect_escape_rate_pct("105.0").is_err());
        assert!(parse_defect_escape_rate_pct("NaN").is_err());
        assert!(parse_defect_escape_rate_pct("inf").is_err());
        assert!(parse_defect_escape_rate_pct("bad").is_err());

        // 3. Structured trace parser variants + Transactional Trace->PG upsert SQL & repo-scoped prune SQL (zero DELETE)
        let p_crit = parse_trace_lesson_structured(
            "- **`HL-064`** (`HARNESS_OS` | `CRITICAL`): **Exact Title Here** — Nguyên nhân: lỗi A | Luôn giữ `main.rs`.",
            "**`HL-064`** (`HARNESS_OS` | `CRITICAL`): **Exact Title Here** — Nguyên nhân: lỗi A | Luôn giữ `main.rs`.",
            "WT-60A2",
            "WT60A2",
        )?
        .context("p_crit")?;
        assert_eq!(
            (
                p_crit.pg_category.as_str(),
                p_crit.severity.as_str(),
                p_crit.title.as_str()
            ),
            ("HARNESS_OS", "CRITICAL", "Exact Title Here")
        );
        assert_eq!(
            (p_crit.summary.as_str(), p_crit.rule_text.as_str()),
            ("Nguyên nhân: lỗi A", "Luôn giữ `main.rs`.")
        );
        assert_eq!(p_crit.source_anchors, vec!["main.rs".to_string()]);
        let p_short = parse_trace_lesson_structured(
            "- **`L-065`** (`LOW`): **Tiny** — detail body",
            "**`L-065`** (`LOW`): **Tiny** — detail body",
            "WT-60A2",
            "WT60A2",
        )?
        .context("p_short")?;
        assert_eq!(p_short.severity, "LOW");
        assert!(p_short.title.contains("TRACE_WT60A2.md"));

        let exp = vec![ExportedLessonRow {
            lesson_id: "HL-062".into(),
            category: "HARNESS_OS".into(),
            severity: "HIGH".into(),
            title: "Redirect before echo".into(),
            summary: "Nguyên nhân: FD 4 redirection".into(),
            rule_text: "Luôn viết `>>\"log\" echo %*`".into(),
        }];
        let mut amap = BTreeMap::new();
        amap.insert("HL-062".into(), vec!["mutation_freeze_gate.rs".into()]);
        let up_sql =
            build_upsert_trace_lessons_sql("harness-flow", "WT-60B", "WT60B", &exp, &amap, &[]);
        assert!(up_sql.starts_with("BEGIN;"));
        assert!(up_sql.contains("INSERT INTO harness.lessons_learned"));
        assert!(up_sql.contains("INSERT INTO harness.lesson_engineering_details"));
        assert!(up_sql.contains("ARRAY['mutation_freeze_gate.rs']::text[]"));
        assert!(up_sql.ends_with("COMMIT;"));

        let pq = build_prune_candidates_query_sql("harness-flow");
        assert!(pq.contains("domain = 'ENGINEERING'"));
        assert!(pq.contains("project_id = 'harness-flow'"));
        assert!(pq.contains("validity_state = 'VALID'"));
        let dq =
            build_deprecate_stale_lesson_sql("HL-001", &["arch_doc_sync.rs".into()], "0b79534");
        assert!(dq.contains("validity_state = 'DEPRECATED'"));
        assert!(dq.contains("STALE_ANCHOR:arch_doc_sync.rs"));
        assert!(!dq.to_ascii_uppercase().contains("DELETE"));

        // 4. Stale-lesson evaluator: authoritative source_anchors + disk + full syn AST + Graphify + prose fallback
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt60a2_{}_{ns}", std::process::id()));
        fs::create_dir_all(tmp.join("crates/demo/src"))?;
        fs::create_dir_all(tmp.join("other_dir"))?;
        fs::create_dir_all(tmp.join("graphify-out"))?;
        fs::write(
            tmp.join("other_dir/non_crate.rs"),
            "pub fn non_crate_fn() {}\n",
        )?;
        fs::write(
            tmp.join("crates/demo/src/lib.rs"),
            "pub struct LiveStruct; pub enum LiveEnum { A } pub trait LiveTrait {} pub const LIVE_CONST: u8 = 1; pub type LiveType = u8; pub static LIVE_STATIC: u8 = 1; macro_rules! live_mac { () => {}; } pub mod inner_mod { pub fn inner_fn() {} } impl LiveStruct { pub fn live_method() {} } pub fn live_fn() {}\n",
        )?;
        fs::write(
            tmp.join("graphify-out/graph.json"),
            r#"{"nodes":[{"id":"n1","label":"graph_only_symbol()","source_file":"docs/ok.md"}]}"#,
        )?;
        let live_syms = collect_repo_live_symbols(&tmp)?;
        for sym in [
            "crates/demo/src/lib.rs",
            "live_fn",
            "LiveStruct",
            "LiveEnum",
            "LiveTrait",
            "LIVE_CONST",
            "LiveType",
            "LIVE_STATIC",
            "live_mac",
            "inner_mod",
            "inner_fn",
            "LiveStruct::live_method",
            "graph_only_symbol",
        ] {
            assert!(
                is_anchor_live(&tmp, sym, &live_syms),
                "expected live: {sym}"
            );
        }
        assert!(!is_anchor_live(&tmp, "", &live_syms));
        assert!(!is_anchor_live(&tmp, "non_crate_fn", &live_syms));
        assert!(!is_anchor_live(&tmp, "arch_doc_sync.rs", &live_syms));

        let cand_rows = vec![
            PruneCandidateRow {
                lesson_id: "HL-001".into(),
                title: "Legacy".into(),
                summary: "Mentions `live_fn` in prose".into(),
                rule_text: "Use `live_fn`".into(),
                source_anchors: vec!["arch_doc_sync.rs".into()],
            },
            PruneCandidateRow {
                lesson_id: "HL-002".into(),
                title: "Live".into(),
                summary: "Uses `live_fn`".into(),
                rule_text: "Keep `live_fn`".into(),
                source_anchors: vec!["live_fn".into(), "gone_sym".into()],
            },
            PruneCandidateRow {
                lesson_id: "HL-003".into(),
                title: "Prose stale".into(),
                summary: "References `gone_file.rs` only".into(),
                rule_text: "Remove `gone_sym_only`".into(),
                source_anchors: Vec::new(),
            },
            PruneCandidateRow {
                lesson_id: "L-001".into(),
                title: "Unanchored".into(),
                summary: "General prose without anchors".into(),
                rule_text: "Always review carefully".into(),
                source_anchors: Vec::new(),
            },
        ];
        let decs = evaluate_stale_lesson_candidates(&tmp, &cand_rows, &live_syms);
        assert!(decs[0].stale); // authoritative source_anchors overrides live prose
        assert!(!decs[1].stale); // at least 1 live anchor keeps VALID
        assert!(decs[2].stale); // prose fallback detects stale anchors
        assert!(!decs[3].stale); // 0 anchors never falsely deprecated

        // Corrupt graph.json, unreadable repo_root, corrupt .rs AST, and non-git HEAD all fail closed
        fs::write(tmp.join("graphify-out/graph.json"), "{corrupt")?;
        assert!(collect_repo_live_symbols(&tmp).is_err());
        assert!(
            collect_repo_live_symbols(&tmp.join("missing_root"))
                .err()
                .context("missing root")?
                .to_string()
                .contains("PRUNE_WALK_ERR")
        );
        fs::remove_file(tmp.join("graphify-out/graph.json"))?;
        fs::write(tmp.join("crates/demo/src/bad.rs"), "fn broken( {")?;
        assert!(
            collect_repo_live_symbols(&tmp)
                .err()
                .context("bad syn")?
                .to_string()
                .contains("PRUNE_SYN_PARSE_ERR")
        );
        assert!(
            resolve_git_head_sha(&tmp)
                .err()
                .context("non git")?
                .to_string()
                .contains("PRUNE_GIT_HEAD_FAILED")
        );
        let git_repo = tmp.join("git_repo");
        fs::create_dir_all(&git_repo)?;
        assert!(
            Command::new("git")
                .current_dir(&git_repo)
                .args(["init", "-q"])
                .status()?
                .success()
        );
        assert!(
            Command::new("git")
                .current_dir(&git_repo)
                .args([
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@local",
                    "commit",
                    "--allow-empty",
                    "-q",
                    "-m",
                    "init",
                ])
                .status()?
                .success()
        );
        assert!(resolve_git_head_sha(&git_repo)?.len() >= 7);
        assert!(parse_git_head_sha_output(b"  \n", b"", true, &git_repo).is_err());
        assert!(parse_git_head_sha_output(b"abc1234", b"err", false, &git_repo).is_err());
        assert_eq!(
            parse_git_head_sha_output(b" 0b79534 \n", b"", true, &git_repo)?,
            "0b79534"
        );
        // apply_stale_pruning_plan: dry_run skips all side effects; non-dry-run deprecates stale only
        assert_eq!(
            apply_stale_pruning_plan(&decs, true, || anyhow::bail!("unused"), |_, _| Ok(()))?,
            0
        );
        let mut applied_ids = Vec::new();
        let applied_cnt = apply_stale_pruning_plan(
            &decs,
            false,
            || Ok("deadbeef".to_string()),
            |d, sha| {
                assert_eq!(sha, "deadbeef");
                applied_ids.push(d.lesson_id.clone());
                Ok(())
            },
        )?;
        assert_eq!(applied_cnt, 2);
        assert_eq!(
            applied_ids,
            vec!["HL-001".to_string(), "HL-003".to_string()]
        );
        assert_eq!(
            apply_stale_pruning_plan(
                &decs[1..2],
                false,
                || anyhow::bail!("no stale"),
                |_, _| Ok(())
            )?,
            0
        );

        // 5. Glicko-2 exact numerical verification (kills all 164 arithmetic operator mutants) + L5_FAIL_CLOSED bounds
        let (mu_win, sig_win, vol_win, eff_win) =
            compute_glicko2_lesson_update(1500.0, 350.0, 0.06, 1.0)?;
        assert!((mu_win - 1662.295993).abs() < 1e-3, "mu_win={mu_win}");
        assert!((sig_win - 290.342).abs() < 0.05, "sig_win={sig_win}");
        assert!((vol_win - 0.06).abs() < 1e-12);
        assert!((eff_win - 0.599822).abs() < 1e-3, "eff_win={eff_win}");
        let (mu_a, sig_a, vol_a, eff_a) = compute_glicko2_lesson_update(1620.0, 220.0, 0.08, 0.7)?;
        assert!((mu_a - 1631.399834).abs() < 1e-3, "mu_a={mu_a}");
        assert!((sig_a - 197.1835).abs() < 0.05, "sig_a={sig_a}");
        assert!((vol_a - 0.08).abs() < 1e-12);
        assert!((eff_a - 0.581394).abs() < 1e-3, "eff_a={eff_a}");
        let (mu_loss, _, _, eff_loss) = compute_glicko2_lesson_update(1500.0, 350.0, 1.0, 0.0)?;
        assert!(mu_loss < 1500.0 && (0.0..=1.0).contains(&eff_loss) && eff_loss < 0.5);
        let batch_sql = build_glicko2_batch_update_sql(
            &[LessonBayesianRow {
                lesson_id: "HL-010".into(),
                bayesian_skill_mu: 1500.0,
                bayesian_uncertainty_sigma: 350.0,
                volatility_decay: 0.06,
            }],
            1.0,
        )?;
        assert!(
            batch_sql.starts_with("BEGIN;")
                && batch_sql.contains("HL-010")
                && batch_sql.ends_with("COMMIT;")
        );
        let tc_p = tmp.join("tc_dir");
        fs::create_dir_all(&tc_p)?;
        assert!(read_contract_jit_lesson_ids(&tc_p)?.is_empty());
        fs::write(
            tc_p.join("task_contract.json"),
            r#"{"jit_lessons":[{"lesson_id":"HL-010"},{"lesson_id":" "}]}"#,
        )?;
        assert_eq!(
            read_contract_jit_lesson_ids(&tc_p)?,
            vec!["HL-010".to_string()]
        );
        assert!(compute_glicko2_lesson_update(f64::NAN, 350.0, 0.06, 1.0).is_err());
        assert!(compute_glicko2_lesson_update(1500.0, f64::INFINITY, 0.06, 1.0).is_err());
        assert!(compute_glicko2_lesson_update(1500.0, 350.0, f64::NAN, 1.0).is_err());
        assert!(compute_glicko2_lesson_update(1500.0, 350.0, 0.06, f64::NAN).is_err());
        assert!(compute_glicko2_lesson_update(1500.0, 0.0, 0.06, 1.0).is_err());
        assert!(compute_glicko2_lesson_update(1500.0, 350.0, 0.0, 1.0).is_err());
        assert!(compute_glicko2_lesson_update(1500.0, 350.0, 1.5, 1.0).is_err());
        assert!(compute_glicko2_lesson_update(1500.0, 350.0, 0.06, 1.1).is_err());
        assert!(compute_glicko2_lesson_update(1500.0, 350.0, 0.06, -0.1).is_err());

        // 6. TradeRecommendationWire 1:1 PG hsm8_recommendations validation (exact bounds, optional fields, all enums)
        let valid_rec_json = r#"{
            "recommendation_id": "REC-ADVERSE_EXCURSION_EXCEEDED-SOLUSDT",
            "strategy_id": "v11",
            "symbol": "SOLUSDT.BINANCE",
            "severity": "INFO",
            "category": "SIZING",
            "title": "Protect MAE risk boundary",
            "recommendation": "Activate hard early cut at -1.0R",
            "status": "PENDING_REVIEW",
            "intent_id": "INTENT-001",
            "strategy_version": "1.0",
            "regret_score": 0.72
        }"#;
        let parsed_rec = validate_trade_rec_json_str(valid_rec_json)?;
        assert_eq!(parsed_rec.recommendation_id.len(), 38);
        assert_eq!(parsed_rec.severity, "INFO");
        assert!(validate_trade_rec_json_str("").is_err());
        assert!(
            validate_trade_rec_json_str(
                r#"{"recommendation_id":"REC-1","strategy_id":"v11","symbol":"BTCUSDT","severity":"HIGH","category":"GATE","title":"T","recommendation":"R","status":"APPLIED","rogue":1}"#
            )
            .is_err()
        );
        let mut edge = parsed_rec.clone();
        edge.recommendation_id = "R".repeat(64);
        edge.strategy_id = "S".repeat(16);
        edge.symbol = "B".repeat(32);
        edge.category = "C".repeat(32);
        edge.title = "T".repeat(128);
        edge.intent_id = Some("I".repeat(64));
        edge.strategy_version = Some("V".repeat(32));
        edge.regret_score = Some(0.0);
        validate_trade_recommendation_wire(&edge)?;
        edge.regret_score = Some(1.0);
        validate_trade_recommendation_wire(&edge)?;
        let mut bad_rec = parsed_rec.clone();
        bad_rec.severity = " HIGH ".into();
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.status = " APPLIED ".into();
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.severity = "UNKNOWN".into();
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.status = "BOGUS".into();
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.recommendation = " ".into();
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.intent_id = Some("I".repeat(65));
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.strategy_version = Some("V".repeat(33));
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.regret_score = Some(1.5);
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.regret_score = Some(-0.01);
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.regret_score = Some(f64::NAN);
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec.clone();
        bad_rec.recommendation_id = " ".into();
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());
        bad_rec = parsed_rec;
        bad_rec.recommendation_id = "R".repeat(65);
        assert!(validate_trade_recommendation_wire(&bad_rec).is_err());

        // 7. Single-owner CLI dispatch, escape-rate scorecard sensitivity, defect increment & main_root isolation
        let wt_root = tmp.join("repo/.worktrees/wt60a2");
        let main_root = tmp.join("repo");
        fs::create_dir_all(main_root.join("docs/traces"))?;
        fs::create_dir_all(wt_root.join("docs/traces"))?;
        fs::write(
            main_root.join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
            format!("# H\n{good_row}\n"),
        )?;
        fs::write(
            main_root.join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"),
            "# B\n| **`WT-60`** | ok |\n",
        )?;
        fs::write(
            wt_root.join("docs/traces/TRACE_WT60A2.md"),
            "# T\n## [LESSON_CANDIDATES]\n- **`HL-063`** (`HARNESS_OS` | `HIGH`): **Scoped writes** — Nguyên nhân: lỗi ghi vào worktree làm bẩn cây | Luôn ghi về `main_root`.\n## [HARNESS_ESCALATION]\n- NONE\n",
        )?;
        let iso_repo = RepoContext {
            repo_root: wt_root.clone(),
            main_root: main_root.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: true,
            legacy_python_root: tmp.join("legacy"),
            harness_flow_root: main_root.clone(),
            nautilus_rust_root: tmp.join("nr"),
            vault_root: tmp.join("vault"),
        };
        let mut pg = PgConnectionConfig::from_env();
        pg.docker_container = "no_pg_60a2".into();
        let cfg = HarnessRuntimeConfig {
            repo: iso_repo.clone(),
            pg,
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        let st = StateStore::new(&cfg);
        assert_eq!(
            run_post_audit_learning_loop(&cfg, &st, "WT-60A2", &wt_root, 20, 0, 0.0, true)?,
            1
        );
        assert_eq!(
            run_post_audit_learning_loop(&cfg, &st, "WT-60A2", &wt_root, 20, 1, 0.1, false)?,
            0
        );
        assert!(
            fs::read_to_string(main_root.join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"))?
                .contains("HL-063")
        );
        assert!(
            !wt_root
                .join("docs/reports/rule_graduation_candidates.json")
                .exists()
        );
        assert!(
            main_root
                .join("docs/reports/rule_graduation_candidates.json")
                .is_file()
        );
        let (sc_0, _) = evaluate_and_save_learning_scorecards_with_escape(&iso_repo, 0.0)?;
        let (sc_40, _) = evaluate_and_save_learning_scorecards_with_escape(&iso_repo, 40.0)?;
        assert!(sc_0.context("sc_0")? > sc_40.context("sc_40")?);
        let rep_dir = tmp.join("rep_l");
        fs::create_dir_all(rep_dir.join("docs/traces"))?;
        fs::write(
            rep_dir.join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
            format!("# H\n{unbal_gu}\n"),
        )?;
        let rep_sc = build_scorecard(
            "CENTRAL_HARNESS_OS",
            &rep_dir,
            "docs/traces/HARNESS_OS_LESSONS_LEDGER.md",
            0,
            0,
        )?;
        assert_ne!(rep_sc.loop_status, "EXEMPLARY_SSOT");

        let rec_file = tmp.join("rec.json");
        fs::write(&rec_file, valid_rec_json)?;
        assert!(try_handle_learning_cli_command(
            &cfg,
            &st,
            &["nrh".into(), "--score-learning".into()],
        )?);
        assert!(try_handle_learning_cli_command(
            &cfg,
            &st,
            &["nrh".into(), "--graduate-lessons".into()],
        )?);
        assert!(try_handle_learning_cli_command(
            &cfg,
            &st,
            &["nrh".into(), "--sync-lessons".into(), "WT-60A2".into()],
        )?);
        assert!(try_handle_learning_cli_command(
            &cfg,
            &st,
            &[
                "nrh".into(),
                "--validate-trade-rec".into(),
                "--file".into(),
                rec_file.to_string_lossy().into_owned(),
            ],
        )?);
        assert!(
            try_handle_learning_cli_command(
                &cfg,
                &st,
                &["nrh".into(), "--validate-trade-rec".into()]
            )
            .is_err()
        );
        assert!(
            try_handle_learning_cli_command(&cfg, &st, &["nrh".into(), "--export-ledger".into()])
                .is_err()
        );
        assert!(
            try_handle_learning_cli_command(
                &cfg,
                &st,
                &[
                    "nrh".into(),
                    "--mark-lesson-graduated".into(),
                    "HL-001".into()
                ]
            )
            .is_err()
        );
        assert!(
            try_handle_learning_cli_command(
                &cfg,
                &st,
                &[
                    "nrh".into(),
                    "--mark-lesson-graduated".into(),
                    "HL-001".into(),
                    "--rule-id".into(),
                    "R1".into()
                ]
            )
            .is_err()
        );
        assert!(
            try_handle_learning_cli_command(
                &cfg,
                &st,
                &["nrh".into(), "--prune-stale-lessons".into()]
            )
            .err()
            .context("fileonly prune")?
            .to_string()
            .contains("PRUNE_FILE_ONLY")
        );
        let log_args = vec![
            "nrh".into(),
            "--log-defect".into(),
            "WT-60A2".into(),
            "--symptom".into(),
            "s".into(),
            "--cause".into(),
            "c".into(),
        ];
        assert!(try_handle_learning_cli_command(&cfg, &st, &log_args)?);
        assert!(try_handle_learning_cli_command(&cfg, &st, &log_args)?);
        let logged = try_load_defect_registry(&wt_root)?;
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].attempt_count, 2);
        assert!(!try_handle_learning_cli_command(
            &cfg,
            &st,
            &["nrh".into(), "--unknown".into()]
        )?);
        assert!((fetch_escape_rate_pct(&st, "harness-flow")? - 0.0).abs() < 1e-9);
        print_prepare_wt_learning_summary(&cfg, "WT-60A2")?;

        fs::remove_dir_all(&tmp)?;
        Ok(())
    }

    #[test]
    fn test_wt61a_r2_r4_anchor_hardening_trace_dir_and_fail_closed_defect() -> Result<()> {
        // 1. Anchor extractor rejects bare extensions, globs, and ALL_CAPS env/enum tokens
        let anchors = extract_anchors_from_text(
            "`.cmd` `.rs` `sql/*.sql` `foo?.rs` `GIT_DIFF` `TIER_C_ADVISORY` `HARNESS_OS` `.agents/harness_runtime_lock.json` `crates/nautilus-rust-harness/src/lifecycle.rs` `normalize_known_debt_file_path`",
        );
        assert_eq!(
            anchors,
            vec![
                ".agents/harness_runtime_lock.json".to_string(),
                "crates/nautilus-rust-harness/src/lifecycle.rs".to_string(),
                "normalize_known_debt_file_path".to_string(),
            ]
        );

        // 2. Modern `(`HARNESS_OS` | `HIGH`)` trace lines emit clean `HARNESS_OS` scope_cell without brackets
        let modern_line = "- **`HL-064`** (`HARNESS_OS` | `HIGH`): **Clean Scope Cell** — Nguyên nhân: lỗi bracket | Luôn giữ `lifecycle.rs` sạch.";
        let parsed =
            parse_trace_lesson_structured(modern_line, &modern_line[2..], "WT-61A", "WT61A")?
                .context("parsed modern lesson")?;
        assert_eq!(parsed.scope_cell, "HARNESS_OS");
        assert_eq!(parsed.pg_category, "HARNESS_OS");

        // 3. Worktree-first TRACE_<WT>.md lookup when invoked from main_root (`sync_lessons_and_handover_from_trace_in_dir`)
        let tmp = std::env::temp_dir().join(format!(
            "wt61a_lle_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let main_root = tmp.join("main");
        let wt_root = main_root.join(".worktrees/wt61a");
        fs::create_dir_all(main_root.join("docs/traces"))?;
        fs::create_dir_all(main_root.join("docs/reports"))?;
        fs::create_dir_all(wt_root.join("docs/traces"))?;
        fs::write(
            main_root.join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
            "# Ledger\n| ID | Scope | Sev | Title | Summary | Rule |\n| --- | --- | --- | --- | --- | --- |\n",
        )?;
        fs::write(
            main_root.join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"),
            "# Handover\n| WT | D | T | C | L |\n| --- | --- | --- | --- | --- |\n",
        )?;
        // Put TRACE_WT61A.md ONLY inside wt_root (NOT main_root)
        fs::write(
            wt_root.join("docs/traces/TRACE_WT61A.md"),
            format!(
                "# TRACE_WT61A\n## [LESSON_CANDIDATES]\n{modern_line}\n## [HARNESS_ESCALATION]\n- NONE\n"
            ),
        )?;
        let mut pg = PgConnectionConfig::from_env();
        pg.docker_container = "no_pg_61a".into();
        let cfg = HarnessRuntimeConfig {
            repo: RepoContext {
                repo_root: main_root.clone(),
                main_root: main_root.clone(),
                project_id: "harness-flow".into(),
                is_harness_flow: true,
                is_worktree: false,
                legacy_python_root: tmp.join("legacy"),
                harness_flow_root: main_root.clone(),
                nautilus_rust_root: tmp.join("nr"),
                vault_root: tmp.join("vault"),
            },
            state_backend: StateBackend::FileOnly,
            pg,
            config_errors: Vec::new(),
        };
        let added = sync_lessons_and_handover_from_trace_in_dir(
            &cfg,
            "WT-61A",
            Some(&wt_root),
            20,
            0,
            0.2,
        )?;
        assert_eq!(added, 1);
        let ledger =
            fs::read_to_string(main_root.join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"))?;
        assert!(ledger.contains("| **`HL-064`** | `HARNESS_OS` | `HIGH` |"));
        assert!(
            !wt_root
                .join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md")
                .exists()
        );

        // 4. handle_log_defect fails closed when store.load_cards() fails (corrupt state JSON)
        fs::write(
            main_root.join("docs/reports/worktree_harness_state.json"),
            "{corrupt-cards-json",
        )?;
        let store = StateStore::new(&cfg);
        let err = handle_log_defect(
            &cfg,
            &store,
            "WT-61A",
            &["nrh".into(), "--log-defect".into(), "WT-61A".into()],
        )
        .err()
        .context("corrupt cards must fail closed")?;
        assert!(err.to_string().contains("DEFECT_CARD_LOAD_FAILED"));

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt70_closed_loop_handover_bootstrap_crates_graduation_and_stage() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt70_loop_{}_{ns}", std::process::id()));
        let main_root = tmp.join("main");
        let wt_root = tmp.join("wt70");
        fs::create_dir_all(main_root.join("docs/traces"))?;
        fs::create_dir_all(main_root.join("docs/reports"))?;
        fs::create_dir_all(wt_root.join("docs/traces"))?;
        fs::write(
            main_root.join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
            "# Ledger\n| Lesson ID | Scope | Severity | Title | Summary | Actionable Rule |\n| :--- | :--- | :--- | :--- | :--- | :--- |\n| **`HL-031`** | `HARNESS_OS` | `HIGH` | Footer check | WT-31 accountability footer incomplete | Always fill footer |\n| **`HL-032`** | `HARNESS_OS` | `MEDIUM` | Docker port | WT-31 docker port remap | Isolate ports |\n",
        )?;
        fs::write(
            wt_root.join("task_contract.json"),
            r#"{"allowed_paths":["task_contract.json","crates/nautilus-rust-harness/**","docs/**"]}"#,
        )?;
        fs::write(
            wt_root.join("docs/traces/TRACE_WT70.md"),
            "# TRACE_WT70\n\n## [LESSON_CANDIDATES]\n- **`HL-070`** (`HARNESS_OS` / `HIGH`): Bootstrap handover brief -> Nguyên nhân: thiếu tệp handover. Quy tắc: Tự khởi tạo tại `crates/nautilus-rust-harness/src/learning_loop_engine.rs`.\n",
        )?;

        let repo = RepoContext {
            repo_root: main_root.clone(),
            main_root: main_root.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: tmp.join("legacy"),
            harness_flow_root: main_root.clone(),
            nautilus_rust_root: tmp.join("nr"),
            vault_root: tmp.join("vault"),
        };
        let cfg = HarnessRuntimeConfig {
            repo: repo.clone(),
            state_backend: StateBackend::FileOnly,
            pg: PgConnectionConfig::from_env(),
            config_errors: Vec::new(),
        };

        // 1. Handover auto-bootstrap when NEXT_AGENT_HANDOVER_BRIEF.md is missing + upsert preservation
        let brief_path = main_root.join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md");
        assert!(!brief_path.exists());
        let added =
            sync_lessons_and_handover_from_trace_in_dir(&cfg, "WT-70", Some(&wt_root), 21, 0, 0.0)?;
        assert_eq!(added, 1);
        assert!(brief_path.is_file());
        let brief_1 = fs::read_to_string(&brief_path)?;
        assert!(brief_1.contains("# NEXT AGENT HANDOVER BRIEF (SSOT)"));
        assert!(brief_1.contains("| **`WT-70`** |"));
        assert!(brief_1.contains(
            "| Milestone Đã Đóng | 1. Lỗi / Bug & Ma Sát (`Defects & Nuances`) | 2. Kiểm Soát Độ Lệch SSOT (`SSOT Drift & Bridges`) | 3. Hiệu Suất Token & Context (`C_h`, `S_churn`) | 4. Đề Xuất Cải Tiến Bắt Buộc Chuyển Giao Cho Agent Kế Tiếp (`Actionable Handover Directives`) |"
        ));
        assert!(brief_1.contains("| :--- | :--- | :--- | :--- | :--- |"));
        let sha_1 = crate::vault_crypto::compute_sha256_hex(&fs::read(&brief_path)?);
        assert_eq!(sha_1.len(), 64);
        let added_2 = sync_lessons_and_handover_from_trace_in_dir(
            &cfg,
            "WT-70",
            Some(&wt_root),
            21,
            1,
            0.05,
        )?;
        assert_eq!(added_2, 0);
        let brief_2 = fs::read_to_string(&brief_path)?;
        assert!(brief_2.contains("`1` defects"));
        assert_eq!(brief_2.matches("| **`WT-70`** |").count(), 1);
        let sha_2 = crate::vault_crypto::compute_sha256_hex(&fs::read(&brief_path)?);
        assert_eq!(sha_2.len(), 64);
        assert_ne!(sha_1, sha_2);

        // 2. derive_affected_crates + build_upsert_trace_lessons_sql + build_backfill_lesson_anchors_sql
        let crates = derive_affected_crates(
            &[
                "crates/module-b-strategy-core/src/v7.rs".into(),
                "docs/specs/SPEC.md".into(),
            ],
            &["crates/nautilus-rust-harness/**".into(), "crates/**".into()],
        );
        assert_eq!(
            crates,
            vec![
                "module-b-strategy-core".to_string(),
                "nautilus-rust-harness".to_string()
            ]
        );
        let exp = vec![ExportedLessonRow {
            lesson_id: "HL-070".into(),
            category: "HARNESS_OS".into(),
            severity: "HIGH".into(),
            title: "Bootstrap handover".into(),
            summary: "Auto-create brief".into(),
            rule_text: "Bootstrap when absent".into(),
        }];
        let mut amap = BTreeMap::new();
        amap.insert(
            "HL-070".into(),
            vec!["crates/nautilus-rust-harness/src/learning_loop_engine.rs".into()],
        );
        let up_sql = build_upsert_trace_lessons_sql(
            "harness-flow",
            "WT-70",
            "WT70",
            &exp,
            &amap,
            &["crates/harness-core-pure/**".into()],
        );
        assert!(up_sql.contains("ARRAY['harness-core-pure', 'nautilus-rust-harness']::text[]"));
        assert!(up_sql.contains("cardinality(EXCLUDED.affected_crates) > 0"));
        let bf_sql = build_backfill_lesson_anchors_sql(
            "nautilus-rust-v2",
            &[(
                "L-001".into(),
                vec!["crates/common-types/src/lib.rs".into()],
            )],
        );
        assert!(
            bf_sql.contains("SET source_anchors = ARRAY['crates/common-types/src/lib.rs']::text[]")
        );
        assert!(bf_sql.contains("cardinality(COALESCE(source_anchors, ARRAY[]::text[])) = 0"));
        assert!(bf_sql.contains("domain = 'ENGINEERING'"));
        assert!(bf_sql.contains("project_id = 'nautilus-rust-v2'"));
        assert!(bf_sql.contains("validity_state = 'VALID'"));

        // 3. Rule graduation links matching ledger HL-031 and excludes unrelated HL-032
        save_defect_registry(
            &main_root,
            &[
                DefectRegistryEntry {
                    wt_id: "WT-31".into(),
                    failure_signature_hash: "sig31".into(),
                    attempt_count: 1,
                    symptom: "[AUDIT_FAIL__ACCOUNTABILITY_FOOTER_INCOMPLETE] missing footer".into(),
                    root_cause: "footer incomplete".into(),
                    fix_applied: "added footer".into(),
                    lesson_candidate: "complete footer".into(),
                    detected_stage: None,
                    root_cause_bucket: None,
                },
                DefectRegistryEntry {
                    wt_id: "WT-33".into(),
                    failure_signature_hash: "sig33".into(),
                    attempt_count: 2,
                    symptom: "[AUDIT_FAIL__ACCOUNTABILITY_FOOTER_INCOMPLETE] missing footer".into(),
                    root_cause: "footer incomplete".into(),
                    fix_applied: "added footer".into(),
                    lesson_candidate: "complete footer".into(),
                    detected_stage: None,
                    root_cause_bucket: None,
                },
            ],
        )?;
        let cands = analyze_rule_graduation_candidates(&repo)?;
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].linked_lesson_ids, vec!["HL-031".to_string()]);
        assert_eq!(print_rule_graduation_candidates_summary(&main_root, 5), 1);

        // 4. handle_log_defect --stage POST_MERGE --bucket SSOT_DRIFT routes closed/deleted WT to main_root and fails closed on bad stage
        let store = StateStore::new(&cfg);
        store.save_cards(&[crate::domain::WorktreeHarnessCardState {
            wt_id: "WT-69".into(),
            branch_name: "feat/wt69".into(),
            worktree_dir_name: "wt69-deleted".into(),
            allowed_crate_prefix: "crates/**".into(),
            lifecycle_state: "CLOSED_WITH_EVIDENCE".into(),
            merged_main_sha: "2f32842".into(),
            project_id: "harness-flow".into(),
            ..Default::default()
        }])?;
        let bad_err = handle_log_defect(
            &cfg,
            &store,
            "WT-69",
            &[
                "nrh".into(),
                "--log-defect".into(),
                "WT-69".into(),
                "--stage".into(),
                "BOGUS_STAGE".into(),
            ],
        )
        .err()
        .context("bogus stage must fail closed")?;
        assert!(bad_err.to_string().contains("DEFECT_INVALID_STAGE"));
        handle_log_defect(
            &cfg,
            &store,
            "WT-69",
            &[
                "nrh".into(),
                "--log-defect".into(),
                "WT-69".into(),
                "--stage".into(),
                "POST_MERGE".into(),
                "--bucket".into(),
                "SSOT_DRIFT".into(),
                "--symptom".into(),
                "Escaped post-merge drift".into(),
                "--cause".into(),
                "Missed sync check".into(),
            ],
        )?;
        assert!(!main_root.join(".worktrees/wt69-deleted").exists());
        let reg = try_load_defect_registry(&main_root)?;
        let logged = reg
            .iter()
            .find(|e| e.wt_id == "WT-69")
            .context("WT-69 escaped defect missing on main_root")?;
        assert_eq!(logged.detected_stage.as_deref(), Some("POST_SEAL_ESCAPE"));
        assert_eq!(logged.root_cause_bucket.as_deref(), Some("SSOT_DRIFT"));
        // Verify FileOnly backfill fails closed and missing/corrupt contract fails closed
        let bf_err = backfill_lesson_anchors(&store, true)
            .err()
            .context("FileOnly backfill must fail closed")?;
        assert!(bf_err.to_string().contains("BACKFILL_FILE_ONLY"));
        // Verify upsert without --stage preserves existing POST_SEAL_ESCAPE
        handle_log_defect(
            &cfg,
            &store,
            "WT-69",
            &[
                "nrh".into(),
                "--log-defect".into(),
                "WT-69".into(),
                "--symptom".into(),
                "Escaped post-merge drift".into(),
                "--cause".into(),
                "Missed sync check".into(),
                "--fix".into(),
                "Updated sync check".into(),
            ],
        )?;
        let reg2 = try_load_defect_registry(&main_root)?;
        let logged2 = reg2
            .iter()
            .find(|e| e.wt_id == "WT-69")
            .context("WT-69 updated defect missing")?;
        assert_eq!(logged2.attempt_count, 2);
        assert_eq!(logged2.detected_stage.as_deref(), Some("POST_SEAL_ESCAPE"));
        assert_eq!(logged2.root_cause_bucket.as_deref(), Some("SSOT_DRIFT"));

        // REQ-WT76A-01: new defect logged WITHOUT --stage/--bucket stamps canonical values (never None)
        handle_log_defect(
            &cfg,
            &store,
            "WT-76A",
            &[
                "nrh".into(),
                "--log-defect".into(),
                "WT-76A".into(),
                "--symptom".into(),
                "Local unwrap fail-open caught in audit".into(),
                "--cause".into(),
                "Missing explicit error propagation".into(),
            ],
        )?;
        let reg3 = try_load_defect_registry(&main_root)?;
        let auto_classified = reg3
            .iter()
            .find(|e| e.wt_id == "WT-76A")
            .context("WT-76A auto-classified defect missing")?;
        assert!(auto_classified.detected_stage.is_some());
        assert!(auto_classified.root_cause_bucket.is_some());
        assert_eq!(
            auto_classified.detected_stage.as_deref(),
            Some("LOCAL_AUDIT")
        );
        assert_eq!(
            auto_classified.root_cause_bucket.as_deref(),
            Some("FAIL_OPEN")
        );
        let sl_metrics =
            crate::telemetry_soak_gate::compute_shift_left_metrics(&[auto_classified.clone()]);
        assert_eq!(sl_metrics.total_defects, 1);
        assert_eq!(sl_metrics.left_caught_defects, 1);
        assert_eq!(sl_metrics.unclassified_defects, 0);
        assert!((sl_metrics.left_catch_ratio - 1.0).abs() < 1e-9);

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt70_mutation_hardening_merge_graduation_backfill_and_defect_routing() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt70_mut_lle_{}_{ns}", std::process::id()));
        let main_root = tmp.join("main");
        let active_wt = main_root.join(".worktrees").join("wt98-active");
        let missing_repo_root = tmp.join("deleted-worktree-cwd");
        fs::create_dir_all(main_root.join("docs/traces"))?;
        fs::create_dir_all(&active_wt)?;

        // 1. plan_merge_rows appends newline when existing file lacks trailing '\n'
        let brief_path = main_root.join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md");
        fs::write(
            &brief_path,
            format!(
                "{CANONICAL_HANDOVER_BRIEF_HEADER}| **`WT-68`** | `0` defects | `0` lạ | `C_h=0.0000` | none |"
            ),
        )?;
        let (added, staged) = plan_merge_rows(
            std::slice::from_ref(&main_root),
            "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md",
            "| **`WT-",
            |k| format!("| **`{k}`**"),
            vec![(
                "WT-70".into(),
                "| **`WT-70`** | `0` defects | `0` lạ | `C_h=0.0000` | ok |".into(),
            )],
            true,
            Some(CANONICAL_HANDOVER_BRIEF_HEADER),
        )?;
        assert_eq!(added, 1);
        let merged = String::from_utf8(staged[0].1.clone())?;
        assert!(
            merged.contains("| none |\n| **`WT-70`** |"),
            "missing newline separator before appended row: {merged}"
        );

        // 2. analyze_rule_graduation_candidates enforces id.len()>=4 && LESSON_PREFIXES AND ck_lo.len()>=8
        fs::write(
            main_root
                .join("docs/traces")
                .join(canonical_ledger_filename(true)),
            concat!(
                "# HARNESS_LESSONS_LEARNED\n",
                "| **`L-1`** | HARNESS_OS | HIGH | WT-11 | Too short id | alpha_beta_class |\n",
                "| **`WT-11`** | HARNESS_OS | HIGH | WT-11 | Non-lesson prefix | alpha_beta_class |\n",
                "| **`HL-091`** | HARNESS_OS | HIGH | WT-99 | Exact long class match | alpha_beta_class |\n",
                "| **`HL-092`** | HARNESS_OS | HIGH | WT-99 | Contains short tag | tiny_xy |\n",
                "| **`HL-093`** | HARNESS_OS | HIGH | WT-1 | Boundary exact match | guardrail check |\n",
                "| **`HL-094`** | HARNESS_OS | HIGH | WT-11 | Prefix collision on other worktree | guardrail check |\n",
                "| **`HL-095`** | HARNESS_OS | HIGH | WT-1 | Substring token collision | guardrails_extra |\n",
                "| **`HL-096`** | HARNESS_OS | HIGH | WT-99 | Substring class collision | alpha_beta_class_extra |\n",
            ),
        )?;
        save_defect_registry(
            &main_root,
            &[
                DefectRegistryEntry {
                    wt_id: "WT-1".into(),
                    failure_signature_hash: "s01".into(),
                    attempt_count: 1,
                    symptom: "[GUARDRAIL_TOKEN] prefix boundary check".into(),
                    root_cause: "guardrail".into(),
                    fix_applied: "fix".into(),
                    lesson_candidate: "none".into(),
                    detected_stage: None,
                    root_cause_bucket: None,
                },
                DefectRegistryEntry {
                    wt_id: "WT-2".into(),
                    failure_signature_hash: "s02".into(),
                    attempt_count: 1,
                    symptom: "[GUARDRAIL_TOKEN] prefix boundary check".into(),
                    root_cause: "guardrail".into(),
                    fix_applied: "fix".into(),
                    lesson_candidate: "none".into(),
                    detected_stage: None,
                    root_cause_bucket: None,
                },
                DefectRegistryEntry {
                    wt_id: "WT-11".into(),
                    failure_signature_hash: "s11".into(),
                    attempt_count: 1,
                    symptom: "[ALPHA_BETA_CLASS] recurring".into(),
                    root_cause: "alpha beta".into(),
                    fix_applied: "fix".into(),
                    lesson_candidate: "none".into(),
                    detected_stage: None,
                    root_cause_bucket: None,
                },
                DefectRegistryEntry {
                    wt_id: "WT-12".into(),
                    failure_signature_hash: "s12".into(),
                    attempt_count: 1,
                    symptom: "[ALPHA_BETA_CLASS] recurring".into(),
                    root_cause: "alpha beta".into(),
                    fix_applied: "fix".into(),
                    lesson_candidate: "none".into(),
                    detected_stage: None,
                    root_cause_bucket: None,
                },
                DefectRegistryEntry {
                    wt_id: "WT-21".into(),
                    failure_signature_hash: "s21".into(),
                    attempt_count: 1,
                    symptom: "[TINY_XY] short class".into(),
                    root_cause: "tiny xy".into(),
                    fix_applied: "fix".into(),
                    lesson_candidate: "none".into(),
                    detected_stage: None,
                    root_cause_bucket: None,
                },
                DefectRegistryEntry {
                    wt_id: "WT-22".into(),
                    failure_signature_hash: "s22".into(),
                    attempt_count: 1,
                    symptom: "[TINY_XY] short class".into(),
                    root_cause: "tiny xy".into(),
                    fix_applied: "fix".into(),
                    lesson_candidate: "none".into(),
                    detected_stage: None,
                    root_cause_bucket: None,
                },
            ],
        )?;
        let repo = crate::config::RepoContext {
            repo_root: main_root.clone(),
            main_root: main_root.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: tmp.join("legacy"),
            harness_flow_root: main_root.clone(),
            nautilus_rust_root: tmp.join("nr"),
            vault_root: tmp.join("vault"),
        };
        let cands = analyze_rule_graduation_candidates(&repo)?;
        let long_c = cands
            .iter()
            .find(|c| c.defect_class == "ALPHA_BETA_CLASS")
            .context("missing ALPHA_BETA_CLASS")?;
        assert_eq!(long_c.linked_lesson_ids, vec!["HL-091".to_string()]);
        let short_c = cands
            .iter()
            .find(|c| c.defect_class == "TINY_XY")
            .context("missing TINY_XY")?;
        assert!(short_c.linked_lesson_ids.is_empty());
        let bound_c = cands
            .iter()
            .find(|c| c.defect_class == "GUARDRAIL_TOKEN")
            .context("missing GUARDRAIL_TOKEN")?;
        assert_eq!(bound_c.linked_lesson_ids, vec!["HL-093".to_string()]);

        // 3. apply_backfill_lesson_anchors_plan covers empty filter, dry_run=true, dry_run=false w/ 0 updates, dry_run=false w/ updates
        let mixed_json = serde_json::json!([
            {"lesson_id":"L-001","title":"Has anchor","summary":"ok","rule_text":"crates/a/src/lib.rs","source_anchors":["crates/a/src/lib.rs"]},
            {"lesson_id":"L-002","title":"Needs anchor","summary":"see `crates/b/src/lib.rs`","rule_text":"fix it","source_anchors":[]},
            {"lesson_id":"L-003","title":"Prose only","summary":"no path tokens here","rule_text":"general advice","source_anchors":[]}
        ])
        .to_string();
        let mut dry_calls = Vec::new();
        let (empty_cnt, upd_cnt) =
            apply_backfill_lesson_anchors_plan(&mixed_json, "nautilus-rust-v2", true, |s| {
                dry_calls.push(s.to_string());
                Ok(())
            })?;
        assert_eq!((empty_cnt, upd_cnt), (2, 1));
        assert!(dry_calls.is_empty());

        let prose_only_json = serde_json::json!([
            {"lesson_id":"L-003","title":"Prose only","summary":"no path tokens here","rule_text":"general advice","source_anchors":[]}
        ])
        .to_string();
        let mut zero_upd_calls = Vec::new();
        let (e0, u0) =
            apply_backfill_lesson_anchors_plan(&prose_only_json, "nautilus-rust-v2", false, |s| {
                zero_upd_calls.push(s.to_string());
                Ok(())
            })?;
        assert_eq!((e0, u0), (1, 0));
        assert!(zero_upd_calls.is_empty());

        let mut live_calls = Vec::new();
        let (e1, u1) =
            apply_backfill_lesson_anchors_plan(&mixed_json, "nautilus-rust-v2", false, |s| {
                live_calls.push(s.to_string());
                Ok(())
            })?;
        assert_eq!((e1, u1), (2, 1));
        assert_eq!(live_calls.len(), 1);
        assert!(live_calls[0].contains("lesson_id = 'L-002'"));
        assert!(!live_calls[0].contains("lesson_id = 'L-003'"));

        // 4. handle_log_defect exact wt_id card match (not !=) AND fallback to main_root when repo_root does not exist
        let cfg = HarnessRuntimeConfig {
            repo: repo.clone(),
            state_backend: StateBackend::FileOnly,
            pg: crate::config::PgConnectionConfig::from_env(),
            config_errors: Vec::new(),
        };
        let store = StateStore::new(&cfg);
        store.save_cards(&[
            crate::domain::WorktreeHarnessCardState {
                wt_id: "WT-98".into(),
                worktree_dir_name: "wt98-active".into(),
                project_id: "harness-flow".into(),
                ..Default::default()
            },
            crate::domain::WorktreeHarnessCardState {
                wt_id: "WT-97".into(),
                worktree_dir_name: "wt97-deleted".into(),
                project_id: "harness-flow".into(),
                ..Default::default()
            },
        ])?;
        handle_log_defect(
            &cfg,
            &store,
            "WT-97",
            &[
                "nrh".into(),
                "--log-defect".into(),
                "WT-97".into(),
                "--symptom".into(),
                "Deleted WT card must route to main_root".into(),
                "--cause".into(),
                "Worktree removed".into(),
            ],
        )?;
        assert!(try_load_defect_registry(&active_wt)?.is_empty());
        assert!(
            try_load_defect_registry(&main_root)?
                .iter()
                .any(|e| e.wt_id == "WT-97")
        );

        let mut missing_repo = repo;
        missing_repo.repo_root = missing_repo_root.clone();
        let cfg_missing = HarnessRuntimeConfig {
            repo: missing_repo,
            state_backend: StateBackend::FileOnly,
            pg: crate::config::PgConnectionConfig::from_env(),
            config_errors: Vec::new(),
        };
        handle_log_defect(
            &cfg_missing,
            &store,
            "WT-999",
            &[
                "nrh".into(),
                "--log-defect".into(),
                "WT-999".into(),
                "--symptom".into(),
                "Missing repo_root falls back to main_root".into(),
                "--cause".into(),
                "Cwd deleted".into(),
            ],
        )?;
        assert!(!missing_repo_root.exists());
        assert!(
            try_load_defect_registry(&main_root)?
                .iter()
                .any(|e| e.wt_id == "WT-999")
        );

        // 5. handle_log_defect fails closed on dangling --stage / --bucket flags (present without following value)
        for (bad_args, expected_tag) in [
            (
                vec![
                    "nrh".into(),
                    "--log-defect".into(),
                    "WT-97".into(),
                    "--stage".into(),
                ],
                "DEFECT_INVALID_STAGE",
            ),
            (
                vec![
                    "nrh".into(),
                    "--log-defect".into(),
                    "WT-97".into(),
                    "--bucket".into(),
                ],
                "DEFECT_INVALID_BUCKET",
            ),
            (
                vec![
                    "nrh".into(),
                    "--log-defect".into(),
                    "WT-97".into(),
                    "--stage".into(),
                    "--bucket".into(),
                    "FAIL_OPEN".into(),
                ],
                "DEFECT_INVALID_STAGE",
            ),
            (
                vec![
                    "nrh".into(),
                    "--log-defect".into(),
                    "WT-97".into(),
                    "--stage".into(),
                    "PRE_COMMIT".into(),
                    "--stage".into(),
                ],
                "DEFECT_INVALID_STAGE",
            ),
        ] {
            let err = handle_log_defect(&cfg, &store, "WT-97", &bad_args)
                .err()
                .context("dangling --stage/--bucket must fail closed")?;
            assert!(
                err.to_string().contains(expected_tag),
                "unexpected error for {bad_args:?}: {err}"
            );
        }

        // 6. analyze_rule_graduation_candidates fails closed when canonical ledger path exists as an unreadable directory
        let bad_ledger_root = tmp.join("bad_ledger");
        fs::create_dir_all(
            bad_ledger_root
                .join("docs/traces")
                .join(canonical_ledger_filename(true)),
        )?;
        let bad_repo = crate::config::RepoContext {
            repo_root: bad_ledger_root.clone(),
            main_root: bad_ledger_root.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: tmp.join("legacy"),
            harness_flow_root: bad_ledger_root,
            nautilus_rust_root: tmp.join("nr"),
            vault_root: tmp.join("vault"),
        };
        let bad_err = analyze_rule_graduation_candidates(&bad_repo)
            .err()
            .context("unreadable canonical ledger must fail closed")?;
        assert!(
            bad_err.to_string().contains("GRADUATION_LEDGER_READ_ERR"),
            "unexpected error: {bad_err}"
        );

        // 6. analyze_rule_graduation_candidates succeeds cleanly when canonical ledger file is absent (ErrorKind::NotFound)
        let absent_ledger_root = tmp.join("absent_ledger");
        fs::create_dir_all(&absent_ledger_root)?;
        let absent_repo = crate::config::RepoContext {
            repo_root: absent_ledger_root.clone(),
            main_root: absent_ledger_root.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: tmp.join("legacy"),
            harness_flow_root: absent_ledger_root,
            nautilus_rust_root: tmp.join("nr"),
            vault_root: tmp.join("vault"),
        };
        assert!(analyze_rule_graduation_candidates(&absent_repo)?.is_empty());

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt71_analyze_graduation_persists_target_stage_and_shift_left_metrics() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("wt71_grad_shift_left_{}", std::process::id()));
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        fs::create_dir_all(tmp.join("docs/reports"))?;
        save_defect_registry(
            &tmp,
            &[
                DefectRegistryEntry {
                    wt_id: "WT-70".into(),
                    failure_signature_hash: "sig1".into(),
                    attempt_count: 1,
                    symptom: "[FAIL_OPEN_IO] silent unwrap fallback".into(),
                    root_cause: "swallowed error".into(),
                    fix_applied: "propagate".into(),
                    lesson_candidate: "fail closed".into(),
                    detected_stage: Some("C3_ARBITER".into()),
                    root_cause_bucket: Some("FAIL_OPEN".into()),
                },
                DefectRegistryEntry {
                    wt_id: "WT-71".into(),
                    failure_signature_hash: "sig2".into(),
                    attempt_count: 1,
                    symptom: "[FAIL_OPEN_IO] silent unwrap fallback".into(),
                    root_cause: "swallowed error".into(),
                    fix_applied: "propagate".into(),
                    lesson_candidate: "fail closed".into(),
                    detected_stage: Some("PRE_COMMIT".into()),
                    root_cause_bucket: Some("FAIL_OPEN".into()),
                },
            ],
        )?;
        let repo = crate::config::RepoContext {
            repo_root: tmp.clone(),
            main_root: tmp.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: tmp.join("legacy"),
            harness_flow_root: tmp.clone(),
            nautilus_rust_root: tmp.join("nr"),
            vault_root: tmp.join("vault"),
        };
        let cands = analyze_rule_graduation_candidates(&repo)?;
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].target_left_stage, "STAGE_1_PRE_COMMIT");
        assert_eq!(
            cands[0].recommended_gate_type,
            "harness_invariants.json::forbidden_patterns"
        );
        let raw = fs::read_to_string(tmp.join("docs/reports/rule_graduation_candidates.json"))?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(val["shift_left_metrics"]["total_defects"], 2);
        assert_eq!(val["shift_left_metrics"]["left_caught_defects"], 1);
        assert!(
            (val["shift_left_metrics"]["left_catch_ratio"]
                .as_f64()
                .unwrap_or(0.0)
                - 0.5)
                .abs()
                < 1e-9
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt72_rule_graduation_two_lane_classification_and_summary() -> Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = std::env::temp_dir().join(format!(
            "nrh_wt72_grad_lanes_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(tmp.join("docs/reports"))?;
        fs::create_dir_all(tmp.join("docs/traces"))?;
        let entries = vec![
            DefectRegistryEntry {
                wt_id: "WT-71".into(),
                failure_signature_hash: "sig_pdi_1".into(),
                attempt_count: 1,
                symptom: "silent ok unwrap_or_default".into(),
                root_cause: "ast pattern violation".into(),
                fix_applied: "fail closed".into(),
                lesson_candidate: "add ast rule".into(),
                detected_stage: Some("STAGE_2_AUDIT_QUALITY".into()),
                root_cause_bucket: Some("PDI_VIOLATION".into()),
            },
            DefectRegistryEntry {
                wt_id: "WT-72".into(),
                failure_signature_hash: "sig_pdi_2".into(),
                attempt_count: 1,
                symptom: "silent ok unwrap_or_default again".into(),
                root_cause: "ast pattern violation".into(),
                fix_applied: "fail closed".into(),
                lesson_candidate: "add ast rule".into(),
                detected_stage: Some("STAGE_2_AUDIT_QUALITY".into()),
                root_cause_bucket: Some("PDI_VIOLATION".into()),
            },
            DefectRegistryEntry {
                wt_id: "WT-71".into(),
                failure_signature_hash: "sig_mut_1".into(),
                attempt_count: 1,
                symptom: "bin-only crate cargo mutants --lib failed".into(),
                root_cause: "mutation target discovery bug".into(),
                fix_applied: "detect bin target".into(),
                lesson_candidate: "update rust engine".into(),
                detected_stage: Some("STAGE_3_C3_REVIEW".into()),
                root_cause_bucket: Some("MUTATION_TARGET_MISMATCH".into()),
            },
            DefectRegistryEntry {
                wt_id: "WT-72".into(),
                failure_signature_hash: "sig_mut_2".into(),
                attempt_count: 1,
                symptom: "bin-only crate cargo mutants failed again".into(),
                root_cause: "mutation target discovery bug".into(),
                fix_applied: "detect bin target".into(),
                lesson_candidate: "update rust engine".into(),
                detected_stage: Some("STAGE_4_CLOSE_PREPARE".into()),
                root_cause_bucket: Some("MUTATION_TARGET_MISMATCH".into()),
            },
        ];
        save_defect_registry(&tmp, &entries)?;
        let repo = crate::config::RepoContext {
            repo_root: tmp.clone(),
            main_root: tmp.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: tmp.join("legacy"),
            harness_flow_root: tmp.clone(),
            nautilus_rust_root: tmp.join("nr"),
            vault_root: tmp.join("vault"),
        };
        let cands = analyze_rule_graduation_candidates(&repo)?;
        assert_eq!(cands.len(), 2);
        let pdi = cands
            .iter()
            .find(|c| c.defect_class == "ast_pattern_violation")
            .context("missing ast_pattern_violation candidate")?;
        assert_eq!(pdi.upgrade_lane, "HOT_POLICY_NOW");
        assert!(!pdi.remediation_hint.is_empty());

        let mut_cand = cands
            .iter()
            .find(|c| c.defect_class == "mutation_target_discovery_bug")
            .context("missing mutation_target_discovery_bug candidate")?;
        assert_eq!(mut_cand.upgrade_lane, "COMPILED_ENGINE_NEXT");
        assert!(!mut_cand.remediation_hint.is_empty());

        let (count, summary) =
            crate::telemetry_soak_gate::format_rule_graduation_candidates_summary(&tmp, 5)
                .context("expected formatted rule graduation summary")?;
        assert_eq!(count, 2);
        assert!(summary.contains("<HOT_POLICY_NOW>"));
        assert!(summary.contains("<COMPILED_ENGINE_NEXT>"));
        assert!(summary.contains("Hint:"));

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }
}
