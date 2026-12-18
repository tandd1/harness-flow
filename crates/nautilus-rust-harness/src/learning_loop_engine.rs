//! @module: NAUTILUS_RUST_NODE
//! @pillar: P3_PERSISTENCE_AND_STATE_STORAGE
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Canonical Closed-Loop Factory Learning Engine spine owning PostgreSQL :5442 json_agg ledger export, fail-closed JIT contract injection, hit-count telemetry, and lesson graduation
//! @q2_coupling: Upstream(lifecycle.rs, pg_store.rs tests) -> Downstream(config.rs, pg_store.rs, telemetry_soak_gate.rs, PostgreSQL :5442)
//! @q3_bounds: jit_lessons <= 1,400 B; task_contract.json <= 5,800 B; fail-closed in StateBackend::Postgres (zero synthetic LESSON-01..03 fallback); zero DELETE on harness.lessons_learned
//! @q4_test: crates/nautilus-rust-harness/src/learning_loop_engine.rs::test_wt60_json_agg_export_fail_closed_jit_and_graduation

use crate::config::{RepoContext, StateBackend};
use crate::pg_store::StateStore;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum serialized byte budget for `task_contract.json.jit_lessons` (`SPEC_WT60` R4.2).
pub const MAX_JIT_LESSONS_BYTES: usize = 1_400;

/// Maximum serialized byte budget for total `task_contract.json` (`< 6 KB` C3 inline limit).
pub const MAX_TASK_CONTRACT_BYTES: usize = 5_800;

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
    let trimmed = raw.trim();
    let rows: Vec<ExportedLessonRow> = if trimmed.is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(trimmed)
            .with_context(|| format!("Failed parsing json_agg export payload for `{project_id}`"))?
    };
    let md = render_exported_ledger_markdown(&rows)?;
    let target_path = store
        .repo
        .main_root
        .join("docs")
        .join("traces")
        .join(canonical_ledger_filename(project_id == "harness-flow"));
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&target_path, md)?;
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
            || lid_trimmed.starts_with("LC-"))
        {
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
            LIMIT {limit}\
         ) t;"
    )
}

/// Fetches Top-K active (`VALID`) lessons for JIT injection (`R4.1`).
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
    if store.backend == StateBackend::FileOnly {
        return load_file_only_jit_lessons(&store.repo, limit);
    }
    let sql = build_jit_lessons_query_sql(project_id, allowed_crate_prefix, limit);
    let raw = store.pg.exec_sql(&sql).with_context(|| {
        format!(
            "[JIT_LESSONS_DB_FAILED] Fail-closed: unable to query active JIT lessons from PostgreSQL :{} for `{project_id}`",
            store.pg.cfg.port
        )
    })?;
    let trimmed = raw.trim();
    let rows: Vec<JitQueryRow> = if trimmed.is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(trimmed).with_context(|| {
            format!(
                "[JIT_LESSONS_PARSE_FAILED] Corrupt json_agg payload from PostgreSQL :{}",
                store.pg.cfg.port
            )
        })?
    };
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
    fs::write(contract_path, final_serialized)?;
    Ok(chosen)
}

/// Atomically increments `hit_count = hit_count + 1` in `harness.lessons_learned` for injected lessons (`R4.2`).
pub fn increment_jit_lesson_hit_counts(store: &StateStore, lesson_ids: &[String]) -> Result<usize> {
    if lesson_ids.is_empty() || store.backend == StateBackend::FileOnly {
        return Ok(0);
    }
    let arr = sql_text_array(lesson_ids);
    let sql = format!(
        "UPDATE harness.lessons_learned SET hit_count = hit_count + 1, updated_at = NOW() \
         WHERE lesson_id = ANY({arr}) AND validity_state = 'VALID';"
    );
    store.pg.exec_sql(&sql)?;
    Ok(lesson_ids.len())
}

/// Marks an engineering lesson as graduated to a deterministic gate (`validity_state = 'SUPERSEDED'`) (`R1.3`).
pub fn mark_lesson_graduated(store: &StateStore, lesson_id: &str, rule_id: &str) -> Result<()> {
    let lid = lesson_id.trim();
    let rid = rule_id.trim();
    if lid.is_empty() || rid.is_empty() {
        anyhow::bail!("[GRADUATE_INVALID] Both lesson_id and rule_id must be non-empty.");
    }
    if store.backend == StateBackend::FileOnly {
        return Ok(());
    }
    let esc_lid = sql_escape(lid);
    let esc_reason = sql_escape(&format!("GRADUATED_TO_GATE:{rid}"));
    let sql = format!(
        "UPDATE harness.lessons_learned SET validity_state = 'SUPERSEDED', \
         deprecation_reason = '{esc_reason}', updated_at = NOW() WHERE lesson_id = '{esc_lid}';"
    );
    store.pg.exec_sql(&sql)?;
    Ok(())
}

/// Executes Stage 1 `--prepare-wt` JIT fetch, fail-closed contract injection (`<= 1,400 B`), and `hit_count += 1` (`R4.2`).
pub fn finalize_prepare_wt_jit_injection(
    store: &StateStore,
    project_id: &str,
    allowed_crate_prefix: &str,
    contract_path: &Path,
) -> Result<Vec<JitLessonEntry>> {
    if !contract_path.is_file() {
        anyhow::bail!(
            "[JIT_CONTRACT_MISSING] Fail-closed: cannot inject JIT lessons because `{}` does not exist.",
            contract_path.display()
        );
    }
    let candidates = fetch_jit_lessons(store, project_id, allowed_crate_prefix, 10)?;
    let injected = inject_jit_lessons_into_contract(contract_path, &candidates)?;
    let ids: Vec<String> = injected.iter().map(|e| e.lesson_id.clone()).collect();
    increment_jit_lesson_hit_counts(store, &ids)?;
    if !injected.is_empty() {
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
    }
    Ok(injected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HarnessRuntimeConfig, PgConnectionConfig};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("wt60_s1_{tag}_{}_{}", std::process::id(), ns));
        assert!(fs::create_dir_all(&dir).is_ok());
        dir
    }

    fn make_repo(root: &Path, is_harness_flow: bool) -> RepoContext {
        let hf = root.join("harness-flow");
        let nr = root.join("nautilus-rust-v2");
        let active = if is_harness_flow {
            hf.clone()
        } else {
            nr.clone()
        };
        RepoContext {
            repo_root: active.clone(),
            main_root: active,
            project_id: if is_harness_flow {
                "harness-flow".to_string()
            } else {
                "nautilus-rust-v2".to_string()
            },
            is_harness_flow,
            is_worktree: false,
            legacy_python_root: root.join("nautilus-v2"),
            harness_flow_root: hf,
            nautilus_rust_root: nr,
            vault_root: root.join("vault"),
        }
    }

    #[test]
    fn test_wt60_json_agg_export_fail_closed_jit_and_graduation() -> Result<()> {
        // 1. Canonical ledger filename & json_agg SQL builder with literal `|` preservation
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
            sql_text_array(&["a'b".to_string(), "c".to_string()]),
            "ARRAY['a''b', 'c']::text[]"
        );
        let jit_q = build_jit_lessons_query_sql(
            "harness-flow",
            "crates/nautilus-rust-harness/**,crates/**,crates/*,crates/",
            5,
        );
        assert!(jit_q.contains("ARRAY['nautilus-rust-harness']::text[]"));
        assert!(jit_q.contains("l.hit_count DESC, l.lesson_id ASC"));
        assert!(!jit_q.contains("'**'") && !jit_q.contains("'*'") && !jit_q.contains("''"));
        assert!(build_jit_lessons_query_sql("harness-flow", "crates/**", 5).contains("ORDER BY 0"));

        let rows = vec![ExportedLessonRow {
            lesson_id: "L-038".to_string(),
            category: "QUANT_MATH".to_string(),
            severity: "HIGH".to_string(),
            title: "Preserve |e| absolute error pipe".to_string(),
            summary: "Nguyên nhân: Lỗi tách cột |e| khi export pipe thô.".to_string(),
            rule_text: "Luôn dùng `json_agg` và escape `|` khi in bảng Markdown.".to_string(),
        }];
        let md = render_exported_ledger_markdown(&rows)?;
        assert!(md.contains("\\|e\\|"));
        let data_line = md.lines().find(|l| l.contains("L-038")).context("L-038")?;
        let parsed_cells = split_markdown_table_cells(data_line);
        assert_eq!(parsed_cells.len(), 6);
        assert!(parsed_cells[3].contains("|e|"));
        assert!(split_markdown_table_cells("not a table").is_empty());

        // Invalid title/summary must fail closed in render_exported_ledger_markdown
        let bad_rows = vec![ExportedLessonRow {
            lesson_id: "HL-99".to_string(),
            category: "HARNESS_OS".to_string(),
            severity: "HIGH".to_string(),
            title: "HIGH".to_string(),
            summary: "Valid summary".to_string(),
            rule_text: "Valid rule".to_string(),
        }];
        assert!(render_exported_ledger_markdown(&bad_rows).is_err());

        // 2. Fail-closed Postgres JIT fetch & FileOnly local-ledger read (no LESSON-01..03)
        let tmp = make_temp_dir("jit");
        let hf_repo = make_repo(&tmp, true);
        fs::create_dir_all(hf_repo.repo_root.join("docs/traces"))?;
        fs::write(
            hf_repo
                .repo_root
                .join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
            format!(
                "# Ledger\n{data_line}\n| **`HL-010`** | `HARNESS` | CompactTitle | CompactRule |\n| **`LC-001`** | `TRADE` | `HIGH` | ThirdTitle | ThirdSum | ThirdRule |\n"
            ),
        )?;
        let mut bad_pg = PgConnectionConfig::from_env();
        bad_pg.docker_container = "nonexistent_pg_wt60".to_string();
        bad_pg.port = 1;
        let pg_cfg = HarnessRuntimeConfig {
            repo: hf_repo.clone(),
            pg: bad_pg.clone(),
            state_backend: StateBackend::Postgres,
            config_errors: Vec::new(),
        };
        let pg_store = StateStore::new(&pg_cfg);
        assert!(
            fetch_jit_lessons(
                &pg_store,
                "harness-flow",
                "crates/nautilus-rust-harness/**",
                5
            )
            .is_err()
        );
        assert!(fetch_jit_lessons(&pg_store, "harness-flow", "crates/**", 0)?.is_empty());
        let pg_exp_err = export_ledger_to_markdown(&pg_store, "harness-flow")
            .err()
            .context("pg export err")?
            .to_string();
        assert!(!pg_exp_err.contains("EXPORT_LEDGER_FILE_ONLY"));
        assert!(increment_jit_lesson_hit_counts(&pg_store, &["HL-001".to_string()]).is_err());
        assert_eq!(increment_jit_lesson_hit_counts(&pg_store, &[])?, 0);

        let fo_cfg = HarnessRuntimeConfig {
            repo: hf_repo.clone(),
            pg: bad_pg,
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        let fo_store = StateStore::new(&fo_cfg);
        let fo_exp_err = export_ledger_to_markdown(&fo_store, "harness-flow")
            .err()
            .context("fo export err")?
            .to_string();
        assert!(fo_exp_err.contains("EXPORT_LEDGER_FILE_ONLY"));
        let fo_lessons = fetch_jit_lessons(&fo_store, "harness-flow", "crates/**", 2)?;
        assert_eq!(fo_lessons.len(), 2);
        assert_eq!(fo_lessons[0].lesson_id, "L-038");
        assert_eq!(fo_lessons[0].title, "Preserve |e| absolute error pipe");
        assert_eq!(fo_lessons[1].lesson_id, "HL-010");
        assert_eq!(fo_lessons[1].title, "CompactTitle");
        assert_eq!(fo_lessons[1].rule_summary, "CompactRule");

        // Compact anchor filtering drops empty/blank entries and keeps non-empty
        let compacted = compact_jit_entry(&JitLessonEntry {
            lesson_id: " HL-1 ".to_string(),
            title: " T ".to_string(),
            rule_summary: " R ".to_string(),
            anchors: vec![" ".to_string(), "src/a.rs".to_string()],
        });
        assert_eq!(compacted.anchors, vec!["src/a.rs".to_string()]);

        // 3. Bounded JIT contract injection (<= 1,400 B jit_lessons & <= 5,800 B total)
        let contract_path = hf_repo.repo_root.join("task_contract.json");
        fs::write(
            &contract_path,
            serde_json::json!({"task_id": "WT-60"}).to_string(),
        )?;
        let many_lessons: Vec<JitLessonEntry> = (1..=20)
            .map(|i| JitLessonEntry {
                lesson_id: format!("HL-{i:03}"),
                title: format!("Guardrail title number {i} with sufficient bytes for cap test"),
                rule_summary: format!(
                    "Always enforce deterministic fail-closed validation #{i} in production."
                ),
                anchors: vec![format!("crates/nautilus-rust-harness/src/mod_{i}.rs")],
            })
            .collect();
        let injected = inject_jit_lessons_into_contract(&contract_path, &many_lessons)?;
        assert!(!injected.is_empty() && injected.len() < many_lessons.len());
        assert!(serde_json::to_string(&injected)?.len() <= MAX_JIT_LESSONS_BYTES);
        assert!(fs::read_to_string(&contract_path)?.len() <= MAX_TASK_CONTRACT_BYTES);

        // Total contract cap (5,800 B) triggers before 1,400 B jit_lessons cap
        let big_contract = tmp.join("big_contract.json");
        fs::write(
            &big_contract,
            serde_json::json!({"task_id": "WT-60", "pad": "a".repeat(5_450)}).to_string(),
        )?;
        let big_injected = inject_jit_lessons_into_contract(&big_contract, &many_lessons)?;
        assert!(big_injected.len() <= 2);
        assert!(fs::read_to_string(&big_contract)?.len() <= MAX_TASK_CONTRACT_BYTES);

        // Exact boundary checks (accepted at limit, rejected 1 byte over; smaller entry still fits after oversized)
        let exact_jit_path = tmp.join("exact_jit.json");
        fs::write(&exact_jit_path, r#"{"task_id":"WT-60"}"#)?;
        let mut exact_entries = Vec::new();
        let mut pad_entry = JitLessonEntry {
            lesson_id: "HL-900".to_string(),
            title: "B".repeat(72),
            rule_summary: "R".repeat(180),
            anchors: vec!["a".repeat(20)],
        };
        let mut cur_len = 2usize; // `[]`
        while cur_len + 420 <= MAX_JIT_LESSONS_BYTES {
            exact_entries.push(pad_entry.clone());
            cur_len = serde_json::to_string(&exact_entries)?.len();
        }
        pad_entry.title = "T".to_string();
        pad_entry.rule_summary = "R".to_string();
        pad_entry.anchors = Vec::new();
        let mut probe_list = exact_entries.clone();
        probe_list.push(pad_entry.clone());
        let remain = MAX_JIT_LESSONS_BYTES
            .checked_sub(serde_json::to_string(&probe_list)?.len())
            .context("exact jit remain")?;
        pad_entry.anchors = vec!["x".repeat(remain.checked_sub(2).context("quote bytes")?)];
        exact_entries.push(pad_entry);
        assert_eq!(
            serde_json::to_string(&exact_entries)?.len(),
            MAX_JIT_LESSONS_BYTES
        );
        let exact_res = inject_jit_lessons_into_contract(&exact_jit_path, &exact_entries)?;
        assert_eq!(exact_res.len(), exact_entries.len());

        // One byte over MAX_JIT_LESSONS_BYTES skips oversized entry and continues to smaller entry
        let mut over_jit_entries = exact_entries.clone();
        if let Some(last) = over_jit_entries.last_mut() {
            last.anchors[0].push('z');
        }
        over_jit_entries.push(JitLessonEntry {
            lesson_id: "HL-902".to_string(),
            title: "S".to_string(),
            rule_summary: "R".to_string(),
            anchors: Vec::new(),
        });
        let over_res = inject_jit_lessons_into_contract(&exact_jit_path, &over_jit_entries)?;
        assert_eq!(
            over_res.last().map(|e| e.lesson_id.as_str()),
            Some("HL-902")
        );

        // Exact MAX_TASK_CONTRACT_BYTES acceptance vs +1 byte rejection via exact serialization path
        let exact_tot_path = tmp.join("exact_tot.json");
        let one_entry = vec![JitLessonEntry {
            lesson_id: "HL-901".to_string(),
            title: "T".to_string(),
            rule_summary: "R".to_string(),
            anchors: Vec::new(),
        }];
        fs::write(
            &exact_tot_path,
            serde_json::json!({"task_id": "WT-60", "pad": ""}).to_string(),
        )?;
        let _ = inject_jit_lessons_into_contract(&exact_tot_path, &one_entry)?;
        let baseline_len = fs::read_to_string(&exact_tot_path)?.len();
        let pad_need = MAX_TASK_CONTRACT_BYTES
            .checked_sub(baseline_len)
            .context("exact total pad_need")?;
        fs::write(
            &exact_tot_path,
            serde_json::json!({"task_id": "WT-60", "pad": "p".repeat(pad_need)}).to_string(),
        )?;
        let exact_tot_res = inject_jit_lessons_into_contract(&exact_tot_path, &one_entry)?;
        assert_eq!(exact_tot_res.len(), 1);
        assert_eq!(
            fs::read_to_string(&exact_tot_path)?.len(),
            MAX_TASK_CONTRACT_BYTES
        );
        fs::write(
            &exact_tot_path,
            serde_json::json!({"task_id": "WT-60", "pad": "p".repeat(pad_need + 1)}).to_string(),
        )?;
        let over_tot_res = inject_jit_lessons_into_contract(&exact_tot_path, &one_entry)?;
        assert!(over_tot_res.is_empty());

        // Non-object JSON contract and missing contract fail closed
        let arr_contract = tmp.join("arr.json");
        fs::write(&arr_contract, "[]")?;
        assert!(inject_jit_lessons_into_contract(&arr_contract, &many_lessons).is_err());
        assert!(
            finalize_prepare_wt_jit_injection(
                &fo_store,
                "harness-flow",
                "crates/nautilus-rust-harness/**",
                &tmp.join("missing_contract.json"),
            )
            .is_err()
        );

        // FileOnly unreadable ledger (directory) fails closed; absent ledger returns empty
        let io_err_repo = make_repo(&tmp.join("io_err"), true);
        fs::create_dir_all(
            io_err_repo
                .repo_root
                .join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
        )?;
        let io_err_cfg = HarnessRuntimeConfig {
            repo: io_err_repo,
            pg: PgConnectionConfig::from_env(),
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        assert!(
            fetch_jit_lessons(
                &StateStore::new(&io_err_cfg),
                "harness-flow",
                "crates/**",
                5
            )
            .is_err()
        );
        let absent_repo = make_repo(&tmp.join("absent_ledger"), true);
        let absent_cfg = HarnessRuntimeConfig {
            repo: absent_repo,
            pg: PgConnectionConfig::from_env(),
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        assert!(
            fetch_jit_lessons(
                &StateStore::new(&absent_cfg),
                "harness-flow",
                "crates/**",
                5
            )?
            .is_empty()
        );

        // 4. finalize_prepare_wt_jit_injection & mark_lesson_graduated fail-closed validation
        let prep_injected = finalize_prepare_wt_jit_injection(
            &fo_store,
            "harness-flow",
            "crates/nautilus-rust-harness/**",
            &contract_path,
        )?;
        assert_eq!(prep_injected.len(), 3);
        assert_eq!(
            increment_jit_lesson_hit_counts(&fo_store, &["HL-001".to_string()])?,
            0
        );
        assert!(mark_lesson_graduated(&fo_store, "", "R1").is_err());
        assert!(mark_lesson_graduated(&fo_store, "HL-001", "").is_err());
        mark_lesson_graduated(&fo_store, "HL-001", "R1")?;

        fs::remove_dir_all(&tmp)?;
        Ok(())
    }
}
