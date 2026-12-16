//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Bounded staging E2E runtime soak gate (`RC-0B`), deterministic real `rubric_score` & `known_tech_debt` telemetry (`RC-0C`), SSOT Always-On rule token budget (`GAP-H7`), and session `conversationId` resolution
//! @q2_coupling: Upstream(lifecycle.rs, runtime_gates.rs, quality_audit.rs, doct_scanner.rs, learning_release.rs, pg_store.rs) -> Downstream(config.rs, pg_store.rs, runtime_gates.rs, universal_gates.rs, vault_crypto.rs)
//! @q3_bounds: Soak duration strictly 15..=20s on loopback ephemeral port (default 18089) with RESEARCH_SHADOW_WORKER + NAUTILUS_LIVE_ORDERS_ENABLED=false + TELEGRAM_BROADCAST_ENABLED=false; Always-On hard ceiling <= 4000 tokens (target <= 3500); rubric_score strictly in 0..=100; fail-closed on live collision, ClockDrift, live_production drift, DASHBOARD_UI_DISABLED false-403, or severity-literal lesson titles
//! @q4_test: crates/nautilus-rust-harness/src/telemetry_soak_gate.rs::test_wt57_soak_rubric_budget_and_watchdog_invariants

use crate::c3_evaluator::AdversarialFinding;
use crate::config::{HarnessRuntimeConfig, PgConnectionConfig, StateBackend};
use crate::domain::DefectRegistryEntry;
use crate::pg_store::{PgExecutor, load_defect_registry};
use crate::runtime_gates::send_bounded_http_request;
use crate::universal_gates::{AuditFinding, FindingSeverity};
use crate::vault_crypto::read_all_vault_secrets;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Hard Always-On context token ceiling enforced across Doct and Quality Audit (`WT-57` R3).
pub const ALWAYS_ON_HARD_TOKEN_CEILING: usize = 4000;

/// Operational target Always-On token budget (`<= 14,000 B`, `WT-57` R5).
pub const ALWAYS_ON_TARGET_TOKEN_BUDGET: usize = 3500;

/// Default bounded staging soak duration in seconds (`15..=20s` per `SPEC_WT57` R1).
const DEFAULT_SOAK_DURATION_SECS: u64 = 15;
const MIN_SOAK_DURATION_SECS: u64 = 15;
const MAX_SOAK_DURATION_SECS: u64 = 20;

/// Canonical single-source Always-On token budget measurement (`AGENTS.md`, `.agents/AGENTS.md`, `.agents/rules/*.md`).
#[derive(Debug, Clone)]
pub struct AlwaysOnBudgetSummary {
    /// Per-file `(absolute_path, repo_relative_path, line_count, byte_len, est_tokens)`.
    pub files: Vec<(PathBuf, String, usize, usize, usize)>,
    /// Total raw byte count across all Always-On files.
    pub total_bytes: usize,
    /// Total estimated tokens computed once via `total_bytes.div_ceil(4)`.
    pub total_tokens: usize,
}

/// Computes the canonical SSOT Always-On token budget (`total_bytes.div_ceil(4)`) across
/// `{AGENTS.md, .agents/AGENTS.md, .agents/rules/*.md}` (`WT-57` R3).
pub fn compute_always_on_budget_tokens(repo_root: &Path) -> Result<AlwaysOnBudgetSummary> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let root_agents = repo_root.join("AGENTS.md");
    if root_agents.is_file() {
        paths.push(root_agents);
    }
    let dot_agents = repo_root.join(".agents").join("AGENTS.md");
    if dot_agents.is_file() {
        paths.push(dot_agents);
    }
    let rules_dir = repo_root.join(".agents").join("rules");
    if rules_dir.is_dir() {
        let mut rule_files: Vec<PathBuf> = fs::read_dir(&rules_dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md"))
            .collect();
        rule_files.sort();
        paths.extend(rule_files);
    }

    let mut files = Vec::with_capacity(paths.len());
    let mut total_bytes = 0usize;
    for path in paths {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let content = fs::read_to_string(&path).with_context(|| {
            format!(
                "Failed reading Always-On governance rule `{}`",
                path.display()
            )
        })?;
        let loc = content.lines().count();
        let bytes = content.len();
        total_bytes += bytes;
        files.push((path, rel, loc, bytes, bytes.div_ceil(4)));
    }
    let total_tokens = total_bytes.div_ceil(4);
    Ok(AlwaysOnBudgetSummary {
        files,
        total_bytes,
        total_tokens,
    })
}

/// Deterministic input metrics for computing real worktree `rubric_score` (`WT-57` R2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealRubricMetrics {
    /// False for `UNINITIALIZED` / `PREPARED_LESSONS_INJECTED` cards that have not passed audit.
    pub has_verified_audit: bool,
    /// Number of C3 adversarial review rounds that returned `REJECTED_P0_P1` (`-15` each).
    pub c3_rejected_rounds: u32,
    /// Whether the incremental mutation gate ever failed during this WT (`-20` once).
    pub mutation_gate_ever_failed: bool,
    /// Whether the bounded runtime soak gate ever failed during this WT (`-25` once).
    pub soak_gate_ever_failed: bool,
    /// Count of other late Layer 2..4 `BLOCKED` defects excluding mutation/soak (`-10` each).
    pub other_late_layer2_4_blocked_count: u32,
    /// Count of remaining `DEGRADED` findings (`-5` each).
    pub remaining_degraded_count: u32,
}

/// Computes the deterministic, non-overlapping real `rubric_score` bounded in `0..=100` (`WT-57` R2).
/// Never assigns fake `100` to unverified worktrees (`!has_verified_audit => 0`).
pub fn compute_real_rubric_score(metrics: &RealRubricMetrics) -> u32 {
    if !metrics.has_verified_audit {
        return 0;
    }
    let mut penalty = metrics.c3_rejected_rounds.saturating_mul(15);
    if metrics.mutation_gate_ever_failed {
        penalty = penalty.saturating_add(20);
    }
    if metrics.soak_gate_ever_failed {
        penalty = penalty.saturating_add(25);
    }
    penalty = penalty.saturating_add(metrics.other_late_layer2_4_blocked_count.saturating_mul(10));
    penalty = penalty.saturating_add(metrics.remaining_degraded_count.saturating_mul(5));
    100u32.saturating_sub(penalty).min(100)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GateHistoryEvent {
    wt_id: String,
    gate_name: String,
    passed: bool,
    detail: String,
    recorded_epoch_secs: u64,
}

fn gate_history_path(repo_root: &Path, wt_id: &str) -> PathBuf {
    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    repo_root
        .join(".harness")
        .join(format!("gate_history_{wt_slug}.jsonl"))
}

/// Appends a single gate execution outcome (`mutation_gate`, `soak_gate`, `layer2_4_audit`) to
/// `.harness/gate_history_<wt_slug>.jsonl` so real rubric scoring preserves historical failures (`H7`).
pub fn record_gate_history_event(
    repo_root: &Path,
    wt_id: &str,
    gate_name: &str,
    passed: bool,
    detail: &str,
) -> Result<()> {
    let path = gate_history_path(repo_root, wt_id);
    if repo_root.join(".git").exists() {
        let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
        let rel = format!(".harness/gate_history_{wt_slug}.jsonl");
        let ignored = Command::new("git")
            .current_dir(repo_root)
            .args(["check-ignore", "-q", &rel])
            .status()
            .is_ok_and(|s| s.success());
        if !ignored {
            return Ok(());
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let event = GateHistoryEvent {
        wt_id: wt_id.to_string(),
        gate_name: gate_name.to_string(),
        passed,
        detail: detail.chars().take(240).collect(),
        recorded_epoch_secs: now_secs,
    };
    let line = serde_json::to_string(&event)?;
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(f, "{line}")?;
    Ok(())
}

fn count_c3_rejected_rounds(repo_root: &Path, wt_id: &str) -> u32 {
    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    let path = repo_root
        .join(".harness")
        .join(format!("c3_rounds_{wt_slug}.jsonl"));
    let Ok(raw) = fs::read_to_string(&path) else {
        return 0;
    };
    let mut rejected = 0u32;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
            && val
                .get("verdict")
                .and_then(|v| v.as_str())
                .is_some_and(|v| v.eq_ignore_ascii_case("REJECTED_P0_P1"))
        {
            rejected = rejected.saturating_add(1);
        }
    }
    rejected
}

fn read_gate_history_flags(repo_root: &Path, wt_id: &str) -> (bool, bool, u32) {
    let path = gate_history_path(repo_root, wt_id);
    let Ok(raw) = fs::read_to_string(&path) else {
        return (false, false, 0);
    };
    let mut mutation_failed = false;
    let mut soak_failed = false;
    let mut other_blocked_events = 0u32;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<GateHistoryEvent>(trimmed)
            && !ev.passed
        {
            match ev.gate_name.as_str() {
                "mutation_gate" => mutation_failed = true,
                "soak_gate" => soak_failed = true,
                "layer2_4_blocked" => {
                    other_blocked_events = other_blocked_events.saturating_add(1);
                }
                _ => {}
            }
        }
    }
    (mutation_failed, soak_failed, other_blocked_events)
}

/// Evaluates the authoritative real `rubric_score` for a worktree from `.harness/c3_rounds_<wt>.jsonl`,
/// `.harness/gate_history_<wt>.jsonl`, and current `AuditFinding` entries (`WT-57` R2 / `H3` / `H7`).
pub fn evaluate_worktree_real_rubric(
    repo_root: &Path,
    wt_id: &str,
    has_verified_audit: bool,
    findings_opt: Option<&[AuditFinding]>,
) -> u32 {
    if !has_verified_audit {
        return 0;
    }
    let c3_rejected_rounds = count_c3_rejected_rounds(repo_root, wt_id);
    let (mut mutation_gate_ever_failed, mut soak_gate_ever_failed, history_other_blocked) =
        read_gate_history_flags(repo_root, wt_id);

    let loaded_findings: Vec<AuditFinding> = if findings_opt.is_none() {
        let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
        let findings_path = repo_root
            .join("docs")
            .join("reports")
            .join(format!("audit_findings_{wt_slug}.json"));
        fs::read_to_string(&findings_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|val| val.get("findings").cloned())
            .and_then(|arr| serde_json::from_value::<Vec<AuditFinding>>(arr).ok())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let active_findings = findings_opt.unwrap_or(&loaded_findings);

    let mut current_other_blocked = 0u32;
    let mut remaining_degraded = 0u32;
    for f in active_findings {
        let rid = f.rule_id.to_ascii_uppercase();
        match f.severity {
            FindingSeverity::Blocked => {
                if rid.contains("MUTATION") {
                    mutation_gate_ever_failed = true;
                } else if rid.contains("SOAK") {
                    soak_gate_ever_failed = true;
                } else {
                    current_other_blocked = current_other_blocked.saturating_add(1);
                }
            }
            FindingSeverity::Degraded
                if f.waiver_ticket
                    .as_deref()
                    .is_none_or(|w| w.trim().is_empty()) =>
            {
                remaining_degraded = remaining_degraded.saturating_add(1);
            }
            FindingSeverity::Verified | FindingSeverity::Degraded | FindingSeverity::Unverified => {
            }
        }
    }

    let metrics = RealRubricMetrics {
        has_verified_audit: true,
        c3_rejected_rounds,
        mutation_gate_ever_failed,
        soak_gate_ever_failed,
        other_late_layer2_4_blocked_count: history_other_blocked.max(current_other_blocked),
        remaining_degraded_count: remaining_degraded,
    };
    compute_real_rubric_score(&metrics)
}

/// Fail-closed validator rejecting severity literals (`HIGH`, `MEDIUM`, `LOW`, `CRITICAL`)
/// or empty strings in `harness.lessons_learned` `title` or `summary` (`WT-57` R2 / `H4`).
pub fn validate_lesson_title_and_summary(
    title: &str,
    summary: &str,
) -> std::result::Result<(), String> {
    let normalize = |raw: &str| {
        raw.trim()
            .trim_matches('`')
            .trim_matches('*')
            .trim()
            .to_ascii_uppercase()
    };
    let forbidden = ["HIGH", "MEDIUM", "LOW", "CRITICAL"];
    let t_norm = normalize(title);
    if t_norm.is_empty() || forbidden.contains(&t_norm.as_str()) {
        return Err(format!(
            "[LESSON_INVALID_TITLE] Lesson title `{}` is empty or a forbidden severity literal.",
            title.trim()
        ));
    }
    let s_norm = normalize(summary);
    if s_norm.is_empty() || forbidden.contains(&s_norm.as_str()) {
        return Err(format!(
            "[LESSON_INVALID_SUMMARY] Lesson summary `{}` is empty or a forbidden severity literal.",
            summary.trim()
        ));
    }
    Ok(())
}

/// Deterministically classifies a `DefectRegistryEntry` into `(detected_stage, root_cause_bucket)`
/// matching the PostgreSQL `CHECK` constraints in `sql/06_harness_v2_escape_telemetry.sql` (`WT-57` R2).
pub fn classify_defect_stage_and_bucket(
    defect: &DefectRegistryEntry,
) -> (&'static str, &'static str) {
    const STAGE_RULES: &[(&[&str], &str)] = &[
        (&["soak", "clockdrift"], "RUNTIME_SOAK"),
        (&["mutation", "mutants"], "MUTATION_GATE"),
        (&["c3", "arbiter", "reviewer"], "C3_ARBITER"),
        (&["pre-commit", "pre_commit"], "PRE_COMMIT"),
        (&["post_seal", "escaped"], "POST_SEAL_ESCAPE"),
        (&["live_runtime", "production"], "LIVE_RUNTIME"),
    ];
    const BUCKET_RULES: &[(&[&str], &str)] = &[
        (&["synthetic", "mock"], "SYNTHETIC_FALLBACK"),
        (&["hardcod", "literal"], "HARDCODED_CONST"),
        (&["fail_open", "fail-open"], "FAIL_OPEN"),
        (&["unwired", "dead_code"], "UNWIRED_CODE"),
        (&["weak_test", "vacuous"], "WEAK_TEST"),
        (&["async", "tokio", "timeout"], "ASYNC_IO"),
        (&["ssot", "drift", "schema"], "SSOT_DRIFT"),
    ];
    let combined = format!(
        "{} {} {}",
        defect.symptom, defect.root_cause, defect.fix_applied
    )
    .to_ascii_lowercase();
    let stage = STAGE_RULES
        .iter()
        .find(|(keys, _)| keys.iter().any(|k| combined.contains(k)))
        .map_or("LOCAL_AUDIT", |(_, label)| *label);
    let bucket = BUCKET_RULES
        .iter()
        .find(|(keys, _)| keys.iter().any(|k| combined.contains(k)))
        .map_or("GOVERNANCE", |(_, label)| *label);
    (stage, bucket)
}

/// Builds an idempotent SQL upsert into `harness.known_tech_debt` (`WT-57` R2).
pub fn sync_known_tech_debt_sql(
    project_id: &str,
    file_path: &str,
    category: &str,
    severity: &str,
    description: &str,
    planned_wt: &str,
) -> String {
    let esc = |s: &str| s.replace('\'', "''");
    let safe_proj = match project_id.trim() {
        "harness-flow" | "nautilus-rust-v2" | "shared" => project_id.trim(),
        _ => "harness-flow",
    };
    let safe_sev = match severity.trim().to_ascii_uppercase().as_str() {
        "P0" => "P0",
        "P1" => "P1",
        "P2" => "P2",
        "HIGH" => "HIGH",
        "MEDIUM" => "MEDIUM",
        "LOW" => "LOW",
        _ => "P2",
    };
    let cat_safe: String = if category.trim().is_empty() {
        "TECH_DEBT".to_string()
    } else {
        category.trim().chars().take(64).collect()
    };
    let file_safe = if file_path.trim().is_empty() {
        "repo-wide"
    } else {
        file_path.trim()
    };
    let desc_safe = if description.trim().is_empty() {
        "Unspecified technical debt item"
    } else {
        description.trim()
    };
    let planned_safe: String = planned_wt.trim().chars().take(32).collect();
    format!(
        "INSERT INTO harness.known_tech_debt (project_id, file_path, category, severity, description, status, planned_wt) \
         VALUES ('{}', '{}', '{}', '{}', '{}', 'OPEN', '{}') \
         ON CONFLICT (project_id, file_path, category, description) DO UPDATE SET \
         severity = EXCLUDED.severity, \
         planned_wt = CASE WHEN EXCLUDED.planned_wt <> '' THEN EXCLUDED.planned_wt ELSE harness.known_tech_debt.planned_wt END;",
        esc(safe_proj),
        esc(file_safe),
        esc(&cat_safe),
        safe_sev,
        esc(desc_safe),
        esc(&planned_safe),
    )
}

#[derive(Debug, Clone)]
struct DebtInventoryRow {
    debt_id: String,
    severity: String,
    status: String,
    file_path: String,
    category: String,
    planned_wt: String,
    description: String,
}

fn format_debt_inventory_report(
    project_id: &str,
    in_wt_defects: &[(String, String, String, String)],
    known_debt: &[DebtInventoryRow],
) -> String {
    let mut out = String::new();
    out.push_str(
        "================================================================================\n",
    );
    out.push_str(&format!(
        "📋 HARNESS-V2 DEBT & DEFECT INVENTORY (`{project_id}`)\n"
    ));
    out.push_str(
        "================================================================================\n",
    );
    out.push_str(&format!(
        "1. [IN-WT DEFECTS] ({} active/recent defect record(s) in defect_registry)\n",
        in_wt_defects.len()
    ));
    if in_wt_defects.is_empty() {
        out.push_str("   • None recorded.\n");
    } else {
        for (wt_id, stage, bucket, summary) in in_wt_defects {
            out.push_str(&format!("   • [{wt_id}] ({stage} / {bucket}) {summary}\n"));
        }
    }
    out.push_str(&format!(
        "\n2. [KNOWN REPO-WIDE TECH DEBT] ({} item(s) in harness.known_tech_debt)\n",
        known_debt.len()
    ));
    if known_debt.is_empty() {
        out.push_str("   • Zero open repo-wide tech debt items.\n");
    } else {
        for row in known_debt {
            let planned = if row.planned_wt.is_empty() {
                "UNSCHEDULED"
            } else {
                row.planned_wt.as_str()
            };
            out.push_str(&format!(
                "   • [#{}][{}][{}] {} ({}) -> target={}: {}\n",
                row.debt_id,
                row.severity,
                row.status,
                row.file_path,
                row.category,
                planned,
                row.description
            ));
        }
    }
    out.push_str(
        "================================================================================",
    );
    out
}

/// Executes `harness-rust.cmd --debt-inventory` separating `In-WT Defects` from `Known Repo-Wide Tech Debt` (`WT-57` R2).
pub fn run_debt_inventory_command(config: &HarnessRuntimeConfig) -> Result<()> {
    let project_id = config.repo.project_id.as_str();
    let esc_proj = project_id.replace('\'', "''");
    let pg = PgExecutor::new(config.pg.clone());

    let mut in_wt_defects: Vec<(String, String, String, String)> = Vec::new();
    let defects_sql = format!(
        "SELECT wt_id || ' | ' || COALESCE(detected_stage, 'LOCAL_AUDIT') || ' | ' || COALESCE(root_cause_bucket, 'GOVERNANCE') || ' | ' || LEFT(last_error_summary, 120) \
         FROM harness.defect_registry WHERE project_id = '{esc_proj}' ORDER BY updated_at DESC LIMIT 25;"
    );
    if let Ok(raw) = pg.exec_sql(&defects_sql) {
        for line in raw.lines() {
            let parts: Vec<&str> = line.split(" | ").collect();
            if parts.len() >= 4 {
                in_wt_defects.push((
                    parts[0].trim().to_string(),
                    parts[1].trim().to_string(),
                    parts[2].trim().to_string(),
                    parts[3].trim().to_string(),
                ));
            }
        }
    } else {
        for d in load_defect_registry(&config.repo.repo_root) {
            let (stage, bucket) = classify_defect_stage_and_bucket(&d);
            in_wt_defects.push((
                d.wt_id,
                stage.to_string(),
                bucket.to_string(),
                d.symptom.chars().take(120).collect(),
            ));
        }
    }

    let mut known_debt: Vec<DebtInventoryRow> = Vec::new();
    let debt_sql = format!(
        "SELECT debt_id::text || ' | ' || severity || ' | ' || status || ' | ' || file_path || ' | ' || category || ' | ' || COALESCE(planned_wt, '') || ' | ' || LEFT(description, 140) \
         FROM harness.known_tech_debt WHERE project_id = '{esc_proj}' AND status <> 'RESOLVED' ORDER BY debt_id DESC LIMIT 50;"
    );
    if let Ok(raw) = pg.exec_sql(&debt_sql) {
        for line in raw.lines() {
            let parts: Vec<&str> = line.split(" | ").collect();
            if parts.len() >= 7 {
                known_debt.push(DebtInventoryRow {
                    debt_id: parts[0].trim().to_string(),
                    severity: parts[1].trim().to_string(),
                    status: parts[2].trim().to_string(),
                    file_path: parts[3].trim().to_string(),
                    category: parts[4].trim().to_string(),
                    planned_wt: parts[5].trim().to_string(),
                    description: parts[6].trim().to_string(),
                });
            }
        }
    }

    println!(
        "{}",
        format_debt_inventory_report(project_id, &in_wt_defects, &known_debt)
    );
    Ok(())
}

fn clean_conversation_id(raw: Option<&str>) -> Option<String> {
    const SENTINELS: [&str; 3] = ["cli-direct", "maker-unspecified", "unknown"];
    let val = raw?.trim();
    if val.is_empty() || SENTINELS.iter().any(|s| val.eq_ignore_ascii_case(s)) {
        return None;
    }
    Some(val.to_string())
}

fn read_json_conversation_id(path: &Path, keys: &[&str]) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let val = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    for key in keys {
        if let Some(found) = clean_conversation_id(val.get(*key).and_then(|v| v.as_str())) {
            return Some(found);
        }
    }
    None
}

/// Resolves the active session `conversationId` in strict deterministic priority order (`WT-57` R4):
/// 1. `HARNESS_CONVERSATION_ID` env var
/// 2. `<repo_root>/.harness/session_verify_state.json`
/// 3. `<repo_root>/task_contract.json` (`conversation_id`)
/// 4. `<main_root>/.harness/session_verify_state.json`
///
/// Rejects sentinel IDs (`"cli-direct"`, `"maker-unspecified"`, `"unknown"`, empty).
pub fn resolve_active_conversation_id(repo_root: &Path, main_root: &Path) -> Option<String> {
    if let Ok(env_id) = std::env::var("HARNESS_CONVERSATION_ID")
        && let Some(valid) = clean_conversation_id(Some(&env_id))
    {
        return Some(valid);
    }
    resolve_conversation_id_from_files(repo_root, main_root)
}

fn resolve_conversation_id_from_files(repo_root: &Path, main_root: &Path) -> Option<String> {
    let session_keys = ["conversation_id", "conversationId"];
    let wt_session = repo_root.join(".harness").join("session_verify_state.json");
    if let Some(id) = read_json_conversation_id(&wt_session, &session_keys) {
        return Some(id);
    }
    let contract_path = repo_root.join("task_contract.json");
    if let Some(id) = read_json_conversation_id(&contract_path, &session_keys) {
        return Some(id);
    }
    if main_root != repo_root {
        let main_session = main_root.join(".harness").join("session_verify_state.json");
        if let Some(id) = read_json_conversation_id(&main_session, &session_keys) {
            return Some(id);
        }
    }
    None
}

/// Returns `true` when the changed file set touches a runtime-critical crate or SQL migration
/// requiring the staging E2E bounded soak gate (`WT-57` R1).
pub fn diff_requires_runtime_soak(changed_paths: &[String]) -> bool {
    const SOAK_PREFIXES: [&str; 5] = [
        "crates/nautilus-rust-node/",
        "crates/module-a-data-plane/",
        "crates/module-d-telemetry/",
        "crates/module-e-risk-recon/",
        "sql/",
    ];
    changed_paths.iter().any(|p| {
        let norm = p.trim().replace('\\', "/");
        let norm = norm.trim_start_matches("./");
        SOAK_PREFIXES.iter().any(|prefix| norm.starts_with(prefix))
    })
}

/// Configuration for a bounded staging E2E runtime soak execution (`WT-57` R1 / `H2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SoakGateConfig {
    wt_id: String,
    session_id: String,
    port: u16,
    duration_secs: u64,
    node_role: String,
    live_orders_enabled: bool,
    telegram_broadcast_enabled: bool,
    shared_live_db: bool,
}

/// Outcome of `execute_bounded_runtime_soak_gate` (`WT-57` R1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoakGateReport {
    /// `true` iff build, HTTP auth/health probes, log scan, DB drift check, and cleanup all passed.
    pub passed: bool,
    /// Fail-closed machine-readable block reason when `!passed`.
    pub blocked_code: Option<String>,
    /// Concise human-readable summary of the soak verification result.
    pub summary: String,
    /// Number of temporary soak rows cleaned from `:5442`.
    pub cleaned_rows: usize,
}

#[derive(Debug, Clone)]
struct SoakExecutionCapture {
    health_status: u16,
    health_body: String,
    cash_flow_status: u16,
    cash_flow_body: String,
    process_logs: String,
    db_container_logs: String,
    live_production_drift_rows: usize,
    cleaned_rows: usize,
}

trait SoakRunner {
    fn execute_soak(&self, cfg: &SoakGateConfig) -> Result<SoakExecutionCapture>;
}

fn validate_soak_role_and_bounds(
    cfg: &SoakGateConfig,
) -> std::result::Result<(), (String, String)> {
    if !(MIN_SOAK_DURATION_SECS..=MAX_SOAK_DURATION_SECS).contains(&cfg.duration_secs) {
        return Err((
            "RUNTIME_SOAK_INVALID_BOUNDS".to_string(),
            format!(
                "Soak duration {}s outside allowed bounds {}..={}s.",
                cfg.duration_secs, MIN_SOAK_DURATION_SECS, MAX_SOAK_DURATION_SECS
            ),
        ));
    }
    if cfg.port == 0 || cfg.port == 8089 {
        return Err((
            "RUNTIME_SOAK_LIVE_PORT_COLLISION".to_string(),
            format!(
                "Soak port {} must be a dedicated non-zero ephemeral loopback port (not live 8089).",
                cfg.port
            ),
        ));
    }
    if cfg.live_orders_enabled {
        return Err((
            "RUNTIME_SOAK_LIVE_ORDERS_FORBIDDEN".to_string(),
            "NAUTILUS_LIVE_ORDERS_ENABLED must be false during staging soak.".to_string(),
        ));
    }
    if cfg.telegram_broadcast_enabled {
        return Err((
            "RUNTIME_SOAK_TELEGRAM_FORBIDDEN".to_string(),
            "TELEGRAM_BROADCAST_ENABLED must be false during staging soak.".to_string(),
        ));
    }
    if cfg.shared_live_db && cfg.node_role.eq_ignore_ascii_case("LIVE_UNIFIED_HOT_PATH") {
        return Err((
            "RUNTIME_SOAK_LIVE_ROLE_COLLISION".to_string(),
            "Refusing LIVE_UNIFIED_HOT_PATH on shared :5442/:6389; must use RESEARCH_SHADOW_WORKER."
                .to_string(),
        ));
    }
    if !cfg.session_id.starts_with("harness_soak_") {
        return Err((
            "RUNTIME_SOAK_INVALID_SESSION_ID".to_string(),
            format!(
                "Soak session_id `{}` must start with `harness_soak_`.",
                cfg.session_id
            ),
        ));
    }
    Ok(())
}

fn scan_soak_logs_for_anomalies(combined_logs: &str) -> Option<String> {
    const ANOMALY_NEEDLES: [(&str, &str); 7] = [
        ("ClockDrift", "ClockDrift anomaly detected in soak logs"),
        (
            "password authentication failed",
            "PostgreSQL password authentication failed in soak logs",
        ),
        ("639.90", "Synthetic boot alert literal `639.90` detected"),
        ("90005.0", "Synthetic boot alert literal `90005.0` detected"),
        ("FATAL", "FATAL log entry detected in soak window"),
        (" ERROR ", "ERROR log entry detected in soak window"),
        ("ERROR:", "ERROR log entry detected in soak window"),
    ];
    for line in combined_logs.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        for (needle, reason) in ANOMALY_NEEDLES {
            if trimmed.contains(needle) {
                let preview: String = trimmed.chars().take(160).collect();
                return Some(format!("{reason}: `{preview}`"));
            }
        }
    }
    None
}

fn validate_soak_http_probe(
    health_status: u16,
    cash_flow_status: u16,
    cash_flow_body: &str,
) -> std::result::Result<(), (String, String)> {
    if health_status != 200 {
        return Err((
            "RUNTIME_SOAK_HEALTH_FAIL".to_string(),
            format!("GET /api/health returned HTTP {health_status} (expected 200)."),
        ));
    }
    if !matches!(cash_flow_status, 401 | 403) {
        return Err((
            "RUNTIME_SOAK_AUTH_FAIL_OPEN".to_string(),
            format!(
                "Unauthenticated POST /api/cash_flow returned HTTP {cash_flow_status} (expected 401/403)."
            ),
        ));
    }
    if cash_flow_body.contains("DASHBOARD_UI_DISABLED") {
        return Err((
            "RUNTIME_SOAK_UI_DISABLED_FALSE_403".to_string(),
            "POST /api/cash_flow returned 403 due to DASHBOARD_UI_DISABLED instead of operator auth gate."
                .to_string(),
        ));
    }
    Ok(())
}

fn evaluate_soak_with_runner(
    cfg: &SoakGateConfig,
    runner: &dyn SoakRunner,
) -> Result<SoakGateReport> {
    if let Err((code, summary)) = validate_soak_role_and_bounds(cfg) {
        return Ok(SoakGateReport {
            passed: false,
            blocked_code: Some(code),
            summary,
            cleaned_rows: 0,
        });
    }

    let capture = runner.execute_soak(cfg)?;

    if let Err((code, summary)) = validate_soak_http_probe(
        capture.health_status,
        capture.cash_flow_status,
        &capture.cash_flow_body,
    ) {
        return Ok(SoakGateReport {
            passed: false,
            blocked_code: Some(code),
            summary,
            cleaned_rows: capture.cleaned_rows,
        });
    }

    let combined_logs = format!("{}\n{}", capture.process_logs, capture.db_container_logs);
    if let Some(anomaly) = scan_soak_logs_for_anomalies(&combined_logs) {
        return Ok(SoakGateReport {
            passed: false,
            blocked_code: Some("RUNTIME_SOAK_ANOMALY_DETECTED".to_string()),
            summary: anomaly,
            cleaned_rows: capture.cleaned_rows,
        });
    }

    if capture.live_production_drift_rows > 0 {
        return Ok(SoakGateReport {
            passed: false,
            blocked_code: Some("SOAK_SESSION_ID_HARDCODE_DRIFT".to_string()),
            summary: format!(
                "Detected {} row(s) written with hardcoded session_id='live_production' during soak session `{}`.",
                capture.live_production_drift_rows, cfg.session_id
            ),
            cleaned_rows: capture.cleaned_rows,
        });
    }

    Ok(SoakGateReport {
        passed: true,
        blocked_code: None,
        summary: format!(
            "Bounded {}s soak on 127.0.0.1:{} PASSED (health=200, cash_flow={} auth-enforced, 0 log anomalies, 0 live_production drift, {} soak row(s) cleaned; health_len={}).",
            cfg.duration_secs,
            cfg.port,
            capture.cash_flow_status,
            capture.cleaned_rows,
            capture.health_body.len()
        ),
        cleaned_rows: capture.cleaned_rows,
    })
}

struct LiveSoakRunner<'a> {
    wt_dir: &'a Path,
    pg_cfg: &'a PgConnectionConfig,
    vault_root: PathBuf,
}

impl LiveSoakRunner<'_> {
    fn build_debug_binary(&self) -> Result<PathBuf> {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(self.wt_dir)
            .args(["build", "--bin", "nautilus-rust-node"]);
        let out = cmd
            .output()
            .context("Failed executing `cargo build --bin nautilus-rust-node`")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!(
                "[RUNTIME_SOAK_BUILD_FAIL] Debug build failed: {}",
                stderr.chars().take(400).collect::<String>()
            );
        }
        let target_base = std::env::var("CARGO_TARGET_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.wt_dir.join("target"));
        let bin_name = if cfg!(windows) {
            "nautilus-rust-node.exe"
        } else {
            "nautilus-rust-node"
        };
        let bin_path = target_base.join("debug").join(bin_name);
        if !bin_path.is_file() {
            anyhow::bail!(
                "[RUNTIME_SOAK_BINARY_MISSING] Debug binary not found at `{}`",
                bin_path.display()
            );
        }
        Ok(bin_path)
    }

    fn load_ram_vault_env(&self) -> BTreeMap<String, String> {
        let mut env_map = BTreeMap::new();
        let vault_file = self.vault_root.join("vault.enc");
        if vault_file.is_file()
            && let Ok(decrypted) = read_all_vault_secrets(&vault_file)
        {
            for (k, v) in decrypted {
                env_map.insert(k, v);
            }
            env_map.insert("AK_VAULT_ENFORCE_STAGE0".to_string(), "1".to_string());
            env_map.insert("AK_VAULT_INJECTED".to_string(), "1".to_string());
            env_map.insert(
                "AK_VAULT_SOURCE".to_string(),
                vault_file.to_string_lossy().to_string(),
            );
        }
        env_map
    }

    fn capture_container_logs(&self, since_epoch: u64) -> Result<String> {
        let mut logs = String::new();
        let since_arg = format!("{since_epoch}");
        for container in [
            self.pg_cfg.docker_container.as_str(),
            "nautilus-rust-v2-timescale",
        ] {
            let out = Command::new("docker")
                .args(["logs", "--since", &since_arg, container])
                .output()
                .with_context(|| {
                    format!("[RUNTIME_SOAK_DB_CONTAINER_MISSING] Failed invoking docker logs for `{container}`")
                })?;
            if !out.status.success() {
                anyhow::bail!(
                    "[RUNTIME_SOAK_DB_CONTAINER_MISSING] Required DB container `{container}` unavailable during soak window."
                );
            }
            logs.push_str(&String::from_utf8_lossy(&out.stdout));
            logs.push('\n');
            logs.push_str(&String::from_utf8_lossy(&out.stderr));
            logs.push('\n');
        }
        Ok(logs)
    }

    fn query_live_production_drift(&self, window_secs: u64) -> Result<usize> {
        let pg = PgExecutor::new(self.pg_cfg.clone());
        let sql = format!(
            "SELECT (\
                COALESCE((SELECT COUNT(*) FROM public.rejected_signals WHERE session_id = 'live_production' AND created_at >= NOW() - INTERVAL '{window_secs} seconds'), 0) + \
                COALESCE((SELECT COUNT(*) FROM public.strategy_sessions WHERE session_id = 'live_production' AND updated_at >= NOW() - INTERVAL '{window_secs} seconds'), 0)\
            )::text;"
        );
        let raw = pg.exec_sql(&sql).context(
            "[RUNTIME_SOAK_DB_DRIFT_QUERY_FAIL] Failed querying :5442 for session_id drift",
        )?;
        raw.trim().parse::<usize>().with_context(|| {
            format!("[RUNTIME_SOAK_DB_DRIFT_PARSE_FAIL] Unexpected drift count `{raw}`")
        })
    }

    fn cleanup_soak_rows(&self, session_id: &str) -> Result<usize> {
        let pg = PgExecutor::new(self.pg_cfg.clone());
        let esc = session_id.replace('\'', "''");
        let sql = format!(
            "WITH d1 AS (DELETE FROM public.rejected_signals WHERE session_id = '{esc}' RETURNING 1), \
                  d2 AS (DELETE FROM public.strategy_sessions WHERE session_id = '{esc}' RETURNING 1) \
             SELECT ((SELECT COUNT(*) FROM d1) + (SELECT COUNT(*) FROM d2))::text;"
        );
        let raw = pg
            .exec_sql(&sql)
            .context("[RUNTIME_SOAK_CLEANUP_FAIL] Failed cleaning temporary soak rows on :5442")?;
        raw.trim().parse::<usize>().with_context(|| {
            format!("[RUNTIME_SOAK_CLEANUP_PARSE_FAIL] Unexpected cleaned row count `{raw}`")
        })
    }
}

impl SoakRunner for LiveSoakRunner<'_> {
    fn execute_soak(&self, cfg: &SoakGateConfig) -> Result<SoakExecutionCapture> {
        let bin_path = self.build_debug_binary()?;
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut cmd = Command::new(&bin_path);
        cmd.current_dir(self.wt_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in self.load_ram_vault_env() {
            cmd.env(k, v);
        }
        cmd.env("NAUTILUS_EXECUTION_MODE", "DAEMON")
            .env("NAUTILUS_NODE_ROLE", &cfg.node_role)
            .env("NAUTILUS_OBSERVABILITY_PORT", cfg.port.to_string())
            .env("NAUTILUS_SESSION_ID", &cfg.session_id)
            .env("NAUTILUS_LIVE_ORDERS_ENABLED", "false")
            .env("TELEGRAM_BROADCAST_ENABLED", "false")
            .env("NAUTILUS_DASHBOARD_ENABLED", "true")
            .env("NAUTILUS_DASHBOARD_UI_ENABLED", "true")
            .env("NAUTILUS_VERIFY_LIVE_TCP", "1");

        let mut child = cmd
            .spawn()
            .with_context(|| format!("Failed spawning soak binary `{}`", bin_path.display()))?;

        let started = Instant::now();
        let soak_limit = Duration::from_secs(cfg.duration_secs);
        let mut health_status = 0u16;
        let mut health_body = String::new();
        let mut cash_flow_status = 0u16;
        let mut cash_flow_body = String::new();
        let health_req = format!(
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            cfg.port
        );
        let cf_payload =
            r#"{"cash_flow_id":"SOAK_PROBE","cash_flow_type":"DEPOSIT","amount_usd":0.0}"#;
        let cf_req = format!(
            "POST /api/cash_flow HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            cfg.port,
            cf_payload.len(),
            cf_payload
        );

        while started.elapsed() < soak_limit {
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            if health_status != 200
                && let Ok((code, body)) = send_bounded_http_request(cfg.port, health_req.as_bytes())
            {
                health_status = code;
                health_body = body;
            }
            if health_status == 200
                && cash_flow_status == 0
                && let Ok((code, body)) = send_bounded_http_request(cfg.port, cf_req.as_bytes())
            {
                cash_flow_status = code;
                cash_flow_body = body;
            }
            // Bounded poll interval inside explicit `soak_limit` (15..=20s) deadline loop.
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(Duration::from_millis(500));
        }

        if let Err(err) = child.kill() {
            eprintln!("⚠️ [SOAK_KILL_WARN] Child already exited before kill: {err}");
        }
        let output = child
            .wait_with_output()
            .context("Failed collecting bounded soak child output")?;
        let process_logs = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let db_container_logs = self.capture_container_logs(since_epoch)?;
        let live_production_drift_rows =
            self.query_live_production_drift(cfg.duration_secs + 10)?;
        let cleaned_rows = self.cleanup_soak_rows(&cfg.session_id)?;

        Ok(SoakExecutionCapture {
            health_status,
            health_body,
            cash_flow_status,
            cash_flow_body,
            process_logs,
            db_container_logs,
            live_production_drift_rows,
            cleaned_rows,
        })
    }
}

/// Persists `known_debt_candidates` from a C3 review receipt into `harness.known_tech_debt` (`WT-57` R2).
pub fn persist_c3_known_debt_candidates(
    config: &HarnessRuntimeConfig,
    candidates: &[AdversarialFinding],
) {
    if candidates.is_empty() || config.state_backend == StateBackend::FileOnly {
        return;
    }
    let pg = PgExecutor::new(config.pg.clone());
    let mut batch = String::from("BEGIN;\n");
    for debt in candidates {
        batch.push_str(&sync_known_tech_debt_sql(
            &config.repo.project_id,
            &debt.file_line,
            &debt.axis,
            &debt.severity,
            &debt.summary,
            "",
        ));
        batch.push('\n');
    }
    batch.push_str("COMMIT;\n");
    if let Err(err) = pg.exec_sql_batch(&batch) {
        eprintln!("⚠️ [KNOWN_DEBT_SYNC_WARN] Unable to persist known_debt_candidates: {err}");
    }
}

/// Runs the bounded runtime soak gate when `!is_harness_flow` and `git diff --name-only main...HEAD`
/// touches soak-critical runtime crates or SQL migrations (`WT-57` R1).
pub fn maybe_run_runtime_soak_for_diff(
    config: &HarnessRuntimeConfig,
    wt_dir: &Path,
    wt_id: &str,
) -> Result<Option<SoakGateReport>> {
    if config.repo.is_harness_flow {
        return Ok(None);
    }
    let changed: Vec<String> = Command::new("git")
        .current_dir(wt_dir)
        .args(["diff", "--name-only", "main...HEAD"])
        .output()
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !diff_requires_runtime_soak(&changed) {
        return Ok(None);
    }
    Ok(Some(execute_bounded_runtime_soak_gate(
        config, wt_dir, wt_id, 18089,
    )?))
}

/// Executes the Staging E2E Bounded Runtime Soak Gate (`15..=20s`) on target runtime repos (`WT-57` R1).
/// Persists the pass/fail event into `.harness/gate_history_<wt_slug>.jsonl` for real rubric scoring.
pub fn execute_bounded_runtime_soak_gate(
    config: &HarnessRuntimeConfig,
    wt_dir: &Path,
    wt_id: &str,
    port: u16,
) -> Result<SoakGateReport> {
    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    let cfg = SoakGateConfig {
        wt_id: wt_id.to_string(),
        session_id: format!("harness_soak_{wt_slug}"),
        port,
        duration_secs: DEFAULT_SOAK_DURATION_SECS,
        node_role: "RESEARCH_SHADOW_WORKER".to_string(),
        live_orders_enabled: false,
        telegram_broadcast_enabled: false,
        shared_live_db: true,
    };
    let runner = LiveSoakRunner {
        wt_dir,
        pg_cfg: &config.pg,
        vault_root: config.repo.vault_root.clone(),
    };
    let report = evaluate_soak_with_runner(&cfg, &runner)?;
    if let Err(err) =
        record_gate_history_event(wt_dir, wt_id, "soak_gate", report.passed, &report.summary)
    {
        eprintln!("⚠️ [GATE_HISTORY_WARN] Unable to persist soak gate history: {err}");
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSoakRunner {
        capture: SoakExecutionCapture,
    }

    impl SoakRunner for MockSoakRunner {
        fn execute_soak(&self, _cfg: &SoakGateConfig) -> Result<SoakExecutionCapture> {
            Ok(self.capture.clone())
        }
    }

    fn base_soak_cfg() -> SoakGateConfig {
        SoakGateConfig {
            wt_id: "WT-70".to_string(),
            session_id: "harness_soak_wt70".to_string(),
            port: 18089,
            duration_secs: 15,
            node_role: "RESEARCH_SHADOW_WORKER".to_string(),
            live_orders_enabled: false,
            telegram_broadcast_enabled: false,
            shared_live_db: true,
        }
    }

    fn clean_capture() -> SoakExecutionCapture {
        SoakExecutionCapture {
            health_status: 200,
            health_body: r#"{"status":"healthy"}"#.to_string(),
            cash_flow_status: 403,
            cash_flow_body: r#"{"error":"L5_FAIL_CLOSED_MISSING_UNLOCK_TOKEN"}"#.to_string(),
            process_logs: "INFO booted shadow worker cleanly".to_string(),
            db_container_logs: "LOG database system is ready".to_string(),
            live_production_drift_rows: 0,
            cleaned_rows: 0,
        }
    }

    #[test]
    fn test_wt57_soak_rubric_budget_and_watchdog_invariants() {
        // AC-WT57-01: Clean soak passes with 0 leaked rows
        let cfg = base_soak_cfg();
        let ok_rep = evaluate_soak_with_runner(
            &cfg,
            &MockSoakRunner {
                capture: clean_capture(),
            },
        )
        .expect("clean soak should evaluate");
        assert!(ok_rep.passed);
        assert!(ok_rep.blocked_code.is_none());
        assert_eq!(ok_rep.cleaned_rows, 0);

        // AC-WT57-01: ClockDrift in logs -> BLOCKED
        let mut drift_log = clean_capture();
        drift_log.process_logs = "WARN ClockDrift exceeded 500ms".to_string();
        let drift_rep = evaluate_soak_with_runner(&cfg, &MockSoakRunner { capture: drift_log })
            .expect("clock drift soak");
        assert!(!drift_rep.passed);
        assert_eq!(
            drift_rep.blocked_code.as_deref(),
            Some("RUNTIME_SOAK_ANOMALY_DETECTED")
        );

        // AC-WT57-01: Hardcoded session_id='live_production' -> BLOCKED
        let mut session_drift = clean_capture();
        session_drift.live_production_drift_rows = 2;
        let session_rep = evaluate_soak_with_runner(
            &cfg,
            &MockSoakRunner {
                capture: session_drift,
            },
        )
        .expect("session drift soak");
        assert!(!session_rep.passed);
        assert_eq!(
            session_rep.blocked_code.as_deref(),
            Some("SOAK_SESSION_ID_HARDCODE_DRIFT")
        );

        // H2: DASHBOARD_UI_DISABLED false 403 -> BLOCKED
        let mut ui_disabled = clean_capture();
        ui_disabled.cash_flow_body = r#"{"error":"DASHBOARD_UI_DISABLED"}"#.to_string();
        let ui_rep = evaluate_soak_with_runner(
            &cfg,
            &MockSoakRunner {
                capture: ui_disabled,
            },
        )
        .expect("ui disabled soak");
        assert!(!ui_rep.passed);
        assert_eq!(
            ui_rep.blocked_code.as_deref(),
            Some("RUNTIME_SOAK_UI_DISABLED_FALSE_403")
        );

        // H2: LIVE_UNIFIED_HOT_PATH on shared live DB -> BLOCKED before spawn
        let mut collision_cfg = base_soak_cfg();
        collision_cfg.node_role = "LIVE_UNIFIED_HOT_PATH".to_string();
        let col_rep = evaluate_soak_with_runner(
            &collision_cfg,
            &MockSoakRunner {
                capture: clean_capture(),
            },
        )
        .expect("role collision");
        assert!(!col_rep.passed);
        assert_eq!(
            col_rep.blocked_code.as_deref(),
            Some("RUNTIME_SOAK_LIVE_ROLE_COLLISION")
        );

        // AC-WT57-02: Real rubric score determinism & non-overlap
        let unverified = RealRubricMetrics::default();
        assert_eq!(compute_real_rubric_score(&unverified), 0);

        let clean_verified = RealRubricMetrics {
            has_verified_audit: true,
            ..Default::default()
        };
        assert_eq!(compute_real_rubric_score(&clean_verified), 100);

        // 1 C3 reject (-15) + 1 Layer 3 fail (-10) = 75
        let mixed = RealRubricMetrics {
            has_verified_audit: true,
            c3_rejected_rounds: 1,
            other_late_layer2_4_blocked_count: 1,
            ..Default::default()
        };
        assert_eq!(compute_real_rubric_score(&mixed), 75);

        // Full penalty stack clamps cleanly at 0
        let severe = RealRubricMetrics {
            has_verified_audit: true,
            c3_rejected_rounds: 3,
            mutation_gate_ever_failed: true,
            soak_gate_ever_failed: true,
            other_late_layer2_4_blocked_count: 4,
            remaining_degraded_count: 3,
        };
        assert_eq!(compute_real_rubric_score(&severe), 0);

        // Single mutation (-20), single soak (-25), single degraded (-5) => 50
        let targeted = RealRubricMetrics {
            has_verified_audit: true,
            c3_rejected_rounds: 0,
            mutation_gate_ever_failed: true,
            soak_gate_ever_failed: true,
            other_late_layer2_4_blocked_count: 0,
            remaining_degraded_count: 1,
        };
        assert_eq!(compute_real_rubric_score(&targeted), 50);
    }

    #[test]
    fn test_soak_role_bounds_http_and_log_scanner_branches() {
        let mut cfg = base_soak_cfg();
        cfg.duration_secs = 14;
        assert_eq!(
            validate_soak_role_and_bounds(&cfg).unwrap_err().0,
            "RUNTIME_SOAK_INVALID_BOUNDS"
        );
        cfg.duration_secs = 21;
        assert_eq!(
            validate_soak_role_and_bounds(&cfg).unwrap_err().0,
            "RUNTIME_SOAK_INVALID_BOUNDS"
        );
        cfg.duration_secs = 20;
        assert!(validate_soak_role_and_bounds(&cfg).is_ok());

        cfg.port = 8089;
        assert_eq!(
            validate_soak_role_and_bounds(&cfg).unwrap_err().0,
            "RUNTIME_SOAK_LIVE_PORT_COLLISION"
        );
        cfg.port = 0;
        assert_eq!(
            validate_soak_role_and_bounds(&cfg).unwrap_err().0,
            "RUNTIME_SOAK_LIVE_PORT_COLLISION"
        );
        cfg.port = 18089;

        cfg.live_orders_enabled = true;
        assert_eq!(
            validate_soak_role_and_bounds(&cfg).unwrap_err().0,
            "RUNTIME_SOAK_LIVE_ORDERS_FORBIDDEN"
        );
        cfg.live_orders_enabled = false;

        cfg.telegram_broadcast_enabled = true;
        assert_eq!(
            validate_soak_role_and_bounds(&cfg).unwrap_err().0,
            "RUNTIME_SOAK_TELEGRAM_FORBIDDEN"
        );
        cfg.telegram_broadcast_enabled = false;

        cfg.session_id = "live_production".to_string();
        assert_eq!(
            validate_soak_role_and_bounds(&cfg).unwrap_err().0,
            "RUNTIME_SOAK_INVALID_SESSION_ID"
        );

        // HTTP probe checks
        assert_eq!(
            validate_soak_http_probe(503, 403, "{}").unwrap_err().0,
            "RUNTIME_SOAK_HEALTH_FAIL"
        );
        assert_eq!(
            validate_soak_http_probe(200, 200, "{}").unwrap_err().0,
            "RUNTIME_SOAK_AUTH_FAIL_OPEN"
        );
        assert!(validate_soak_http_probe(200, 401, r#"{"error":"UNAUTHORIZED"}"#).is_ok());
        assert!(validate_soak_http_probe(200, 403, r#"{"error":"FORBIDDEN"}"#).is_ok());

        // Log anomaly needles
        assert!(scan_soak_logs_for_anomalies("INFO all systems nominal\n").is_none());
        assert!(scan_soak_logs_for_anomalies("2026 ERROR boom").is_some());
        assert!(scan_soak_logs_for_anomalies("ERROR: connection reset").is_some());
        assert!(scan_soak_logs_for_anomalies("FATAL: panic").is_some());
        assert!(scan_soak_logs_for_anomalies("password authentication failed for user").is_some());
        assert!(scan_soak_logs_for_anomalies("synthetic 639.90 alert").is_some());
        assert!(scan_soak_logs_for_anomalies("synthetic 90005.0 alert").is_some());

        // Diff trigger prefixes
        assert!(diff_requires_runtime_soak(&[
            "crates/nautilus-rust-node/src/main.rs".to_string()
        ]));
        assert!(diff_requires_runtime_soak(&[
            "sql/06_migration.sql".to_string()
        ]));
        assert!(!diff_requires_runtime_soak(&[
            "docs/specs/SPEC_WT57.md".to_string()
        ]));
    }

    #[test]
    fn test_lesson_validation_known_debt_budget_and_conversation_resolution() {
        // Lesson title/summary validation rejects severity literals
        for bad in ["HIGH", "`HIGH`", "**MEDIUM**", "low", "CRITICAL", "   "] {
            assert!(validate_lesson_title_and_summary(bad, "Valid summary text").is_err());
            assert!(validate_lesson_title_and_summary("Valid title", bad).is_err());
        }
        assert!(
            validate_lesson_title_and_summary(
                "Avoid Hardcoded Rubric Score",
                "Compute deterministic rubric score from real gate telemetry."
            )
            .is_ok()
        );

        let sample_defect = DefectRegistryEntry {
            wt_id: "WT-57".to_string(),
            failure_signature_hash: "deadbeef".to_string(),
            attempt_count: 1,
            symptom: "RUNTIME_SOAK ClockDrift synthetic fallback detected".to_string(),
            root_cause: "Synthetic clock value".to_string(),
            fix_applied: "Removed synthetic fallback".to_string(),
            lesson_candidate: "None".to_string(),
        };
        assert_eq!(
            classify_defect_stage_and_bucket(&sample_defect),
            ("RUNTIME_SOAK", "SYNTHETIC_FALLBACK")
        );
        let c3_defect = DefectRegistryEntry {
            symptom: "C3 arbiter rejected hardcoded constant".to_string(),
            root_cause: "Literal 100 in pg_store".to_string(),
            fix_applied: "Compute real rubric".to_string(),
            ..sample_defect.clone()
        };
        assert_eq!(
            classify_defect_stage_and_bucket(&c3_defect),
            ("C3_ARBITER", "HARDCODED_CONST")
        );
        let mut_defect = DefectRegistryEntry {
            symptom: "mutation gate found fail_open branch".to_string(),
            root_cause: "Missing boundary check".to_string(),
            fix_applied: "Added guard".to_string(),
            ..sample_defect
        };
        assert_eq!(
            classify_defect_stage_and_bucket(&mut_defect),
            ("MUTATION_GATE", "FAIL_OPEN")
        );

        // Known tech debt SQL builder + report formatting
        let sql = sync_known_tech_debt_sql(
            "harness-flow",
            "src/legacy.rs",
            "DEAD_CODE",
            "P2",
            "Unused helper",
            "WT-58",
        );
        assert!(sql.contains("INSERT INTO harness.known_tech_debt"));
        assert!(sql.contains("ON CONFLICT (project_id, file_path, category, description)"));
        assert!(sql.contains("'WT-58'"));

        let report = format_debt_inventory_report(
            "harness-flow",
            &[(
                "WT-57".to_string(),
                "LOCAL_AUDIT".to_string(),
                "SSOT_DRIFT".to_string(),
                "Duplicate budget fn".to_string(),
            )],
            &[DebtInventoryRow {
                debt_id: "1".to_string(),
                severity: "P2".to_string(),
                status: "OPEN".to_string(),
                file_path: "src/foo.rs".to_string(),
                category: "REFACTOR".to_string(),
                planned_wt: "WT-58".to_string(),
                description: "Split helper".to_string(),
            }],
        );
        assert!(report.contains("1. [IN-WT DEFECTS]"));
        assert!(report.contains("2. [KNOWN REPO-WIDE TECH DEBT]"));
        assert!(report.contains("Duplicate budget fn"));
        assert!(report.contains("Split helper"));

        // Tempdir tests for SSOT Always-On budget, conversation resolution, and gate history
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let tmp = std::env::temp_dir().join(format!("nrh_wt57_unit_{nonce}"));
        let rules_dir = tmp.join(".agents").join("rules");
        fs::create_dir_all(&rules_dir).expect("mkdir rules");
        fs::write(tmp.join("AGENTS.md"), "12345678").expect("write agents");
        fs::write(tmp.join(".agents").join("AGENTS.md"), "1234").expect("write dot agents");
        fs::write(rules_dir.join("r1.md"), "12345").expect("write r1");
        let summary = compute_always_on_budget_tokens(&tmp).expect("budget");
        assert_eq!(summary.files.len(), 3);
        assert_eq!(summary.total_bytes, 17);
        assert_eq!(summary.total_tokens, 5); // 17.div_ceil(4) == 5

        // Conversation ID resolution priority & sentinel-ID rejection
        assert!(resolve_conversation_id_from_files(&tmp, &tmp).is_none());
        fs::create_dir_all(tmp.join(".harness")).expect("mkdir .harness");
        fs::write(
            tmp.join(".harness").join("session_verify_state.json"),
            r#"{"conversation_id":"cli-direct"}"#,
        )
        .expect("write placeholder");
        assert!(resolve_conversation_id_from_files(&tmp, &tmp).is_none());
        fs::write(
            tmp.join("task_contract.json"),
            r#"{"conversation_id":"conv-from-contract-123"}"#,
        )
        .expect("write contract");
        assert_eq!(
            resolve_conversation_id_from_files(&tmp, &tmp).as_deref(),
            Some("conv-from-contract-123")
        );
        fs::write(
            tmp.join(".harness").join("session_verify_state.json"),
            r#"{"conversation_id":"conv-from-session-999"}"#,
        )
        .expect("write session");
        assert_eq!(
            resolve_conversation_id_from_files(&tmp, &tmp).as_deref(),
            Some("conv-from-session-999")
        );

        // Gate history + C3 rounds persistence & rubric evaluation
        record_gate_history_event(&tmp, "WT-57", "mutation_gate", false, "kill rate 70%")
            .expect("record mutation fail");
        record_gate_history_event(&tmp, "WT-57", "soak_gate", false, "soak drift")
            .expect("record soak fail");
        record_gate_history_event(&tmp, "WT-57", "layer2_4_blocked", false, "layer 3 fail")
            .expect("record layer2_4 fail");
        fs::write(
            tmp.join(".harness").join("c3_rounds_wt57.jsonl"),
            "{\"round\":1,\"verdict\":\"REJECTED_P0_P1\"}\n{\"round\":2,\"verdict\":\"APPROVED\"}\n",
        )
        .expect("write c3 rounds");
        // 100 - 15 (1 C3 reject) - 20 (mutation) - 25 (soak) - 10 (layer2_4) = 30
        assert_eq!(evaluate_worktree_real_rubric(&tmp, "WT-57", true, None), 30);
        assert_eq!(evaluate_worktree_real_rubric(&tmp, "WT-57", false, None), 0);

        // Findings override with unwaived + waived Degraded
        let findings = vec![
            AuditFinding {
                severity: FindingSeverity::Degraded,
                rule_id: "WATCHDOG_DEGRADED".to_string(),
                location: "watchdog".to_string(),
                message: "unbound".to_string(),
                waiver_ticket: None,
            },
            AuditFinding {
                severity: FindingSeverity::Degraded,
                rule_id: "WAIVED_ITEM".to_string(),
                location: "docs".to_string(),
                message: "waived".to_string(),
                waiver_ticket: Some("WT-58".to_string()),
            },
        ];
        // 30 - 5 (1 unwaived degraded) = 25
        assert_eq!(
            evaluate_worktree_real_rubric(&tmp, "WT-57", true, Some(&findings)),
            25
        );

        // Main-root fallback conversation ID & FileOnly debt inventory / known_debt noop
        let sub_wt = tmp.join("sub_wt");
        fs::create_dir_all(&sub_wt).expect("mkdir sub_wt");
        assert_eq!(
            resolve_conversation_id_from_files(&sub_wt, &tmp).as_deref(),
            Some("conv-from-session-999")
        );
        assert!(crate::learning_release::find_session_transcript("../escape").is_none());
        assert!(crate::learning_release::find_session_transcript("cli-direct").is_none());
        assert!(crate::learning_release::find_session_transcript("").is_none());

        // 6-column lesson scorecard parser rejects corrupted HIGH title/summary
        let corrupt_row =
            "| **`HL-001`** | `HARNESS_OS` | `HIGH` | `HIGH` | `HIGH` | Nguyên nhân: rule `x.rs` |";
        let corrupt_scored = crate::learning_release::score_single_lesson_row(corrupt_row, 0)
            .expect("6-col corrupt row parses");
        assert_eq!(corrupt_scored.root_cause_score, 0);
        let clean_row = "| **`HL-001`** | `HARNESS_OS` | `HIGH` | Clean Title | Nguyên nhân: lỗi đặt file `arch.rs` sai vị trí vượt quy định | Luôn đặt mã nguồn đúng repo `D:\\harness-flow` |";
        let clean_scored = crate::learning_release::score_single_lesson_row(clean_row, 0)
            .expect("6-col clean row parses");
        assert_eq!(clean_scored.root_cause_score, 25);
        assert_eq!(clean_scored.actionable_guard_score, 25);

        fs::remove_dir_all(&tmp).expect("cleanup temp dir");
    }
}
