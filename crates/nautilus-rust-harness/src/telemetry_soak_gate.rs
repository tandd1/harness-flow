//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Real `rubric_score` & `known_tech_debt` (`RC-0C`), Always-On budget SSOT (`GAP-H7`), session `conversationId` binding (`R1` soak -> `WT-58`)
//! @q2_coupling: Upstream(lifecycle, runtime_gates, quality_audit, doct_scanner, learning_release, pg_store) -> Downstream(c3_evaluator, config, domain, pg_store, universal_gates)
//! @q3_bounds: Always-On <= 4000 hard / <= 3500 target (`total_bytes.div_ceil(4)`); `rubric_score` in `0..=100`; fail-closed on missing/corrupt findings, I/O error, or severity-literal lessons
//! @q4_test: crates/nautilus-rust-harness/src/telemetry_soak_gate.rs::test_wt57_rubric_budget_and_watchdog_invariants

use crate::c3_evaluator::AdversarialFinding;
use crate::config::{HarnessRuntimeConfig, StateBackend};
use crate::domain::DefectRegistryEntry;
use crate::pg_store::{PgExecutor, load_defect_registry};
use crate::universal_gates::{AuditFinding, FindingSeverity};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard Always-On context token ceiling (`WT-57` R3).
pub const ALWAYS_ON_HARD_TOKEN_CEILING: usize = 4000;
/// Target Always-On token budget (`WT-57` R5).
pub const ALWAYS_ON_TARGET_TOKEN_BUDGET: usize = 3500;

/// Canonical Always-On token budget summary.
#[derive(Debug, Clone)]
pub struct AlwaysOnBudgetSummary {
    /// Per-file `(path, rel_path, loc, bytes, est_tokens)`.
    pub files: Vec<(PathBuf, String, usize, usize, usize)>,
    /// Total raw bytes.
    pub total_bytes: usize,
    /// Total tokens (`total_bytes.div_ceil(4)`).
    pub total_tokens: usize,
}

/// Computes canonical SSOT Always-On token budget (`total_bytes.div_ceil(4)`).
pub fn compute_always_on_budget_tokens(root: &Path) -> Result<AlwaysOnBudgetSummary> {
    let mut paths: Vec<PathBuf> = ["AGENTS.md", ".agents/AGENTS.md"]
        .into_iter()
        .map(|r| root.join(r))
        .filter(|p| p.is_file())
        .collect();
    let rdir = root.join(".agents/rules");
    if rdir.is_dir() {
        let mut r: Vec<PathBuf> = fs::read_dir(&rdir)?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md"))
            .collect();
        r.sort();
        paths.extend(r);
    }
    let mut files = Vec::with_capacity(paths.len());
    let mut total_bytes = 0usize;
    for p in paths {
        let rel = p.strip_prefix(root).unwrap_or(&p);
        let rel = rel.to_string_lossy().replace('\\', "/");
        let t = fs::read_to_string(&p).with_context(|| format!("Read `{}`", p.display()))?;
        let b = t.len();
        total_bytes += b;
        files.push((p, rel, t.lines().count(), b, b.div_ceil(4)));
    }
    let total_tokens = total_bytes.div_ceil(4);
    Ok(AlwaysOnBudgetSummary {
        files,
        total_bytes,
        total_tokens,
    })
}

/// Deterministic inputs for real `rubric_score` (`WT-57` R2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealRubricMetrics {
    /// False for unverified cards.
    pub has_verified_audit: bool,
    /// C3 `REJECTED_P0_P1` rounds (`-15` each).
    pub c3_rejected_rounds: u32,
    /// Mutation gate ever failed (`-20` once).
    pub mutation_gate_ever_failed: bool,
    /// Soak gate ever failed (`-25` once).
    pub soak_gate_ever_failed: bool,
    /// Other late Layer 2..4 `BLOCKED` defects (`-10` each).
    pub other_late_layer2_4_blocked_count: u32,
    /// Remaining `DEGRADED` findings (`-5` each).
    pub remaining_degraded_count: u32,
}

/// Deterministic, non-overlapping real `rubric_score` in `0..=100`.
pub fn compute_real_rubric_score(m: &RealRubricMetrics) -> u32 {
    if !m.has_verified_audit {
        return 0;
    }
    let mut p = m.c3_rejected_rounds.saturating_mul(15);
    p = p.saturating_add(u32::from(m.mutation_gate_ever_failed) * 20);
    p = p.saturating_add(u32::from(m.soak_gate_ever_failed) * 25);
    p = p.saturating_add(m.other_late_layer2_4_blocked_count.saturating_mul(10));
    p = p.saturating_add(m.remaining_degraded_count.saturating_mul(5));
    100u32.saturating_sub(p).min(100)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GateEvent {
    wt_id: String,
    gate_name: String,
    passed: bool,
    detail: String,
    recorded_epoch_secs: u64,
}

fn wt_slug(wt_id: &str) -> String {
    wt_id.to_ascii_lowercase().replace('-', "")
}

fn gate_history_path(root: &Path, wt_id: &str) -> Result<PathBuf> {
    let f = format!("gate_history_{}.jsonl", wt_slug(wt_id));
    if !root.join(".git").exists() {
        return Ok(root.join(".harness").join(f));
    }
    let out = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--git-dir"])
        .output()?;
    if !out.status.success() {
        anyhow::bail!("git rev-parse --git-dir failed");
    }
    let gd = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let base = if gd.is_absolute() { gd } else { root.join(gd) };
    Ok(base.join("harness_state").join(f))
}

/// Appends one gate outcome to `<git-dir>/harness_state/gate_history_<wt>.jsonl`.
pub fn record_gate_history_event(
    root: &Path,
    wt_id: &str,
    gate_name: &str,
    passed: bool,
    detail: &str,
) -> Result<()> {
    let path = gate_history_path(root, wt_id)?;
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ev = GateEvent {
        wt_id: wt_id.into(),
        gate_name: gate_name.into(),
        passed,
        detail: detail.chars().take(240).collect(),
        recorded_epoch_secs: ts,
    };
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(f, "{}", serde_json::to_string(&ev)?)?;
    Ok(())
}

fn read_gate_flags(root: &Path, wt_id: &str) -> (bool, bool, u32) {
    let f = format!(".harness/gate_history_{}.jsonl", wt_slug(wt_id));
    let mut paths = vec![root.join(f)];
    if let Ok(p) = gate_history_path(root, wt_id)
        && !paths.contains(&p)
    {
        paths.push(p);
    }
    let (mut mf, mut sf, mut other) = (false, false, 0u32);
    for p in paths {
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        for l in raw.lines() {
            let Ok(ev) = serde_json::from_str::<GateEvent>(l.trim()) else {
                continue;
            };
            if !ev.passed {
                match ev.gate_name.as_str() {
                    "mutation_gate" => mf = true,
                    "soak_gate" => sf = true,
                    "layer2_4_blocked" => other = other.saturating_add(1),
                    _ => {}
                }
            }
        }
    }
    (mf, sf, other)
}

/// Evaluates real `rubric_score`; fails closed to `0` on missing/corrupt findings.
pub fn evaluate_worktree_real_rubric(
    root: &Path,
    wt_id: &str,
    has_verified_audit: bool,
    findings_opt: Option<&[AuditFinding]>,
) -> u32 {
    if !has_verified_audit {
        return 0;
    }
    let slug = wt_slug(wt_id);
    let loaded: Vec<AuditFinding>;
    let findings = if let Some(s) = findings_opt {
        s
    } else {
        let p = root.join(format!("docs/reports/audit_findings_{slug}.json"));
        let Ok(raw) = fs::read_to_string(&p) else {
            return 0;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return 0;
        };
        let Some(arr) = v.get("findings").cloned() else {
            return 0;
        };
        let Ok(parsed) = serde_json::from_value::<Vec<AuditFinding>>(arr) else {
            return 0;
        };
        loaded = parsed;
        &loaded
    };
    let mut c3_rej = 0u32;
    if let Ok(raw) = fs::read_to_string(root.join(format!(".harness/c3_rounds_{slug}.jsonl"))) {
        for l in raw.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(l.trim()) else {
                continue;
            };
            let hit = v
                .get("verdict")
                .and_then(|x| x.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("REJECTED_P0_P1"));
            if hit {
                c3_rej = c3_rej.saturating_add(1);
            }
        }
    }
    let (mut mf, mut sf, hist_other) = read_gate_flags(root, wt_id);
    let (mut cur_other, mut degraded) = (0u32, 0u32);
    for f in findings {
        let rid = f.rule_id.to_ascii_uppercase();
        match f.severity {
            FindingSeverity::Blocked if rid.contains("MUTATION") => mf = true,
            FindingSeverity::Blocked if rid.contains("SOAK") => sf = true,
            FindingSeverity::Blocked => cur_other = cur_other.saturating_add(1),
            FindingSeverity::Degraded => degraded = degraded.saturating_add(1),
            FindingSeverity::Verified | FindingSeverity::Unverified => {}
        }
    }
    compute_real_rubric_score(&RealRubricMetrics {
        has_verified_audit: true,
        c3_rejected_rounds: c3_rej,
        mutation_gate_ever_failed: mf,
        soak_gate_ever_failed: sf,
        other_late_layer2_4_blocked_count: hist_other.max(cur_other),
        remaining_degraded_count: degraded,
    })
}

/// Fail-closed validator rejecting severity literals or blank lesson fields.
pub fn validate_lesson_title_and_summary(
    title: &str,
    sum: &str,
) -> std::result::Result<(), String> {
    const BAD: [&str; 4] = ["HIGH", "MEDIUM", "LOW", "CRITICAL"];
    let norm = |s: &str| {
        s.trim()
            .trim_matches(|c| c == '`' || c == '*')
            .trim()
            .to_ascii_uppercase()
    };
    let (tn, sn) = (norm(title), norm(sum));
    if tn.is_empty() || BAD.contains(&tn.as_str()) {
        return Err(format!("[LESSON_INVALID_TITLE] `{}`", title.trim()));
    }
    if sn.is_empty() || BAD.contains(&sn.as_str()) {
        return Err(format!("[LESSON_INVALID_SUMMARY] `{}`", sum.trim()));
    }
    Ok(())
}

/// Classifies `DefectRegistryEntry` into `(detected_stage, root_cause_bucket)`.
pub fn classify_defect_stage_and_bucket(d: &DefectRegistryEntry) -> (&'static str, &'static str) {
    const STAGES: &[(&[&str], &str)] = &[
        (&["soak", "clockdrift"], "RUNTIME_SOAK"),
        (&["mutation", "mutants"], "MUTATION_GATE"),
        (&["c3", "arbiter", "reviewer"], "C3_ARBITER"),
        (&["pre-commit", "pre_commit"], "PRE_COMMIT"),
        (&["post_seal", "escaped"], "POST_SEAL_ESCAPE"),
        (&["live_runtime", "production"], "LIVE_RUNTIME"),
    ];
    const BUCKETS: &[(&[&str], &str)] = &[
        (&["synthetic", "mock"], "SYNTHETIC_FALLBACK"),
        (&["hardcod", "literal"], "HARDCODED_CONST"),
        (&["fail_open", "fail-open"], "FAIL_OPEN"),
        (&["unwired", "dead_code"], "UNWIRED_CODE"),
        (&["weak_test", "vacuous"], "WEAK_TEST"),
        (&["async", "tokio", "timeout"], "ASYNC_IO"),
        (&["ssot", "drift", "schema"], "SSOT_DRIFT"),
    ];
    let txt = format!("{} {} {}", d.symptom, d.root_cause, d.fix_applied).to_ascii_lowercase();
    let pick = |opt: Option<&str>, rules: &[(&[&str], &'static str)], def: &'static str| {
        opt.and_then(|s| {
            let t = s.trim();
            if t.eq_ignore_ascii_case(def) {
                Some(def)
            } else {
                rules
                    .iter()
                    .map(|(_, v)| *v)
                    .find(|v| v.eq_ignore_ascii_case(t))
            }
        })
        .or_else(|| {
            rules
                .iter()
                .find(|(k, _)| k.iter().any(|w| txt.contains(w)))
                .map(|(_, v)| *v)
        })
        .unwrap_or(def)
    };
    (
        pick(d.detected_stage.as_deref(), STAGES, "LOCAL_AUDIT"),
        pick(d.root_cause_bucket.as_deref(), BUCKETS, "GOVERNANCE"),
    )
}

/// Builds an idempotent SQL upsert into `harness.known_tech_debt`.
pub fn sync_known_tech_debt_sql(p: &str, f: &str, c: &str, sv: &str, d: &str, wt: &str) -> String {
    let e = |s: &str| s.replace('\'', "''");
    let p = ["harness-flow", "nautilus-rust-v2", "shared"]
        .into_iter()
        .find(|x| *x == p.trim())
        .unwrap_or("harness-flow");
    let sv = ["P0", "P1", "P2", "HIGH", "MEDIUM", "LOW"]
        .into_iter()
        .find(|x| x.eq_ignore_ascii_case(sv.trim()))
        .unwrap_or("P2");
    let c: String = if c.trim().is_empty() {
        "TECH_DEBT".into()
    } else {
        c.trim().chars().take(64).collect()
    };
    let f = if f.trim().is_empty() {
        "repo-wide"
    } else {
        f.trim()
    };
    let d = if d.trim().is_empty() {
        "Unspecified debt"
    } else {
        d.trim()
    };
    let w: String = wt.trim().chars().take(32).collect();
    let (ep, ef, ec, ed, ew) = (e(p), e(f), e(&c), e(d), e(&w));
    format!(
        "INSERT INTO harness.known_tech_debt (project_id,file_path,category,severity,description,status,planned_wt) VALUES ('{ep}','{ef}','{ec}','{sv}','{ed}','OPEN','{ew}') ON CONFLICT (project_id,file_path,category,description) DO UPDATE SET severity=EXCLUDED.severity,planned_wt=CASE WHEN EXCLUDED.planned_wt<>'' THEN EXCLUDED.planned_wt ELSE harness.known_tech_debt.planned_wt END;"
    )
}

fn format_debt_inventory(proj: &str, in_wt: &[String], debt: &[String]) -> String {
    let mut o = format!(
        "=== HARNESS-V2 DEBT INVENTORY (`{proj}`) ===\n1. [IN-WT DEFECTS] ({})\n",
        in_wt.len()
    );
    for l in in_wt {
        o.push_str(&format!("   • {l}\n"));
    }
    o.push_str(&format!(
        "2. [KNOWN REPO-WIDE TECH DEBT] ({})\n",
        debt.len()
    ));
    for l in debt {
        o.push_str(&format!("   • {l}\n"));
    }
    o
}

/// Executes `--debt-inventory` separating `In-WT Defects` vs `Known Repo-Wide Tech Debt`.
pub fn run_debt_inventory_command(cfg: &HarnessRuntimeConfig) -> Result<()> {
    let proj = cfg.repo.project_id.as_str();
    let ep = proj.replace('\'', "''");
    let pg = PgExecutor::new(cfg.pg.clone());
    let parse = |r: String| -> Vec<String> {
        r.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect()
    };
    let d_sql = format!(
        "SELECT '['||wt_id||'] ('||COALESCE(detected_stage,'LOCAL_AUDIT')||'/'||COALESCE(root_cause_bucket,'GOVERNANCE')||') '||LEFT(last_error_summary,120) FROM harness.defect_registry WHERE project_id='{ep}' ORDER BY updated_at DESC LIMIT 25;"
    );
    let in_wt = match pg.exec_sql(&d_sql) {
        Ok(raw) => parse(raw),
        Err(_) => load_defect_registry(&cfg.repo.repo_root)
            .into_iter()
            .map(|d| {
                let (st, bk) = classify_defect_stage_and_bucket(&d);
                let s: String = d.symptom.chars().take(120).collect();
                format!("[{}] ({st}/{bk}) {s}", d.wt_id)
            })
            .collect(),
    };
    let k_sql = format!(
        "SELECT '[#'||debt_id::text||']['||severity||']['||status||'] '||file_path||' ('||category||') target='||COALESCE(NULLIF(planned_wt,''),'UNSCHEDULED')||': '||LEFT(description,140) FROM harness.known_tech_debt WHERE project_id='{ep}' AND status<>'RESOLVED' ORDER BY debt_id DESC LIMIT 50;"
    );
    let debt = pg.exec_sql(&k_sql).map(parse).unwrap_or_default();
    print!("{}", format_debt_inventory(proj, &in_wt, &debt));
    Ok(())
}

fn clean_cid(raw: Option<&str>) -> Option<String> {
    let v = raw?.trim();
    let bad = ["cli-direct", "maker-unspecified", "unknown"];
    (!v.is_empty() && !bad.iter().any(|s| v.eq_ignore_ascii_case(s))).then(|| v.into())
}

fn read_json_cid(path: &Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    ["conversation_id", "conversationId"]
        .into_iter()
        .find_map(|k| clean_cid(v.get(k).and_then(|x| x.as_str())))
}

/// Resolves active session `conversationId`: env -> wt session -> contract -> main session.
pub fn resolve_active_conversation_id(repo_root: &Path, main_root: &Path) -> Option<String> {
    if let Ok(env_id) = std::env::var("HARNESS_CONVERSATION_ID")
        && let Some(valid) = clean_cid(Some(&env_id))
    {
        return Some(valid);
    }
    resolve_cid_from_files(repo_root, main_root)
}

fn resolve_cid_from_files(r: &Path, m: &Path) -> Option<String> {
    read_json_cid(&r.join(".harness/session_verify_state.json"))
        .or_else(|| read_json_cid(&r.join("task_contract.json")))
        .or_else(|| {
            (m != r)
                .then(|| read_json_cid(&m.join(".harness/session_verify_state.json")))
                .flatten()
        })
}

/// Persists `known_debt_candidates` from a C3 receipt into `harness.known_tech_debt`.
pub fn persist_c3_known_debt_candidates(
    cfg: &HarnessRuntimeConfig,
    items: &[AdversarialFinding],
) -> Result<usize> {
    if items.is_empty() || cfg.state_backend == StateBackend::FileOnly {
        return Ok(0);
    }
    let mut sql = String::from("BEGIN;\n");
    for d in items {
        let q = sync_known_tech_debt_sql(
            &cfg.repo.project_id,
            &d.file_line,
            &d.axis,
            &d.severity,
            &d.summary,
            "",
        );
        sql.push_str(&q);
        sql.push('\n');
    }
    sql.push_str("COMMIT;\n");
    PgExecutor::new(cfg.pg.clone())
        .exec_sql_batch(&sql)
        .context("persist known_debt")?;
    Ok(items.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(s: &str, st: Option<&str>, bk: Option<&str>) -> DefectRegistryEntry {
        DefectRegistryEntry {
            wt_id: "WT-57".into(),
            failure_signature_hash: "h".into(),
            attempt_count: 1,
            symptom: s.into(),
            root_cause: "r".into(),
            fix_applied: "f".into(),
            lesson_candidate: "l".into(),
            detected_stage: st.map(Into::into),
            root_cause_bucket: bk.map(Into::into),
        }
    }

    fn rub(v: bool, c3: u32, mf: bool, sf: bool, o: u32, dg: u32) -> u32 {
        compute_real_rubric_score(&RealRubricMetrics {
            has_verified_audit: v,
            c3_rejected_rounds: c3,
            mutation_gate_ever_failed: mf,
            soak_gate_ever_failed: sf,
            other_late_layer2_4_blocked_count: o,
            remaining_degraded_count: dg,
        })
    }

    #[test]
    fn test_wt57_rubric_budget_and_watchdog_invariants() {
        assert_eq!(ALWAYS_ON_HARD_TOKEN_CEILING, 4000);
        assert_eq!(ALWAYS_ON_TARGET_TOKEN_BUDGET, 3500);

        let q1 = sync_known_tech_debt_sql("bad", "", "", "X", "O'B", "");
        assert!(q1.contains("'harness-flow'"));
        assert!(q1.contains("'repo-wide'"));
        assert!(q1.contains("'TECH_DEBT'"));
        assert!(q1.contains("'P2'"));
        assert!(q1.contains("'O''B'"));
        let q2 = sync_known_tech_debt_sql("shared", "f.rs", "C", "P0", " ", "WT-58");
        assert!(q2.contains("'shared'") && q2.contains("'Unspecified debt'"));
        let q3 = sync_known_tech_debt_sql("harness-flow", "a.rs", "D", "P2", "Fix", "WT-58");
        assert!(q3.contains("ON CONFLICT (project_id,file_path,category,description)"));

        let c0 = |s| classify_defect_stage_and_bucket(&mk(s, None, None));
        let c1 = |s, a, b| classify_defect_stage_and_bucket(&mk(s, Some(a), Some(b)));
        assert_eq!(c0("generic"), ("LOCAL_AUDIT", "GOVERNANCE"));
        assert_eq!(c0("mutants weak_test"), ("MUTATION_GATE", "WEAK_TEST"));
        assert_eq!(c0("pre-commit fail_open"), ("PRE_COMMIT", "FAIL_OPEN"));
        assert_eq!(c0("live_runtime tokio"), ("LIVE_RUNTIME", "ASYNC_IO"));
        assert_eq!(c1("ssot drift", "X", "X"), ("LOCAL_AUDIT", "SSOT_DRIFT"));
        assert_eq!(c0("soak synthetic"), ("RUNTIME_SOAK", "SYNTHETIC_FALLBACK"));
        let e1 = c1("x", "POST_SEAL_ESCAPE", "FAIL_OPEN");
        assert_eq!(e1, ("POST_SEAL_ESCAPE", "FAIL_OPEN"));
        assert_eq!(c0("c3 hardcoded"), ("C3_ARBITER", "HARDCODED_CONST"));

        assert_eq!(rub(false, 0, false, false, 0, 0), 0);
        assert_eq!(rub(true, 0, false, false, 0, 0), 100);
        assert_eq!(rub(true, 1, false, false, 1, 0), 75);
        assert_eq!(rub(true, 0, true, true, 0, 1), 50);
        assert_eq!(rub(true, 4, true, true, 4, 4), 0);

        for bad in ["HIGH", "`HIGH`", "**MEDIUM**", "low", "CRITICAL", " "] {
            assert!(validate_lesson_title_and_summary(bad, "Ok").is_err());
            assert!(validate_lesson_title_and_summary("Ok", bad).is_err());
        }
        assert!(validate_lesson_title_and_summary("Title", "Summary").is_ok());

        let inv = format_debt_inventory("harness-flow", &["d".into()], &["t".into()]);
        assert!(inv.contains("1. [IN-WT DEFECTS]"));
        assert!(inv.contains("2. [KNOWN REPO-WIDE TECH DEBT]"));

        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let tmp = std::env::temp_dir().join(format!("nrh_wt57_t_{ns}"));
        fs::create_dir_all(tmp.join(".agents/rules")).unwrap();
        fs::write(tmp.join("AGENTS.md"), "12345678").unwrap();
        fs::write(tmp.join(".agents/AGENTS.md"), "1234").unwrap();
        fs::write(tmp.join(".agents/rules/r1.md"), "12345").unwrap();
        let b = compute_always_on_budget_tokens(&tmp).unwrap();
        assert_eq!(b.files.len(), 3);
        assert_eq!(b.total_bytes, 17);
        assert_eq!(b.total_tokens, 5);

        let ev = |v, f| evaluate_worktree_real_rubric(&tmp, "WT-57", v, f);
        let blk = [AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "X".into(),
            location: "x".into(),
            message: "m".into(),
            waiver_ticket: None,
        }];
        assert_eq!(ev(true, Some(&blk)), 90);
        assert_eq!(ev(true, None), 0);
        fs::create_dir_all(tmp.join("docs/reports")).unwrap();
        let fp = tmp.join("docs/reports/audit_findings_wt57.json");
        fs::write(&fp, "{bad").unwrap();
        assert_eq!(ev(true, None), 0);
        fs::write(&fp, "{}").unwrap();
        assert_eq!(ev(true, None), 0);
        fs::write(&fp, r#"{"findings":"bad"}"#).unwrap();
        assert_eq!(ev(true, None), 0);

        let deg = r#"{"findings":[{"severity":"DEGRADED","rule_id":"A","location":"W","message":"1","waiver_ticket":"W"}]}"#;
        fs::write(&fp, deg).unwrap();
        record_gate_history_event(&tmp, "WT-57", "mutation_gate", false, "70%").unwrap();
        record_gate_history_event(&tmp, "WT-57", "soak_gate", false, "drift").unwrap();
        record_gate_history_event(&tmp, "WT-57", "layer2_4_blocked", false, "l3").unwrap();
        let c3p = tmp.join(".harness/c3_rounds_wt57.jsonl");
        fs::write(&c3p, "{\"verdict\":\"REJECTED_P0_P1\"}\n").unwrap();
        assert_eq!(ev(true, None), 25);
        assert_eq!(ev(false, None), 0);

        let cid = |a: &Path| resolve_cid_from_files(a, &tmp);
        assert!(cid(&tmp).is_none());
        let sp = tmp.join(".harness/session_verify_state.json");
        fs::write(&sp, r#"{"conversation_id":"cli-direct"}"#).unwrap();
        assert!(cid(&tmp).is_none());
        fs::write(
            tmp.join("task_contract.json"),
            r#"{"conversation_id":"conv-1"}"#,
        )
        .unwrap();
        assert_eq!(cid(&tmp).as_deref(), Some("conv-1"));
        fs::write(&sp, r#"{"conversationId":"conv-2"}"#).unwrap();
        assert_eq!(cid(&tmp).as_deref(), Some("conv-2"));
        let sub = tmp.join("sub");
        fs::create_dir_all(&sub).unwrap();
        assert_eq!(cid(&sub).as_deref(), Some("conv-2"));
        for bad_cid in ["", "cli-direct", "../x", "a/b", "C:evil", "."] {
            assert!(crate::learning_release::find_session_transcript(bad_cid).is_none());
        }
        let bad_r =
            "| **`HL-001`** | `HARNESS_OS` | `HIGH` | `HIGH` | `HIGH` | Nguyên nhân: `x.rs` |";
        let s0 = crate::learning_release::score_single_lesson_row(bad_r, 0).unwrap();
        assert_eq!(s0.root_cause_score, 0);
        let ok_r = "| **`HL-001`** | `HARNESS_OS` | `HIGH` | Clean Title | Nguyên nhân: lỗi đặt file `arch.rs` sai vị trí vượt quy định | Luôn đặt mã nguồn đúng repo `D:\\harness-flow` |";
        let ok_l = crate::learning_release::score_single_lesson_row(ok_r, 0).unwrap();
        assert_eq!(ok_l.root_cause_score, 25);
        assert_eq!(ok_l.actionable_guard_score, 25);
        fs::remove_dir_all(&tmp).unwrap();
    }
}
