//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Real `rubric_score`, `known_tech_debt` (`RC-0C`), Always-On budget SSOT & session binding (`GAP-H7`)
//! @q2_coupling: Upstream(lifecycle,runtime_gates,quality_audit,doct_scanner,learning_release,pg_store) -> Downstream(c3_evaluator,config,domain,pg_store,universal_gates)
//! @q3_bounds: Always-On <= 4000/3500 (`div_ceil(4)`); rubric 0..=100; fail-closed on PG, I/O, corrupt findings/JSONL, or severity-literal lessons
//! @q4_test: crates/nautilus-rust-harness/src/telemetry_soak_gate.rs::test_wt57_rubric_budget_and_watchdog_invariants

use crate::c3_evaluator::AdversarialFinding;
use crate::config::{HarnessRuntimeConfig, StateBackend};
use crate::domain::DefectRegistryEntry;
use crate::pg_store::{PgExecutor, load_defect_registry};
use crate::universal_gates::{AuditFinding, FindingSeverity};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard Always-On token ceiling.
pub const ALWAYS_ON_HARD_TOKEN_CEILING: usize = 4000;
/// Target Always-On token budget.
pub const ALWAYS_ON_TARGET_TOKEN_BUDGET: usize = 3500;

/// Canonical Always-On token budget summary.
#[derive(Debug, Clone)]
pub struct AlwaysOnBudgetSummary {
    /// Per-file `(path, rel, loc, bytes, tok)`.
    pub files: Vec<(PathBuf, String, usize, usize, usize)>,
    /// Total bytes.
    pub total_bytes: usize,
    /// Total tokens (`div_ceil(4)`).
    pub total_tokens: usize,
}

/// Computes SSOT Always-On token budget (`total_bytes.div_ceil(4)`).
pub fn compute_always_on_budget_tokens(root: &Path) -> Result<AlwaysOnBudgetSummary> {
    let mut ps: Vec<PathBuf> = ["AGENTS.md", ".agents/AGENTS.md"]
        .into_iter()
        .map(|r| root.join(r))
        .filter(|p| p.is_file())
        .collect();
    match fs::read_dir(root.join(".agents/rules")) {
        Ok(rd) => {
            let mut r = Vec::new();
            for e in rd {
                let p = e.context("Read `.agents/rules` entry")?.path();
                if p.is_file() && p.extension().is_some_and(|s| s == "md") {
                    r.push(p);
                }
            }
            r.sort();
            ps.extend(r);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("Read `.agents/rules`"),
    }
    let (mut files, mut total_bytes) = (Vec::with_capacity(ps.len()), 0usize);
    for p in ps {
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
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

/// Inputs for real `rubric_score`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealRubricMetrics {
    /// False if unverified.
    pub has_verified_audit: bool,
    /// C3 rejected (`-15`).
    pub c3_rejected_rounds: u32,
    /// Mutation failed (`-20`).
    pub mutation_gate_ever_failed: bool,
    /// Soak failed (`-25`).
    pub soak_gate_ever_failed: bool,
    /// Other L2..4 blocked (`-10`).
    pub other_late_layer2_4_blocked_count: u32,
    /// Remaining degraded (`-5`).
    pub remaining_degraded_count: u32,
}

/// Deterministic real `rubric_score` in `0..=100`.
pub fn compute_real_rubric_score(m: &RealRubricMetrics) -> u32 {
    if !m.has_verified_audit {
        return 0;
    }
    let p = m
        .c3_rejected_rounds
        .saturating_mul(15)
        .saturating_add(u32::from(m.mutation_gate_ever_failed) * 20)
        .saturating_add(u32::from(m.soak_gate_ever_failed) * 25)
        .saturating_add(m.other_late_layer2_4_blocked_count.saturating_mul(10))
        .saturating_add(m.remaining_degraded_count.saturating_mul(5));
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

fn slug(w: &str) -> String {
    w.to_ascii_lowercase().replace('-', "")
}

fn history_path(r: &Path, w: &str) -> Result<PathBuf> {
    let f = format!("gate_history_{}.jsonl", slug(w));
    let o = Command::new("git")
        .current_dir(r)
        .args(["rev-parse", "--git-dir"])
        .output()?;
    if !o.status.success() {
        anyhow::bail!("git rev-parse --git-dir failed");
    }
    let g = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim());
    let b = if g.is_absolute() { g } else { r.join(g) };
    Ok(b.join("harness_state").join(f))
}

/// Appends gate outcome to `<git-dir>/harness_state/gate_history_<wt>.jsonl`.
pub fn record_gate_history_event(r: &Path, w: &str, g: &str, ok: bool, d: &str) -> Result<()> {
    let p = history_path(r, w)?;
    if let Some(par) = p.parent() {
        fs::create_dir_all(par)?;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |x| x.as_secs());
    let ev = GateEvent {
        wt_id: w.into(),
        gate_name: g.into(),
        passed: ok,
        detail: d.chars().take(240).collect(),
        recorded_epoch_secs: ts,
    };
    let mut fh = OpenOptions::new().create(true).append(true).open(&p)?;
    writeln!(fh, "{}", serde_json::to_string(&ev)?)?;
    Ok(())
}

/// Records mutation-gate outcome (`passed = !blocked`).
pub fn record_mutation_gate_outcome(r: &Path, w: &str, fs_: &[AuditFinding]) -> Result<bool> {
    let blk = fs_.iter().any(|f| {
        f.severity == FindingSeverity::Blocked
            && f.rule_id.to_ascii_uppercase().contains("MUTATION")
    });
    let msg = if blk { "mut blocked" } else { "mut passed" };
    record_gate_history_event(r, w, "mutation_gate", !blk, msg)?;
    Ok(blk)
}

/// Records `layer2_4_blocked` if any non-mutation/non-soak `Blocked` finding exists.
pub fn record_layer2_4_blocked_if_any(r: &Path, w: &str, fs_: &[AuditFinding]) -> Result<bool> {
    let blk = fs_.iter().any(|f| {
        let id = f.rule_id.to_ascii_uppercase();
        f.severity == FindingSeverity::Blocked && !id.contains("MUTATION") && !id.contains("SOAK")
    });
    if blk {
        record_gate_history_event(r, w, "layer2_4_blocked", false, "l2_4 blocked")?;
    }
    Ok(blk)
}

fn read_opt(p: &Path) -> Result<Option<String>> {
    match fs::read_to_string(p) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("Read `{}`", p.display())),
    }
}

fn read_gate_flags(r: &Path, w: &str) -> Result<(bool, bool, u32)> {
    let Some(raw) = read_opt(&history_path(r, w)?)? else {
        return Ok((false, false, 0));
    };
    let (mut mf, mut sf, mut o) = (false, false, 0u32);
    for l in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let ev: GateEvent = serde_json::from_str(l).context("corrupt gate_history")?;
        if !ev.passed {
            match ev.gate_name.as_str() {
                "mutation_gate" => mf = true,
                "soak_gate" => sf = true,
                "layer2_4_blocked" => o = o.saturating_add(1),
                _ => {}
            }
        }
    }
    Ok((mf, sf, o))
}

fn read_c3_rej(r: &Path, sl: &str) -> Result<u32> {
    let Some(raw) = read_opt(&r.join(format!(".harness/c3_rounds_{sl}.jsonl")))? else {
        return Ok(0);
    };
    let mut n = 0u32;
    for l in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let v: serde_json::Value = serde_json::from_str(l).context("corrupt c3_rounds")?;
        if v.get("verdict")
            .and_then(|x| x.as_str())
            .is_some_and(|x| x.eq_ignore_ascii_case("REJECTED_P0_P1"))
        {
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

fn eval_rubric_inner(r: &Path, w: &str, f_opt: Option<&[AuditFinding]>) -> Result<u32> {
    let sl = slug(w);
    let loaded: Vec<AuditFinding>;
    let fs_ = match f_opt {
        Some(s) => s,
        None => {
            let p = r.join(format!("docs/reports/audit_findings_{sl}.json"));
            let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(p)?)?;
            if let Some(uv) = v.get("unverified_count")
                && uv.as_u64().is_none_or(|n| n > 0)
            {
                return Ok(0);
            }
            loaded = serde_json::from_value(v.get("findings").cloned().context("no findings")?)?;
            &loaded
        }
    };
    if fs_.is_empty() {
        return Ok(0);
    }
    let (c3, (mut mf, mut sf, ho)) = (read_c3_rej(r, &sl)?, read_gate_flags(r, w)?);
    let (mut co, mut dg) = (0u32, 0u32);
    for f in fs_ {
        let id = f.rule_id.to_ascii_uppercase();
        match f.severity {
            FindingSeverity::Blocked if id.contains("MUTATION") => mf = true,
            FindingSeverity::Blocked if id.contains("SOAK") => sf = true,
            FindingSeverity::Blocked => co = co.saturating_add(1),
            FindingSeverity::Degraded => dg = dg.saturating_add(1),
            FindingSeverity::Unverified => return Ok(0),
            FindingSeverity::Verified => {}
        }
    }
    Ok(compute_real_rubric_score(&RealRubricMetrics {
        has_verified_audit: true,
        c3_rejected_rounds: c3,
        mutation_gate_ever_failed: mf,
        soak_gate_ever_failed: sf,
        other_late_layer2_4_blocked_count: ho.max(co),
        remaining_degraded_count: dg,
    }))
}

/// Evaluates real `rubric_score`; fails closed to `0` on missing/corrupt findings or history.
pub fn evaluate_worktree_real_rubric(
    r: &Path,
    w: &str,
    verified: bool,
    f_opt: Option<&[AuditFinding]>,
) -> u32 {
    if !verified {
        return 0;
    }
    eval_rubric_inner(r, w, f_opt).unwrap_or(0)
}

/// Validates a `TRACE` `## [LESSON_CANDIDATES]` bullet fail-closed before persistence.
pub fn validate_trace_lesson_candidate(item: &str) -> Result<()> {
    let rest = item.split_once(':').map_or(item, |(_, b)| b).trim();
    let (t, s) = rest.split_once(':').map_or((rest, rest), |(a, b)| {
        (a.trim().trim_matches('*').trim(), b.trim())
    });
    validate_lesson_title_and_summary(t, s).map_err(anyhow::Error::msg)
}

/// Fail-closed validator rejecting severity literals or blank lesson fields.
pub fn validate_lesson_title_and_summary(t: &str, s: &str) -> std::result::Result<(), String> {
    const BAD: [&str; 4] = ["HIGH", "MEDIUM", "LOW", "CRITICAL"];
    let n = |x: &str| {
        x.trim()
            .trim_matches(['`', '*'])
            .trim()
            .to_ascii_uppercase()
    };
    if n(t).is_empty() || BAD.contains(&n(t).as_str()) {
        return Err(format!("[LESSON_INVALID_TITLE] `{}`", t.trim()));
    }
    if n(s).is_empty() || BAD.contains(&n(s).as_str()) {
        return Err(format!("[LESSON_INVALID_SUMMARY] `{}`", s.trim()));
    }
    Ok(())
}

/// Classifies `DefectRegistryEntry` into `(detected_stage, root_cause_bucket)`.
pub fn classify_defect_stage_and_bucket(d: &DefectRegistryEntry) -> (&'static str, &'static str) {
    const ST: &[(&[&str], &str)] = &[
        (&["soak", "clockdrift"], "RUNTIME_SOAK"),
        (&["mutation", "mutants"], "MUTATION_GATE"),
        (&["c3", "arbiter", "reviewer"], "C3_ARBITER"),
        (&["pre-commit", "pre_commit"], "PRE_COMMIT"),
        (&["post_seal", "escaped"], "POST_SEAL_ESCAPE"),
        (&["live_runtime", "production"], "LIVE_RUNTIME"),
    ];
    const BK: &[(&[&str], &str)] = &[
        (&["synthetic", "mock"], "SYNTHETIC_FALLBACK"),
        (&["hardcod", "literal"], "HARDCODED_CONST"),
        (&["fail_open", "fail-open"], "FAIL_OPEN"),
        (&["unwired", "dead_code"], "UNWIRED_CODE"),
        (&["weak_test", "vacuous"], "WEAK_TEST"),
        (&["async", "tokio", "timeout"], "ASYNC_IO"),
        (&["ssot", "drift", "schema"], "SSOT_DRIFT"),
    ];
    let txt = format!("{} {} {}", d.symptom, d.root_cause, d.fix_applied).to_ascii_lowercase();
    let pick = |opt: Option<&str>, rs: &[(&[&str], &'static str)], def: &'static str| {
        if let Some(t) = opt.map(str::trim) {
            if t.eq_ignore_ascii_case(def) {
                return def;
            }
            if let Some((_, v)) = rs.iter().find(|(_, v)| v.eq_ignore_ascii_case(t)) {
                return *v;
            }
        }
        rs.iter()
            .find(|(k, _)| k.iter().any(|w| txt.contains(w)))
            .map_or(def, |(_, v)| *v)
    };
    (
        pick(d.detected_stage.as_deref(), ST, "LOCAL_AUDIT"),
        pick(d.root_cause_bucket.as_deref(), BK, "GOVERNANCE"),
    )
}

/// Builds an idempotent SQL upsert into `harness.known_tech_debt`.
pub fn sync_known_tech_debt_sql(p: &str, f: &str, c: &str, sv: &str, d: &str, wt: &str) -> String {
    let e = |s: &str| s.replace('\'', "''");
    let p = match p.trim() {
        "nautilus-rust-v2" => "nautilus-rust-v2",
        "shared" => "shared",
        _ => "harness-flow",
    };
    let sv = match sv.trim().to_ascii_uppercase().as_str() {
        "P0" | "CRITICAL" => "P0",
        "P1" => "P1",
        "HIGH" => "HIGH",
        "MEDIUM" => "MEDIUM",
        "LOW" => "LOW",
        "P2" | "KNOWN_DEBT" => "P2",
        _ => "P2",
    };
    let c: String = match c.trim() {
        "" => "TECH_DEBT".into(),
        x => x.chars().take(64).collect(),
    };
    let f = match f.trim() {
        "" => "repo-wide",
        x => x,
    };
    let d = match d.trim() {
        "" => "Unspecified debt",
        x => x,
    };
    let w: String = wt.trim().chars().take(32).collect();
    let (ep, ef, ec, ed, ew) = (e(p), e(f), e(&c), e(d), e(&w));
    format!(
        "INSERT INTO harness.known_tech_debt (project_id,file_path,category,severity,description,status,planned_wt) VALUES ('{ep}','{ef}','{ec}','{sv}','{ed}','OPEN','{ew}') ON CONFLICT (project_id,file_path,category,description) DO UPDATE SET severity=EXCLUDED.severity,planned_wt=CASE WHEN EXCLUDED.planned_wt<>'' THEN EXCLUDED.planned_wt ELSE harness.known_tech_debt.planned_wt END;"
    )
}

fn format_debt_inventory(proj: &str, in_wt: &[String], debt: &[String]) -> String {
    let mut o = format!("=== HARNESS-V2 DEBT INVENTORY (`{proj}`) ===\n");
    for (h, rs) in [
        ("1. [IN-WT DEFECTS]", in_wt),
        ("2. [KNOWN REPO-WIDE TECH DEBT]", debt),
    ] {
        o.push_str(&format!("{h} ({})\n", rs.len()));
        for l in rs {
            o.push_str(&format!("   • {l}\n"));
        }
    }
    o
}

/// Executes `--debt-inventory` fail-closed on PG errors (`FileOnly` uses offline notice).
pub fn run_debt_inventory_command(cfg: &HarnessRuntimeConfig) -> Result<()> {
    let proj = cfg.repo.project_id.as_str();
    let (in_wt, debt) = if cfg.state_backend == StateBackend::FileOnly {
        let loc = load_defect_registry(&cfg.repo.repo_root)
            .into_iter()
            .map(|d| {
                let (st, bk) = classify_defect_stage_and_bucket(&d);
                let s: String = d.symptom.chars().take(120).collect();
                format!("[{}] ({st}/{bk}) {s}", d.wt_id)
            })
            .collect();
        (loc, vec!["[FILE_ONLY] known_tech_debt requires PG".into()])
    } else {
        let (ep, pg) = (proj.replace('\'', "''"), PgExecutor::new(cfg.pg.clone()));
        let ln = |r: String| {
            r.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect()
        };
        let dq = format!(
            "SELECT '['||wt_id||'] ('||COALESCE(detected_stage,'LOCAL_AUDIT')||'/'||COALESCE(root_cause_bucket,'GOVERNANCE')||') '||LEFT(last_error_summary,120) FROM harness.defect_registry WHERE project_id='{ep}' ORDER BY updated_at DESC LIMIT 25;"
        );
        let kq = format!(
            "SELECT '[#'||debt_id::text||']['||severity||']['||status||'] '||file_path||' ('||category||') target='||COALESCE(NULLIF(planned_wt,''),'UNSCHEDULED')||': '||LEFT(description,140) FROM harness.known_tech_debt WHERE project_id='{ep}' AND status<>'RESOLVED' ORDER BY debt_id DESC LIMIT 50;"
        );
        (
            ln(pg.exec_sql(&dq).context("defect_registry")?),
            ln(pg.exec_sql(&kq).context("known_tech_debt")?),
        )
    };
    print!("{}", format_debt_inventory(proj, &in_wt, &debt));
    Ok(())
}

fn clean_cid(raw: Option<&str>) -> Option<String> {
    let v = raw?.trim();
    let bad = ["cli-direct", "maker-unspecified", "unknown"];
    (!v.is_empty() && !bad.iter().any(|s| v.eq_ignore_ascii_case(s))).then(|| v.into())
}

fn read_json_cid(p: &Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(p).ok()?).ok()?;
    ["conversation_id", "conversationId"]
        .into_iter()
        .find_map(|k| clean_cid(v.get(k)?.as_str()))
}

/// Resolves active session `conversationId`: env -> wt -> contract -> main.
pub fn resolve_active_conversation_id(r: &Path, m: &Path) -> Option<String> {
    if let Ok(e) = std::env::var("HARNESS_CONVERSATION_ID")
        && let Some(v) = clean_cid(Some(&e))
    {
        return Some(v);
    }
    resolve_cid_from_files(r, m)
}

fn resolve_cid_from_files(r: &Path, m: &Path) -> Option<String> {
    let sv = ".harness/session_verify_state.json";
    read_json_cid(&r.join(sv))
        .or_else(|| read_json_cid(&r.join("task_contract.json")))
        .or_else(|| (m != r).then(|| read_json_cid(&m.join(sv))).flatten())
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
        let p = &cfg.repo.project_id;
        sql.push_str(&sync_known_tech_debt_sql(
            p,
            &d.file_line,
            &d.axis,
            &d.severity,
            &d.summary,
            "",
        ));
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
    use crate::config::{PgConnectionConfig, RepoContext};
    use crate::{learning_release as lr, lifecycle as lc, pg_store as ps};
    use FindingSeverity as F;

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

    fn af(s: F, id: &str) -> [AuditFinding; 1] {
        [AuditFinding {
            severity: s,
            rule_id: id.into(),
            location: "x".into(),
            message: "m".into(),
            waiver_ticket: None,
        }]
    }

    #[test]
    fn test_wt57_rubric_budget_and_watchdog_invariants() {
        assert_eq!(ALWAYS_ON_HARD_TOKEN_CEILING, 4000);
        assert_eq!(ALWAYS_ON_TARGET_TOKEN_BUDGET, 3500);
        let s = sync_known_tech_debt_sql;
        let q1 = s("bad", "", "", "KNOWN_DEBT", "O'B", "");
        let ks = [
            "'harness-flow'",
            "'repo-wide'",
            "'TECH_DEBT'",
            "'P2'",
            "'O''B'",
        ];
        for k in ks {
            assert!(q1.contains(k));
        }
        assert!(s("shared", "f", "C", "P0", " ", "W").contains("'Unspecified debt'"));
        assert!(s("nautilus-rust-v2", "a", "D", "CRITICAL", "F", "W").contains("'P0'"));
        let ps_ = [
            ("nautilus-rust-v2", "P1"),
            ("shared", "HIGH"),
            ("harness-flow", "MEDIUM"),
            ("harness-flow", "LOW"),
        ];
        for (p, sv) in ps_ {
            let q = s(p, "f", "C", sv, "d", "W");
            assert!(q.contains(&format!("'{p}'")) && q.contains(&format!("'{sv}'")));
        }
        assert!(s("harness-flow", "a", "D", "HIGH", "F", "W").contains("ON CONFLICT"));

        let c0 = |x| classify_defect_stage_and_bucket(&mk(x, None, None));
        let c1 = |x, a, b| classify_defect_stage_and_bucket(&mk(x, Some(a), Some(b)));
        assert_eq!(c0("generic"), ("LOCAL_AUDIT", "GOVERNANCE"));
        assert_eq!(c0("mutants weak_test"), ("MUTATION_GATE", "WEAK_TEST"));
        assert_eq!(c0("pre-commit fail_open"), ("PRE_COMMIT", "FAIL_OPEN"));
        assert_eq!(c0("live_runtime tokio"), ("LIVE_RUNTIME", "ASYNC_IO"));
        assert_eq!(c0("soak synthetic"), ("RUNTIME_SOAK", "SYNTHETIC_FALLBACK"));
        assert_eq!(c0("c3 hardcoded"), ("C3_ARBITER", "HARDCODED_CONST"));
        assert_eq!(c1("ssot drift", "X", "X"), ("LOCAL_AUDIT", "SSOT_DRIFT"));
        let pe = ("POST_SEAL_ESCAPE", "FAIL_OPEN");
        assert_eq!(c1("x", pe.0, pe.1), pe);

        let rb = |v, c3, mf, sf, o, dg| {
            compute_real_rubric_score(&RealRubricMetrics {
                has_verified_audit: v,
                c3_rejected_rounds: c3,
                mutation_gate_ever_failed: mf,
                soak_gate_ever_failed: sf,
                other_late_layer2_4_blocked_count: o,
                remaining_degraded_count: dg,
            })
        };
        assert_eq!(rb(false, 0, false, false, 0, 0), 0);
        assert_eq!(rb(true, 0, false, false, 0, 0), 100);
        assert_eq!(rb(true, 1, false, false, 1, 0), 75);
        assert_eq!(rb(true, 0, true, true, 0, 1), 50);
        assert_eq!(rb(true, 4, true, true, 4, 4), 0);

        let vld = validate_lesson_title_and_summary;
        let vt = validate_trace_lesson_candidate;
        for b in ["HIGH", "`HIGH`", "**MEDIUM**", "low", "CRITICAL", " "] {
            assert!(vld(b, "Ok").is_err() && vld("Ok", b).is_err());
        }
        assert!(vld("Title", "Summary").is_ok());
        let bls = [
            "**`HL-9`**: **HIGH**: HIGH",
            "**`HL-9`**: HIGH:",
            "**`HL-9`**: : HIGH",
            "**`HL-9`**: Title:",
        ];
        for bl in bls {
            assert!(vt(bl).is_err());
        }
        assert!(vt("**Rule (`L-1`)**: Guard DB.").is_ok());
        let inv = format_debt_inventory("harness-flow", &["d".into()], &["t".into()]);
        assert!(inv.contains("1. [IN-WT DEFECTS]") && inv.contains("2. [KNOWN REPO"));

        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| d.as_nanos());
        let tmp = std::env::temp_dir().join(format!("nrh_wt57_t_{ns}"));
        let wr = |rel: &str, c: &str| fs::write(tmp.join(rel), c).unwrap();
        let cab = compute_always_on_budget_tokens;
        fs::create_dir_all(tmp.join(".agents")).unwrap();
        wr(".agents/rules", "not-a-dir");
        assert!(cab(&tmp).is_err());
        fs::remove_file(tmp.join(".agents/rules")).unwrap();
        fs::create_dir_all(tmp.join(".agents/rules")).unwrap();
        wr("AGENTS.md", "12345678");
        wr(".agents/AGENTS.md", "1234");
        wr(".agents/rules/r1.md", "12345");
        wr(".agents/rules/skip.txt", "1234567890");
        let b = cab(&tmp).unwrap();
        assert_eq!((b.files.len(), b.total_bytes, b.total_tokens), (3, 17, 5));
        let bdir = tmp.join("b4k");
        fs::create_dir_all(&bdir).unwrap();
        fs::write(bdir.join("AGENTS.md"), "a".repeat(16000)).unwrap();
        assert!(!lr::audit_always_on_rules_entropy(&bdir).unwrap().blocked);
        fs::write(bdir.join("AGENTS.md"), "a".repeat(16008)).unwrap();
        assert!(lr::audit_always_on_rules_entropy(&bdir).unwrap().blocked);

        let ev = |v, f| evaluate_worktree_real_rubric(&tmp, "WT-57", v, f);
        let (rm, rl) = (record_mutation_gate_outcome, record_layer2_4_blocked_if_any);
        let (blk, unv) = (af(F::Blocked, "X"), af(F::Unverified, "X"));
        let (mblk, sblk) = (af(F::Blocked, "MUTATION_F"), af(F::Blocked, "SOAK_F"));
        let mver = af(F::Verified, "MUTATION_OK");
        assert!(record_gate_history_event(&tmp, "WT-57", "mutation_gate", false, "x").is_err());
        assert_eq!(ev(true, Some(&blk)), 0);
        let gi = Command::new("git")
            .current_dir(&tmp)
            .arg("init")
            .output()
            .unwrap();
        assert!(gi.status.success());
        let r0 = (
            ev(true, Some(&blk)),
            ev(true, Some(&mblk)),
            ev(true, Some(&sblk)),
        );
        let r1 = (ev(true, None), ev(true, Some(&[])), ev(true, Some(&unv)));
        assert_eq!((r0, r1), ((90, 80, 75), (0, 0, 0)));
        assert!(!rm(&tmp, "WT-57", &mver).unwrap());
        assert!(!rm(&tmp, "WT-57", &blk).unwrap());
        assert_eq!(ev(true, Some(&mver)), 100);
        assert!(!rl(&tmp, "WT-57", &mblk).unwrap());
        assert!(!rl(&tmp, "WT-57", &sblk).unwrap());
        assert_eq!(ev(true, Some(&mver)), 100);
        assert!(rm(&tmp, "WT-57", &mblk).unwrap());
        assert!(rl(&tmp, "WT-57", &blk).unwrap());
        assert_eq!(ev(true, Some(&mver)), 70);
        let gh = tmp.join(".git/harness_state/gate_history_wt57.jsonl");
        fs::remove_file(&gh).unwrap();
        fs::create_dir_all(tmp.join("docs/reports")).unwrap();
        fs::create_dir_all(tmp.join(".harness")).unwrap();
        let afp = "docs/reports/audit_findings_wt57.json";
        let uv1 = r#"{"unverified_count":1,"findings":[{"severity":"VERIFIED","rule_id":"A","location":"W","message":"1","waiver_ticket":null}]}"#;
        let bjs = [
            "{bad",
            "{}",
            r#"{"findings":"bad"}"#,
            r#"{"findings":[]}"#,
            uv1,
        ];
        for bj in bjs {
            wr(afp, bj);
            assert_eq!(ev(true, None), 0);
        }
        let okj = r#"{"unverified_count":0,"findings":[{"severity":"DEGRADED","rule_id":"A","location":"W","message":"1","waiver_ticket":"W"}]}"#;
        wr(afp, okj);
        for g in ["mutation_gate", "soak_gate", "layer2_4_blocked"] {
            record_gate_history_event(&tmp, "WT-57", g, false, "x").unwrap();
        }
        assert!(gh.is_file());
        let c3p = ".harness/c3_rounds_wt57.jsonl";
        wr(c3p, "{\"verdict\":\"REJECTED_P0_P1\"}\n");
        assert_eq!((ev(true, None), ev(false, None)), (25, 0));
        wr(c3p, "{bad\n");
        assert_eq!(ev(true, None), 0);
        fs::remove_file(tmp.join(c3p)).unwrap();
        fs::create_dir_all(tmp.join(c3p)).unwrap();
        assert_eq!(ev(true, None), 0);
        fs::remove_dir(tmp.join(c3p)).unwrap();
        fs::write(&gh, "{bad\n").unwrap();
        assert_eq!(ev(true, None), 0);

        let mut pg = PgConnectionConfig::from_env();
        pg.docker_container = "no_pg_wt57".into();
        let mut rp = RepoContext::from_repo_root(tmp.clone());
        rp.project_id = "harness-flow".into();
        rp.is_harness_flow = true;
        let mkc = |r, p, b| HarnessRuntimeConfig {
            repo: r,
            pg: p,
            state_backend: b,
            config_errors: vec![],
        };
        let (rdi, pc) = (run_debt_inventory_command, persist_c3_known_debt_candidates);
        let pgc = mkc(rp.clone(), pg.clone(), StateBackend::Postgres);
        assert!(rdi(&pgc).is_err());
        let fo = mkc(rp, pg, StateBackend::FileOnly);
        assert!(rdi(&fo).is_ok());
        let st_fo = ps::StateStore::new(&fo);
        let di = lc::try_handle_fast_cli_command(&fo, &st_fo, &["--debt-inventory".into()]);
        assert!(di.unwrap());
        let kd = AdversarialFinding {
            severity: "P2".into(),
            file_line: "a.rs:1".into(),
            axis: "x".into(),
            summary: "s".into(),
            remediation: "r".into(),
        };
        assert_eq!(pc(&fo, &[]).unwrap(), 0);
        assert_eq!(pc(&fo, std::slice::from_ref(&kd)).unwrap(), 0);
        assert_eq!(pc(&pgc, &[]).unwrap(), 0);
        assert!(pc(&pgc, &[kd]).is_err());
        let d0 = mk("x", Some(pe.0), Some(pe.1));
        let dsql = ps::build_sync_defect_registry_sql("harness-flow", &d0);
        assert!(dsql.contains("UPDATE harness.defect_registry") && dsql.contains(pe.0));
        let dc = ps::default_worktree_cards();
        assert!(
            dc.len() >= 2
                && dc
                    .iter()
                    .all(|c| !c.wt_id.is_empty() && c.rubric_score == 0)
        );
        let disc = ps::discover_and_create_worktree_card(&tmp, "WT-57").unwrap();
        assert!(disc.epoch.starts_with("epoch_") && disc.rubric_score == 0);

        let cid = |a: &Path| resolve_cid_from_files(a, &tmp);
        let sp = ".harness/session_verify_state.json";
        assert!(cid(&tmp).is_none());
        wr(sp, r#"{"conversation_id":"cli-direct"}"#);
        assert!(cid(&tmp).is_none());
        wr("task_contract.json", r#"{"conversation_id":"conv-1"}"#);
        assert_eq!(cid(&tmp).as_deref(), Some("conv-1"));
        wr(sp, r#"{"conversationId":"conv-2"}"#);
        let sub = tmp.join("sub");
        fs::create_dir_all(&sub).unwrap();
        assert_eq!(cid(&tmp).as_deref(), Some("conv-2"));
        assert_eq!(cid(&sub).as_deref(), Some("conv-2"));
        if std::env::var_os("HARNESS_CONVERSATION_ID").is_none() {
            let ac = resolve_active_conversation_id(&tmp, &tmp);
            assert_eq!(ac.as_deref(), Some("conv-2"));
        }
        for bc in ["", "cli-direct", "../x", "a/b", "C:evil", "."] {
            assert!(lr::find_session_transcript(bc).is_none());
        }
        let br = "| **`HL-001`** | `H` | `HIGH` | `HIGH` | `HIGH` | Nguyên nhân: `x.rs` |";
        let bl = lr::score_single_lesson_row(br, 0).unwrap();
        assert_eq!(bl.root_cause_score, 0);
        let gr = "| **`HL-001`** | `H` | `HIGH` | Clean | Nguyên nhân: lỗi đặt file `a.rs` sai vị trí vượt quy định | Luôn đặt mã nguồn đúng repo `D:\\harness-flow` |";
        let gl = lr::score_single_lesson_row(gr, 0).unwrap();
        assert_eq!((gl.root_cause_score, gl.actionable_guard_score), (25, 25));

        fs::create_dir_all(tmp.join("docs/traces")).unwrap();
        let tr = "## [LESSON_CANDIDATES]\n- **`HL-999`**: **HIGH**: HIGH\n";
        wr("docs/traces/TRACE_WT57.md", tr);
        assert!(lr::sync_lessons_and_handover_from_trace(&fo, "WT-57", 1, 0, 0.0).is_err());
        fs::remove_dir_all(&tmp).unwrap();
    }
}
