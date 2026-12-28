//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Real `rubric_score`, `known_tech_debt`, Always-On budget SSOT & session binding
//! @q2_coupling: Upstream(lifecycle,runtime_gates,quality_audit,doct_scanner,learning_release,pg_store) -> Downstream(c3_evaluator,config,domain,pg_store,universal_gates)
//! @q3_bounds: Always-On <= 4000/3500; rubric 0..=100; fail-closed on PG/I/O/corrupt JSONL/bad lessons
//! @q4_test: crates/nautilus-rust-harness/src/telemetry_soak_gate.rs::test_wt57_rubric_budget_and_watchdog_invariants

use crate::c3_evaluator::AdversarialFinding;
use crate::config::{HarnessRuntimeConfig, StateBackend};
use crate::domain::DefectRegistryEntry;
use crate::pg_store::{
    PgExecutor, StateStore, build_sync_defect_registry_sql, load_defect_registry,
    save_defect_registry, try_load_defect_registry,
};
use crate::universal_gates::{AuditFinding, FindingSeverity as F};
use crate::vault_crypto::compute_fnv1a64_hex;
use anyhow::{Context, Result};
use harness_core_pure::mutation_policy::{
    MutationCargoTargetFilter, crate_manifest_has_lib_target, extract_touched_crate_roots,
    is_rust_binary_entry_path, select_mutation_cargo_target_filter,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard Always-On ceiling.
pub const ALWAYS_ON_HARD_TOKEN_CEILING: usize = 4000;
/// Target Always-On budget.
pub const ALWAYS_ON_TARGET_TOKEN_BUDGET: usize = 3500;

/// Always-On budget summary.
#[derive(Debug, Clone)]
pub struct AlwaysOnBudgetSummary {
    /// Files.
    pub files: Vec<(PathBuf, String, usize, usize, usize)>,
    /// Bytes.
    pub total_bytes: usize,
    /// Tokens.
    pub total_tokens: usize,
}

/// Computes Always-On budget.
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
                let p = e.context("rules")?.path();
                if p.is_file() && p.extension().is_some_and(|s| s == "md") {
                    r.push(p);
                }
            }
            r.sort();
            ps.extend(r);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("rules"),
    }
    let (mut files, mut total_bytes) = (Vec::with_capacity(ps.len()), 0usize);
    for p in ps {
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let t = fs::read_to_string(&p).context("read")?;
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
    /// Verified.
    pub has_verified_audit: bool,
    /// C3 rej.
    pub c3_rejected_rounds: u32,
    /// Mut fail.
    pub mutation_gate_ever_failed: bool,
    /// Soak fail.
    pub soak_gate_ever_failed: bool,
    /// L2..4 blk.
    pub other_late_layer2_4_blocked_count: u32,
    /// Degraded.
    pub remaining_degraded_count: u32,
}

/// Deterministic real `rubric_score` (`0..=100`).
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
        anyhow::bail!("no git");
    }
    let g = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim());
    let b = if g.is_absolute() { g } else { r.join(g) };
    Ok(b.join("harness_state").join(f))
}

/// Appends gate outcome to git-dir history.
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

/// Records mutation-gate outcome.
pub fn record_mutation_gate_outcome(r: &Path, w: &str, fs_: &[AuditFinding]) -> Result<bool> {
    let blk = fs_
        .iter()
        .any(|f| f.severity == F::Blocked && f.rule_id.to_ascii_uppercase().contains("MUTATION"));
    let m = if blk { "blocked" } else { "ok" };
    record_gate_history_event(r, w, "mutation_gate", !blk, m)?;
    Ok(blk)
}

/// Records `layer2_4_blocked` if present.
pub fn record_layer2_4_blocked_if_any(r: &Path, w: &str, fs_: &[AuditFinding]) -> Result<bool> {
    let blk = fs_.iter().any(|f| {
        let id = f.rule_id.to_ascii_uppercase();
        f.severity == F::Blocked && !id.contains("MUTATION") && !id.contains("SOAK")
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
        Err(e) => Err(e).context("read"),
    }
}

fn read_gate_flags(r: &Path, w: &str) -> Result<(bool, bool, u32)> {
    let Some(raw) = read_opt(&history_path(r, w)?)? else {
        return Ok((false, false, 0));
    };
    let (mut mf, mut sf, mut o) = (false, false, 0u32);
    for l in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let ev: GateEvent = serde_json::from_str(l).context("bad gh")?;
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
        let v: serde_json::Value = serde_json::from_str(l).context("bad c3")?;
        let rej = v.get("verdict").and_then(|x| x.as_str());
        if rej.is_some_and(|x| x.eq_ignore_ascii_case("REJECTED_P0_P1")) {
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
            F::Blocked if id.contains("MUTATION") => mf = true,
            F::Blocked if id.contains("SOAK") => sf = true,
            F::Blocked => co = co.saturating_add(1),
            F::Degraded => dg = dg.saturating_add(1),
            F::Unverified => return Ok(0),
            F::Verified => {}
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

/// Evaluates real `rubric_score` (`0` on missing/corrupt).
pub fn evaluate_worktree_real_rubric(
    r: &Path,
    w: &str,
    v: bool,
    f_opt: Option<&[AuditFinding]>,
) -> u32 {
    if !v {
        return 0;
    }
    eval_rubric_inner(r, w, f_opt).unwrap_or(0)
}

/// Validates `TRACE` lesson bullet fail-closed.
pub fn validate_trace_lesson_candidate(item: &str) -> Result<()> {
    let r = item.split_once(':').map_or(item, |(_, b)| b).trim();
    let sp = r
        .split_once(':')
        .or_else(|| r.split_once(" — "))
        .or_else(|| r.split_once(" - "));
    let (t, s) = sp.map_or((r, r), |(a, b)| {
        (a.trim().trim_matches('*').trim(), b.trim())
    });
    validate_lesson_title_and_summary(t, s).map_err(anyhow::Error::msg)
}

/// Rejects severity-literal or blank lessons.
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

/// Extracts normalized crate names (`crates/<crate>/...`) from anchors and contract `allowed_paths` (`REQ-WT70-03`).
pub fn derive_affected_crates(anchors: &[String], allowed_paths: &[String]) -> Vec<String> {
    let mut crates = BTreeSet::new();
    for raw in anchors.iter().chain(allowed_paths.iter()) {
        let norm = raw.trim().replace('\\', "/");
        let trimmed = norm.trim_start_matches("./");
        if let Some(rest) = trimmed.strip_prefix("crates/")
            && let Some(name) = rest.split('/').next()
            && !name.is_empty()
            && name != "*"
            && name != "**"
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            crates.insert(name.to_string());
        }
    }
    crates.into_iter().collect()
}

/// Reads `allowed_paths` from `dir/task_contract.json` when present (`Some`), `None` when absent (`NotFound`); fails closed on I/O, corrupt JSON, or invalid `allowed_paths` (`REQ-WT70-03`).
fn read_contract_allowed_paths_opt(dir: &Path) -> Result<Option<Vec<String>>> {
    let p = dir.join("task_contract.json");
    let raw = match fs::read_to_string(&p) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("[CONTRACT_READ_ERR] Failed reading `{}`", p.display()));
        }
    };
    let val: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("[CONTRACT_JSON_CORRUPT] Corrupt JSON in `{}`", p.display()))?;
    let arr = val
        .get("allowed_paths")
        .and_then(|a| a.as_array())
        .with_context(|| {
            format!(
                "[CONTRACT_ALLOWED_PATHS_INVALID] Missing or non-array `allowed_paths` in `{}`",
                p.display()
            )
        })?;
    let mut paths = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().with_context(|| {
            format!(
                "[CONTRACT_ALLOWED_PATHS_INVALID] Non-string entry in `allowed_paths` in `{}`",
                p.display()
            )
        })?;
        paths.push(s.to_string());
    }
    Ok(Some(paths))
}

/// Reads `allowed_paths` from `dir/task_contract.json` when present (empty when absent); fails closed on I/O, corrupt JSON, or invalid `allowed_paths` (`REQ-WT70-03`).
pub(crate) fn read_contract_allowed_paths(dir: &Path) -> Result<Vec<String>> {
    Ok(read_contract_allowed_paths_opt(dir)?.unwrap_or_default())
}

/// Resolves `allowed_paths` from `trace_search_dir` when present (authoritative even if empty), falling back to `repo_root` only when absent (`REQ-WT70-03`).
pub(crate) fn resolve_contract_allowed_paths(
    trace_search_dir: Option<&Path>,
    repo_root: &Path,
) -> Result<Vec<String>> {
    if let Some(dir) = trace_search_dir
        && let Some(from_dir) = read_contract_allowed_paths_opt(dir)?
    {
        return Ok(from_dir);
    }
    read_contract_allowed_paths(repo_root)
}

/// Formats actionable open rule-graduation candidates from `docs/reports/rule_graduation_candidates.json` (`REQ-WT70-02`).
pub fn format_rule_graduation_candidates_summary(
    main_root: &Path,
    max_items: usize,
) -> Option<(usize, String)> {
    let p = main_root.join("docs/reports/rule_graduation_candidates.json");
    if !p.is_file() {
        return None;
    }
    let raw = match fs::read_to_string(&p) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("⚠️ [RULE_GRADUATION_READ_ERR] `{}`: {err}", p.display());
            return None;
        }
    };
    let val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("⚠️ [RULE_GRADUATION_JSON_CORRUPT] `{}`: {err}", p.display());
            return None;
        }
    };
    let cands: Vec<crate::learning_loop_engine::RuleGraduationCandidate> = match val
        .get("candidates")
        .cloned()
        .map(serde_json::from_value::<Vec<crate::learning_loop_engine::RuleGraduationCandidate>>)
        .transpose()
    {
        Ok(Some(v)) if !v.is_empty() => v,
        Ok(_) => return None,
        Err(err) => {
            eprintln!(
                "⚠️ [RULE_GRADUATION_SCHEMA_INVALID] `{}`: {err}",
                p.display()
            );
            return None;
        }
    };
    let mut out = format!(
        "🎓 [RULE_GRADUATION_CANDIDATES_OPEN]: {} recurring defect class(es) in `{}`:\n",
        cands.len(),
        p.display()
    );
    if let Some(raw_metrics) = val.get("shift_left_metrics").filter(|v| !v.is_null()) {
        match serde_json::from_value::<ShiftLeftMetrics>(raw_metrics.clone()) {
            Ok(m) => {
                if m.total_defects > 0 {
                    out.push_str(&format!(
                        "   📉 Shift-Left Metrics: Left-Catch={:.1}% ({}/{}) | Mean Stage={:.2}/7.0\n",
                        m.left_catch_ratio * 100.0,
                        m.left_caught_defects,
                        m.total_defects,
                        m.mean_detection_stage
                    ));
                }
            }
            Err(err) => {
                eprintln!(
                    "⚠️ [RULE_GRADUATION_SHIFT_LEFT_METRICS_INVALID] `{}`: {err}",
                    p.display()
                );
                return None;
            }
        }
    }
    for c in cands.iter().take(max_items) {
        let linked = if c.linked_lesson_ids.is_empty() {
            "none".to_string()
        } else {
            c.linked_lesson_ids.join(",")
        };
        let stage_suffix = if c.target_left_stage.trim().is_empty() {
            String::new()
        } else {
            format!(" [{}]", c.target_left_stage.trim())
        };
        let lane_suffix = if c.upgrade_lane.trim().is_empty() {
            String::new()
        } else {
            format!(" <{}>", c.upgrade_lane.trim())
        };
        out.push_str(&format!(
            "   • {} ({} WTs, {}x) -> {}{}{} | linked=[{}]\n",
            c.proposed_rule_id,
            c.distinct_wt_ids.len(),
            c.occurrence_count,
            c.recommended_gate_type,
            stage_suffix,
            lane_suffix,
            linked
        ));
        if !c.remediation_hint.trim().is_empty() {
            out.push_str(&format!("     ↳ Hint: {}\n", c.remediation_hint.trim()));
        }
    }
    Some((cands.len(), out))
}

/// Prints actionable open rule-graduation candidates from `docs/reports/rule_graduation_candidates.json` (`REQ-WT70-02`).
pub fn print_rule_graduation_candidates_summary(main_root: &Path, max_items: usize) -> usize {
    match format_rule_graduation_candidates_summary(main_root, max_items) {
        Some((count, rendered)) => {
            print!("{rendered}");
            count
        }
        None => 0,
    }
}

/// Builds idempotent SQL backfilling empty `source_anchors` on `VALID` engineering lessons scoped to `project_id` (`REQ-WT70-03`).
pub fn build_backfill_lesson_anchors_sql(
    project_id: &str,
    updates: &[(String, Vec<String>)],
) -> String {
    let mut sql = String::from("BEGIN;\n");
    let esc_proj = project_id.replace('\'', "''");
    for (lid, anchors) in updates {
        if anchors.is_empty() {
            continue;
        }
        let esc_id = lid.replace('\'', "''");
        let elems: Vec<String> = anchors
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "''")))
            .collect();
        let arr_sql = format!("ARRAY[{}]::text[]", elems.join(", "));
        sql.push_str(&format!(
            "UPDATE harness.lessons_learned SET source_anchors = {arr_sql}, updated_at = NOW() \
             WHERE lesson_id = '{esc_id}' AND domain = 'ENGINEERING' AND project_id = '{esc_proj}' \
             AND validity_state = 'VALID' AND cardinality(COALESCE(source_anchors, ARRAY[]::text[])) = 0;\n"
        ));
    }
    sql.push_str("COMMIT;");
    sql
}

/// Parses a CLI `--stage` value into a canonical `sql/06` `detected_stage` token (`REQ-WT70-05`, `L5_FAIL_CLOSED`).
pub fn parse_canonical_defect_stage(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "PRE_COMMIT" => Ok("PRE_COMMIT"),
        "LOCAL_AUDIT" | "PRE_SEAL" => Ok("LOCAL_AUDIT"),
        "MUTATION_GATE" => Ok("MUTATION_GATE"),
        "C3_ARBITER" => Ok("C3_ARBITER"),
        "RUNTIME_SOAK" => Ok("RUNTIME_SOAK"),
        "POST_SEAL_ESCAPE" | "POST_MERGE" => Ok("POST_SEAL_ESCAPE"),
        "LIVE_RUNTIME" | "RUNTIME" => Ok("LIVE_RUNTIME"),
        other => anyhow::bail!(
            "[DEFECT_INVALID_STAGE] Unsupported --stage `{other}`. Allowed: PRE_COMMIT, LOCAL_AUDIT (alias PRE_SEAL), MUTATION_GATE, C3_ARBITER, RUNTIME_SOAK, POST_SEAL_ESCAPE (alias POST_MERGE), LIVE_RUNTIME (alias RUNTIME)."
        ),
    }
}

/// Parses a CLI `--bucket` value into a canonical `sql/06` `root_cause_bucket` token (`REQ-WT70-05`, `L5_FAIL_CLOSED`).
pub fn parse_canonical_defect_bucket(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "SSOT_DRIFT" => Ok("SSOT_DRIFT"),
        "SYNTHETIC_FALLBACK" => Ok("SYNTHETIC_FALLBACK"),
        "HARDCODED_CONST" => Ok("HARDCODED_CONST"),
        "FAIL_OPEN" => Ok("FAIL_OPEN"),
        "WEAK_TEST" => Ok("WEAK_TEST"),
        "UNWIRED_CODE" => Ok("UNWIRED_CODE"),
        "ASYNC_IO" => Ok("ASYNC_IO"),
        "GOVERNANCE" => Ok("GOVERNANCE"),
        other => anyhow::bail!(
            "[DEFECT_INVALID_BUCKET] Unsupported --bucket `{other}`. Allowed: SSOT_DRIFT, SYNTHETIC_FALLBACK, HARDCODED_CONST, FAIL_OPEN, WEAK_TEST, UNWIRED_CODE, ASYNC_IO, GOVERNANCE."
        ),
    }
}

/// Classifies defect `(stage, bucket)`.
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
    let st = pick(d.detected_stage.as_deref(), ST, "LOCAL_AUDIT");
    let bk = pick(d.root_cause_bucket.as_deref(), BK, "GOVERNANCE");
    (st, bk)
}

/// Quantitative Shift-Left effectiveness telemetry derived from `defect_registry` (`REQ-WT71-05`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShiftLeftMetrics {
    /// Total defects evaluated.
    pub total_defects: usize,
    /// Defects caught at Stage 1 (`PRE_COMMIT`) or Stage 2 (`LOCAL_AUDIT` / `PRE_SEAL`).
    pub left_caught_defects: usize,
    /// Defects with missing or unrecognized `detected_stage`, never credited as early catches.
    #[serde(default)]
    pub unclassified_defects: usize,
    /// Fraction of defects caught at Stage 1-2 (`1.0` when empty; finite in `[0.0, 1.0]`).
    pub left_catch_ratio: f64,
    /// Mean detection stage rank over classified defects (`1.0` = `PRE_COMMIT`, `7.0` = `LIVE_RUNTIME`; `0.0` when none classified).
    pub mean_detection_stage: f64,
    /// Per-stage defect distribution (including `"UNCLASSIFIED"` for missing/unknown stages).
    pub stage_counts: BTreeMap<String, usize>,
}

/// Maps a canonical `sql/06` `detected_stage` token to its monotonic leftward rank `1..=7`,
/// returning `None` fail-closed for missing or unrecognized stage values (`REQ-WT71-05`).
pub fn defect_stage_rank(stage: &str) -> Option<u8> {
    match stage.trim().to_ascii_uppercase().as_str() {
        "PRE_COMMIT" => Some(1),
        "LOCAL_AUDIT" | "PRE_SEAL" => Some(2),
        "MUTATION_GATE" => Some(3),
        "C3_ARBITER" => Some(4),
        "RUNTIME_SOAK" => Some(5),
        "POST_SEAL_ESCAPE" | "POST_MERGE" => Some(6),
        "LIVE_RUNTIME" | "RUNTIME" => Some(7),
        _ => None,
    }
}

/// Computes finite bounded [`ShiftLeftMetrics`] over recorded defects (`REQ-WT71-05`, `L5_FAIL_CLOSED`).
///
/// Missing or unrecognized `detected_stage` values are recorded under `"UNCLASSIFIED"`
/// (`unclassified_defects`) and are never credited as Stage 1-2 `left_caught_defects`.
pub fn compute_shift_left_metrics(defects: &[DefectRegistryEntry]) -> ShiftLeftMetrics {
    let mut stage_counts = BTreeMap::new();
    let mut left_caught = 0usize;
    let mut classified = 0usize;
    let mut unclassified = 0usize;
    let mut rank_sum = 0usize;
    for d in defects {
        let parsed = d.detected_stage.as_deref().and_then(|raw| {
            let norm = raw.trim().to_ascii_uppercase();
            defect_stage_rank(&norm).map(|rank| (norm, rank))
        });
        if let Some((norm_stage, rank)) = parsed {
            *stage_counts.entry(norm_stage).or_insert(0) += 1;
            classified += 1;
            if rank <= 2 {
                left_caught += 1;
            }
            rank_sum += usize::from(rank);
        } else {
            *stage_counts.entry("UNCLASSIFIED".to_string()).or_insert(0) += 1;
            unclassified += 1;
        }
    }
    let total = defects.len();
    let left_catch_ratio = if total == 0 {
        1.0
    } else {
        (left_caught as f64 / total as f64).clamp(0.0, 1.0)
    };
    let mean_detection_stage = if classified == 0 {
        0.0
    } else {
        (rank_sum as f64 / classified as f64).clamp(1.0, 7.0)
    };
    ShiftLeftMetrics {
        total_defects: total,
        left_caught_defects: left_caught,
        unclassified_defects: unclassified,
        left_catch_ratio,
        mean_detection_stage,
        stage_counts,
    }
}

/// Routes a recurring defect class to its recommended deterministic gate type and earliest Left Stage (`REQ-WT71-05`).
pub fn recommend_shift_left_gate(
    symptom: &str,
    root_cause: &str,
    bucket: Option<&str>,
) -> (&'static str, &'static str) {
    let lo = format!("{symptom} {root_cause}").to_ascii_lowercase();
    let bkt = bucket.map(|b| b.trim().to_ascii_uppercase());
    if matches!(
        bkt.as_deref(),
        Some("FAIL_OPEN" | "SYNTHETIC_FALLBACK" | "HARDCODED_CONST")
    ) || "unwrap fallback hardcod python"
        .split_whitespace()
        .any(|k| lo.contains(k))
    {
        (
            "harness_invariants.json::forbidden_patterns",
            "STAGE_1_PRE_COMMIT",
        )
    } else if matches!(bkt.as_deref(), Some("UNWIRED_CODE" | "SSOT_DRIFT"))
        || lo.contains("unwired")
        || lo.contains("call")
    {
        (
            "harness_invariants.json::required_call_edges",
            "STAGE_1_PRE_COMMIT",
        )
    } else if matches!(bkt.as_deref(), Some("WEAK_TEST")) || lo.contains("mutation") {
        ("mutation_policy_or_test_fixture", "STAGE_3_MUTATION_GATE")
    } else if matches!(bkt.as_deref(), Some("GOVERNANCE"))
        || [
            "stale_head",
            "audit_findings",
            "dirty",
            "pre_sign",
            "preflight",
        ]
        .iter()
        .any(|k| lo.contains(k))
    {
        ("cli_precheck_fail_closed", "STAGE_2_LOCAL_AUDIT")
    } else {
        ("semantic_gates_or_structural_test", "STAGE_2_LOCAL_AUDIT")
    }
}

/// Normalizes a `known_tech_debt` file path by using forward slashes and stripping trailing `:line` / `:line:col` / `:line-line` suffixes (`SPEC_WT61A` R2.3).
pub fn normalize_known_debt_file_path(raw: &str) -> String {
    let mut norm = raw.trim().replace('\\', "/");
    while let Some((lhs, rhs)) = norm.rsplit_once(':') {
        let is_line_spec = rhs.chars().any(|c| c.is_ascii_digit())
            && rhs.chars().all(|c| c.is_ascii_digit() || c == '-');
        if is_line_spec && !lhs.is_empty() {
            norm = lhs.trim_end().to_string();
        } else {
            break;
        }
    }
    if norm.is_empty() {
        "repo-wide".to_string()
    } else {
        norm
    }
}

/// Builds `known_tech_debt` SQL upsert deduplicating `OPEN` rows per `(project_id, normalized_file_path, category)` (`SPEC_WT61A` R2.3).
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
    let ct = c.trim();
    let c: String = if ct.is_empty() {
        "TECH_DEBT".into()
    } else {
        ct.chars().take(64).collect()
    };
    let f_norm = normalize_known_debt_file_path(f);
    let d_norm = d.split_whitespace().collect::<Vec<_>>().join(" ");
    let d = if d_norm.is_empty() {
        "Unspecified debt"
    } else {
        d_norm.as_str()
    };
    let w: String = wt.trim().chars().take(32).collect();
    let (ep, ef, ec, ed, ew) = (e(p), e(&f_norm), e(&c), e(d), e(&w));
    format!(
        "WITH updated AS (\
         UPDATE harness.known_tech_debt \
         SET severity='{sv}',description='{ed}',planned_wt=CASE WHEN '{ew}'<>'' THEN '{ew}' ELSE planned_wt END,updated_at=NOW() \
         WHERE debt_id = (SELECT debt_id FROM harness.known_tech_debt WHERE project_id='{ep}' AND file_path='{ef}' AND category='{ec}' AND status='OPEN' ORDER BY debt_id ASC LIMIT 1) AND status='OPEN' \
         RETURNING debt_id\
         ) \
         INSERT INTO harness.known_tech_debt (project_id,file_path,category,severity,description,status,planned_wt) \
         SELECT '{ep}','{ef}','{ec}','{sv}','{ed}','OPEN','{ew}' \
         WHERE NOT EXISTS (SELECT 1 FROM updated) \
         ON CONFLICT (project_id,file_path,category,description) DO UPDATE SET severity=EXCLUDED.severity,planned_wt=CASE WHEN EXCLUDED.planned_wt<>'' THEN EXCLUDED.planned_wt ELSE harness.known_tech_debt.planned_wt END;"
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

/// Executes `--debt-inventory` fail-closed.
pub fn run_debt_inventory_command(cfg: &HarnessRuntimeConfig) -> Result<()> {
    let proj = cfg.repo.project_id.as_str();
    let (in_wt, debt) = if cfg.state_backend == StateBackend::FileOnly {
        let loc = load_defect_registry(&cfg.repo.repo_root)
            .into_iter()
            .map(|d| {
                let (st, bk) = classify_defect_stage_and_bucket(&d);
                let sym: String = d.symptom.chars().take(120).collect();
                format!("[{}] ({st}/{bk}) {sym}", d.wt_id)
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

fn resolve_active_conversation_id_with_env(
    r: &Path,
    m: &Path,
    harness_cid: Option<&str>,
    agy_cid: Option<&str>,
    agy_root_cid: Option<&str>,
) -> Option<String> {
    clean_cid(harness_cid)
        .or_else(|| resolve_cid_from_files(r, m))
        .or_else(|| clean_cid(agy_cid))
        .or_else(|| clean_cid(agy_root_cid))
}

/// Resolves session `conversationId` with strict precedence (`SPEC_WT67` R2):
/// `HARNESS_CONVERSATION_ID > session files > ANTIGRAVITY_CONVERSATION_ID > ANTIGRAVITY_ROOT_CONVERSATION_ID`.
pub fn resolve_active_conversation_id(r: &Path, m: &Path) -> Option<String> {
    let h = std::env::var("HARNESS_CONVERSATION_ID").ok();
    let agy = std::env::var("ANTIGRAVITY_CONVERSATION_ID").ok();
    let agy_root = std::env::var("ANTIGRAVITY_ROOT_CONVERSATION_ID").ok();
    resolve_active_conversation_id_with_env(r, m, h.as_deref(), agy.as_deref(), agy_root.as_deref())
}

fn resolve_cid_from_files(r: &Path, m: &Path) -> Option<String> {
    let sv = ".harness/session_verify_state.json";
    read_json_cid(&r.join(sv))
        .or_else(|| read_json_cid(&r.join("task_contract.json")))
        .or_else(|| (m != r).then(|| read_json_cid(&m.join(sv))).flatten())
}

/// Returns `true` for the 6 auto-generated governance/receipt JSON artifacts (`SPEC_WT58` R3).
pub fn is_auto_generated_governance_receipt_json(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    if matches!(
        norm.as_str(),
        "docs/reports/defect_and_bug_registry.json"
            | "docs/architecture/living_atlas_status.json"
            | "docs/reports/living_architecture_snapshot_prev.json"
            | "docs/reports/migration_audit_summary.json"
    ) {
        return true;
    }
    norm.strip_prefix("docs/reports/").is_some_and(|rest| {
        !rest.contains('/')
            && !rest.contains("..")
            && rest.ends_with(".json")
            && (rest.starts_with("reviewer_attestation_") || rest.starts_with("audit_findings_"))
    })
}

/// Clears `.harness/session_verify_state.json` after verified audit PASS or clean main reconcile (`SPEC_WT58` R4).
pub fn clear_session_verify_state(repo_root: &Path) -> Result<bool> {
    let p = repo_root.join(".harness").join("session_verify_state.json");
    match fs::remove_file(&p) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("clear {}", p.display())),
    }
}

/// Best-effort wrapper around [`clear_session_verify_state`] logging stderr warnings on I/O errors.
pub fn clear_session_verify_state_best_effort(repo_root: &Path) {
    if let Err(err) = clear_session_verify_state(repo_root) {
        eprintln!("⚠️ [SESSION_STATE_CLEAR_WARN] {err}");
    }
}

/// Persists `known_debt_candidates` to PG.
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
        let q = sync_known_tech_debt_sql(p, &d.file_line, &d.axis, &d.severity, &d.summary, "");
        sql.push_str(&q);
        sql.push('\n');
    }
    sql.push_str("COMMIT;\n");
    PgExecutor::new(cfg.pg.clone())
        .exec_sql_batch(&sql)
        .context("debt")?;
    Ok(items.len())
}

/// Records C3 adversarial rejection findings (`P0/P1` or receipt rejection) into `defect_and_bug_registry.json`
/// and PostgreSQL `harness.defect_registry` (`REQ-WT70-04`, `stage=C3_ARBITER`).
pub fn record_c3_rejection_defects(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    wt_dir: &Path,
    round: u32,
    findings: &[AdversarialFinding],
    validation_err: Option<&str>,
) -> Result<usize> {
    let mut pending: Vec<(String, String, String, String)> = Vec::new();
    for f in findings {
        let axis = f.axis.trim();
        let loc = f.file_line.trim();
        let sig = compute_fnv1a64_hex(format!("{wt_id}|C3_ARBITER|{axis}|{loc}").as_bytes());
        let symptom = format!("[C3_ARBITER:{axis}] {} ({loc})", f.summary.trim());
        let root_cause = format!(
            "C3 Round #{round} {} on `{loc}`: {}",
            f.severity.trim(),
            f.summary.trim()
        );
        let remedy = if f.remediation.trim().is_empty() {
            format!("Resolve C3 {} finding at `{loc}`.", f.severity.trim())
        } else {
            f.remediation.trim().to_string()
        };
        pending.push((sig, symptom, root_cause, remedy));
    }
    if pending.is_empty()
        && let Some(err) = validation_err.map(str::trim).filter(|s| !s.is_empty())
    {
        let sig =
            compute_fnv1a64_hex(format!("{wt_id}|C3_ARBITER|RECEIPT_REJECTED|{err}").as_bytes());
        pending.push((
            sig,
            format!("[C3_ARBITER:RECEIPT_REJECTED] {err}"),
            format!("C3 Round #{round} receipt rejected: {err}"),
            "Fix blocking C3 rubric/receipt failure and re-run --run-c3-review.".to_string(),
        ));
    }
    if pending.is_empty() {
        return Ok(0);
    }

    let mut entries = try_load_defect_registry(wt_dir)?;
    let mut synced_entries = Vec::with_capacity(pending.len());
    for (sig, symptom, root_cause, remedy) in pending {
        let probe = DefectRegistryEntry {
            wt_id: wt_id.to_string(),
            failure_signature_hash: sig.clone(),
            attempt_count: 1,
            symptom: symptom.clone(),
            root_cause: root_cause.clone(),
            fix_applied: "PENDING_C3_REMEDIATION".to_string(),
            lesson_candidate: remedy.clone(),
            detected_stage: Some("C3_ARBITER".to_string()),
            root_cause_bucket: None,
        };
        let (_, bucket) = classify_defect_stage_and_bucket(&probe);
        let updated = if let Some(ex) = entries
            .iter_mut()
            .find(|e| e.wt_id == wt_id && e.failure_signature_hash == sig)
        {
            ex.attempt_count += 1;
            ex.symptom = symptom;
            ex.root_cause = root_cause;
            ex.lesson_candidate = remedy;
            ex.detected_stage = Some("C3_ARBITER".to_string());
            ex.root_cause_bucket = Some(bucket.to_string());
            ex.clone()
        } else {
            let entry = DefectRegistryEntry {
                root_cause_bucket: Some(bucket.to_string()),
                ..probe
            };
            entries.push(entry.clone());
            entry
        };
        synced_entries.push(updated);
    }

    save_defect_registry(wt_dir, &entries)?;
    if config.state_backend == StateBackend::Postgres {
        for entry in &synced_entries {
            let _pg_out = store
                .pg
                .exec_sql(&build_sync_defect_registry_sql(
                    &config.repo.project_id,
                    entry,
                ))
                .with_context(|| {
                    "[C3_DEFECT_PG_SYNC_FAILED] Fail-closed: unable to sync C3 rejection defect to PostgreSQL"
                })?;
        }
    }
    Ok(synced_entries.len())
}

/// Maps a local audit/lifecycle gate `(is_close_prepare, rule_id)` to a canonical `sql/06` `detected_stage` (`REQ-WT76A-01`).
pub fn classify_audit_defect_stage(is_close_prepare: bool, rule_id: &str) -> &'static str {
    if is_close_prepare {
        return "PRE_SEAL";
    }
    let upper = rule_id.trim().to_ascii_uppercase();
    if upper.starts_with("MUTATION_") {
        "MUTATION_GATE"
    } else if [
        "AST_",
        "ANTI_RESURRECTION_",
        "HALT_",
        "FORBIDDEN_",
        "DUAL_PATH_",
        "UNWIRED_",
        "FAIL_OPEN_",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix))
    {
        "PRE_COMMIT"
    } else {
        "LOCAL_AUDIT"
    }
}

/// Populates missing/blank `detected_stage` and `root_cause_bucket` on a defect entry (`REQ-WT76A-01`).
pub fn stamp_missing_defect_classification(entry: &mut DefectRegistryEntry) {
    let (stage, bucket) = classify_defect_stage_and_bucket(entry);
    if entry
        .detected_stage
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        entry.detected_stage = Some(stage.to_string());
    }
    if entry
        .root_cause_bucket
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        entry.root_cause_bucket = Some(bucket.to_string());
    }
}

/// Stamps missing `detected_stage` (from audit scope + rule ID) and `root_cause_bucket`,
/// returning `true` if either field was populated (`REQ-WT76A-01`).
pub fn stamp_audit_defect_stage_and_bucket(
    entry: &mut DefectRegistryEntry,
    is_gate_audit: bool,
    rule_id: &str,
) -> bool {
    let mut updated = false;
    if entry
        .detected_stage
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        entry.detected_stage =
            Some(classify_audit_defect_stage(is_gate_audit, rule_id).to_string());
        updated = true;
    }
    let had_bucket = entry
        .root_cause_bucket
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    stamp_missing_defect_classification(entry);
    updated || (!had_bucket && entry.root_cause_bucket.is_some())
}

/// Transitions open `PENDING_C3_REMEDIATION` defects for `wt_id` to `RESOLVED_ON_C3_APPROVED`
/// across both `defect_and_bug_registry.json` and PostgreSQL `harness.defect_registry` (`REQ-WT76A-02`, `L5_FAIL_CLOSED`).
pub fn resolve_c3_defects_on_approval(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    wt_dir: &Path,
    round: u32,
) -> Result<usize> {
    let mut entries = try_load_defect_registry(wt_dir)?;
    let resolved_msg =
        format!("RESOLVED_ON_C3_APPROVED (C3 Round #{round} APPROVED for `{wt_id}`)");
    let mut transitioned = Vec::new();
    for entry in &mut entries {
        if entry.wt_id == wt_id && entry.fix_applied == "PENDING_C3_REMEDIATION" {
            entry.fix_applied = resolved_msg.clone();
            transitioned.push(entry.clone());
        }
    }
    if transitioned.is_empty() {
        return Ok(0);
    }
    save_defect_registry(wt_dir, &entries)?;
    if config.state_backend == StateBackend::Postgres {
        for entry in &transitioned {
            let _pg_out = store
                .pg
                .exec_sql(&build_sync_defect_registry_sql(
                    &config.repo.project_id,
                    entry,
                ))
                .with_context(|| {
                    "[C3_DEFECT_RESOLVE_PG_SYNC_FAILED] Fail-closed: unable to sync C3 approval resolution to PostgreSQL"
                })?;
        }
    }
    Ok(transitioned.len())
}

/// Fails closed before spawning a C3 reviewer subprocess if any production diff was clipped (`REQ-WT76A-03`, `L5_FAIL_CLOSED`).
pub fn verify_c3_bundle_not_prod_truncated(
    bundle: &crate::c3_evaluator::CleanC3Bundle,
    wt_id: &str,
) -> Result<()> {
    if bundle.truncated_prod_files.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "🛑 [C3_BUNDLE_PROD_TRUNCATED] Production diff for `{wt_id}` exceeds C3 120KB Clean Context Bundle cap (truncated: {}). Compact diff or split WT before invoking `--run-c3-review`.",
        bundle.truncated_prod_files.join(", ")
    );
}

/// Pre-C3 Stage 2 Layer-3 audit guard verifying production diffs fit within the C3 Clean Context Bundle cap (`REQ-WT76A-03`, `L5_FAIL_CLOSED`).
pub fn audit_c3_bundle_budget_precheck(
    repo_root: &Path,
    wt_id: &str,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    use crate::universal_gates::FindingSeverity;
    let git_meta = repo_root.join(".git");
    match fs::metadata(&git_meta) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "C3_BUNDLE_PRECHECK_FAILED".to_string(),
                location: ".git".to_string(),
                message: format!(
                    "[C3_BUNDLE_PRECHECK_FAILED] Unable to stat `.git` for C3 bundle budget check: {err}"
                ),
                waiver_ticket: None,
            });
            return Ok(());
        }
    }
    match crate::c3_evaluator::build_clean_c3_context_bundle(repo_root, wt_id, None) {
        Ok(bundle) => match verify_c3_bundle_not_prod_truncated(&bundle, wt_id) {
            Ok(()) => findings.push(AuditFinding {
                severity: FindingSeverity::Verified,
                rule_id: "C3_BUNDLE_BUDGET_OK".to_string(),
                location: format!("WT:{wt_id}"),
                message: format!(
                    "C3 Clean Context Bundle fits within 120KB ceiling with 0 truncated production diffs ({} required path(s)).",
                    bundle.required_diff_paths.len()
                ),
                waiver_ticket: None,
            }),
            Err(err) => findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "C3_BUNDLE_PROD_TRUNCATED".to_string(),
                location: bundle.truncated_prod_files.join(", "),
                message: err.to_string(),
                waiver_ticket: None,
            }),
        },
        Err(err) => findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "C3_BUNDLE_PRECHECK_FAILED".to_string(),
            location: format!("WT:{wt_id}"),
            message: format!("[C3_BUNDLE_PRECHECK_FAILED] Failed assembling C3 bundle: {err}"),
            waiver_ticket: None,
        }),
    }
    Ok(())
}

/// Checks if a repository-relative path represents code, config, or SQL tracked by the Stop Gate (`WT-54` R1).
fn is_stop_gate_code_config_sql_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let trimmed = norm.trim();
    if trimmed.is_empty() {
        return false;
    }
    if crate::ast_policy_gate::is_runtime_auto_synced_governance_path(trimmed)
        || trimmed == "harness/config/rust_runtime_registry.json"
        || trimmed.starts_with("docs/")
        || trimmed.starts_with(".harness/")
        || trimmed.starts_with(".cloud-harness/")
        || trimmed.starts_with("graphify-out/")
        || trimmed.starts_with(".codegraph/")
        || trimmed.starts_with("bin/releases/")
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    [".rs", ".sql", ".json", ".toml", ".ps1", ".yml", ".yaml"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Computes the deterministic working-tree digest matching `.agents/hooks/stop_verify_gate.ps1` byte-for-byte.
/// Runs `git rev-parse HEAD^{tree}` and `git status --porcelain` concurrently to minimize Windows spawn latency (`< 300ms`).
/// Returns `(tree_digest, has_dirty_code_config_sql)`.
pub fn compute_working_tree_digest(repo_root: &Path) -> Result<(String, bool)> {
    use sha2::{Digest, Sha256};

    let head_child = Command::new("git")
        .current_dir(repo_root)
        .args(["rev-parse", "HEAD^{tree}"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let status_child = Command::new("git")
        .current_dir(repo_root)
        .args(["status", "--porcelain", "--untracked-files=all"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()?;

    let head_tree_out = head_child.wait_with_output()?;
    let status_out = status_child.wait_with_output()?;
    if !head_tree_out.status.success() {
        anyhow::bail!(
            "[STOP_GATE_GIT_FAILED] `git rev-parse HEAD^{{tree}}` failed in `{}`",
            repo_root.display()
        );
    }
    let head_tree = String::from_utf8_lossy(&head_tree_out.stdout)
        .trim()
        .to_string();

    if !status_out.status.success() {
        anyhow::bail!(
            "[STOP_GATE_GIT_FAILED] `git status --porcelain` failed in `{}`",
            repo_root.display()
        );
    }

    let mut dirty_code_paths: Vec<String> = Vec::new();
    for line in String::from_utf8_lossy(&status_out.stdout).lines() {
        if line.len() < 4 {
            continue;
        }
        let raw_rel = line[3..].trim().trim_matches('"');
        let rel = if let Some((_, dst)) = raw_rel.rsplit_once(" -> ") {
            dst.trim().trim_matches('"')
        } else {
            raw_rel
        };
        if is_stop_gate_code_config_sql_path(rel) {
            let norm = rel.replace('\\', "/");
            if !dirty_code_paths.contains(&norm) {
                dirty_code_paths.push(norm);
            }
        }
    }

    if dirty_code_paths.is_empty() {
        return Ok((head_tree, false));
    }

    dirty_code_paths.sort();
    dirty_code_paths.dedup();
    let mut hasher = Sha256::new();
    hasher.update(format!("{head_tree}\n").as_bytes());
    for rel in &dirty_code_paths {
        hasher.update(format!("FILE:{rel}\n").as_bytes());
        let full = repo_root.join(rel);
        if full.is_file() {
            let bytes = fs::read(&full)?;
            hasher.update(&bytes);
        } else {
            hasher.update(b"<DELETED>");
        }
        hasher.update(b"\n");
    }
    let hex = format!("{:x}", hasher.finalize());
    Ok((format!("dirty:{hex}"), true))
}

/// Writes `.harness/last_verify_receipt.json` atomically after both Layer 1-5 and C3 attestation finish (`WT-54` R3).
pub fn write_last_verify_receipt(
    repo_root: &Path,
    wt_id: &str,
    overall_verdict: &str,
    c3_verified: bool,
) -> Result<PathBuf> {
    let (tree_digest, _) = compute_working_tree_digest(repo_root)?;
    let harness_dir = repo_root.join(".harness");
    fs::create_dir_all(&harness_dir)?;
    let receipt_path = harness_dir.join("last_verify_receipt.json");
    let epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("[STOP_RECEIPT_CLOCK_ERR] System clock precedes UNIX_EPOCH")?
        .as_secs();
    let payload = serde_json::json!({
        "wt_id": wt_id,
        "tree_digest": tree_digest,
        "overall_verdict": overall_verdict,
        "c3_verified": c3_verified,
        "issued_at_utc": format!("epoch:{epoch_secs}"),
    });
    let serialized = serde_json::to_string_pretty(&payload)?;
    crate::learning_loop_engine::write_file_atomic(&receipt_path, serialized.as_bytes())?;
    Ok(receipt_path)
}

/// Evaluates Antigravity native `Stop` hook JSON in pure Rust (`< 300ms`, `WT-54` R1, fail-closed `L5`).
pub fn evaluate_stop_gate_json(stdin_json: &str) -> String {
    let allow = || "{\"decision\":\"allow\"}".to_string();
    let block = |reason: String| {
        serde_json::json!({
            "decision": "continue",
            "reason": reason
        })
        .to_string()
    };
    let trimmed = stdin_json.trim();
    if trimmed.is_empty() {
        return block(
            "STOP_GATE_BLOCKED: Empty stop-gate JSON payload; cannot verify repository state."
                .to_string(),
        );
    }
    let Ok(payload) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return block(
            "STOP_GATE_BLOCKED: Malformed stop-gate JSON payload; cannot verify repository state."
                .to_string(),
        );
    };
    let term_reason = payload
        .get("terminationReason")
        .and_then(|v| v.as_str())
        .unwrap_or("NO_TOOL_CALL");
    if !term_reason.is_empty() && term_reason != "NO_TOOL_CALL" {
        return allow();
    }
    let cont_active = payload
        .get("continuationActive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let exec_num = payload
        .get("executionNum")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if cont_active && exec_num >= 2 {
        return allow();
    }

    let anchor_opt = payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            payload
                .get("workspacePaths")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
        });
    let Some(anchor) = anchor_opt else {
        return block(
            "STOP_GATE_BLOCKED: Missing cwd/workspacePaths in stop-gate payload; cannot verify repository state."
                .to_string(),
        );
    };
    let mut probe = PathBuf::from(anchor);
    let git_root = loop {
        if probe.join(".git").exists() {
            break Some(probe);
        }
        if !probe.pop() {
            break None;
        }
    };
    let Some(git_root) = git_root else {
        return block(
            "STOP_GATE_BLOCKED: Workspace path is not inside a verifiable Git repository root."
                .to_string(),
        );
    };

    let receipt_path = git_root.join(".harness").join("last_verify_receipt.json");
    let receipt_exists = receipt_path.symlink_metadata().is_ok();

    let (current_digest, has_dirty_code) = if receipt_exists {
        match compute_working_tree_digest(&git_root) {
            Ok(pair) => pair,
            Err(err) => {
                return block(format!(
                    "STOP_GATE_BLOCKED: Failed computing git working-tree digest ({err})."
                ));
            }
        }
    } else {
        let Ok(status_out) = Command::new("git")
            .current_dir(&git_root)
            .args(["status", "--porcelain", "--untracked-files=all"])
            .output()
        else {
            return block(
                "STOP_GATE_BLOCKED: Unable to spawn `git status` to verify working tree."
                    .to_string(),
            );
        };
        if !status_out.status.success() {
            return block("STOP_GATE_BLOCKED: `git status --porcelain` failed; refusing fail-open completion.".to_string());
        }
        let dirty = String::from_utf8_lossy(&status_out.stdout)
            .lines()
            .filter(|line| line.len() >= 4)
            .any(|line| {
                let raw_rel = line[3..].trim().trim_matches('"');
                let rel = raw_rel
                    .rsplit_once(" -> ")
                    .map(|(_, dst)| dst.trim().trim_matches('"'))
                    .unwrap_or(raw_rel);
                is_stop_gate_code_config_sql_path(rel)
            });
        ("UNVERIFIED_DIRTY_TREE".to_string(), dirty)
    };

    let conv_id = payload
        .get("conversationId")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let session_state_path = git_root.join(".harness").join("session_verify_state.json");
    let session_mutated_code = match fs::read_to_string(&session_state_path) {
        Ok(raw) => {
            let Ok(sess) = serde_json::from_str::<serde_json::Value>(&raw) else {
                return block(
                    "STOP_GATE_BLOCKED: Malformed .harness/session_verify_state.json; refusing fail-open completion."
                        .to_string(),
                );
            };
            let conv_match = conv_id.is_empty()
                || sess
                    .get("conversationId")
                    .and_then(|v| v.as_str())
                    .is_some_and(|id| id == conv_id);
            conv_match
                && sess
                    .get("dirty_files")
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str())
                            .any(is_stop_gate_code_config_sql_path)
                    })
        }
        Err(err) if err.kind() == ErrorKind::NotFound => false,
        Err(err) => {
            return block(format!(
                "STOP_GATE_BLOCKED: Unable to read .harness/session_verify_state.json ({err})."
            ));
        }
    };

    let validated_receipt = if receipt_exists {
        let Ok(raw_receipt) = fs::read_to_string(&receipt_path) else {
            return block(
                "STOP_GATE_BLOCKED: Unreadable .harness/last_verify_receipt.json; refusing fail-open completion."
                    .to_string(),
            );
        };
        let Ok(rec) = serde_json::from_str::<serde_json::Value>(&raw_receipt) else {
            return block(
                "STOP_GATE_BLOCKED: Corrupt .harness/last_verify_receipt.json; refusing fail-open completion."
                    .to_string(),
            );
        };
        let (Some(rec_digest), Some(rec_verdict)) = (
            rec.get("tree_digest").and_then(|v| v.as_str()),
            rec.get("overall_verdict").and_then(|v| v.as_str()),
        ) else {
            return block(
                "STOP_GATE_BLOCKED: Malformed .harness/last_verify_receipt.json missing required fields."
                    .to_string(),
            );
        };
        Some((rec_digest.to_string(), rec_verdict.to_string()))
    } else {
        None
    };

    if !has_dirty_code && !session_mutated_code {
        return allow();
    }

    if let Some((rec_digest, rec_verdict)) = validated_receipt
        && rec_digest == current_digest
        && matches!(
            rec_verdict.as_str(),
            "ACCEPTED" | "ACCEPTED_WITH_DEFERRED_FINDINGS"
        )
    {
        return allow();
    }

    let wt_label = fs::read_to_string(git_root.join("task_contract.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| {
            v.get("task_id")
                .and_then(|s| s.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "<WT>".to_string());
    let short_digest: String = current_digest.chars().take(24).collect();
    let reason = format!(
        "STOP_GATE_BLOCKED: Tree hien tai ({short_digest}) chua co bien lai verify ACCEPTED. Chay D:\\harness-flow\\harness-rust.cmd --audit-quality {wt_label} truoc khi bao hoan thanh."
    );
    block(reason)
}

/// Reads `jit_lessons[].lesson_id` from `task_contract.json` (`R3.2`).
pub(crate) fn read_contract_jit_lesson_ids(wt_dir: &Path) -> Result<Vec<String>> {
    let cp = wt_dir.join("task_contract.json");
    if !cp.is_file() {
        return Ok(Vec::new());
    }
    let val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&cp)?)?;
    let Some(arr) = val.get("jit_lessons").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    for item in arr {
        if let Some(lid) = item.get("lesson_id").and_then(|v| v.as_str()) {
            let trimmed = lid.trim();
            if !trimmed.is_empty() {
                ids.push(trimmed.to_string());
            }
        }
    }
    Ok(ids)
}

/// Resolves dynamic Cargo target flags (`--lib` / `--bins` / default) from touched crate manifests (`SPEC_WT71` R1).
///
/// Preserves legacy `LibOnly` when a per-crate `Cargo.toml` is absent (`NotFound`), and fails closed
/// if an existing manifest cannot be read (e.g., I/O error, directory, or invalid UTF-8).
pub fn resolve_mutation_target_filter_for_repo(
    repo_root: &Path,
    touched_rs: &[String],
) -> Result<MutationCargoTargetFilter> {
    let mut has_libs = Vec::new();
    for rel in extract_touched_crate_roots(touched_rs) {
        let dir = repo_root.join(&rel);
        let src_lib = dir.join("src/lib.rs").is_file();
        let toml = dir.join("Cargo.toml");
        let raw = match fs::read_to_string(&toml) {
            Ok(content) => content,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                has_libs.push(true);
                continue;
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "🛑 [MUTATION_TARGET_MANIFEST_UNREADABLE] Failed reading touched crate manifest `{}`",
                        toml.display()
                    )
                });
            }
        };
        has_libs.push(crate_manifest_has_lib_target(&raw, src_lib));
    }
    Ok(select_mutation_cargo_target_filter(
        &has_libs,
        touched_rs.iter().any(|p| is_rust_binary_entry_path(p)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wt76a_stage_classification_c3_auto_resolve_and_bundle_precheck() -> Result<()> {
        // 1. classify_audit_defect_stage covers all canonical Stage 1/2/3 buckets
        assert_eq!(classify_audit_defect_stage(true, "AUDIT_FAIL"), "PRE_SEAL");
        assert_eq!(
            classify_audit_defect_stage(false, "mutation_kill_rate_below_threshold"),
            "MUTATION_GATE"
        );
        for pre_commit_rule in [
            "AST_FAIL_OPEN_SAFETY",
            "ANTI_RESURRECTION_VIOLATION",
            "HALT_GATE_FAILED",
            "FORBIDDEN_PATTERN",
            "DUAL_PATH_WRAPPER_DRIFT",
            "UNWIRED_DEAD_ARTIFACT",
            "FAIL_OPEN_UNWRAP_OR",
        ] {
            assert_eq!(
                classify_audit_defect_stage(false, pre_commit_rule),
                "PRE_COMMIT",
                "Expected PRE_COMMIT for {pre_commit_rule}"
            );
        }
        assert_eq!(
            classify_audit_defect_stage(false, "CONTRACT_EVIDENCE_FAILED"),
            "LOCAL_AUDIT"
        );

        // 2. stamp_missing_defect_classification & stamp_audit_defect_stage_and_bucket
        let mut blank_entry = t_mk("AST fail-open unwrap", Some("   "), None);
        stamp_missing_defect_classification(&mut blank_entry);
        assert!(blank_entry.detected_stage.is_some());
        assert!(blank_entry.root_cause_bucket.is_some());
        assert_eq!(blank_entry.detected_stage.as_deref(), Some("LOCAL_AUDIT"));
        assert_eq!(blank_entry.root_cause_bucket.as_deref(), Some("FAIL_OPEN"));

        let mut explicit_entry = t_mk("custom", Some("POST_SEAL_ESCAPE"), Some("ASYNC_IO"));
        stamp_missing_defect_classification(&mut explicit_entry);
        assert_eq!(
            explicit_entry.detected_stage.as_deref(),
            Some("POST_SEAL_ESCAPE")
        );
        assert_eq!(
            explicit_entry.root_cause_bucket.as_deref(),
            Some("ASYNC_IO")
        );
        assert!(!stamp_audit_defect_stage_and_bucket(
            &mut explicit_entry,
            false,
            "AST_FAIL_OPEN_SAFETY"
        ));

        let mut bucket_only_missing = t_mk("AST fail-open", Some("LOCAL_AUDIT"), None);
        assert!(stamp_audit_defect_stage_and_bucket(
            &mut bucket_only_missing,
            false,
            "AST_FAIL_OPEN_SAFETY"
        ));
        assert_eq!(
            bucket_only_missing.detected_stage.as_deref(),
            Some("LOCAL_AUDIT")
        );
        assert!(bucket_only_missing.root_cause_bucket.is_some());
        assert_eq!(
            bucket_only_missing.root_cause_bucket.as_deref(),
            Some("FAIL_OPEN")
        );

        let mut stage_missing = t_mk("gate fail", None, Some("GOVERNANCE"));
        assert!(stamp_audit_defect_stage_and_bucket(
            &mut stage_missing,
            true,
            "AUDIT_FAIL"
        ));
        assert_eq!(stage_missing.detected_stage.as_deref(), Some("PRE_SEAL"));
        assert_eq!(
            stage_missing.root_cause_bucket.as_deref(),
            Some("GOVERNANCE")
        );

        // 3. resolve_c3_defects_on_approval: no-op, targeted resolution, corrupt JSON, PG fail-closed
        let tmp = std::env::temp_dir().join(format!(
            "harness_wt76a_resolve_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir_all(tmp.join("docs/reports"))?;
        let mut cfg = HarnessRuntimeConfig::for_repo_root(tmp.clone());
        cfg.state_backend = StateBackend::FileOnly;
        let store = StateStore::new(&cfg);

        // Empty registry -> no-op Ok(0)
        assert_eq!(
            resolve_c3_defects_on_approval(&cfg, &store, "WT-76A", &tmp, 1)?,
            0
        );

        // Seed mixed entries: 2 pending C3 for WT-76A, 1 pending fix for WT-76A, 1 pending C3 for WT-99
        let seed = vec![
            DefectRegistryEntry {
                wt_id: "WT-76A".into(),
                failure_signature_hash: "sig-c3-1".into(),
                attempt_count: 1,
                symptom: "[C3_ARBITER] p1".into(),
                root_cause: "C3 Round #1".into(),
                fix_applied: "PENDING_C3_REMEDIATION".into(),
                lesson_candidate: "fix 1".into(),
                detected_stage: Some("C3_ARBITER".into()),
                root_cause_bucket: Some("FAIL_OPEN".into()),
            },
            DefectRegistryEntry {
                wt_id: "WT-76A".into(),
                failure_signature_hash: "sig-c3-2".into(),
                attempt_count: 1,
                symptom: "[C3_ARBITER] p2".into(),
                root_cause: "C3 Round #1".into(),
                fix_applied: "PENDING_C3_REMEDIATION".into(),
                lesson_candidate: "fix 2".into(),
                detected_stage: Some("C3_ARBITER".into()),
                root_cause_bucket: Some("SSOT_DRIFT".into()),
            },
            DefectRegistryEntry {
                wt_id: "WT-76A".into(),
                failure_signature_hash: "sig-local-1".into(),
                attempt_count: 1,
                symptom: "[LOCAL] err".into(),
                root_cause: "local".into(),
                fix_applied: "PENDING_FIX".into(),
                lesson_candidate: "fix local".into(),
                detected_stage: Some("LOCAL_AUDIT".into()),
                root_cause_bucket: Some("GOVERNANCE".into()),
            },
            DefectRegistryEntry {
                wt_id: "WT-99".into(),
                failure_signature_hash: "sig-other".into(),
                attempt_count: 1,
                symptom: "[C3_ARBITER] other".into(),
                root_cause: "other".into(),
                fix_applied: "PENDING_C3_REMEDIATION".into(),
                lesson_candidate: "other".into(),
                detected_stage: Some("C3_ARBITER".into()),
                root_cause_bucket: Some("GOVERNANCE".into()),
            },
        ];
        save_defect_registry(&tmp, &seed)?;

        let resolved = resolve_c3_defects_on_approval(&cfg, &store, "WT-76A", &tmp, 3)?;
        assert_eq!(resolved, 2);
        let after = try_load_defect_registry(&tmp)?;
        assert_eq!(
            after[0].fix_applied,
            "RESOLVED_ON_C3_APPROVED (C3 Round #3 APPROVED for `WT-76A`)"
        );
        assert_eq!(
            after[1].fix_applied,
            "RESOLVED_ON_C3_APPROVED (C3 Round #3 APPROVED for `WT-76A`)"
        );
        assert_eq!(after[2].fix_applied, "PENDING_FIX");
        assert_eq!(after[3].fix_applied, "PENDING_C3_REMEDIATION");

        // Second call is idempotent Ok(0)
        assert_eq!(
            resolve_c3_defects_on_approval(&cfg, &store, "WT-76A", &tmp, 4)?,
            0
        );

        // PG backend fail-closed on unreachable DB
        let mut pg_cfg = HarnessRuntimeConfig::for_repo_root(tmp.clone());
        pg_cfg.state_backend = StateBackend::Postgres;
        pg_cfg.pg.host = "127.0.0.1".into();
        pg_cfg.pg.port = 1;
        let pg_store = StateStore::new(&pg_cfg);
        save_defect_registry(&tmp, &seed)?;
        let pg_err = resolve_c3_defects_on_approval(&pg_cfg, &pg_store, "WT-76A", &tmp, 2)
            .unwrap_err()
            .to_string();
        assert!(
            pg_err.contains("C3_DEFECT_RESOLVE_PG_SYNC_FAILED"),
            "got: {pg_err}"
        );

        // Corrupt JSON fails closed
        fs::write(
            tmp.join("docs/reports/defect_and_bug_registry.json"),
            "{bad",
        )?;
        assert!(resolve_c3_defects_on_approval(&cfg, &store, "WT-76A", &tmp, 2).is_err());

        // 4. verify_c3_bundle_not_prod_truncated & audit_c3_bundle_budget_precheck
        let clean_bundle = crate::c3_evaluator::CleanC3Bundle {
            payload: "ok".into(),
            required_diff_paths: vec!["crates/a/src/lib.rs".into()],
            truncated: true, // inline test truncation alone is allowed
            truncated_prod_files: vec![],
            maker_transcript_bytes_included: 0,
        };
        assert!(verify_c3_bundle_not_prod_truncated(&clean_bundle, "WT-76A").is_ok());

        let trunc_bundle = crate::c3_evaluator::CleanC3Bundle {
            truncated_prod_files: vec!["crates/a/src/lib.rs (4000/9000B)".into()],
            ..clean_bundle
        };
        let trunc_err = verify_c3_bundle_not_prod_truncated(&trunc_bundle, "WT-76A")
            .unwrap_err()
            .to_string();
        assert!(trunc_err.contains("C3_BUNDLE_PROD_TRUNCATED"));
        assert!(trunc_err.contains("crates/a/src/lib.rs (4000/9000B)"));

        // Non-git dir skips cleanly on ErrorKind::NotFound
        let mut pre_findings = Vec::new();
        audit_c3_bundle_budget_precheck(&tmp, "WT-76A", &mut pre_findings)?;
        assert!(pre_findings.is_empty());

        // Non-NotFound metadata error (NUL byte -> InvalidInput) MUST fail closed (L5_FAIL_CLOSED)
        let mut invalid_findings = Vec::new();
        audit_c3_bundle_budget_precheck(
            Path::new("invalid\0repo_root"),
            "WT-76A",
            &mut invalid_findings,
        )?;
        assert_eq!(invalid_findings.len(), 1);
        assert_eq!(invalid_findings[0].severity, F::Blocked);
        assert_eq!(invalid_findings[0].rule_id, "C3_BUNDLE_PRECHECK_FAILED");

        // Corrupt/incomplete `.git` dir fails closed via C3_BUNDLE_PRECHECK_FAILED
        fs::create_dir_all(tmp.join(".git"))?;
        let mut broken_git_findings = Vec::new();
        audit_c3_bundle_budget_precheck(&tmp, "WT-76A", &mut broken_git_findings)?;
        assert_eq!(broken_git_findings.len(), 1);
        assert_eq!(broken_git_findings[0].severity, F::Blocked);
        assert_eq!(broken_git_findings[0].rule_id, "C3_BUNDLE_PRECHECK_FAILED");

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }
}

#[cfg(test)]
fn t_mk(s: &str, st: Option<&str>, bk: Option<&str>) -> DefectRegistryEntry {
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

#[cfg(test)]
fn t_af(s: F, id: &str) -> [AuditFinding; 1] {
    [AuditFinding {
        severity: s,
        rule_id: id.into(),
        location: "x".into(),
        message: "m".into(),
        waiver_ticket: None,
    }]
}

#[cfg(test)]
#[test]
fn test_wt57_rubric_budget_and_watchdog_invariants() -> Result<()> {
    use crate::config::{PgConnectionConfig, RepoContext};
    use crate::{learning_release as lr, lifecycle as lc, pg_store as ps};
    let (h, w, mg, ar) = ("harness-flow", "WT-57", "mutation_gate", ".agents/rules");
    assert_eq!(ALWAYS_ON_HARD_TOKEN_CEILING, 4000);
    assert_eq!(ALWAYS_ON_TARGET_TOKEN_BUDGET, 3500);
    let s = sync_known_tech_debt_sql;
    let q1 = s("bad", "", "", "KNOWN_DEBT", "O'B", "");
    for k in [h, "repo-wide", "TECH_DEBT", "'P2'", "O''B"] {
        assert!(q1.contains(k));
    }
    assert!(s("shared", "f", "C", "P0", " ", "W").contains("'Unspecified debt'"));
    assert!(s("nautilus-rust-v2", "a", "D", "CRITICAL", "F", "W").contains("'P0'"));
    for (p, sv) in [("nautilus-rust-v2", "P1"), ("shared", "HIGH")] {
        let q = s(p, "f", "C", sv, "d", "W");
        assert!(q.contains(p) && q.contains(sv));
    }
    for sv in ["MEDIUM", "LOW"] {
        assert!(s(h, "f", "C", sv, "d", "W").contains(sv));
    }
    assert!(s(h, "a", "D", "HIGH", "F", "W").contains("ON CONFLICT"));
    let c0 = |x| classify_defect_stage_and_bucket(&t_mk(x, None, None));
    let c1 = |x, a, b| classify_defect_stage_and_bucket(&t_mk(x, Some(a), Some(b)));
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
        let m = RealRubricMetrics {
            has_verified_audit: v,
            c3_rejected_rounds: c3,
            mutation_gate_ever_failed: mf,
            soak_gate_ever_failed: sf,
            other_late_layer2_4_blocked_count: o,
            remaining_degraded_count: dg,
        };
        compute_real_rubric_score(&m)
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
    for bl in ["`HL-9`: HIGH:", "`HL-9`: : HIGH", "`HL-9`: Title:"] {
        assert!(vt(bl).is_err());
    }
    for bl in [
        "`HL-9`: **HIGH**: HIGH",
        "`HL-9`: HIGH — x",
        "`HL-9`: LOW - x",
    ] {
        assert!(vt(bl).is_err());
    }
    assert!(vt("**Rule (`L-1`)**: Guard DB.").is_ok());
    let inv = format_debt_inventory(h, &["d".into()], &["t".into()]);
    assert!(inv.contains("1. [IN-WT DEFECTS]") && inv.contains("2. [KNOWN REPO"));
    let ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let tmp = std::env::temp_dir().join(format!("w57_{ns}"));
    let p = |r: &str| tmp.join(r);
    let wr = |r: &str, c: &str| fs::write(p(r), c);
    let cab = compute_always_on_budget_tokens;
    fs::create_dir_all(p(".agents"))?;
    wr(ar, "x")?;
    assert!(cab(&tmp).is_err());
    fs::remove_file(p(ar))?;
    fs::create_dir_all(p(ar))?;
    wr("AGENTS.md", "12345678")?;
    wr(".agents/AGENTS.md", "1234")?;
    wr(".agents/rules/r1.md", "12345")?;
    wr(".agents/rules/skip.txt", "1234567890")?;
    let b = cab(&tmp)?;
    assert_eq!((b.files.len(), b.total_bytes, b.total_tokens), (3, 17, 5));
    let bdir = p("b4k");
    fs::create_dir_all(&bdir)?;
    fs::write(bdir.join("AGENTS.md"), "a".repeat(16000))?;
    assert!(!lr::audit_always_on_rules_entropy(&bdir)?.blocked);
    fs::write(bdir.join("AGENTS.md"), "a".repeat(16008))?;
    assert!(lr::audit_always_on_rules_entropy(&bdir)?.blocked);
    let ev = |v, f| evaluate_worktree_real_rubric(&tmp, w, v, f);
    let (rm, rl) = (record_mutation_gate_outcome, record_layer2_4_blocked_if_any);
    let (blk, unv) = (t_af(F::Blocked, "X"), t_af(F::Unverified, "X"));
    let (mblk, sblk) = (t_af(F::Blocked, "MUTATION_F"), t_af(F::Blocked, "SOAK_F"));
    let mver = t_af(F::Verified, "MUTATION_OK");
    assert!(record_gate_history_event(&tmp, w, mg, false, "x").is_err());
    assert_eq!(ev(true, Some(&blk)), 0);
    let gi = Command::new("git").current_dir(&tmp).arg("init").output()?;
    assert!(gi.status.success());
    let e0 = |f| ev(true, Some(f));
    assert_eq!((e0(&blk), e0(&mblk), e0(&sblk)), (90, 80, 75));
    assert_eq!((ev(true, None), e0(&[]), e0(&unv)), (0, 0, 0));
    assert!(!rm(&tmp, w, &mver)?);
    assert!(!rm(&tmp, w, &blk)?);
    assert_eq!(e0(&mver), 100);
    assert!(!rl(&tmp, w, &mblk)?);
    assert!(!rl(&tmp, w, &sblk)?);
    assert_eq!(e0(&mver), 100);
    assert!(rm(&tmp, w, &mblk)?);
    assert!(rl(&tmp, w, &blk)?);
    assert_eq!(e0(&mver), 70);
    let gh = p(".git/harness_state/gate_history_wt57.jsonl");
    fs::remove_file(&gh)?;
    fs::create_dir_all(p("docs/reports"))?;
    fs::create_dir_all(p(".harness"))?;
    let afp = "docs/reports/audit_findings_wt57.json";
    let fj = |u: u8, sv: &str| {
        let a = r#"{"severity":""#;
        let z = r#"","rule_id":"A","location":"W","message":"1","waiver_ticket":null}"#;
        format!(r#"{{"unverified_count":{u},"findings":[{a}{sv}{z}]}}"#)
    };
    let uv1 = fj(1, "VERIFIED");
    for bj in [
        "{bad",
        "{}",
        r#"{"findings":"bad"}"#,
        r#"{"findings":[]}"#,
        &uv1,
    ] {
        wr(afp, bj)?;
        assert_eq!(ev(true, None), 0);
    }
    wr(afp, &fj(0, "DEGRADED"))?;
    for g in [mg, "soak_gate", "layer2_4_blocked"] {
        record_gate_history_event(&tmp, w, g, false, "x")?;
    }
    assert!(gh.is_file());
    let c3p = ".harness/c3_rounds_wt57.jsonl";
    wr(c3p, "{\"verdict\":\"REJECTED_P0_P1\"}\n")?;
    assert_eq!((ev(true, None), ev(false, None)), (25, 0));
    wr(c3p, "{bad\n")?;
    assert_eq!(ev(true, None), 0);
    fs::remove_file(p(c3p))?;
    fs::create_dir_all(p(c3p))?;
    assert_eq!(ev(true, None), 0);
    fs::remove_dir(p(c3p))?;
    fs::write(&gh, "{bad\n")?;
    assert_eq!(ev(true, None), 0);
    let mut pg = PgConnectionConfig::from_env();
    pg.docker_container = "no_pg".into();
    let mut rp = RepoContext::from_repo_root(tmp.clone());
    rp.project_id = h.into();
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
    assert!(lc::try_handle_fast_cli_command(
        &fo,
        &st_fo,
        &["--debt-inventory".into()]
    )?);
    let kd = AdversarialFinding {
        severity: "P2".into(),
        file_line: "a:1".into(),
        axis: "x".into(),
        summary: "s".into(),
        remediation: "r".into(),
    };
    assert_eq!(pc(&fo, &[])?, 0);
    assert_eq!(pc(&fo, std::slice::from_ref(&kd))?, 0);
    assert_eq!(pc(&pgc, &[])?, 0);
    assert!(pc(&pgc, &[kd]).is_err());
    let dsql = ps::build_sync_defect_registry_sql(h, &t_mk("x", Some(pe.0), Some(pe.1)));
    assert!(dsql.contains("UPDATE harness.defect_registry") && dsql.contains(pe.0));
    let dc = ps::default_worktree_cards();
    let dc_ok = dc
        .iter()
        .all(|c| !c.wt_id.is_empty() && c.rubric_score == 0);
    assert!(dc.len() >= 2 && dc_ok);
    let disc = ps::discover_and_create_worktree_card(&tmp, w)?;
    assert!(disc.epoch.starts_with("epoch_") && disc.rubric_score == 0);
    let cid = |a: &Path| resolve_cid_from_files(a, &tmp);
    let sp = ".harness/session_verify_state.json";
    assert!(cid(&tmp).is_none());
    wr(sp, r#"{"conversation_id":"cli-direct"}"#)?;
    assert!(cid(&tmp).is_none());
    wr("task_contract.json", r#"{"conversation_id":"c1"}"#)?;
    assert_eq!(cid(&tmp).as_deref(), Some("c1"));
    wr(sp, r#"{"conversationId":"c2"}"#)?;
    let sub = p("sub");
    fs::create_dir_all(&sub)?;
    assert_eq!(cid(&tmp).as_deref(), Some("c2"));
    assert_eq!(cid(&sub).as_deref(), Some("c2"));
    if std::env::var_os("HARNESS_CONVERSATION_ID").is_none() {
        assert_eq!(
            resolve_active_conversation_id(&tmp, &tmp).as_deref(),
            Some("c2")
        );
    }
    for bc in ["", "cli-direct", "../x", "a/b", "C:evil", "."] {
        assert!(lr::find_session_transcript(bc).is_none());
    }
    let br = "| **`HL-001`** | `H` | `HIGH` | `HIGH` | `HIGH` | Nguyên nhân: `x.rs` |";
    assert_eq!(
        crate::learning_loop_engine::score_single_lesson_row(br, 0)
            .context("br")?
            .root_cause_score,
        0
    );
    let gr = "| **`HL-001`** | `H` | `HIGH` | Clean | Nguyên nhân: lỗi đặt file `a.rs` sai vị trí quy định | Luôn đặt mã nguồn đúng repo `D:\\harness-flow` |";
    let gl = crate::learning_loop_engine::score_single_lesson_row(gr, 0).context("gr")?;
    assert_eq!((gl.root_cause_score, gl.actionable_guard_score), (25, 25));
    fs::create_dir_all(p("docs/traces"))?;
    wr(
        "docs/traces/TRACE_WT57.md",
        "## [LESSON_CANDIDATES]\n- **`HL-999`**: **HIGH**: HIGH\n",
    )?;
    assert!(
        crate::learning_loop_engine::sync_lessons_and_handover_from_trace(&fo, w, 1, 0, 0.0)
            .is_err()
    );
    // WT-58 R4: clear_session_verify_state removes stale state cleanly, returns false when absent, and fails closed on non-NotFound I/O error
    let sdir = p(".harness");
    fs::create_dir_all(&sdir)?;
    let sfile = sdir.join("session_verify_state.json");
    fs::write(&sfile, "{}")?;
    assert!(clear_session_verify_state(&tmp)?);
    assert!(!sfile.exists());
    assert!(!clear_session_verify_state(&tmp)?);
    fs::write(&sfile, "{}")?;
    clear_session_verify_state_best_effort(&tmp);
    assert!(!sfile.exists());
    fs::create_dir_all(&sfile)?;
    assert!(clear_session_verify_state(&tmp).is_err());
    fs::remove_dir_all(&sfile)?;
    // WT-58 AC-WT58-03: verify post_tool_lint.ps1 ignores out-of-repo paths while recording in-repo paths
    #[cfg(windows)]
    {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .context("workspace root")?
            .to_path_buf();
        let hook_ps1 = repo_root.join(".agents/hooks/post_tool_lint.ps1");
        if hook_ps1.is_file() {
            let fake_repo = tmp.join("fake_repo");
            fs::create_dir_all(fake_repo.join(".git"))?;
            let outside_file = tmp.join("outside_tmp.ps1");
            fs::write(&outside_file, "Write-Output 'ok'\n")?;
            let inside_file = fake_repo.join("inside.ps1");
            fs::write(&inside_file, "Write-Output 'ok'\n")?;
            let run_hook = |target: &Path| -> Result<()> {
                let payload = serde_json::json!({
                    "conversationId": "wt58-hook-test",
                    "cwd": fake_repo.to_string_lossy(),
                    "toolCall": { "name": "write_file", "args": { "Path": target.to_string_lossy() } }
                });
                let mut child = Command::new("powershell")
                    .args([
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        hook_ps1.to_str().context("hook path")?,
                        "-AntigravityJson",
                    ])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()?;
                if let Some(mut sin) = child.stdin.take() {
                    sin.write_all(payload.to_string().as_bytes())?;
                }
                let out = child.wait_with_output()?;
                assert!(out.status.success(), "hook failed: {:?}", out.stderr);
                Ok(())
            };
            run_hook(&outside_file)?;
            assert!(
                !fake_repo
                    .join(".harness/session_verify_state.json")
                    .exists()
            );
            run_hook(&inside_file)?;
            let state_raw =
                fs::read_to_string(fake_repo.join(".harness/session_verify_state.json"))?;
            assert!(state_raw.contains("inside.ps1"));
        }
    }
    // WT-60 C3 fail-closed stop-gate hardening: empty/malformed JSON, missing cwd, non-git dir, corrupt session state block; failed git propagates Err
    for bad_in in ["", "{not-json", r#"{"terminationReason":"NO_TOOL_CALL"}"#] {
        let v: serde_json::Value = serde_json::from_str(&evaluate_stop_gate_json(bad_in))?;
        assert_eq!(v["decision"], "continue");
    }
    let non_git = p("non_git_empty");
    fs::create_dir_all(&non_git)?;
    assert!(compute_working_tree_digest(&non_git).is_err());
    let ng_v: serde_json::Value = serde_json::from_str(&evaluate_stop_gate_json(
        &serde_json::json!({"cwd": non_git.to_string_lossy()}).to_string(),
    ))?;
    assert_eq!(ng_v["decision"], "continue");
    let sg = p("sg_clean");
    fs::create_dir_all(sg.join(".harness"))?;
    for args in [
        &["init"][..],
        &["config", "user.email", "t@t.local"],
        &["config", "user.name", "T"],
        &["commit", "--allow-empty", "-m", "init"],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&sg)
                .args(args)
                .status()?
                .success()
        );
    }
    let sg_sp = sg.join(".harness/session_verify_state.json");
    let cw = sg.to_string_lossy().to_string();
    let ev_j = |v: serde_json::Value| -> Result<String> {
        let r: serde_json::Value = serde_json::from_str(&evaluate_stop_gate_json(&v.to_string()))?;
        Ok(r["decision"].as_str().unwrap_or("").to_string())
    };
    fs::write(&sg_sp, "{corrupt-session")?;
    assert_eq!(ev_j(serde_json::json!({"cwd": &cw}))?, "continue");
    fs::remove_file(&sg_sp)?;
    fs::create_dir_all(&sg_sp)?;
    assert_eq!(ev_j(serde_json::json!({"cwd": &cw}))?, "continue");
    fs::remove_dir(&sg_sp)?;
    assert!(!is_stop_gate_code_config_sql_path(
        "graphify-out/graph.json"
    ));
    assert!(!is_stop_gate_code_config_sql_path(".codegraph/index.json"));
    assert!(!is_stop_gate_code_config_sql_path(
        ".harness/last_verify_receipt.json"
    ));
    assert!(!is_stop_gate_code_config_sql_path(
        ".agents/harness_runtime_lock.json"
    ));
    assert!(!is_stop_gate_code_config_sql_path(
        ".agents/ast_rules/no_silent_ok_unwrap_or_default.yml"
    ));
    assert!(is_stop_gate_code_config_sql_path(
        ".agents/ast_rules/nested/evil.yml"
    ));
    assert!(is_stop_gate_code_config_sql_path(
        ".agents/ast_rules/evil.rs"
    ));
    assert!(!is_stop_gate_code_config_sql_path(
        "harness/config/rust_runtime_registry.json"
    ));
    assert!(!is_stop_gate_code_config_sql_path(
        "bin/releases/NRH-2.0.0/runtime_manifest.json"
    ));
    assert!(is_stop_gate_code_config_sql_path("crates/a.rs"));
    assert!(is_stop_gate_code_config_sql_path("harness/tools.toml"));
    fs::write(
        &sg_sp,
        r#"{"conversationId":"c-m","dirty_files":["crates/a.rs"]}"#,
    )?;
    assert_eq!(
        ev_j(serde_json::json!({"cwd": &cw, "conversationId": "c-m"}))?,
        "continue"
    );
    assert_eq!(
        ev_j(serde_json::json!({"cwd": &cw, "conversationId": "c-other"}))?,
        "allow"
    );
    assert_eq!(
        ev_j(serde_json::json!({"cwd": &cw, "conversationId": ""}))?,
        "continue"
    );
    assert_eq!(
        ev_j(
            serde_json::json!({"cwd": &cw, "conversationId": "c-m", "terminationReason": "USER_CANCEL"})
        )?,
        "allow"
    );
    assert_eq!(
        ev_j(serde_json::json!({"cwd": &cw, "conversationId": "c-m", "terminationReason": ""}))?,
        "continue"
    );
    assert_eq!(
        ev_j(
            serde_json::json!({"cwd": &cw, "conversationId": "c-m", "continuationActive": false, "executionNum": 2})
        )?,
        "continue"
    );
    assert_eq!(
        ev_j(serde_json::json!({"workspacePaths": [&cw], "conversationId": "c-other"}))?,
        "allow"
    );
    fs::write(
        &sg_sp,
        r#"{"conversationId":"c-m","dirty_files":["docs/readme.md"]}"#,
    )?;
    assert_eq!(
        ev_j(serde_json::json!({"cwd": &cw, "conversationId": "c-m"}))?,
        "allow"
    );
    fs::remove_file(&sg_sp)?;
    fs::write(
        sg.join(".harness/last_verify_receipt.json"),
        "{corrupt-receipt",
    )?;
    assert_eq!(ev_j(serde_json::json!({"cwd": &cw}))?, "continue");
    fs::remove_dir_all(&tmp)?;
    Ok(())
}

#[test]
fn test_wt61a_r2_known_debt_normalization_cte_and_atomic_receipt() -> Result<()> {
    // 1. normalize_known_debt_file_path strips :line, :line:col, :line-line without breaking non-line colons
    assert_eq!(
        normalize_known_debt_file_path(
            "crates\\nautilus-rust-harness\\src\\learning_loop_engine.rs:2186"
        ),
        "crates/nautilus-rust-harness/src/learning_loop_engine.rs"
    );
    assert_eq!(
        normalize_known_debt_file_path("crates/a/src/b.rs:10:24"),
        "crates/a/src/b.rs"
    );
    assert_eq!(
        normalize_known_debt_file_path("crates/a/src/b.rs:642-655"),
        "crates/a/src/b.rs"
    );
    assert_eq!(
        normalize_known_debt_file_path("crates/a/src/b.rs:non_numeric"),
        "crates/a/src/b.rs:non_numeric"
    );
    assert_eq!(
        normalize_known_debt_file_path("crates/a/src/b.rs:-"),
        "crates/a/src/b.rs:-"
    );
    assert_eq!(
        normalize_known_debt_file_path("crates/a/src/b.rs:"),
        "crates/a/src/b.rs:"
    );
    assert_eq!(normalize_known_debt_file_path(":123"), ":123");
    assert_eq!(normalize_known_debt_file_path("   "), "repo-wide");

    // 2. sync_known_tech_debt_sql emits OPEN-row dedup CTE with normalized path and collapsed whitespace
    let sql_a = sync_known_tech_debt_sql(
        "harness-flow",
        "crates/nautilus-rust-harness/src/learning_loop_engine.rs:2186",
        "fail_closed",
        "P2",
        "handle_log_defect   swallows\nerror",
        "WT-61A",
    );
    let sql_b = sync_known_tech_debt_sql(
        "harness-flow",
        "crates/nautilus-rust-harness/src/learning_loop_engine.rs:2199",
        "fail_closed",
        "P2",
        "handle_log_defect swallows error",
        "WT-61A",
    );
    assert_eq!(sql_a, sql_b);
    assert!(sql_a.starts_with("WITH updated AS (UPDATE harness.known_tech_debt"));
    assert!(sql_a.contains("file_path='crates/nautilus-rust-harness/src/learning_loop_engine.rs'"));
    assert!(sql_a.contains("AND status='OPEN' RETURNING debt_id)"));
    assert!(sql_a.contains("WHERE NOT EXISTS (SELECT 1 FROM updated)"));
    assert!(!sql_a.contains(":2186"));

    // 3. write_last_verify_receipt writes atomically with non-zero epoch and leaves 0 .tmp files
    let tmp = std::env::temp_dir().join(format!(
        "wt61a_receipt_{}_{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir_all(&tmp)?;
    assert!(
        Command::new("git")
            .current_dir(&tmp)
            .args(["init", "-q"])
            .status()?
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&tmp)
            .args(["config", "user.email", "t@t"])
            .status()?
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&tmp)
            .args(["config", "user.name", "T"])
            .status()?
            .success()
    );
    fs::write(tmp.join("README.md"), "ok\n")?;
    assert!(
        Command::new("git")
            .current_dir(&tmp)
            .args(["add", "."])
            .status()?
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&tmp)
            .args(["commit", "-q", "-m", "init"])
            .status()?
            .success()
    );

    let rp = write_last_verify_receipt(&tmp, "WT-61A", "ACCEPTED", true)?;
    let parsed: serde_json::Value = serde_json::from_str(&fs::read_to_string(&rp)?)?;
    assert_eq!(parsed["wt_id"], "WT-61A");
    assert_eq!(parsed["overall_verdict"], "ACCEPTED");
    assert_eq!(parsed["c3_verified"], true);
    let issued = parsed["issued_at_utc"].as_str().unwrap_or("");
    assert!(issued.starts_with("epoch:") && issued != "epoch:0");
    let leftover = fs::read_dir(tmp.join(".harness"))?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .count();
    assert_eq!(leftover, 0);

    if let Err(err) = fs::remove_dir_all(&tmp) {
        eprintln!("cleanup warn: {err}");
    }
    Ok(())
}

#[test]
fn test_wt64_r5_known_tech_debt_ddl_has_updated_at_parity() -> Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| anyhow::anyhow!("cannot resolve harness-flow workspace root"))?;
    let ddl = fs::read_to_string(repo_root.join("sql/06_harness_v2_escape_telemetry.sql"))?;
    assert!(
        ddl.contains("updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()"),
        "sql/06_harness_v2_escape_telemetry.sql must define updated_at on harness.known_tech_debt"
    );
    assert!(
        ddl.contains(
            "ALTER TABLE harness.known_tech_debt ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();"
        ),
        "sql/06_harness_v2_escape_telemetry.sql must idempotently add updated_at for upgraded DBs"
    );
    let upsert_sql = sync_known_tech_debt_sql(
        "nautilus-rust-v2",
        "crates/a.rs:10",
        "SPEC",
        "P2",
        "Deferred item",
        "WT-70",
    );
    assert!(
        upsert_sql.contains("updated_at=NOW()"),
        "sync_known_tech_debt_sql must remain aligned with updated_at column"
    );
    Ok(())
}

#[test]
fn test_wt67_r2_conversation_id_precedence_and_blocklist() -> Result<()> {
    let tmp = std::env::temp_dir().join(format!(
        "harness_wt67_r2_cid_{}_{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir_all(tmp.join(".harness"))?;

    // 1. No session files: falls back to ANTIGRAVITY_CONVERSATION_ID then ANTIGRAVITY_ROOT_CONVERSATION_ID
    assert_eq!(
        resolve_active_conversation_id_with_env(
            &tmp,
            &tmp,
            None,
            Some("agy-cid-1"),
            Some("root-1")
        )
        .as_deref(),
        Some("agy-cid-1")
    );
    assert_eq!(
        resolve_active_conversation_id_with_env(
            &tmp,
            &tmp,
            Some("cli-direct"),
            Some("unknown"),
            Some("root-1")
        )
        .as_deref(),
        Some("root-1")
    );
    assert!(
        resolve_active_conversation_id_with_env(
            &tmp,
            &tmp,
            Some("maker-unspecified"),
            Some(""),
            Some("cli-direct")
        )
        .is_none()
    );

    // 2. Session file takes precedence over ANTIGRAVITY_* (preserving WT-57 test contract)
    fs::write(
        tmp.join(".harness/session_verify_state.json"),
        r#"{"conversationId":"file-cid-2"}"#,
    )?;
    assert_eq!(
        resolve_active_conversation_id_with_env(
            &tmp,
            &tmp,
            None,
            Some("agy-cid-1"),
            Some("root-1")
        )
        .as_deref(),
        Some("file-cid-2")
    );

    // 3. Explicit HARNESS_CONVERSATION_ID overrides session files and ANTIGRAVITY_*
    assert_eq!(
        resolve_active_conversation_id_with_env(
            &tmp,
            &tmp,
            Some("harness-cid-3"),
            Some("agy-cid-1"),
            Some("root-1")
        )
        .as_deref(),
        Some("harness-cid-3")
    );

    if let Err(err) = fs::remove_dir_all(&tmp) {
        eprintln!("cleanup warn: {err}");
    }
    Ok(())
}

#[test]
fn test_wt70_stage_bucket_parsers_and_c3_rejection_defect_recording() -> Result<()> {
    // 1. Canonical + alias stage parsing and fail-closed invalid rejection
    assert_eq!(parse_canonical_defect_stage("PRE_COMMIT")?, "PRE_COMMIT");
    assert_eq!(parse_canonical_defect_stage("pre_seal")?, "LOCAL_AUDIT");
    assert_eq!(
        parse_canonical_defect_stage("POST_MERGE")?,
        "POST_SEAL_ESCAPE"
    );
    assert_eq!(parse_canonical_defect_stage("runtime")?, "LIVE_RUNTIME");
    assert_eq!(parse_canonical_defect_stage("C3_ARBITER")?, "C3_ARBITER");
    let bad_stage = parse_canonical_defect_stage("UNKNOWN_STAGE")
        .err()
        .context("invalid stage must fail closed")?;
    assert!(bad_stage.to_string().contains("DEFECT_INVALID_STAGE"));

    // 2. Canonical bucket parsing and fail-closed invalid rejection
    assert_eq!(parse_canonical_defect_bucket("ssot_drift")?, "SSOT_DRIFT");
    assert_eq!(parse_canonical_defect_bucket("FAIL_OPEN")?, "FAIL_OPEN");
    let bad_bucket = parse_canonical_defect_bucket("NO_SUCH_BUCKET")
        .err()
        .context("invalid bucket must fail closed")?;
    assert!(bad_bucket.to_string().contains("DEFECT_INVALID_BUCKET"));

    // 3. C3 rejection auto-logging increments attempt_count on repeated finding and handles validation-only rejection
    let ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let tmp = std::env::temp_dir().join(format!("wt70_c3_def_{}_{ns}", std::process::id()));
    fs::create_dir_all(&tmp)?;
    let cfg = HarnessRuntimeConfig {
        repo: crate::config::RepoContext {
            repo_root: tmp.clone(),
            main_root: tmp.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: tmp.join("legacy"),
            harness_flow_root: tmp.clone(),
            nautilus_rust_root: tmp.join("nr"),
            vault_root: tmp.join("vault"),
        },
        state_backend: StateBackend::FileOnly,
        pg: crate::config::PgConnectionConfig::from_env(),
        config_errors: Vec::new(),
    };
    let store = StateStore::new(&cfg);
    let finding = AdversarialFinding {
        severity: "P1".into(),
        file_line: "crates/nautilus-rust-harness/src/lifecycle.rs:1994".into(),
        axis: "zero_synthetic_and_fallback_audit".into(),
        summary: "Synthetic fallback string returned on missing proof".into(),
        remediation: "Return explicit FAIL instead of synthetic fallback".into(),
    };
    let r1 = record_c3_rejection_defects(&cfg, &store, "WT-70", &tmp, 1, &[finding.clone()], None)?;
    assert_eq!(r1, 1);
    let r2 = record_c3_rejection_defects(&cfg, &store, "WT-70", &tmp, 2, &[finding], None)?;
    assert_eq!(r2, 1);
    let r3 = record_c3_rejection_defects(
        &cfg,
        &store,
        "WT-70",
        &tmp,
        3,
        &[],
        Some("Axis fail_closed_and_auth_boundary marked FAIL"),
    )?;
    assert_eq!(r3, 1);
    let r4 = record_c3_rejection_defects(&cfg, &store, "WT-70", &tmp, 4, &[], None)?;
    assert_eq!(r4, 0);

    let reg = try_load_defect_registry(&tmp)?;
    assert_eq!(reg.len(), 2);
    let f_entry = reg
        .iter()
        .find(|e| {
            e.symptom
                .contains("[C3_ARBITER:zero_synthetic_and_fallback_audit]")
        })
        .context("missing C3 finding entry")?;
    assert_eq!(f_entry.attempt_count, 2);
    assert_eq!(f_entry.detected_stage.as_deref(), Some("C3_ARBITER"));
    assert_eq!(
        f_entry.root_cause_bucket.as_deref(),
        Some("SYNTHETIC_FALLBACK")
    );
    let v_entry = reg
        .iter()
        .find(|e| e.symptom.contains("[C3_ARBITER:RECEIPT_REJECTED]"))
        .context("missing C3 validation entry")?;
    assert_eq!(v_entry.detected_stage.as_deref(), Some("C3_ARBITER"));

    if let Err(err) = fs::remove_dir_all(&tmp) {
        eprintln!("cleanup warn: {err}");
    }
    Ok(())
}

#[test]
fn test_wt70_mutation_hardening_contract_graduation_and_c3_pg_guard() -> Result<()> {
    let ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let tmp = std::env::temp_dir().join(format!("wt70_mut_tsg_{}_{ns}", std::process::id()));
    let wt_dir = tmp.join("wt");
    let empty_dir = tmp.join("empty");
    let bad_dir = tmp.join("bad");
    fs::create_dir_all(&wt_dir)?;
    fs::create_dir_all(&empty_dir)?;
    fs::create_dir_all(&bad_dir)?;

    // 1. derive_affected_crates supports underscore crate names and excludes wildcards
    let crates = derive_affected_crates(
        &[
            "crates/my_custom_crate/src/lib.rs".into(),
            "crates/**/ignored.rs".into(),
        ],
        &["crates/*/also_ignored.rs".into()],
    );
    assert_eq!(crates, vec!["my_custom_crate".to_string()]);

    // 2. read_contract_allowed_paths & resolve_contract_allowed_paths cover missing, valid, fallback, and corrupt JSON
    assert_eq!(
        read_contract_allowed_paths(&empty_dir)?,
        Vec::<String>::new()
    );
    fs::write(
        tmp.join("task_contract.json"),
        r#"{"allowed_paths":["crates/repo_crate/**"]}"#,
    )?;
    fs::write(
        wt_dir.join("task_contract.json"),
        r#"{"allowed_paths":["crates/wt_crate/**"]}"#,
    )?;
    fs::write(bad_dir.join("task_contract.json"), "{corrupt json")?;
    assert_eq!(
        read_contract_allowed_paths(&wt_dir)?,
        vec!["crates/wt_crate/**".to_string()]
    );
    assert!(read_contract_allowed_paths(&bad_dir).is_err());
    for bad_payload in [
        r#"{}"#,
        r#"{"allowed_paths":"crates/**"}"#,
        r#"{"allowed_paths":[123]}"#,
    ] {
        fs::write(bad_dir.join("task_contract.json"), bad_payload)?;
        let err = read_contract_allowed_paths(&bad_dir)
            .err()
            .context("invalid allowed_paths must fail closed")?;
        assert!(
            err.to_string().contains("CONTRACT_ALLOWED_PATHS_INVALID"),
            "unexpected error for {bad_payload}: {err}"
        );
    }
    assert_eq!(
        resolve_contract_allowed_paths(Some(&wt_dir), &tmp)?,
        vec!["crates/wt_crate/**".to_string()]
    );
    assert_eq!(
        resolve_contract_allowed_paths(Some(&empty_dir), &tmp)?,
        vec!["crates/repo_crate/**".to_string()]
    );
    assert_eq!(
        resolve_contract_allowed_paths(None, &tmp)?,
        vec!["crates/repo_crate/**".to_string()]
    );

    // 2b. Authoritative empty worktree allowed_paths (no fallback to repo_root) & unreadable directory fail-closed
    let empty_arr_dir = tmp.join("wt_empty_arr");
    let unreadable_dir = tmp.join("wt_unreadable");
    fs::create_dir_all(&empty_arr_dir)?;
    fs::create_dir_all(unreadable_dir.join("task_contract.json"))?;
    fs::write(
        empty_arr_dir.join("task_contract.json"),
        r#"{"allowed_paths":[]}"#,
    )?;
    assert_eq!(read_contract_allowed_paths_opt(&empty_dir)?, None);
    assert_eq!(
        read_contract_allowed_paths_opt(&empty_arr_dir)?,
        Some(Vec::<String>::new())
    );
    assert_eq!(
        resolve_contract_allowed_paths(Some(&empty_arr_dir), &tmp)?,
        Vec::<String>::new()
    );
    assert_eq!(
        resolve_contract_allowed_paths(None, &empty_dir)?,
        Vec::<String>::new()
    );
    let read_err = read_contract_allowed_paths(&unreadable_dir)
        .err()
        .context("unreadable contract path must fail closed")?;
    assert!(read_err.to_string().contains("CONTRACT_READ_ERR"));

    // 3. format/print_rule_graduation_candidates_summary covers missing, corrupt, empty [], and 2 candidates (with & without links)
    assert!(format_rule_graduation_candidates_summary(&empty_dir, 5).is_none());
    assert_eq!(print_rule_graduation_candidates_summary(&empty_dir, 5), 0);
    let rep_dir = tmp.join("docs/reports");
    fs::create_dir_all(&rep_dir)?;
    let grad_path = rep_dir.join("rule_graduation_candidates.json");
    fs::write(&grad_path, "{bad json")?;
    assert!(format_rule_graduation_candidates_summary(&tmp, 5).is_none());
    assert_eq!(print_rule_graduation_candidates_summary(&tmp, 5), 0);
    fs::write(&grad_path, r#"{"schema_version":"1.0.0","candidates":[]}"#)?;
    assert!(format_rule_graduation_candidates_summary(&tmp, 5).is_none());
    assert_eq!(print_rule_graduation_candidates_summary(&tmp, 5), 0);
    fs::write(
        &grad_path,
        serde_json::json!({
            "schema_version": "1.0.0",
            "candidates": [
                {
                    "proposed_rule_id": "GRAD-ONE",
                    "defect_class": "CLASS_ONE",
                    "distinct_wt_ids": ["WT-1", "WT-2"],
                    "occurrence_count": 2,
                    "sample_symptom": "s1",
                    "sample_remedy": "r1",
                    "recommended_gate_type": "semantic",
                    "linked_lesson_ids": []
                },
                {
                    "proposed_rule_id": "GRAD-TWO",
                    "defect_class": "CLASS_TWO",
                    "distinct_wt_ids": ["WT-3", "WT-4"],
                    "occurrence_count": 3,
                    "sample_symptom": "s2",
                    "sample_remedy": "r2",
                    "recommended_gate_type": "forbidden",
                    "linked_lesson_ids": ["HL-031"]
                }
            ]
        })
        .to_string(),
    )?;
    let (cnt, rendered) = format_rule_graduation_candidates_summary(&tmp, 5)
        .context("expected formatted summary for 2 candidates")?;
    assert_eq!(cnt, 2);
    assert!(rendered.contains("GRAD-ONE (2 WTs, 2x) -> semantic | linked=[none]"));
    assert!(rendered.contains("GRAD-TWO (2 WTs, 3x) -> forbidden | linked=[HL-031]"));
    assert_eq!(print_rule_graduation_candidates_summary(&tmp, 5), 2);

    // 4. record_c3_rejection_defects sets root_cause_bucket on first insert AND skips PG in FileOnly even when PG port is unreachable
    let mut unreachable_pg = crate::config::PgConnectionConfig::from_env();
    unreachable_pg.host = "127.0.0.1".into();
    unreachable_pg.port = 1;
    let cfg = HarnessRuntimeConfig {
        repo: crate::config::RepoContext {
            repo_root: tmp.clone(),
            main_root: tmp.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: tmp.join("legacy"),
            harness_flow_root: tmp.clone(),
            nautilus_rust_root: tmp.join("nr"),
            vault_root: tmp.join("vault"),
        },
        state_backend: StateBackend::FileOnly,
        pg: unreachable_pg,
        config_errors: Vec::new(),
    };
    let store = StateStore::new(&cfg);
    let logged = record_c3_rejection_defects(
        &cfg,
        &store,
        "WT-70",
        &wt_dir,
        1,
        &[],
        Some("Fail-closed receipt verification error"),
    )?;
    assert_eq!(logged, 1);
    let reg = try_load_defect_registry(&wt_dir)?;
    assert_eq!(reg.len(), 1);
    assert_eq!(reg[0].detected_stage.as_deref(), Some("C3_ARBITER"));
    assert_eq!(reg[0].root_cause_bucket.as_deref(), Some("GOVERNANCE"));

    if let Err(err) = fs::remove_dir_all(&tmp) {
        eprintln!("cleanup warn: {err}");
    }
    Ok(())
}

#[test]
fn test_wt71_shift_left_metrics_and_stage_routing() -> Result<()> {
    let mk_def = |wt: &str, st: Option<&str>, bkt: Option<&str>, sym: &str| DefectRegistryEntry {
        wt_id: wt.into(),
        failure_signature_hash: format!("sig_{wt}"),
        attempt_count: 1,
        symptom: sym.into(),
        root_cause: "rc".into(),
        fix_applied: "fix".into(),
        lesson_candidate: "lc".into(),
        detected_stage: st.map(Into::into),
        root_cause_bucket: bkt.map(Into::into),
    };
    let empty = compute_shift_left_metrics(&[]);
    assert_eq!(empty.total_defects, 0);
    assert!((empty.left_catch_ratio - 1.0).abs() < 1e-9);
    assert!((empty.mean_detection_stage - 0.0).abs() < 1e-9);

    let sample = vec![
        mk_def("WT-1", Some("PRE_COMMIT"), Some("FAIL_OPEN"), "unwrap"),
        mk_def("WT-2", Some("LOCAL_AUDIT"), Some("GOVERNANCE"), "dirty"),
        mk_def("WT-3", Some("C3_ARBITER"), Some("FAIL_OPEN"), "fallback"),
        mk_def(
            "WT-4",
            Some("POST_SEAL_ESCAPE"),
            Some("SSOT_DRIFT"),
            "drift",
        ),
    ];
    let m = compute_shift_left_metrics(&sample);
    assert_eq!(m.total_defects, 4);
    assert_eq!(m.left_caught_defects, 2);
    assert!((m.left_catch_ratio - 0.5).abs() < 1e-9);
    assert!((m.mean_detection_stage - 3.25).abs() < 1e-9);
    assert_eq!(m.stage_counts.get("PRE_COMMIT"), Some(&1));
    assert_eq!(m.stage_counts.get("POST_SEAL_ESCAPE"), Some(&1));

    assert_eq!(
        recommend_shift_left_gate("silent unwrap fallback", "", Some("FAIL_OPEN")),
        (
            "harness_invariants.json::forbidden_patterns",
            "STAGE_1_PRE_COMMIT"
        )
    );
    assert_eq!(
        recommend_shift_left_gate("unwired handler", "", Some("UNWIRED_CODE")),
        (
            "harness_invariants.json::required_call_edges",
            "STAGE_1_PRE_COMMIT"
        )
    );
    assert_eq!(
        recommend_shift_left_gate("stale_head audit_findings", "", Some("GOVERNANCE")),
        ("cli_precheck_fail_closed", "STAGE_2_LOCAL_AUDIT")
    );
    assert_eq!(
        recommend_shift_left_gate("missed mutant", "", Some("WEAK_TEST")),
        ("mutation_policy_or_test_fixture", "STAGE_3_MUTATION_GATE")
    );
    assert_eq!(
        recommend_shift_left_gate("generic formatting issue", "", None),
        ("semantic_gates_or_structural_test", "STAGE_2_LOCAL_AUDIT")
    );
    Ok(())
}

#[cfg(test)]
mod shift_left_tests {
    use super::*;

    #[test]
    fn test_wt71_shift_left_summary_and_branch_coverage() -> Result<()> {
        let mk_def =
            |wt: &str, st: Option<&str>, bkt: Option<&str>, sym: &str| DefectRegistryEntry {
                wt_id: wt.into(),
                failure_signature_hash: format!("sig_{wt}"),
                attempt_count: 1,
                symptom: sym.into(),
                root_cause: "rc".into(),
                fix_applied: "fix".into(),
                lesson_candidate: "lc".into(),
                detected_stage: st.map(Into::into),
                root_cause_bucket: bkt.map(Into::into),
            };
        assert_eq!(defect_stage_rank("PRE_COMMIT"), Some(1));
        assert_eq!(defect_stage_rank("LOCAL_AUDIT"), Some(2));
        assert_eq!(defect_stage_rank("PRE_SEAL"), Some(2));
        assert_eq!(defect_stage_rank("MUTATION_GATE"), Some(3));
        assert_eq!(defect_stage_rank("C3_ARBITER"), Some(4));
        assert_eq!(defect_stage_rank("RUNTIME_SOAK"), Some(5));
        assert_eq!(defect_stage_rank("POST_SEAL_ESCAPE"), Some(6));
        assert_eq!(defect_stage_rank("POST_MERGE"), Some(6));
        assert_eq!(defect_stage_rank("LIVE_RUNTIME"), Some(7));
        assert_eq!(defect_stage_rank("RUNTIME"), Some(7));
        assert_eq!(defect_stage_rank("UNKNOWN_STAGE"), None);
        assert_eq!(defect_stage_rank(""), None);

        let left_only =
            compute_shift_left_metrics(&[mk_def("WT-L", Some("LOCAL_AUDIT"), None, "x")]);
        assert_eq!(left_only.left_caught_defects, 1);
        assert_eq!(left_only.unclassified_defects, 0);
        let right_only =
            compute_shift_left_metrics(&[mk_def("WT-R", Some("MUTATION_GATE"), None, "x")]);
        assert_eq!(right_only.left_caught_defects, 0);
        assert_eq!(right_only.unclassified_defects, 0);

        // Fail-closed: missing or unrecognized detected_stage must NEVER inflate left_catch_ratio
        let only_unknown = compute_shift_left_metrics(&[
            mk_def("WT-U1", Some("UNKNOWN_STAGE"), None, "x"),
            mk_def("WT-U2", None, None, "y"),
        ]);
        assert_eq!(only_unknown.total_defects, 2);
        assert_eq!(only_unknown.left_caught_defects, 0);
        assert_eq!(only_unknown.unclassified_defects, 2);
        assert!((only_unknown.left_catch_ratio - 0.0).abs() < 1e-9);
        assert!((only_unknown.mean_detection_stage - 0.0).abs() < 1e-9);
        assert_eq!(only_unknown.stage_counts.get("UNCLASSIFIED"), Some(&2));

        let mixed_unknown = compute_shift_left_metrics(&[
            mk_def("WT-M1", Some("PRE_COMMIT"), None, "x"),
            mk_def("WT-M2", Some("CUSTOM_UNKNOWN"), None, "y"),
            mk_def("WT-M3", None, None, "z"),
        ]);
        assert_eq!(mixed_unknown.total_defects, 3);
        assert_eq!(mixed_unknown.left_caught_defects, 1);
        assert_eq!(mixed_unknown.unclassified_defects, 2);
        assert!((mixed_unknown.left_catch_ratio - (1.0 / 3.0)).abs() < 1e-9);
        assert!((mixed_unknown.mean_detection_stage - 1.0).abs() < 1e-9);
        assert_eq!(mixed_unknown.stage_counts.get("PRE_COMMIT"), Some(&1));
        assert_eq!(mixed_unknown.stage_counts.get("UNCLASSIFIED"), Some(&2));

        assert_eq!(
            recommend_shift_left_gate("silent unwrap", "", None),
            (
                "harness_invariants.json::forbidden_patterns",
                "STAGE_1_PRE_COMMIT"
            )
        );
        assert_eq!(
            recommend_shift_left_gate("", "", Some("SSOT_DRIFT")),
            (
                "harness_invariants.json::required_call_edges",
                "STAGE_1_PRE_COMMIT"
            )
        );
        assert_eq!(
            recommend_shift_left_gate("unwired handler", "", None),
            (
                "harness_invariants.json::required_call_edges",
                "STAGE_1_PRE_COMMIT"
            )
        );
        assert_eq!(
            recommend_shift_left_gate("missing call edge", "", None),
            (
                "harness_invariants.json::required_call_edges",
                "STAGE_1_PRE_COMMIT"
            )
        );
        assert_eq!(
            recommend_shift_left_gate("dirty preflight", "", None),
            ("cli_precheck_fail_closed", "STAGE_2_LOCAL_AUDIT")
        );
        assert_eq!(
            recommend_shift_left_gate("mutation timeout", "", None),
            ("mutation_policy_or_test_fixture", "STAGE_3_MUTATION_GATE")
        );

        let ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt71_grad_fmt_{ns}"));
        fs::create_dir_all(tmp.join("docs/reports"))?;
        let cand_path = tmp.join("docs/reports/rule_graduation_candidates.json");
        let base_cand = serde_json::json!([{
            "proposed_rule_id": "GRAD-SILENT-UNWRAP",
            "defect_class": "silent_unwrap",
            "distinct_wt_ids": ["WT-1", "WT-2"],
            "occurrence_count": 2,
            "sample_symptom": "silent unwrap",
            "sample_remedy": "propagate error",
            "recommended_gate_type": "harness_invariants.json::forbidden_patterns",
            "target_left_stage": "STAGE_1_PRE_COMMIT",
            "linked_lesson_ids": ["HL-068"]
        }]);
        fs::write(
            &cand_path,
            serde_json::json!({
                "candidates": base_cand,
                "shift_left_metrics": {
                    "total_defects": 0,
                    "left_caught_defects": 0,
                    "left_catch_ratio": 1.0,
                    "mean_detection_stage": 0.0,
                    "stage_counts": {}
                }
            })
            .to_string(),
        )?;
        let (cnt0, s0) =
            format_rule_graduation_candidates_summary(&tmp, 5).expect("summary with 0 defects");
        assert_eq!(cnt0, 1);
        assert!(
            !s0.contains("Shift-Left Metrics"),
            "unexpected metrics: {s0}"
        );
        assert!(s0.contains("[STAGE_1_PRE_COMMIT]"), "missing stage: {s0}");

        fs::write(
            &cand_path,
            serde_json::json!({
                "candidates": base_cand,
                "shift_left_metrics": {
                    "total_defects": 2,
                    "left_caught_defects": 1,
                    "left_catch_ratio": 0.5,
                    "mean_detection_stage": 2.5,
                    "stage_counts": {"PRE_COMMIT": 1, "C3_ARBITER": 1}
                }
            })
            .to_string(),
        )?;
        let (cnt2, s2) =
            format_rule_graduation_candidates_summary(&tmp, 5).expect("summary with 2 defects");
        assert_eq!(cnt2, 1);
        assert!(
            s2.contains("Left-Catch=50.0% (1/2) | Mean Stage=2.50/7.0"),
            "missing shift-left summary: {s2}"
        );
        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt71_shift_left_metrics_malformed_fails_closed() -> Result<()> {
        let ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt71_grad_corrupt_{ns}"));
        fs::create_dir_all(tmp.join("docs/reports"))?;
        let cand_path = tmp.join("docs/reports/rule_graduation_candidates.json");
        let base_cand = serde_json::json!([{
            "proposed_rule_id": "GRAD-SILENT-UNWRAP",
            "defect_class": "silent_unwrap",
            "distinct_wt_ids": ["WT-1", "WT-2"],
            "occurrence_count": 2,
            "sample_symptom": "silent unwrap",
            "sample_remedy": "propagate error",
            "recommended_gate_type": "harness_invariants.json::forbidden_patterns",
            "target_left_stage": "STAGE_1_PRE_COMMIT",
            "linked_lesson_ids": ["HL-068"]
        }]);

        // 1. Legacy payload without shift_left_metrics -> still renders candidates
        fs::write(
            &cand_path,
            serde_json::json!({"candidates": base_cand}).to_string(),
        )?;
        let (cnt_absent, s_absent) =
            format_rule_graduation_candidates_summary(&tmp, 5).expect("legacy absent metrics");
        assert_eq!(cnt_absent, 1);
        assert!(!s_absent.contains("Shift-Left Metrics"));

        // 2. Null shift_left_metrics -> treated as absent
        fs::write(
            &cand_path,
            serde_json::json!({"candidates": base_cand, "shift_left_metrics": serde_json::Value::Null})
                .to_string(),
        )?;
        let (cnt_null, _) =
            format_rule_graduation_candidates_summary(&tmp, 5).expect("null metrics");
        assert_eq!(cnt_null, 1);

        // 3. Present but malformed shift_left_metrics -> fail closed (None), never silently dropped
        fs::write(
            &cand_path,
            serde_json::json!({
                "candidates": base_cand,
                "shift_left_metrics": {"total_defects": "corrupt_type"}
            })
            .to_string(),
        )?;
        assert!(
            format_rule_graduation_candidates_summary(&tmp, 5).is_none(),
            "Malformed present shift_left_metrics must fail closed"
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }
}
