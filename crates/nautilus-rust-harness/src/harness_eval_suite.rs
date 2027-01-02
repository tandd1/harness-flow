//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Two-layer Aerospace STPA/FMEA Stage-0 Pre-Flight gate, --eval-harness historical regression mini-suite, rule retirement advisor, and --prune-releases vault retention hygiene
//! @q2_coupling: Upstream(crates/nautilus-rust-harness/src/lifecycle.rs) -> Downstream(crates/nautilus-rust-harness/src/architecture_db_sync.rs, crates/nautilus-rust-harness/src/cia_boundary_adapters.rs, crates/nautilus-rust-harness/src/escalation_gate.rs, crates/nautilus-rust-harness/src/git_worktree.rs, crates/nautilus-rust-harness/src/learning_release.rs, crates/nautilus-rust-harness/src/quality_audit.rs, crates/nautilus-rust-harness/src/semantic_gates.rs, crates/nautilus-rust-harness/src/universal_gates.rs)
//! @q3_bounds: keep_last in [3, 20] (default 5); dry-run default on --prune-releases; non-semver release dirs never deleted; advisory-only retirement protecting L5_FAIL_CLOSED/security rules; zero unsafe; zero new deps
//! @q4_test: crates/nautilus-rust-harness/src/harness_eval_suite.rs::test_wt81a_eval_suite_stpa_and_prune_releases_invariants

use crate::{
    architecture_db_sync as ads, c3_evaluator as c3, cia_boundary_adapters as cia,
    config::{self, RepoContext},
    escalation_gate as esc, git_worktree as gw,
    learning_loop_engine::write_file_atomic,
    learning_release as lr, process_io as pio, quality_audit as qa, semantic_gates as sg,
    universal_gates as ug,
};
use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use harness_core_pure::{
    architecture_ssot::commit_sha_matches, halt_gate_rules::is_release_metadata_only_path,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use std::{fs, io::ErrorKind, path::Path, process::Command};
/// Default number of newest semantic-versioned `NRH-*` releases retained by `--prune-releases`.
pub const DEFAULT_KEEP_LAST_RELEASES: usize = 5;
/// Minimum allowed `--keep-last` value (`L5_FAIL_CLOSED`).
pub const MIN_KEEP_LAST_RELEASES: usize = 3;
/// Maximum allowed `--keep-last` value (`L5_FAIL_CLOSED`).
pub const MAX_KEEP_LAST_RELEASES: usize = 20;
static EVAL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
const IMMUTABLE_RULE_IDS: &str = "HARNESS-NO-PYTHON-SUBPROCESS|HARNESS-NO-HARDCODED-PGPASSWORD|HARNESS-NO-SILENT-OK-UNWRAP-OR-DEFAULT|HARNESS-NO-FAIL-OPEN-UNWRAP-OR-TRUE-SECURITY|HARNESS-NO-FAIL-OPEN-UNWRAP-OR-TRUE-ACTIVE|HARNESS-NO-FAIL-OPEN-UNWRAP-OR-TRUE-VERIFIED|HARNESS-NO-FAIL-OPEN-UNWRAP-OR-TRUE-PASSED|HARNESS-NO-FAIL-OPEN-UNWRAP-OR-TRUE-ALLOWED|HARNESS-NO-HARDCODED-GATE-PASSED-FALSE|HARNESS-NO-HARDCODED-GATE-PASSED-TRUE";
const PROTECTED_KEYS: &str =
    "PGPASSWORD|SECRET|PYTHON|FAIL-OPEN|SILENT-OK|HARDCODED-GATE-PASSED|ED25519|PROVENANCE";
const UCA_CLASSES: [&str; 4] = ["UCA-1", "UCA-2", "UCA-3", "UCA-4"];
const CAP_HAZ: [&str; 5] = [
    "FS_MUTATION|prune,remove,delete,release,lock,semver,symlink,dir|UCA-1..4: dry-run, non-semver/legacy exclusions, symlink guard.",
    "EXTERNAL_SCHEMA_READ|schema,json,parse,read,corrupt,graph,registry,lock,config|UCA-1..4: verify live JSON schema + NotFound vs Corrupt.",
    "NEW_REPORT_ARTIFACT|report,whitelist,scorecard,metadata,artifact,atomic,json|UCA-1..4: Gate-3 whitelist parity + atomic write.",
    "SQL_SCHEMA|sql,schema,migrat,table,rollback,query|UCA-1..4: forward-only transitions, bounded queries, rollback.",
    "GIT_OR_AUTH_GATE|gate,auth,commit,preflight,stpa,ed25519,provenance,sign,git,eval|UCA-1..4: fail-closed Result, fault-injection tests, GHA offload.",
];
const EVAL_META: &str = "EVAL-01-LINT1-FAIL-OPEN|WT-80B|manifest+ast;EVAL-02-LINT2-DESTRUCTIVE-SQL|WT-80C|code_hygiene;EVAL-03-LINT3-INLINE-TEST-SPLIT|WT-76A|inline_split;EVAL-04-LINT4-METADATA-ONLY-GUARD|WT-80B|metadata;EVAL-05-RC5-PG-ESCALATION-GATE|WT-80B|escalation;EVAL-06-RC6-DIAMOND-MERGE-PROVENANCE|WT-80B|diamond;EVAL-07-WT79B-Q2-COUPLING-TRAVERSAL|WT-79B|q2_path;EVAL-08-WT80D-Q2-COUPLING-RANGE|WT-80D|q2_range;EVAL-09-ALWAYS-ON-TOKEN-CEILING|WT-70|entropy;EVAL-10-EARS-AMBIGUITY-ZERO|WT-54|ears;EVAL-11-HIGH-RISK-PATH-SYMMETRY|WT-71|high_risk;EVAL-12-WT81A-STAGE0-STPA-MATRIX|WT-81A|stage0_stpa";
/// Result of a single positive + negative historical regression case in `--eval-harness`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalCaseResult {
    pub case_id: String,
    pub origin_wt: String,
    pub positive_caught: bool,
    pub false_positive: bool,
    #[serde(default, skip_serializing)]
    pub elapsed_us: u128,
    pub detail: String,
}
/// Advisory-only rule retirement candidate emitted by `REQ-WT81A-02`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleRetirementCandidate {
    pub rule_id: String,
    pub hit_count: usize,
    pub distinct_wt_span: usize,
    pub rationale: String,
}
/// Live Graphify, CodeGraph, and Atlas freshness telemetry (`REQ-WT81A-04`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphFreshnessEval {
    pub head_commit_sha: Option<String>,
    pub codegraph_fresh: bool,
    pub graphify_commit_sha: Option<String>,
    pub graphify_fresh: bool,
    pub atlas_commit_sha: Option<String>,
    pub atlas_fresh: bool,
    pub directives: Vec<String>,
}
/// Deterministic JSON scorecard persisted to `docs/reports/harness_eval_scorecard.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessEvalScorecard {
    pub schema_version: String,
    pub repo_root: String,
    pub total_cases: usize,
    pub catch_rate_pct: f64,
    pub false_positive_count: usize,
    pub always_on_tokens: usize,
    pub left_catch_ratio_pct: Option<f64>,
    pub graph_freshness: GraphFreshnessEval,
    pub retire_candidates: Vec<RuleRetirementCandidate>,
    pub cases: Vec<EvalCaseResult>,
}
/// Deterministic audit report returned by `--prune-releases` (`REQ-WT81A-03`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseRetentionReport {
    pub apply_mode: bool,
    pub keep_last: usize,
    pub protected_releases: Vec<String>,
    pub prune_candidates: Vec<String>,
    pub deleted_releases: Vec<String>,
    pub ignored_non_semver_entries: Vec<String>,
}
/// Prospective Stage-0 STPA/FMEA capability hazard item combining UCA templates + retrospective candidates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityHazardEntry {
    pub capability: String,
    pub hazard_summary: String,
    pub source: String,
}
/// Stage-0 STPA/FMEA Pre-Flight summary written into `preflight_receipt_<wt>.json` (`REQ-WT81A-04`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage0StpaSummary {
    pub detected_capabilities: Vec<String>,
    pub matrix_required: bool,
    pub matrix_valid: bool,
    pub spec_commit_binding: Option<String>,
    pub capability_hazards: Vec<CapabilityHazardEntry>,
    pub advisory_directives: Vec<String>,
}
fn read_opt_json<T: DeserializeOwned>(p: &Path, tag: &str) -> Result<Option<T>> {
    match fs::read_to_string(p) {
        Ok(raw) => serde_json::from_str(&raw)
            .map(Some)
            .with_context(|| format!("[{tag}_CORRUPT] `{}`", p.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("[{tag}_UNREADABLE] `{}`", p.display())),
    }
}
fn read_json<T: DeserializeOwned>(p: &Path, tag: &str) -> Result<T> {
    read_opt_json(p, tag)?.with_context(|| format!("[{tag}_UNREADABLE] `{}`", p.display()))
}
/// Thin-Dispatcher CLI entrypoint for `--eval-harness` and `--prune-releases` (`REQ-WT81A-05`; `--repo-root` parsed by `RepoContext::resolve`).
pub fn try_handle_eval_and_retention_cli(repo: &RepoContext, args: &[String]) -> Result<bool> {
    let has = |f: &str| args.iter().any(|a| a == f);
    if has("--eval-harness") {
        let c = run_eval_harness(&repo.repo_root)?;
        let n = c.cases.iter().filter(|x| x.positive_caught).count();
        let (t, p, f) = (c.total_cases, c.catch_rate_pct, c.false_positive_count);
        let (k, r) = (c.always_on_tokens, c.retire_candidates.len());
        let g = c.graph_freshness.directives.len();
        println!("🧪 [EVAL_HARNESS] {n}/{t} ({p:.1}%) | fp={f} | tok={k} | ret={r} | gd={g}");
        return Ok(true);
    }
    if has("--prune-releases") {
        let kl = parse_keep_last_arg(args)?;
        let r = run_prune_releases(repo, kl, has("--apply"))?;
        let (a, pr) = (r.apply_mode, r.protected_releases.len());
        let (ca, dl) = (r.prune_candidates.len(), r.deleted_releases.len());
        let ig = r.ignored_non_semver_entries.len();
        let s = format!("apply={a} | keep={kl} | prot={pr} | cand={ca} | del={dl} | ign={ig}");
        println!("🧹 [PRUNE_RELEASES] {s}");
        if !r.ignored_non_semver_entries.is_empty() {
            println!("   ⚠️ Ignored: {}", r.ignored_non_semver_entries.join(", "));
        }
        return Ok(true);
    }
    Ok(false)
}
fn parse_keep_last_arg(args: &[String]) -> Result<usize> {
    if !args.iter().any(|a| a == "--keep-last") {
        return Ok(DEFAULT_KEEP_LAST_RELEASES);
    }
    config::get_arg_value(args, "--keep-last")
        .filter(|v| !v.starts_with("--"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| (MIN_KEEP_LAST_RELEASES..=MAX_KEEP_LAST_RELEASES).contains(n))
        .ok_or_else(|| anyhow::anyhow!("[PRUNE_RELEASES_INVALID_KEEP_LAST] Expected 3..=20."))
}
fn is_legacy_frozen_nautilus_v2(raw: &str) -> bool {
    let n = raw.trim().replace('\\', "/").to_ascii_lowercase();
    n.contains("nautilus-v2") && !n.contains("nautilus-rust-v2")
}
fn parse_strict_nrh_semver(name: &str) -> Option<(u64, u64, u64)> {
    let mut it = name.strip_prefix("NRH-")?.split('.');
    let num = |s: &str| -> Option<u64> {
        let ok = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        (ok && (s.len() == 1 || !s.starts_with('0'))).then(|| s.parse().ok())?
    };
    let t = (num(it.next()?)?, num(it.next()?)?, num(it.next()?)?);
    it.next().is_none().then_some(t)
}
/// Evaluates and optionally applies central release vault retention hygiene (`REQ-WT81A-03`).
pub fn run_prune_releases(
    repo: &RepoContext,
    keep: usize,
    apply: bool,
) -> Result<ReleaseRetentionReport> {
    let ok = (MIN_KEEP_LAST_RELEASES..=MAX_KEEP_LAST_RELEASES).contains(&keep);
    anyhow::ensure!(ok, "[PRUNE_RELEASES_INVALID_KEEP_LAST] `{keep}`.");
    let orig = !apply || repo.is_harness_flow;
    anyhow::ensure!(orig, "[PRUNE_RELEASES_NON_HARNESS_ORIGIN]");
    let (hf, mut prot) = (&repo.harness_flow_root, BTreeSet::new());
    let rp = hf.join("harness/config/rust_runtime_registry.json");
    let reg: lr::RustRuntimeRegistry = read_json(&rp, "PRUNE_RELEASES_REGISTRY")?;
    let mut add = |v: &str, t: &str| -> Result<()> {
        anyhow::ensure!(parse_strict_nrh_semver(v).is_some(), "[{t}] `{v}`");
        prot.insert(v.to_string());
        Ok(())
    };
    for v in [reg.latest_active_runtime.trim(), reg.active_version.trim()] {
        add(v, "PRUNE_RELEASES_INVALID_ACTIVE_VERSION")?;
    }
    for p in &reg.registered_projects {
        if !is_legacy_frozen_nautilus_v2(p) {
            let lp = Path::new(p).join(".agents/harness_runtime_lock.json");
            let pin: lr::ProjectRuntimePin = read_json(&lp, "PRUNE_RELEASES_LOCKFILE")?;
            let pv = pin.runtime_version_pin.trim();
            add(pv, "PRUNE_RELEASES_LOCKFILE_INVALID_PIN")?;
        }
    }
    let rel_dir = hf.join("bin/releases");
    let (mut dirs, mut ign, mut del) = (Vec::new(), Vec::new(), Vec::new());
    for entry in fs::read_dir(&rel_dir).context("[PRUNE_RELEASES_VAULT_UNREADABLE]")? {
        let e = entry.context("[PRUNE_RELEASES_DIR_ENTRY_ERROR]")?;
        let name = e.file_name().to_string_lossy().into_owned();
        let ft = e.file_type().context("[PRUNE_RELEASES_STAT_ERROR]")?;
        if let (true, Some(v)) = (ft.is_dir(), parse_strict_nrh_semver(&name)) {
            dirs.push((v, name));
        } else {
            ign.push(name);
        }
    }
    ign.sort();
    dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    prot.extend(dirs.iter().take(keep).map(|(_, n)| n.clone()));
    let keep_c = |(_, n): ((u64, u64, u64), String)| (!prot.contains(&n)).then_some(n);
    let mut cand: Vec<String> = dirs.into_iter().filter_map(keep_c).collect();
    cand.sort();
    for rel in cand.iter().filter(|_| apply) {
        let t = rel_dir.join(rel);
        let m = fs::symlink_metadata(&t).context("[PRUNE_RELEASES_STAT_FAILED]")?;
        let safe = !m.file_type().is_symlink() && m.is_dir();
        anyhow::ensure!(safe, "[PRUNE_RELEASES_UNSAFE_TARGET]");
        fs::remove_dir_all(&t).context("[PRUNE_RELEASES_DELETE_FAILED]")?;
        del.push(rel.clone());
    }
    Ok(ReleaseRetentionReport {
        apply_mode: apply,
        keep_last: keep,
        protected_releases: prot.into_iter().collect(),
        prune_candidates: cand,
        deleted_releases: del,
        ignored_non_semver_entries: ign,
    })
}
fn new_ephemeral_eval_dir(tag: &str) -> Result<pio::TempDirCleanupGuard> {
    let seq = EVAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let clk = SystemTime::now().duration_since(UNIX_EPOCH);
    let ns = clk.context("[EVAL_TMP_CLOCK_ERROR]")?.as_nanos();
    let dir =
        std::env::temp_dir().join(format!("nrh_wt81a_{tag}_{}_{seq}_{ns}", std::process::id()));
    fs::create_dir_all(&dir).context("[EVAL_TMP_CREATE_FAILED]")?;
    Ok(pio::TempDirCleanupGuard::new(dir, Some("EVAL_TMP_CLEANUP")))
}
fn write_temp_file(root: &Path, rel: &str, body: &str) -> Result<()> {
    let p = root.join(rel);
    p.parent().map(fs::create_dir_all).transpose()?;
    Ok(fs::write(&p, body)?)
}
fn git_seq(dir: &Path, script: &str) -> Result<()> {
    for step in script.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let mut cmd = Command::new("git");
        cmd.args(step.split_whitespace()).current_dir(dir);
        let o = pio::FileCaptureOptions::simple(pio::StreamCapture::File, pio::StreamCapture::File);
        let r = pio::run_command_file_captured(&mut cmd, o, |_| {}).context("[EVAL_GIT_SPAWN]")?;
        anyhow::ensure!(r.status.success(), "[EVAL_GIT_FAILED] `git {step}`");
    }
    Ok(())
}
fn all2(a: bool, b: bool) -> bool {
    a && b
}
fn any2(a: bool, b: bool) -> bool {
    a || b
}
fn run_all_12_eval_cases(manifest: &ug::HarnessInvariantManifest) -> Result<Vec<EvalCaseResult>> {
    let (wf, tmp) = (write_temp_file, new_ephemeral_eval_dir);
    let meta: Vec<_> = EVAL_META.split(';').collect();
    let (mut out, mut t0) = (Vec::with_capacity(12), Instant::now());
    let mut add = |i: usize, pos: bool, fp: bool| {
        let p: Vec<&str> = meta[i].split('|').collect();
        out.push(EvalCaseResult {
            case_id: p[0].into(),
            origin_wt: p[1].into(),
            positive_caught: pos,
            false_positive: fp,
            elapsed_us: t0.elapsed().as_micros(),
            detail: p[2].into(),
        });
        t0 = Instant::now();
    };
    let mk_git = |tag: &str| -> Result<pio::TempDirCleanupGuard> {
        let g = tmp(tag)?;
        git_seq(g.path(), "init; config user.email e@h; config user.name E")?;
        Ok(g)
    };
    let g = tmp("lint1")?;
    let (d, rel) = (g.path(), "crates/nautilus-rust-harness/src/sample.rs");
    let pat = ug::HarnessInvariantManifest {
        forbidden_patterns: manifest.forbidden_patterns.clone(),
        ..Default::default()
    };
    let (ut, em) = (BTreeSet::from([rel.to_string()]), BTreeMap::new());
    let chk1 = |src: &str| -> Result<bool> {
        wf(d, rel, src)?;
        let (mut mf, mut af) = (Vec::new(), Vec::new());
        ug::evaluate_invariant_manifest(d, "configs/gates/harness_invariants.json", &pat, &mut mf)?;
        sg::audit_ast_fail_open_on_safety_domain(d, &em, &ut, &mut af);
        let is_b = |f: &ug::AuditFinding| f.severity == ug::FindingSeverity::Blocked;
        Ok(mf.iter().chain(&af).any(is_b))
    };
    let (sv, tv) = ("security_ok", "true");
    let b1 = format!("pub fn f({sv}: Option<bool>) -> bool {{ {sv}.unwrap_or({tv}) }}\n");
    let o1 = "pub fn f(o: Option<bool>) -> Result<bool, &'static str> { o.ok_or(\"e\") }\n";
    add(0, chk1(&b1)?, chk1(o1)?);
    let g = tmp("lint2")?;
    let (d, ddl, mut ds) = (g.path(), format!("{} TABLE users", "DROP"), Vec::new());
    let (p_rs, t_rs) = ("crates/demo/src/prod.rs", "crates/demo/tests/it_test.rs");
    let b2 = format!("pub fn b() -> &'static str {{ \"{ddl}\" }}\n");
    let it2 = format!("#[test] fn t() {{ let _q = \"{ddl}\"; }}\n");
    let ok2 = format!("pub fn ok() -> usize {{ 1 }}\n#[cfg(test)]\nmod tests {{ {it2} }}\n");
    wf(d, p_rs, &b2)?;
    qa::audit_code_hygiene_and_safety_boundaries(d, &mut ds)?;
    let is_ddl = |s: &String| s.contains("DESTRUCTIVE_COMMAND_VIOLATION");
    let p2 = ds.iter().any(is_ddl);
    wf(d, p_rs, &ok2)?;
    wf(d, t_rs, &it2)?;
    ds.clear();
    qa::audit_code_hygiene_and_safety_boundaries(d, &mut ds)?;
    add(1, p2, ds.iter().any(is_ddl));
    let df3 = "@@ -1,7 +1,7 @@\n pub fn a() -> i32 { 1 }\n #[cfg(test)]\n mod tests {\n     #[test]\n     fn t() { assert_eq!(a(), 1); }\n+    fn t2() { assert_eq!(a(), 1); }\n }\n";
    let (_, th) = c3::split_rust_diff_prod_and_inline_tests(df3, Some(2));
    let s3 = |t: &str| c3::summarize_inline_test_diff("crates/demo/src/a.rs", t).contains("a.rs");
    let p3 = th.is_some_and(|t| !t.trim().is_empty() && s3(&t));
    let df3o = "@@ -1,2 +1,2 @@\n-pub fn a() -> i32 { 1 }\n+pub fn a() -> i32 { 2 }\n";
    let (pr3, e3) = c3::split_rust_diff_prod_and_inline_tests(df3o, Some(3));
    add(2, p3, pr3.trim().is_empty() || e3.is_some());
    let g = mk_git("lint4")?;
    let (d, s4) = (g.path(), "crates/demo/src/lib.rs");
    let r4 = "docs/reports/harness_eval_scorecard.json";
    wf(d, s4, "pub fn v() -> i32 { 1 }\n")?;
    git_seq(d, "add .; commit -m init")?;
    wf(d, s4, "pub fn v() -> i32 { 2 }\n")?;
    git_seq(d, "add crates/demo/src/lib.rs")?;
    let c4 = gw::is_staged_commit_metadata_or_attestation_only;
    let p4 = !c4(d, "WT-81A")? && !is_release_metadata_only_path(s4);
    wf(d, r4, "{}\n")?;
    git_seq(d, &format!("reset HEAD {s4}; add {r4}"))?;
    let f4 = !c4(d, "WT-81A")? || !is_release_metadata_only_path(r4);
    add(3, p4, f4);
    let es_raw = r#"[{"esc_id":"ESC-101","project_id":"harness-flow","source_wt":"WT-80B","severity":"P1","title":"t","details":"d","state":"OPEN"},{"esc_id":"ESC-102","project_id":"harness-flow","source_wt":"WT-80B","severity":"P1","title":"t","details":"d","state":"VERIFIED_IN_SEAL","verified_wt":"WT-80B"}]"#;
    let es: Vec<esc::EscalationRecord> = serde_json::from_str(es_raw)?;
    let e_tc = serde_json::json!({});
    let b_tc = serde_json::json!({"resolves_escalations":["ESC-101"]});
    let ep = esc::evaluate_preflight_open_escalations;
    let ec = esc::evaluate_close_prepare_escalation_bindings;
    let p5a = ep(&es[..1], &e_tc, "WT-81A", None).is_err();
    let p5b = ec(&["ESC-102".into()], &es[1..], "WT-81A").is_err();
    let f5a = ep(&es[..1], &b_tc, "WT-81A", None).is_err();
    let f5b = ec(&["ESC-101".into()], &es[..1], "WT-81A").is_err();
    add(4, all2(p5a, p5b), any2(f5a, f5b));
    let g = mk_git("rc6")?;
    let (d, vk) = (g.path(), SigningKey::from_bytes(&[7u8; 32]).verifying_key());
    wf(d, "a.txt", "base\n")?;
    git_seq(d, "add .; commit -m base")?;
    let f6 = gw::verify_diamond_merge_provenance(d, &[], &vk)?.is_some();
    git_seq(d, "checkout -b side")?;
    wf(d, "b.txt", "side\n")?;
    git_seq(d, "add .; commit -m s; checkout -")?;
    wf(d, "c.txt", "m2\n")?;
    git_seq(d, "add .; commit -m m2; merge --no-ff side -m d")?;
    let e6 = gw::verify_diamond_merge_provenance(d, &[], &vk).err();
    let p6 = e6.is_some_and(|e| e.to_string().contains("DIAMOND_MERGE_UNSIGNED_PARENT"));
    add(5, p6, f6);
    let q2 = tmp("q2")?;
    let (qd, qf) = (q2.path(), "crates/demo/src/lib.rs");
    wf(qd, "crates/demo/src/main.rs", "fn main() {}\n")?;
    let c_q2 = |v: &str| {
        let mut errs = Vec::new();
        let m = BTreeMap::from([("@q2_coupling".into(), v.into())]);
        cia::validate_doct_coupling_metadata(qd, qf, &m, &mut errs);
        !errs.is_empty()
    };
    let b7 = "Upstream(../secret.rs) -> Downstream(a\\b.rs)";
    let o7 = "Upstream(crates/demo/src/main.rs) -> Downstream(std)";
    let b8 = "Upstream(module-a..module-e, ../escape) -> Downstream(P1..P6)";
    let o8 = "Upstream(module-a..module-e, shared_step00..shared_step06) -> Downstream(P1..P6)";
    add(6, c_q2(b7), c_q2(o7));
    add(7, c_q2(b8), c_q2(o8));
    let g = tmp("entropy")?;
    let d = g.path();
    wf(d, "AGENTS.md", &"rule ".repeat(5000))?;
    let p9 = lr::audit_always_on_rules_entropy(d)?.blocked;
    wf(d, "AGENTS.md", "# Compact Governance\n- L5_FAIL_CLOSED\n")?;
    add(8, p9, lr::audit_always_on_rules_entropy(d)?.blocked);
    let b10 = "# SPEC\n## [ASSUMPTIONS_AND_OPEN_QUESTIONS]\n- Origin: TBD\n";
    let o10 = "# SPEC\n## [ASSUMPTIONS_AND_OPEN_QUESTIONS]\n- Origin: Owner | RESOLVED\n- Units & Bounds: 5 | RESOLVED\n- Failure Behavior (IF): Err | RESOLVED\n- Auth / Risk Boundary: high_risk | RESOLVED\n- Cross-Domain Impact: none | RESOLVED\n";
    let ears = |s| !sg::audit_spec_ambiguity_zero_ears(s).is_empty();
    add(9, ears(b10), ears(o10));
    let p11 = sg::any_high_risk_path(["crates/nautilus-rust-harness/src/lifecycle.rs"]);
    add(10, p11, sg::any_high_risk_path(["docs/reports/notes.md"]));
    let g = mk_git("stpa12")?;
    let tgt = ["crates/nautilus-rust-harness/src/harness_eval_suite.rs".to_string()];
    let stub = "#[test]\nfn test_wt81a_wh() { let e = check_report(\"x.json\").unwrap_err(); assert!(e.contains(\"UNWHITELISTED\")); }\n#[test]\nfn test_wt81a_ext() { let e = parse_schema(\"\").unwrap_err(); assert!(e.contains(\"SCHEMA\")); }\n#[test]\nfn test_wt81a_stpa() { let e = check_gate(\"bad_commit\").unwrap_err(); assert!(e.contains(\"GATE\")); }\n#[test]\nfn test_wt81a_missing() {}\n#[test]\nfn test_wt81a_taut() { assert!(!false); }\n";
    wf(g.path(), &tgt[0], stub)?;
    git_seq(g.path(), "add .; commit -m init")?;
    let (head, _) = ads::read_head_commit_info(g.path())?;
    let h = format!("---\ncommit_binding: {}\n---\n", &head[..head.len().min(7)]);
    let b12 = format!("{h}`docs/reports/unlisted_custom_eval.json`\n");
    let hdr = "## [STPA_FMEA_HAZARD_MATRIX]\n| Cap | UCA-1 UCA-2 UCA-3 UCA-4 | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n";
    let rows = "| `NEW_REPORT_ARTIFACT` | UCA-1 UCA-2 | Verified `lib.rs` | `test_wt81a_missing` |\n| `EXTERNAL_SCHEMA_READ` | UCA-3 | Verified `a.json` | `test_wt81a_ext` |\n| `GIT_OR_AUTH_GATE` | UCA-4 | Verified `HEAD` | `test_wt81a_stpa` |\n";
    let b12n = format!("{h}`docs/reports/harness_eval_scorecard.json`\n{hdr}{rows}");
    let b12t = b12n.replace("test_wt81a_missing", "test_wt81a_taut");
    let o12 = b12n.replace("test_wt81a_missing", "test_wt81a_wh");
    let chk12 = |sp: &str, w: &str| -> Result<bool> {
        let mut e = Vec::new();
        let _ = audit_stage0_stpa_fmea_grounding(g.path(), "WT-81A", sp, &tgt, true, &mut e)?;
        Ok(e.iter().any(|s| s.contains(w)))
    };
    let c1 = chk12(&b12, "UNWHITELISTED_REPORT_ARTIFACT")? && chk12(&b12, "MATRIX_MISSING")?;
    let c2a = chk12(&format!("{h}{hdr}"), "MATRIX_INCOMPLETE")?;
    let c2b = chk12(&b12n, "MATRIX_TEST_NOT_FOUND")? && chk12(&b12t, "MATRIX_TEST_NOT_FOUND")?;
    add(11, c1 && c2a && c2b, chk12(&o12, "")?);
    Ok(out)
}
fn is_immutable_protected_rule(rule_id: &str, message: &str) -> bool {
    let id = rule_id.trim().to_ascii_uppercase();
    let msg = message.to_ascii_uppercase();
    IMMUTABLE_RULE_IDS.split('|').any(|r| r == id)
        || PROTECTED_KEYS.split('|').any(|k| id.contains(k))
        || msg.contains("L5_FAIL_CLOSED")
        || msg.contains("ED25519")
}
fn req_str<'a>(v: &'a serde_json::Value, k: &str, tag: &str) -> Result<&'a str> {
    let e = || format!("[{tag}_SCHEMA_INVALID] `{k}`.");
    v.get(k).and_then(|x| x.as_str()).with_context(e)
}
fn evaluate_rule_retirement_candidates(
    root: &Path,
    m: &ug::HarnessInvariantManifest,
) -> Result<(Vec<RuleRetirementCandidate>, Option<f64>)> {
    let dp = root.join("docs/reports/defect_and_bug_registry.json");
    let rows: Vec<serde_json::Value> = read_json(&dp, "EVAL_DEFECT_REGISTRY")?;
    let gp = root.join("docs/reports/rule_graduation_candidates.json");
    let Some(gv) = read_opt_json::<serde_json::Value>(&gp, "EVAL_GRADUATION_CANDIDATES")? else {
        return Ok((Vec::new(), None));
    };
    let lp = gv.pointer("/shift_left_metrics/left_catch_ratio");
    let f = lp.and_then(|v| v.as_f64()).filter(|v| v.is_finite());
    let left_pct = f.map(|v| (v * 1000.0).round() / 10.0);
    let cands = gv.get("candidates").and_then(|v| v.as_array());
    let cands = cands.context("[EVAL_GRADUATION_SCHEMA_INVALID] `candidates`.")?;
    let mut ids = BTreeSet::new();
    for c in cands {
        ids.insert(req_str(c, "proposed_rule_id", "EVAL_GRADUATION")?.to_ascii_uppercase());
    }
    let (mut wts, mut texts) = (BTreeSet::new(), Vec::with_capacity(rows.len()));
    for d in &rows {
        let rs = |k| req_str(d, k, "EVAL_DEFECT");
        let w = rs("wt_id")?.trim();
        let _ = (!w.is_empty()).then(|| wts.insert(w.to_ascii_uppercase()));
        let (s, r, l) = (rs("symptom")?, rs("root_cause")?, rs("lesson_candidate")?);
        texts.push(format!("{s} {r} {l}"));
    }
    let (span, mut out) = (wts.len(), Vec::new());
    for r in &m.forbidden_patterns {
        let prot = is_immutable_protected_rule(&r.rule_id, &r.message);
        if span < 30 || prot || ids.contains(&r.rule_id.to_ascii_uppercase()) {
            continue;
        }
        let tks = &r.contains_all_tokens;
        let hit = texts.iter().any(|b| {
            let id_m = !r.rule_id.is_empty() && b.contains(&r.rule_id);
            id_m || (!tks.is_empty() && tks.iter().all(|t| b.contains(t.as_str())))
        });
        if !hit {
            out.push(RuleRetirementCandidate {
                rule_id: r.rule_id.clone(),
                hit_count: 0,
                distinct_wt_span: span,
                rationale: format!("Advisory-only: 0 hits across {span} WTs; unlinked."),
            });
        }
    }
    Ok((out, left_pct))
}
fn evaluate_live_graph_freshness(root: &Path) -> Result<GraphFreshnessEval> {
    let (h, ep) = ads::read_head_commit_info(root)?;
    let lv = ads::read_graph_freshness(root, &h, Some(ep))?;
    let cg = lv.codegraph_fresh == Some(true);
    let gf = lv.graphify_fresh == Some(true);
    let ap = root.join("docs/architecture/living_atlas_status.json");
    let av = read_opt_json::<serde_json::Value>(&ap, "EVAL_ATLAS_STATUS")?;
    let rs = |v| req_str(v, "atlas_commit_sha", "EVAL_ATLAS_STATUS");
    let a = av.as_ref().map(rs).transpose()?.map(str::trim);
    let asha = a.filter(|s| !s.is_empty()).map(str::to_string);
    let af = asha.as_deref().is_some_and(|s| commit_sha_matches(&h, s));
    let sh = &h[..h.len().min(8)];
    let gs = lv.graphify_commit_sha.as_deref().unwrap_or("MISSING");
    let am = asha.as_deref().unwrap_or("MISSING");
    let raw = [
        (!cg, format!("[STALE_CODEGRAPH_INDEX] older than `{sh}`.")),
        (!gf, format!("[STALE_GRAPHIFY_INDEX] `{gs}` != `{sh}`.")),
        (!af, format!("[STALE_ATLAS_SNAPSHOT] `{am}` != `{sh}`.")),
    ];
    let keep_m = |(s, m): (bool, String)| s.then_some(m);
    let dirs = raw.into_iter().filter_map(keep_m).collect();
    Ok(GraphFreshnessEval {
        head_commit_sha: Some(h),
        codegraph_fresh: cg,
        graphify_commit_sha: lv.graphify_commit_sha,
        graphify_fresh: gf,
        atlas_commit_sha: asha,
        atlas_fresh: af,
        directives: dirs,
    })
}
fn finalize_eval_scorecard(
    root: &Path,
    manifest: &ug::HarnessInvariantManifest,
    cases: Vec<EvalCaseResult>,
) -> Result<HarnessEvalScorecard> {
    let tot = cases.len();
    let hit = cases.iter().filter(|c| c.positive_caught).count();
    let fp = cases.iter().filter(|c| c.false_positive).count();
    let pct = (hit as f64 * 1000.0 / tot.max(1) as f64).round() / 10.0;
    let (retire, left) = evaluate_rule_retirement_candidates(root, manifest)?;
    let card = HarnessEvalScorecard {
        schema_version: "1.0.0".into(),
        repo_root: root.to_string_lossy().replace('\\', "/"),
        total_cases: tot,
        catch_rate_pct: pct,
        false_positive_count: fp,
        always_on_tokens: lr::audit_always_on_rules_entropy(root)?.estimated_tokens,
        left_catch_ratio_pct: left,
        graph_freshness: evaluate_live_graph_freshness(root)?,
        retire_candidates: retire,
        cases,
    };
    let out_p = root.join("docs/reports/harness_eval_scorecard.json");
    let body = format!("{}\n", serde_json::to_string_pretty(&card)?);
    write_file_atomic(&out_p, body.as_bytes())?;
    let pass = tot > 0 && hit == tot && fp == 0;
    anyhow::ensure!(pass, "[EVAL_HARNESS_REGRESSION_BLOCKED] {pct:.1}% fp={fp}");
    Ok(card)
}
/// Executes the `12`-case historical regression mini-suite, rule retirement advisor, and live graph freshness check (`REQ-WT81A-01`, `REQ-WT81A-02`, `REQ-WT81A-04`).
pub fn run_eval_harness(repo_root: &Path) -> Result<HarnessEvalScorecard> {
    let (_, m) = ug::load_repo_invariant_manifest(repo_root)?
        .ok_or_else(|| anyhow::anyhow!("[EVAL_HARNESS_MISSING_MANIFEST] Missing manifest."))?;
    let cases = run_all_12_eval_cases(&m)?;
    anyhow::ensure!(cases.len() == 12, "[EVAL_HARNESS_CASE_COUNT_INVALID]");
    finalize_eval_scorecard(repo_root, &m, cases)
}
fn build_capability_hazards(root: &Path, caps: &[String]) -> Result<Vec<CapabilityHazardEntry>> {
    let mut out = Vec::with_capacity(caps.len() + 5);
    let mut push = |c: &str, m: String, s: &str| {
        out.push(CapabilityHazardEntry {
            capability: c.into(),
            hazard_summary: m,
            source: s.into(),
        });
    };
    for cap in caps {
        let pref = format!("{cap}|");
        let f = |p: &'static str| p.strip_prefix(&pref)?.rsplit_once('|').map(|x| x.1);
        let m = CAP_HAZ.into_iter().find_map(f);
        let m = m.with_context(|| format!("[STPA_UNKNOWN_CAPABILITY] `{cap}`"))?;
        push(cap, m.into(), "PROSPECTIVE_STPA");
    }
    let gp = root.join("docs/reports/rule_graduation_candidates.json");
    let Some(v) = read_opt_json::<serde_json::Value>(&gp, "STPA_GRAD")? else {
        return Ok(out);
    };
    let b = "[STPA_GRAD_SCHEMA_INVALID]";
    let arr = v.get("candidates").and_then(|x| x.as_array()).context(b)?;
    let mut rows = Vec::with_capacity(arr.len());
    for c in arr {
        let oc = c.get("occurrence_count").and_then(|x| x.as_u64());
        let n = oc.context(b)?;
        let rs = |k| req_str(c, k, "STPA_GRAD");
        rows.push((n, rs("defect_class")?, rs("remediation_hint")?));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    for (cnt, cls, hint) in rows.into_iter().take(5) {
        let lo = cls.to_ascii_lowercase();
        let m = match () {
            _ if lo.contains("ssot") || lo.contains("parity") => "NEW_REPORT_ARTIFACT",
            _ if lo.contains("spec") || lo.contains("graph") => "EXTERNAL_SCHEMA_READ",
            _ => "GIT_OR_AUTH_GATE",
        };
        if caps.iter().any(|c| c == m) {
            let s = format!("{cls} ({cnt}x): {hint}");
            push(m, s, "RETROSPECTIVE_GRADUATION");
        }
    }
    Ok(out)
}
fn is_placeholder_cell(c: &str) -> bool {
    let t = c.trim().trim_matches(['`', '*', '_']).trim();
    let u = t.to_ascii_uppercase();
    u.len() < 3 || "TBD|TODO|N/A|NONE|PENDING|---".split('|').any(|x| x == u)
}
fn has_concrete_ground_truth(cell: &str) -> bool {
    let mut it = cell.split('`').skip(1);
    while let (Some(tok), Some(_)) = (it.next(), it.next()) {
        let t = tok.trim();
        let ok = t.contains(['.', '/', ':']) || t.contains("HEAD");
        if !is_placeholder_cell(t) && ok {
            return true;
        }
    }
    false
}
fn extract_test_ident(cell: &str) -> Option<&str> {
    let sep = |c: char| !(c.is_ascii_alphanumeric() || c == '_');
    cell.split(sep)
        .find(|t| t.starts_with("test_") && t.len() >= 8)
}
fn collect_target_test_sources(root: &Path, targets: &[String]) -> Result<Vec<String>> {
    let (mut files, mut out) = (BTreeSet::new(), Vec::new());
    for t in targets {
        let rel = t.trim().trim_start_matches("./").replace('\\', "/");
        if rel.contains("..") {
            continue;
        }
        let _ = rel.ends_with(".rs").then(|| files.insert(root.join(&rel)));
        let mut sp = rel.split('/');
        if let (Some("crates"), Some(pkg)) = (sp.next(), sp.next()) {
            let td = root.join("crates").join(pkg).join("tests");
            let rd = match fs::read_dir(td) {
                Ok(rd) => rd,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => anyhow::bail!("[PREFLIGHT_STPA_TEST_DIR_READ_ERROR] {e}"),
            };
            for e in rd {
                let p = e.context("[PREFLIGHT_STPA_TEST_DIR_READ_ERROR]")?.path();
                let _ = (p.extension() == Some("rs".as_ref())).then(|| files.insert(p));
            }
        }
    }
    for p in files {
        match fs::read_to_string(&p) {
            Ok(s) => out.push(s),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => anyhow::bail!("[PREFLIGHT_STPA_TEST_READ_ERROR] {e}"),
        }
    }
    Ok(out)
}
fn has_test_fn(src: &str, tid: &str, cap: &str) -> bool {
    const AT: &str = "assert!(|assert_eq!(|assert_ne!(|expect_err(";
    const FT: &str = "is_err()|unwrap_err()|expect_err(|is_none()|Err(|assert!(!|assert_ne!(";
    const VAC: &str =
        "assert!(true)|assert!(!false)|assert_eq!(1,1)|assert_ne!(1,2)|assert!(Err|assert!(None";
    let (pat, ls) = (format!("fn {tid}("), src.lines().collect::<Vec<_>>());
    let is_t = |s: &str| s.contains("#[test]") || s.contains("#[tokio::test]");
    let attr = |s: &&str| s.starts_with("#[") && s.ends_with(']');
    let prev = |i: usize| ls[..i].iter().rev().map(|s| s.trim());
    let hit = |(i, l): (usize, &&str)| {
        l.contains(&pat) && (is_t(l) || prev(i).take_while(attr).any(is_t))
    };
    let Some(i) = ls.iter().enumerate().position(hit) else {
        return false;
    };
    let (mut depth, mut opened, mut in_s, mut esc) = (0usize, false, false, false);
    let (mut body, mut code) = (String::new(), String::new());
    for l in &ls[i..] {
        for ch in l.chars() {
            match (esc, in_s, ch) {
                (true, _, _) => esc = false,
                (false, true, c) => (esc, in_s) = (c == '\\', c != '"'),
                (false, false, '"') => in_s = true,
                (false, false, '{') => (depth, opened) = (depth + 1, true),
                (false, false, '}') => depth = depth.saturating_sub(1),
                (false, false, c) if opened && !c.is_whitespace() => code.push(c),
                _ => {}
            }
        }
        body.push_str(&format!("{l}\n"));
        if opened && depth == 0 {
            break;
        }
    }
    let inner = body.split_once('{').map_or("", |(_, b)| b);
    let ok = !VAC.split('|').any(|v| code.contains(v)) && AT.split('|').any(|k| code.contains(k));
    let hf = FT.split('|').any(|k| code.contains(k));
    let (cu, bl) = (cap.to_ascii_uppercase(), inner.to_ascii_lowercase());
    let f = |r: &'static str| r.split_once('|').filter(|p| cu.contains(p.0)).map(|p| p.1);
    let ks = CAP_HAZ
        .into_iter()
        .find_map(f)
        .and_then(|v| v.split('|').next());
    let tok = cap.trim().trim_matches('`').to_ascii_lowercase();
    let hb = match ks {
        Some(ks) => ks.split(',').any(|k| bl.contains(k)),
        None => !tok.is_empty() && bl.contains(&tok),
    };
    opened && depth == 0 && ok && hf && hb
}
fn parse_wt_number(wt: &str) -> Result<u32> {
    let tag = "[PREFLIGHT_STPA_INVALID_WT_ID]";
    let up = wt.trim().to_ascii_uppercase();
    let rest = up.strip_prefix("WT-").context(tag)?;
    let ds: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let ok = !ds.is_empty() && rest[ds.len()..].chars().all(|c| c.is_ascii_alphanumeric());
    anyhow::ensure!(ok, "{tag} `{wt}`");
    ds.parse::<u32>().context(tag)
}
fn validate_stpa_matrix_section(
    ctx: (&Path, &[String]),
    sec: &str,
    caps: &[String],
    fail: &mut impl FnMut(&str, &str),
) -> Result<bool> {
    let (root, targets) = ctx;
    let mut rows: Vec<Vec<&str>> = Vec::new();
    let is_bar = |l: &&str| l.starts_with('|') && l.ends_with('|');
    for l in sec.lines().map(str::trim).filter(is_bar) {
        let cs: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
        let is_sep = |c: &&str| !c.is_empty() && c.chars().all(|x| "-: ".contains(x));
        let _ = (!cs.iter().all(is_sep)).then(|| rows.push(cs));
    }
    let Some((hdr, data)) = rows.split_first() else {
        fail("MATRIX_INCOMPLETE", "missing STPA table.");
        return Ok(false);
    };
    let hs = hdr.join(" ").to_ascii_uppercase();
    let (mut ok, mut ucas, mut sc) = (true, BTreeSet::new(), String::new());
    let mut bad = |t: &str, m: &str| {
        ok = false;
        fail(t, m);
    };
    if !(hs.contains("GROUND-TRUTH") && hs.contains("FAULT-INJECTION")) {
        bad("MATRIX_INCOMPLETE", "missing header columns.");
    }
    if data.is_empty() {
        bad("MATRIX_INCOMPLETE", "has 0 capability rows.");
        return Ok(false);
    }
    let srcs = collect_target_test_sources(root, targets)?;
    for (i, r) in data.iter().enumerate() {
        let n = i + 1;
        let [cap, u_raw, gt_c, fi_c, ..] = r.as_slice() else {
            bad("MATRIX_ROW_INCOMPLETE", &format!("row #{n} <4 cols."));
            continue;
        };
        let uca = u_raw.to_ascii_uppercase();
        let has_uca = UCA_CLASSES.iter().any(|u| uca.contains(u));
        let tid = extract_test_ident(fi_c);
        let gt = !is_placeholder_cell(gt_c) && has_concrete_ground_truth(gt_c);
        if !has_uca || is_placeholder_cell(cap) || tid.is_none() {
            bad("MATRIX_ROW_INCOMPLETE", &format!("row #{n} incomplete."));
        } else if !gt {
            let m = format!("row #{n} ungrounded.");
            bad("MATRIX_GROUND_TRUTH_UNGROUNDED", &m);
        } else if let Some(t) = tid
            && !srcs.iter().any(|s| has_test_fn(s, t, cap))
        {
            let m = format!("row #{n} missing `fn {t}`.");
            bad("MATRIX_TEST_NOT_FOUND", &m);
        } else {
            sc.push_str(&format!("{} ", cap.to_ascii_uppercase()));
            ucas.extend(UCA_CLASSES.iter().copied().filter(|u| uca.contains(u)));
        }
    }
    for u in UCA_CLASSES.iter().filter(|u| !ucas.contains(**u)) {
        bad("MATRIX_INCOMPLETE", &format!("rows missing `{u}`."));
    }
    for c in caps.iter().filter(|c| !sc.contains(c.as_str())) {
        bad("MATRIX_CAPABILITY_MISSING", &format!("missing row `{c}`."));
    }
    Ok(ok)
}
fn audit_stage0_stpa_fmea_grounding(
    root: &Path,
    wt: &str,
    spec: &str,
    targets: &[String],
    high_risk: bool,
    failures: &mut Vec<String>,
) -> Result<Stage0StpaSummary> {
    let mut fail = |t: &str, m: &str| failures.push(format!("[PREFLIGHT_STPA_{t}] `{wt}` {m}"));
    const RULES: &str = "FS_MUTATION:remove_dir|prune|delete|bin/releases|fs_mutation;EXTERNAL_SCHEMA_READ:.json|schema|lockfile|external_schema_read;NEW_REPORT_ARTIFACT:docs/reports/|new_report_artifact;GIT_OR_AUTH_GATE:ed25519|provenance|preflight|git_or_auth_gate";
    let tgt = targets.join("\n").replace('\\', "/").to_ascii_lowercase();
    let lo = format!("{}\n{tgt}", spec.to_ascii_lowercase());
    let mut cset = BTreeSet::new();
    for (cap, keys) in RULES.split(';').filter_map(|p| p.split_once(':')) {
        if keys.split('|').any(|k| lo.contains(k)) {
            cset.insert(cap.to_string());
        }
    }
    let is_sql = |p: &str| p.ends_with(".sql") || p.contains("sql/");
    if tgt.lines().any(is_sql) {
        cset.insert("SQL_SCHEMA".into());
    }
    if sg::any_high_risk_path(targets.iter().map(String::as_str)) {
        cset.insert("GIT_OR_AUTH_GATE".into());
    }
    let caps: Vec<String> = cset.into_iter().collect();
    let tag = "[STPA_FMEA_HAZARD_MATRIX]";
    let is_hdr = |l: &str| l.trim().starts_with("##") && l.to_ascii_uppercase().contains(tag);
    let (has_matrix, wt_num) = (spec.lines().any(is_hdr), parse_wt_number(wt)?);
    let req = has_matrix || high_risk || wt_num >= 81;
    let valid = if req && !has_matrix {
        fail("MATRIX_MISSING", "needs `## [STPA_FMEA_HAZARD_MATRIX]`.");
        false
    } else if req {
        let end = |l: &&str| !l.trim().starts_with("# ") && !l.trim().starts_with("## ");
        let body = spec.lines().skip_while(|l| !is_hdr(l)).skip(1);
        let sec = body.take_while(end).collect::<Vec<_>>().join("\n");
        validate_stpa_matrix_section((root, targets), &sec, &caps, &mut fail)?
    } else {
        true
    };
    let (mut adv, mut ls) = (Vec::new(), spec.lines());
    let clean = |v: &str| v.trim().trim_matches(['"', '\'']).trim().to_string();
    let bind = ls.next().filter(|l| l.trim() == "---").and_then(|_| {
        ls.take_while(|l| l.trim() != "---")
            .filter_map(|l| l.trim().strip_prefix("commit_binding:"))
            .map(clean)
            .find(|s| !s.is_empty())
    });
    if let Some(b) = &bind {
        if !(7..=40).contains(&b.len()) || !b.chars().all(|c| c.is_ascii_hexdigit()) {
            fail("COMMIT_BINDING_INVALID", &format!("`{b}` not 7..40 hex."));
        } else if let Ok((h, _)) = ads::read_head_commit_info(root) {
            if !gw::is_rev_ancestor_of_head(root, b) {
                fail("COMMIT_BINDING_NOT_ANCESTOR", b);
            } else if !commit_sha_matches(&h, b) {
                let sh = &h[..h.len().min(8)];
                let m = format!("[PREFLIGHT_STPA_COMMIT_BINDING_BEHIND_HEAD] `{b}` < `{sh}`.");
                adv.push(m);
            }
        } else {
            fail("COMMIT_BINDING_HEAD_UNREADABLE", b);
        }
    } else if req {
        fail("COMMIT_BINDING_MISSING", "lacks `commit_binding`.");
    }
    let norm = |p: &String| p.trim().trim_start_matches("./").replace('\\', "/");
    let nt: BTreeSet<String> = targets.iter().map(norm).collect();
    let core = nt.contains("crates/harness-core-pure/src/lib.rs");
    let mut seen = BTreeSet::new();
    for tok in spec.split(|c: char| c.is_whitespace() || "`'\"()[],;".contains(c)) {
        let rel = tok.trim_start_matches("./").replace('\\', "/");
        let ok_p = rel.starts_with("docs/reports/") && rel.ends_with(".json");
        if !ok_p || rel.contains(['<', '*']) || rel.contains("..") || !seen.insert(rel.clone()) {
            continue;
        }
        if !(is_release_metadata_only_path(&rel) || (core && nt.contains(&rel))) {
            let m = format!("`{rel}` lacks whitelist.");
            fail("UNWHITELISTED_REPORT_ARTIFACT", &m);
        }
    }
    Ok(Stage0StpaSummary {
        capability_hazards: build_capability_hazards(root, &caps)?,
        detected_capabilities: caps,
        matrix_required: req,
        matrix_valid: valid,
        spec_commit_binding: bind,
        advisory_directives: adv,
    })
}
fn is_contract_high_risk(wt_dir: &Path) -> Result<bool> {
    let p = wt_dir.join("task_contract.json");
    let Some(v) = read_opt_json::<serde_json::Value>(&p, "PREFLIGHT_STPA_CONTRACT")? else {
        return Ok(false);
    };
    let b = "[PREFLIGHT_STPA_CONTRACT_SCHEMA_INVALID]";
    let nl = |x: &serde_json::Value| {
        sg::normalize_risk_lane(x.as_str().context(b)?).map_err(|_| anyhow::anyhow!(b))
    };
    let l = v.get("risk_lane").map(nl).transpose()? == Some("high_risk");
    let rb = |x: &serde_json::Value| x.as_bool().context(b);
    let r = v.get("requires_independent_reviewer").map(rb).transpose()?;
    Ok(l || r == Some(true))
}
/// Runs Prospective Stage-0 STPA/FMEA capability grounding inside `lifecycle.rs::run_preflight_wt` (`REQ-WT81A-04`).
pub fn run_stage0_stpa_preflight_checks(
    ctx: (&Path, &str, Option<&Path>, &[String], bool),
    out: (&mut Vec<String>, &mut Vec<String>),
) -> Result<Option<Stage0StpaSummary>> {
    let ((wt_dir, wt, spec_opt, targets, req_db), (failures, qs)) = (ctx, out);
    let Some(sp) = spec_opt else {
        return Ok(None);
    };
    let raw = fs::read_to_string(sp).context("[PREFLIGHT_STPA_SPEC_READ_ERROR]")?;
    let hr_p = sg::any_high_risk_path(targets.iter().map(String::as_str));
    let hr = req_db || is_contract_high_risk(wt_dir)? || hr_p;
    let before = failures.len();
    let s = audit_stage0_stpa_fmea_grounding(wt_dir, wt, &raw, targets, hr, failures)?;
    if failures.len() > before {
        let m = format!("Populate `## [STPA_FMEA_HAZARD_MATRIX]` for `{wt}`.");
        qs.push(m);
    }
    let (cs, rq) = (s.detected_capabilities.join(", "), s.matrix_required);
    let (vl, hz) = (s.matrix_valid, s.capability_hazards.len());
    println!("🛡️ [STAGE0_STPA_FMEA] `{wt}` caps=[{cs}] | req={rq} | valid={vl} | hazards={hz}");
    Ok(Some(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::learning_release::{ProjectRuntimePin, RustRuntimeRegistry};
    use crate::universal_gates::load_repo_invariant_manifest;

    fn run_git_in_dir(dir: &Path, args: &[&str]) -> Result<()> {
        let mut cmd = Command::new("git");
        cmd.args(args).current_dir(dir);
        let opts =
            pio::FileCaptureOptions::simple(pio::StreamCapture::File, pio::StreamCapture::File);
        let r = pio::run_command_file_captured(&mut cmd, opts, |_| {})?;
        anyhow::ensure!(r.status.success(), "git failed: {args:?}");
        Ok(())
    }

    fn init_temp_git_repo(dir: &Path) -> Result<()> {
        git_seq(dir, "init; config user.email e@h.local; config user.name E")
    }

    fn mk_repo_ctx(root: &Path, is_hf: bool) -> RepoContext {
        RepoContext {
            repo_root: root.to_path_buf(),
            main_root: root.to_path_buf(),
            project_id: if is_hf {
                "harness-flow"
            } else {
                "nautilus-rust-v2"
            }
            .to_string(),
            is_harness_flow: is_hf,
            is_worktree: false,
            legacy_python_root: root.join("nautilus-v2"),
            harness_flow_root: root.to_path_buf(),
            nautilus_rust_root: root.join("nautilus-rust-v2"),
            vault_root: root.join("vault"),
        }
    }

    fn write_registry_and_releases(
        hf_root: &Path,
        active: &str,
        projects: Vec<String>,
        release_dirs: &[&str],
    ) -> Result<()> {
        fs::create_dir_all(hf_root.join("harness/config"))?;
        fs::create_dir_all(hf_root.join("bin/releases"))?;
        let reg = RustRuntimeRegistry {
            schema_version: "1.0.0".into(),
            latest_active_runtime: active.into(),
            active_version: active.into(),
            binary_fnv1a64: "1111222233334444".into(),
            source_code_fnv1a64: "5555666677778888".into(),
            vault_path: format!(
                "{}/bin/releases/{active}/nautilus-rust-harness.exe",
                hf_root.display()
            ),
            registered_projects: projects,
        };
        fs::write(
            hf_root.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&reg)?,
        )?;
        for d in release_dirs {
            fs::create_dir_all(hf_root.join("bin/releases").join(d))?;
        }
        Ok(())
    }

    fn write_lockfile(proj_root: &Path, pin_ver: &str) -> Result<()> {
        fs::create_dir_all(proj_root.join(".agents"))?;
        let pin = ProjectRuntimePin {
            schema_version: "1.0.0".into(),
            runtime_version_pin: pin_ver.into(),
            central_vault_path: "D:/harness-flow/bin/releases/x/nautilus-rust-harness.exe".into(),
            binary_fnv1a64: "1111222233334444".into(),
            source_code_fnv1a64: "5555666677778888".into(),
            synced_at: "1798841546".into(),
        };
        fs::write(
            proj_root.join(".agents/harness_runtime_lock.json"),
            serde_json::to_string_pretty(&pin)?,
        )?;
        Ok(())
    }

    #[test]
    fn test_wt81a_prune_releases_exempts_legacy_and_fails_closed_on_active_lock() -> Result<()> {
        let g = new_ephemeral_eval_dir("prune_legacy")?;
        let hf = g.path().join("harness-flow");
        let active_proj = g.path().join("nautilus-rust-v2");
        let legacy_proj = g.path().join("nautilus-v2");
        fs::create_dir_all(&legacy_proj)?;
        write_lockfile(&hf, "NRH-2.0.16")?;
        write_lockfile(&active_proj, "NRH-2.0.10")?;
        write_registry_and_releases(
            &hf,
            "NRH-2.0.16",
            vec![
                active_proj.to_string_lossy().replace('\\', "/"),
                legacy_proj.to_string_lossy().replace('\\', "/"),
                hf.to_string_lossy().replace('\\', "/"),
            ],
            &[
                "NRH-2.0.1",
                "NRH-2.0.5",
                "NRH-2.0.10",
                "NRH-2.0.14",
                "NRH-2.0.15",
                "NRH-2.0.16",
            ],
        )?;

        let ctx = mk_repo_ctx(&hf, true);
        let all_rels = [
            "NRH-2.0.1",
            "NRH-2.0.5",
            "NRH-2.0.10",
            "NRH-2.0.14",
            "NRH-2.0.15",
            "NRH-2.0.16",
        ];
        let assert_all_intact = || {
            for r in all_rels {
                assert!(hf.join("bin/releases").join(r).is_dir(), "deleted `{r}`");
            }
        };
        let rep = run_prune_releases(&ctx, 3, false)?;
        assert!(rep.protected_releases.contains(&"NRH-2.0.10".to_string()));
        assert!(rep.protected_releases.contains(&"NRH-2.0.16".to_string()));
        assert_eq!(rep.prune_candidates, vec!["NRH-2.0.1", "NRH-2.0.5"]);
        assert!(rep.deleted_releases.is_empty());

        // Fault injection: corrupt runtime registry MUST fail closed with 0 deletions in apply mode
        let reg_path = hf.join("harness/config/rust_runtime_registry.json");
        let saved_reg = fs::read_to_string(&reg_path)?;
        fs::write(&reg_path, "{bad_registry_json")?;
        let err_reg = run_prune_releases(&ctx, 3, true).unwrap_err().to_string();
        assert!(
            err_reg.contains("PRUNE_RELEASES_REGISTRY_CORRUPT"),
            "{err_reg}"
        );
        assert_all_intact();

        // Fault injection: missing runtime registry MUST fail closed with 0 deletions in apply mode
        fs::remove_file(&reg_path)?;
        let err_reg_miss = run_prune_releases(&ctx, 3, true).unwrap_err().to_string();
        assert!(
            err_reg_miss.contains("PRUNE_RELEASES_REGISTRY_UNREADABLE"),
            "{err_reg_miss}"
        );
        assert_all_intact();
        fs::write(&reg_path, &saved_reg)?;

        // Fault injection: corrupt & missing lockfile in EACH active registered project MUST fail closed with 0 deletions
        for proj in [&active_proj, &hf] {
            let lock_path = proj.join(".agents/harness_runtime_lock.json");
            let saved_lock = fs::read_to_string(&lock_path)?;
            fs::write(&lock_path, "{bad_json")?;
            let err = run_prune_releases(&ctx, 3, true).unwrap_err().to_string();
            assert!(err.contains("PRUNE_RELEASES_LOCKFILE_CORRUPT"), "{err}");
            assert_all_intact();

            fs::remove_file(&lock_path)?;
            let err2 = run_prune_releases(&ctx, 3, true).unwrap_err().to_string();
            assert!(
                err2.contains("PRUNE_RELEASES_LOCKFILE_UNREADABLE"),
                "{err2}"
            );
            assert_all_intact();
            fs::write(&lock_path, &saved_lock)?;
        }
        Ok(())
    }

    #[test]
    fn test_wt81a_prune_releases_semver_sort_and_ignores_non_semver() -> Result<()> {
        let g = new_ephemeral_eval_dir("prune_semver")?;
        let hf = g.path().join("harness-flow");
        write_lockfile(&hf, "NRH-2.0.16")?;
        write_registry_and_releases(
            &hf,
            "NRH-2.0.16",
            vec![hf.to_string_lossy().replace('\\', "/")],
            &[
                "NHR-1.3.38",
                "NRH-02.0.1",
                "NRH-+2.0.2",
                "NRH-2.0.5",
                "NRH-2.0.9",
                "NRH-2.0.10",
                "NRH-2.0.15",
                "NRH-2.0.16",
            ],
        )?;
        let ctx = mk_repo_ctx(&hf, true);
        assert!(try_handle_eval_and_retention_cli(
            &ctx,
            &["--prune-releases".into(), "--keep-last".into(), "3".into()]
        )?);
        assert!(hf.join("bin/releases/NRH-2.0.5").is_dir());
        let rep = run_prune_releases(&ctx, 3, true)?;
        assert_eq!(
            rep.ignored_non_semver_entries,
            vec!["NHR-1.3.38", "NRH-+2.0.2", "NRH-02.0.1"]
        );
        assert!(hf.join("bin/releases/NHR-1.3.38").is_dir());
        assert!(hf.join("bin/releases/NRH-02.0.1").is_dir());
        assert!(hf.join("bin/releases/NRH-+2.0.2").is_dir());
        assert!(rep.protected_releases.contains(&"NRH-2.0.10".to_string()));
        assert!(rep.protected_releases.contains(&"NRH-2.0.15".to_string()));
        assert!(rep.protected_releases.contains(&"NRH-2.0.16".to_string()));
        assert_eq!(rep.deleted_releases, vec!["NRH-2.0.5", "NRH-2.0.9"]);
        assert!(!hf.join("bin/releases/NRH-2.0.5").exists());
        assert!(!hf.join("bin/releases/NRH-2.0.9").exists());
        assert!(hf.join("bin/releases/NRH-2.0.10").is_dir());
        fs::create_dir_all(hf.join("bin/releases/NRH-2.0.4"))?;
        assert!(try_handle_eval_and_retention_cli(
            &ctx,
            &[
                "--prune-releases".into(),
                "--keep-last".into(),
                "3".into(),
                "--apply".into(),
            ]
        )?);
        assert!(!hf.join("bin/releases/NRH-2.0.4").exists());
        Ok(())
    }

    #[test]
    fn test_wt81a_prune_releases_dry_run_bounds_and_apply_guard() -> Result<()> {
        let g = new_ephemeral_eval_dir("prune_bounds")?;
        let hf = g.path().join("harness-flow");
        write_lockfile(&hf, "NRH-2.0.16")?;
        write_registry_and_releases(
            &hf,
            "NRH-2.0.16",
            vec![hf.to_string_lossy().replace('\\', "/")],
            &["NRH-2.0.1", "NRH-2.0.2", "NRH-2.0.3", "NRH-2.0.16"],
        )?;
        let ctx = mk_repo_ctx(&hf, true);
        assert!(run_prune_releases(&ctx, 2, false).is_err());
        assert!(run_prune_releases(&ctx, 21, false).is_err());
        assert!(run_prune_releases(&ctx, 3, false).is_ok());
        assert!(run_prune_releases(&ctx, 20, false).is_ok());
        assert!(hf.join("bin/releases/NRH-2.0.1").is_dir());

        let downstream_ctx = mk_repo_ctx(&hf, false);
        let err = run_prune_releases(&downstream_ctx, 3, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("PRUNE_RELEASES_NON_HARNESS_ORIGIN"), "{err}");

        assert_eq!(parse_keep_last_arg(&["--prune-releases".into()])?, 5);
        assert_eq!(
            parse_keep_last_arg(&["--prune-releases".into(), "--keep-last".into(), "3".into()])?,
            3
        );
        assert_eq!(
            parse_keep_last_arg(&["--prune-releases".into(), "--keep-last".into(), "20".into()])?,
            20
        );
        assert!(
            parse_keep_last_arg(&["--prune-releases".into(), "--keep-last".into(), "2".into()])
                .is_err()
        );
        assert!(
            parse_keep_last_arg(&["--prune-releases".into(), "--keep-last".into(), "21".into()])
                .is_err()
        );
        assert!(
            parse_keep_last_arg(&[
                "--prune-releases".into(),
                "--keep-last".into(),
                "--apply".into()
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn test_wt81a_retirement_advisor_and_live_graph_freshness() -> Result<()> {
        let g = new_ephemeral_eval_dir("retire_graph")?;
        init_temp_git_repo(g.path())?;
        fs::create_dir_all(g.path().join("docs/reports"))?;
        fs::create_dir_all(g.path().join("docs/architecture"))?;
        fs::create_dir_all(g.path().join("configs/gates"))?;
        fs::create_dir_all(g.path().join("graphify-out"))?;

        let mut rows = Vec::new();
        for i in 1..=30 {
            let sym = match i {
                1 => "tok_alpha and tok_beta matched",
                2 => "triggered CUSTOM-ID-HIT-RULE directly",
                _ => "unrelated defect",
            };
            rows.push(serde_json::json!({
                "wt_id": format!("WT-{i}"),
                "symptom": sym,
                "root_cause": "none",
                "lesson_candidate": "none"
            }));
        }
        fs::write(
            g.path().join("docs/reports/defect_and_bug_registry.json"),
            serde_json::to_string_pretty(&rows)?,
        )?;
        fs::write(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
            r#"{"candidates":[],"shift_left_metrics":{"left_catch_ratio":0.25}}"#,
        )?;
        let mut patterns: Vec<serde_json::Value> = IMMUTABLE_RULE_IDS
            .split('|')
            .map(|id| {
                serde_json::json!({
                    "rule_id": id,
                    "scope": "production_only",
                    "file_path_contains": [],
                    "exclude_path_contains": [],
                    "contains_all_tokens": [format!("never_matched_{id}")],
                    "severity": "BLOCKED",
                    "waiver_ticket": null,
                    "message": "immutable safety gate"
                })
            })
            .collect();
        for (rid, toks) in [
            ("CUSTOM-ADVISORY-STYLE-RULE", vec!["legacy_unused_token"]),
            ("CUSTOM-TOKEN-HIT-RULE", vec!["tok_alpha", "tok_beta"]),
            ("CUSTOM-ID-HIT-RULE", vec!["never_matched_token"]),
        ] {
            patterns.push(serde_json::json!({
                "rule_id": rid,
                "scope": "production_only",
                "file_path_contains": [],
                "exclude_path_contains": [],
                "contains_all_tokens": toks,
                "severity": "BLOCKED",
                "waiver_ticket": null,
                "message": "Style advisory"
            }));
        }
        fs::write(
            g.path().join("configs/gates/harness_invariants.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0.0",
                "serialize_workspace_tests": false,
                "forbidden_patterns": patterns,
                "required_call_edges": [],
                "config_bounds": [],
                "required_key_separations": [],
                "sibling_literal_ignore": []
            }))?,
        )?;
        fs::write(
            g.path().join("graphify-out/GRAPH_REPORT.md"),
            "- Built from commit: `deadbeef`\n",
        )?;
        fs::write(
            g.path().join("docs/architecture/living_atlas_status.json"),
            r#"{"atlas_commit_sha":"deadbeef"}"#,
        )?;
        run_git_in_dir(g.path(), &["add", "."])?;
        run_git_in_dir(g.path(), &["commit", "-m", "init"])?;

        let (_, manifest) =
            load_repo_invariant_manifest(g.path())?.ok_or_else(|| anyhow::anyhow!("manifest"))?;
        let (retire, ratio) = evaluate_rule_retirement_candidates(g.path(), &manifest)?;
        assert_eq!(ratio, Some(25.0));
        assert_eq!(retire.len(), 1);
        assert_eq!(retire[0].rule_id, "CUSTOM-ADVISORY-STYLE-RULE");
        // Verify < 30 WT span boundary blocks retirement suggestions
        fs::write(
            g.path().join("docs/reports/defect_and_bug_registry.json"),
            serde_json::to_string_pretty(&rows[..29])?,
        )?;
        let (retire_29, _) = evaluate_rule_retirement_candidates(g.path(), &manifest)?;
        assert!(retire_29.is_empty());
        // Verify graduation-linked or defect-matched rules are excluded at span == 30
        fs::write(
            g.path().join("docs/reports/defect_and_bug_registry.json"),
            serde_json::to_string_pretty(&rows)?,
        )?;
        fs::write(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
            r#"{"candidates":[{"proposed_rule_id":"CUSTOM-ADVISORY-STYLE-RULE","occurrence_count":6,"defect_class":"ssot_parity","remediation_hint":"enforce"}],"shift_left_metrics":{"left_catch_ratio":0.25}}"#,
        )?;
        let (retire_linked, _) = evaluate_rule_retirement_candidates(g.path(), &manifest)?;
        assert!(retire_linked.is_empty());
        for id in IMMUTABLE_RULE_IDS.split('|') {
            assert!(
                !retire.iter().any(|r| r.rule_id == id),
                "Immutable rule `{id}` must never be suggested for retirement"
            );
            assert!(
                is_immutable_protected_rule(id, "plain message"),
                "Immutable rule `{id}` must be protected regardless of message"
            );
        }

        let fresh = evaluate_live_graph_freshness(g.path())?;
        assert!(!fresh.codegraph_fresh);
        assert!(!fresh.graphify_fresh);
        assert!(!fresh.atlas_fresh);
        assert!(
            fresh
                .directives
                .iter()
                .any(|d| d.contains("STALE_CODEGRAPH_INDEX"))
        );
        assert!(
            fresh
                .directives
                .iter()
                .any(|d| d.contains("STALE_GRAPHIFY_INDEX"))
        );
        assert!(
            fresh
                .directives
                .iter()
                .any(|d| d.contains("STALE_ATLAS_SNAPSHOT"))
        );
        // Empty atlas_commit_sha MUST normalize to None (kills !s.is_empty() mutant)
        fs::write(
            g.path().join("docs/architecture/living_atlas_status.json"),
            r#"{"atlas_commit_sha":"   "}"#,
        )?;
        let fresh_empty = evaluate_live_graph_freshness(g.path())?;
        assert!(fresh_empty.atlas_commit_sha.is_none() && !fresh_empty.atlas_fresh);

        // Fail-closed schema validation: non-string atlas_commit_sha, absent graduation suppresses retirement,
        // malformed graduation or defect JSON fails closed instead of substituting empty strings
        fs::write(
            g.path().join("docs/architecture/living_atlas_status.json"),
            r#"{"atlas_commit_sha":123}"#,
        )?;
        assert!(
            evaluate_live_graph_freshness(g.path())
                .unwrap_err()
                .to_string()
                .contains("EVAL_ATLAS_STATUS_SCHEMA_INVALID")
        );
        fs::remove_file(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
        )?;
        let (retire_no_grad, ratio_no_grad) =
            evaluate_rule_retirement_candidates(g.path(), &manifest)?;
        assert!(retire_no_grad.is_empty() && ratio_no_grad.is_none());
        fs::write(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
            r#"{"candidates":[{"proposed_rule_id":42}]}"#,
        )?;
        assert!(
            evaluate_rule_retirement_candidates(g.path(), &manifest)
                .unwrap_err()
                .to_string()
                .contains("EVAL_GRADUATION_SCHEMA_INVALID")
        );
        fs::write(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
            r#"{"candidates":[]}"#,
        )?;
        fs::write(
            g.path().join("docs/reports/defect_and_bug_registry.json"),
            r#"[{"wt_id":"WT-1","symptom":99,"root_cause":"r","lesson_candidate":"l"}]"#,
        )?;
        assert!(
            evaluate_rule_retirement_candidates(g.path(), &manifest)
                .unwrap_err()
                .to_string()
                .contains("EVAL_DEFECT_SCHEMA_INVALID")
        );
        Ok(())
    }

    #[test]
    fn test_wt81a_eval_scorecard_metadata_whitelist_and_stage0_probe() -> Result<()> {
        assert!(is_release_metadata_only_path(
            "docs/reports/harness_eval_scorecard.json"
        ));
        // Fault injection: non-git directory with commit_binding MUST fail closed (no silent skip)
        let g_nogit = new_ephemeral_eval_dir("stage0_nogit")?;
        let nogit_spec = "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` binding | `test_wt81a_gate` |\n";
        let mut nogit_errs = Vec::new();
        let _ = audit_stage0_stpa_fmea_grounding(
            g_nogit.path(),
            "WT-81A",
            nogit_spec,
            &["crates/nautilus-rust-harness/src/lifecycle.rs".into()],
            true,
            &mut nogit_errs,
        )?;
        assert!(
            nogit_errs
                .iter()
                .any(|e| e.contains("PREFLIGHT_STPA_COMMIT_BINDING_HEAD_UNREADABLE")),
            "{nogit_errs:?}"
        );

        // Fault injection: missing or empty commit_binding when STPA is required MUST fail closed
        for (lbl, raw_spec) in [
            (
                "missing",
                "# SPEC\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_g` |\n",
            ),
            (
                "empty",
                "---\ncommit_binding:\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_g` |\n",
            ),
        ] {
            let mut m_errs = Vec::new();
            let _ = audit_stage0_stpa_fmea_grounding(
                g_nogit.path(),
                "WT-81A",
                raw_spec,
                &["crates/nautilus-rust-harness/src/lifecycle.rs".into()],
                true,
                &mut m_errs,
            )?;
            assert!(
                m_errs
                    .iter()
                    .any(|e| e.contains("PREFLIGHT_STPA_COMMIT_BINDING_MISSING")),
                "{lbl}: {m_errs:?}"
            );
        }

        let g = new_ephemeral_eval_dir("stage0_probe")?;
        init_temp_git_repo(g.path())?;
        write_temp_file(g.path(), "docs/reports/brand_new_unlisted.json", "{}")?;
        write_temp_file(
            g.path(),
            "crates/nautilus-rust-harness/src/harness_eval_suite.rs",
            concat!(
                "#[test]\nfn test_wt81a_wh() { let e = check_report(\"x.json\").unwrap_err(); assert!(e.contains(\"UNWHITELISTED\")); }\n",
                "#[test]\nfn test_wt81a_ext() { let e = parse_schema(\"\").unwrap_err(); assert!(e.contains(\"SCHEMA\")); }\n",
                "#[test]\nfn test_wt81a_gate() { let e = check_gate(\"bad_commit\").unwrap_err(); assert!(e.contains(\"GATE\")); }\n",
                "#[test]\nfn test_wt81a_empty_stub() {}\n",
                "#[test]\nfn test_wt81a_vacuous_stub() { assert!(true); }\n",
                "#[test]\nfn test_wt81a_tautology_stub() { assert!(!false); }\n",
                "#[test]\nfn test_wt81a_happy_only() { assert_eq!(check_gate(\"ok\"), 2); }\n",
                "fn test_wt81a_helper_only() { let e = check_gate(\"bad\").unwrap_err(); assert!(e.contains(\"GATE\")); }\n",
            ),
        )?;
        write_temp_file(
            g.path(),
            "crates/nautilus-rust-harness/tests/it_stpa_test.rs",
            "#[tokio::test]\nasync fn test_wt81a_integration_probe() { let e = parse_schema(\"bad\").unwrap_err(); assert!(e.contains(\"SCHEMA\")); }\n",
        )?;
        run_git_in_dir(g.path(), &["add", "."])?;
        run_git_in_dir(g.path(), &["commit", "-m", "init"])?;
        let (head, _) = ads::read_head_commit_info(g.path())?;
        let head_short = &head[..head.len().min(7)];
        let bad_spec = format!(
            "---\ncommit_binding: {head_short}\n---\nWrites `docs/reports/brand_new_unlisted.json` and `docs/reports/audit_<wt>.json`.\n## [STPA_FMEA_HAZARD_MATRIX]\n| stray single pipe prose\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `NEW_REPORT_ARTIFACT` | UCA-1 UCA-2 | Verified `lib.rs` whitelist | `test_wt81a_wh` |\n| `EXTERNAL_SCHEMA_READ` | UCA-3 | Verified `a.json` schema | `test_wt81a_integration_probe` |\n| `GIT_OR_AUTH_GATE` | UCA-4 | Verified `HEAD` binding | `test_wt81a_gate` |\n"
        );
        // Staged-commit Gate-3 parity: rule_graduation_candidates.json accepted; unlisted report rejected
        write_temp_file(
            g.path(),
            "docs/reports/rule_graduation_candidates.json",
            r#"{"candidates":[]}"#,
        )?;
        run_git_in_dir(
            g.path(),
            &["add", "docs/reports/rule_graduation_candidates.json"],
        )?;
        assert!(gw::is_staged_commit_metadata_or_attestation_only(
            g.path(),
            "WT-81A"
        )?);
        write_temp_file(g.path(), "docs/reports/unlisted_staged_eval.json", "{}")?;
        run_git_in_dir(g.path(), &["add", "docs/reports/unlisted_staged_eval.json"])?;
        assert!(!gw::is_staged_commit_metadata_or_attestation_only(
            g.path(),
            "WT-81A"
        )?);
        run_git_in_dir(g.path(), &["reset", "HEAD"])?;
        fs::remove_file(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
        )?;
        fs::remove_file(g.path().join("docs/reports/unlisted_staged_eval.json"))?;
        // Existing file on disk MUST NOT bypass Gate-3 whitelist when core lib.rs is not in target_files
        let mut errs = Vec::new();
        let summary = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            &bad_spec,
            &["crates/nautilus-rust-harness/src/harness_eval_suite.rs".into()],
            true,
            &mut errs,
        )?;
        assert!(summary.matrix_valid, "{errs:?}");
        assert!(
            summary
                .detected_capabilities
                .contains(&"NEW_REPORT_ARTIFACT".to_string())
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("PREFLIGHT_STPA_UNWHITELISTED_REPORT_ARTIFACT")),
            "{errs:?}"
        );

        // Core lib.rs alone (without the report path in target_files) MUST still fail closed
        let mut core_only_errs = Vec::new();
        let _ = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            &bad_spec,
            &[
                "crates/harness-core-pure/src/lib.rs".into(),
                "crates/nautilus-rust-harness/src/harness_eval_suite.rs".into(),
            ],
            true,
            &mut core_only_errs,
        )?;
        assert!(
            core_only_errs
                .iter()
                .any(|e| e.contains("PREFLIGHT_STPA_UNWHITELISTED_REPORT_ARTIFACT")),
            "{core_only_errs:?}"
        );

        // Report path alone (without crates/harness-core-pure/src/lib.rs) MUST still fail closed
        let mut report_only_errs = Vec::new();
        let _ = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            &bad_spec,
            &[
                "docs/reports/brand_new_unlisted.json".into(),
                "crates/nautilus-rust-harness/src/harness_eval_suite.rs".into(),
            ],
            true,
            &mut report_only_errs,
        )?;
        assert!(
            report_only_errs
                .iter()
                .any(|e| e.contains("PREFLIGHT_STPA_UNWHITELISTED_REPORT_ARTIFACT")),
            "{report_only_errs:?}"
        );

        // Allowed ONLY when BOTH crates/harness-core-pure/src/lib.rs AND the new report path are explicitly in target_files
        let mut ok_errs = Vec::new();
        let _ = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            &bad_spec,
            &[
                "crates/harness-core-pure/src/lib.rs".into(),
                "docs/reports/brand_new_unlisted.json".into(),
                "crates/nautilus-rust-harness/src/harness_eval_suite.rs".into(),
            ],
            true,
            &mut ok_errs,
        )?;
        assert!(ok_errs.is_empty(), "{ok_errs:?}");

        // Negative fixtures: tokens only in heading, unrelated prose, ungrounded evidence, or nonexistent/non-#[test] refs MUST fail closed
        for (label, neg_spec, expected_code) in [
            (
                "header_only",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Cap | UCA-1 UCA-2 UCA-3 UCA-4 | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n",
                "PREFLIGHT_STPA_MATRIX_INCOMPLETE",
            ),
            (
                "missing_fi_col",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Cap | Hazard | Ground-Truth | Notes |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_gate` |\n",
                "PREFLIGHT_STPA_MATRIX_INCOMPLETE",
            ),
            (
                "prose_only",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\nUCA-1 UCA-2 UCA-3 UCA-4 Ground-Truth Fault-Injection test_fake\n",
                "PREFLIGHT_STPA_MATRIX_INCOMPLETE",
            ),
            (
                "tbd_row",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | TBD | `test_wt81a_gate` |\n",
                "PREFLIGHT_STPA_MATRIX_GROUND_TRUTH_UNGROUNDED",
            ),
            (
                "ungrounded_prose_gt",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified on disk | `test_wt81a_gate` |\n",
                "PREFLIGHT_STPA_MATRIX_GROUND_TRUTH_UNGROUNDED",
            ),
            (
                "ungrounded_plain_backtick_gt",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `plain` | `test_wt81a_gate` |\n",
                "PREFLIGHT_STPA_MATRIX_GROUND_TRUTH_UNGROUNDED",
            ),
            (
                "missing_uca_row",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | missing hazard class | Verified `HEAD` | `test_wt81a_gate` |\n",
                "PREFLIGHT_STPA_MATRIX_ROW_INCOMPLETE",
            ),
            (
                "placeholder_cap_row",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| TBD | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_gate` |\n",
                "PREFLIGHT_STPA_MATRIX_ROW_INCOMPLETE",
            ),
            (
                "short_row",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` |\n",
                "PREFLIGHT_STPA_MATRIX_ROW_INCOMPLETE",
            ),
            (
                "missing_test_ref",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | manual check |\n",
                "PREFLIGHT_STPA_MATRIX_ROW_INCOMPLETE",
            ),
            (
                "nonexistent_test_ref",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_does_not_exist` |\n",
                "PREFLIGHT_STPA_MATRIX_TEST_NOT_FOUND",
            ),
            (
                "non_test_helper_fn",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_helper_only` |\n",
                "PREFLIGHT_STPA_MATRIX_TEST_NOT_FOUND",
            ),
            (
                "empty_stub_test",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_empty_stub` |\n",
                "PREFLIGHT_STPA_MATRIX_TEST_NOT_FOUND",
            ),
            (
                "vacuous_stub_test",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_vacuous_stub` |\n",
                "PREFLIGHT_STPA_MATRIX_TEST_NOT_FOUND",
            ),
            (
                "tautology_stub_test",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_tautology_stub` |\n",
                "PREFLIGHT_STPA_MATRIX_TEST_NOT_FOUND",
            ),
            (
                "happy_only_test",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_wt81a_happy_only` |\n",
                "PREFLIGHT_STPA_MATRIX_TEST_NOT_FOUND",
            ),
        ] {
            let mut ne = Vec::new();
            let ns = audit_stage0_stpa_fmea_grounding(
                g.path(),
                "WT-81A",
                neg_spec,
                &["crates/nautilus-rust-harness/src/harness_eval_suite.rs".into()],
                true,
                &mut ne,
            )?;
            assert!(!ns.matrix_valid, "{label} unexpectedly passed: {ne:?}");
            assert!(
                ne.iter().any(|e| e.contains(expected_code)),
                "{label} expected `{expected_code}`, got {ne:?}"
            );
            if label == "short_row" {
                assert!(
                    ne.iter().any(|e| e.contains("row #1 <4 cols.")),
                    "expected 1-based row index in {ne:?}"
                );
            }
        }

        // Live dogfood: actual SPEC_WT81A on disk MUST pass Stage-0 STPA row validation
        let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| anyhow::anyhow!("workspace root"))?
            .to_path_buf();
        let live_spec = fs::read_to_string(
            repo_root
                .join("docs/specs/SPEC_WT81A_THIN_HARNESS_EVAL_SUITE_AND_RETENTION_HYGIENE.md"),
        )?;
        let (dogfood_root, dogfood_spec) = if ads::read_head_commit_info(&repo_root).is_ok() {
            (repo_root.as_path(), live_spec)
        } else {
            // `cargo-mutants` strips `.git` from copied trees; keep full live SPEC_WT81A
            // verification by copying harness_eval_suite.rs and rebinding `commit_binding:` to `g`.
            fs::copy(
                repo_root.join("crates/nautilus-rust-harness/src/harness_eval_suite.rs"),
                g.path()
                    .join("crates/nautilus-rust-harness/src/harness_eval_suite.rs"),
            )?;
            let rebound = live_spec
                .lines()
                .map(|line| {
                    if line.trim_start().starts_with("commit_binding:") {
                        format!("commit_binding: {head_short}")
                    } else {
                        line.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            assert!(rebound.contains(&format!("commit_binding: {head_short}")));
            (g.path(), rebound)
        };
        let mut live_errs = Vec::new();
        let live_sum = audit_stage0_stpa_fmea_grounding(
            dogfood_root,
            "WT-81A",
            &dogfood_spec,
            &[
                "crates/harness-core-pure/src/lib.rs".into(),
                "crates/nautilus-rust-harness/src/harness_eval_suite.rs".into(),
                "crates/nautilus-rust-harness/src/lifecycle.rs".into(),
            ],
            true,
            &mut live_errs,
        )?;
        assert!(
            live_sum.matrix_valid && live_errs.is_empty(),
            "{live_errs:?}"
        );
        Ok(())
    }

    #[test]
    fn test_wt81a_eval_suite_stpa_and_prune_releases_invariants() -> Result<()> {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| anyhow::anyhow!("workspace root"))?;
        let (_, manifest) =
            load_repo_invariant_manifest(repo_root)?.ok_or_else(|| anyhow::anyhow!("manifest"))?;
        let cases = run_all_12_eval_cases(&manifest)?;
        assert_eq!(cases.len(), 12);
        for c in &cases {
            assert!(
                c.positive_caught,
                "Eval case `{}` failed positive catch: {}",
                c.case_id, c.detail
            );
            assert!(
                !c.false_positive,
                "Eval case `{}` had false positive: {}",
                c.case_id, c.detail
            );
        }

        // Verify Stage-0 STPA rejects missing UCA-4 in data rows and invalid commit_binding hex
        let g = new_ephemeral_eval_dir("stpa_fail")?;
        write_temp_file(
            g.path(),
            "crates/nautilus-rust-harness/src/lifecycle.rs",
            "#[test]\nfn test_wt81a_gate() { let e = check_gate(\"bad\").unwrap_err(); assert!(e.contains(\"GATE\")); }\n",
        )?;
        let bad_spec = "---\ncommit_binding: not-hex!\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 | Verified `HEAD` | `test_wt81a_gate` |\n";
        let mut errs = Vec::new();
        let summary = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            bad_spec,
            &["crates/nautilus-rust-harness/src/lifecycle.rs".into()],
            true,
            &mut errs,
        )?;
        assert!(!summary.matrix_valid);
        assert!(errs.iter().any(|e| e.contains("UCA-4")), "{errs:?}");
        assert!(
            errs.iter()
                .any(|e| e.contains("PREFLIGHT_STPA_COMMIT_BINDING_INVALID")),
            "{errs:?}"
        );
        Ok(())
    }

    #[test]
    fn test_wt81a_stage0_stpa_matrix_and_eval_suite_fail_closed() -> Result<()> {
        let g = new_ephemeral_eval_dir("stage0_fail_closed")?;
        init_temp_git_repo(g.path())?;
        write_temp_file(g.path(), "AGENTS.md", "# Compact\n- L5_FAIL_CLOSED\n")?;
        write_temp_file(g.path(), "docs/reports/defect_and_bug_registry.json", "[]")?;
        write_temp_file(
            g.path(),
            "configs/gates/harness_invariants.json",
            r#"{"schema_version":"1.0.0","serialize_workspace_tests":false,"forbidden_patterns":[],"required_call_edges":[],"config_bounds":[],"required_key_separations":[],"sibling_literal_ignore":[]}"#,
        )?;
        run_git_in_dir(g.path(), &["add", "."])?;
        run_git_in_dir(g.path(), &["commit", "-m", "init"])?;

        // 1. Intentional eval regression (missed catch & false positive) MUST fail closed
        let (_, manifest) =
            load_repo_invariant_manifest(g.path())?.ok_or_else(|| anyhow::anyhow!("manifest"))?;
        let missed = vec![EvalCaseResult {
            case_id: "EVAL-MOCK".into(),
            origin_wt: "WT-81A".into(),
            positive_caught: false,
            false_positive: false,
            elapsed_us: 1,
            detail: "missed".into(),
        }];
        let err_miss = finalize_eval_scorecard(g.path(), &manifest, missed)
            .unwrap_err()
            .to_string();
        assert!(
            err_miss.contains("EVAL_HARNESS_REGRESSION_BLOCKED"),
            "{err_miss}"
        );

        let fp_case = vec![EvalCaseResult {
            case_id: "EVAL-FP".into(),
            origin_wt: "WT-81A".into(),
            positive_caught: true,
            false_positive: true,
            elapsed_us: 1,
            detail: "fp".into(),
        }];
        let err_fp = finalize_eval_scorecard(g.path(), &manifest, fp_case)
            .unwrap_err()
            .to_string();
        assert!(
            err_fp.contains("EVAL_HARNESS_REGRESSION_BLOCKED"),
            "{err_fp}"
        );

        let pass_case = vec![EvalCaseResult {
            case_id: "EVAL-OK".into(),
            origin_wt: "WT-81A".into(),
            positive_caught: true,
            false_positive: false,
            elapsed_us: 1,
            detail: "ok".into(),
        }];
        let ok_card = finalize_eval_scorecard(g.path(), &manifest, pass_case)?;
        assert_eq!(ok_card.catch_rate_pct.to_bits(), 100.0_f64.to_bits());

        // 2. Stage-0 wrapper propagates failures + clarification questions on missing STPA matrix
        let (mut none_f, mut none_q) = (Vec::new(), Vec::new());
        assert!(
            run_stage0_stpa_preflight_checks(
                (g.path(), "WT-70", None, &[], false),
                (&mut none_f, &mut none_q),
            )?
            .is_none()
        );
        let spec_path = g.path().join("SPEC_WT81A.md");
        fs::write(&spec_path, "---\ncommit_binding: deadbeef\n---\n# SPEC\n")?;
        let (mut fails, mut qs) = (Vec::new(), Vec::new());
        let res = run_stage0_stpa_preflight_checks(
            (
                g.path(),
                "WT-81A",
                Some(spec_path.as_path()),
                &["crates/nautilus-rust-harness/src/lifecycle.rs".into()],
                true,
            ),
            (&mut fails, &mut qs),
        )?;
        assert!(res.is_some());
        assert!(
            fails
                .iter()
                .any(|e| e.contains("PREFLIGHT_STPA_MATRIX_MISSING")),
            "{fails:?}"
        );
        assert!(
            fails
                .iter()
                .any(|e| e.contains("PREFLIGHT_STPA_COMMIT_BINDING_NOT_ANCESTOR")),
            "{fails:?}"
        );
        assert!(!qs.is_empty());

        // Low-risk legacy WT-70 with req_db=true MUST enforce STPA matrix (kills req_db || high_risk mutant)
        let (mut db_f, mut db_q) = (Vec::new(), Vec::new());
        let _ = run_stage0_stpa_preflight_checks(
            (
                g.path(),
                "WT-70",
                Some(spec_path.as_path()),
                &["docs/notes.md".into()],
                true,
            ),
            (&mut db_f, &mut db_q),
        )?;
        assert!(
            db_f.iter()
                .any(|e| e.contains("PREFLIGHT_STPA_MATRIX_MISSING")),
            "{db_f:?}"
        );

        // Valid Stage-0 STPA check (including SQL_SCHEMA capability, behind-HEAD advisory, and graduation hazards)
        let (c1_head, _) = ads::read_head_commit_info(g.path())?;
        let c1_short = &c1_head[..c1_head.len().min(7)];
        write_temp_file(g.path(), "extra.txt", "second commit\n")?;
        write_temp_file(
            g.path(),
            "crates/demo/src/sql_test.rs",
            concat!(
                "#[test]\nfn test_sql_ok() { let e = run_sql_migration(\"bad\").unwrap_err(); assert!(e.contains(\"SQL\")); }\n",
                "#[test]\nfn test_ext_ok() { let e = parse_schema(\"\").unwrap_err(); assert!(e.contains(\"SCHEMA\")); }\n",
                "#[test]\nfn test_gate_ok() { let e = check_gate(\"bad\").unwrap_err(); assert!(e.contains(\"GATE\")); }\n",
            ),
        )?;
        run_git_in_dir(g.path(), &["add", "."])?;
        run_git_in_dir(g.path(), &["commit", "-m", "second"])?;
        write_temp_file(
            g.path(),
            "docs/reports/rule_graduation_candidates.json",
            r#"{"candidates":[{"occurrence_count":8,"defect_class":"parity_only","remediation_hint":"wh"},{"occurrence_count":7,"defect_class":"graph_stale","remediation_hint":"sync"},{"occurrence_count":6,"defect_class":"ssot_check","remediation_hint":"ssot"},{"occurrence_count":5,"defect_class":"spec_drift","remediation_hint":"spec"},{"occurrence_count":4,"defect_class":"auth_bypass","remediation_hint":"fail closed"}]}"#,
        )?;
        let cap_haz = build_capability_hazards(
            g.path(),
            &[
                "FS_MUTATION".into(),
                "EXTERNAL_SCHEMA_READ".into(),
                "NEW_REPORT_ARTIFACT".into(),
                "SQL_SCHEMA".into(),
            ],
        )?;
        assert!(
            cap_haz
                .iter()
                .any(|h| h.capability == "FS_MUTATION" && h.hazard_summary.contains("dry-run"))
        );
        assert!(
            cap_haz
                .iter()
                .any(|h| h.capability == "EXTERNAL_SCHEMA_READ"
                    && h.hazard_summary.contains("NotFound vs Corrupt"))
        );
        assert!(cap_haz.iter().any(|h| h.capability == "NEW_REPORT_ARTIFACT"
            && h.hazard_summary.contains("whitelist parity")));
        assert!(
            cap_haz
                .iter()
                .any(|h| h.capability == "SQL_SCHEMA" && h.hazard_summary.contains("forward-only"))
        );
        assert!(
            cap_haz.iter().any(|h| h.capability == "NEW_REPORT_ARTIFACT"
                && h.hazard_summary.contains("parity_only"))
        );
        assert!(
            cap_haz
                .iter()
                .any(|h| h.capability == "EXTERNAL_SCHEMA_READ"
                    && h.hazard_summary.contains("graph_stale"))
        );
        assert!(
            !cap_haz
                .iter()
                .any(|h| h.hazard_summary.contains("auth_bypass"))
        );
        let default_haz = build_capability_hazards(g.path(), &["GIT_OR_AUTH_GATE".into()])?;
        assert!(
            default_haz
                .iter()
                .any(|h| h.capability == "GIT_OR_AUTH_GATE"
                    && h.hazard_summary.contains("fail-closed Result"))
        );
        let err_unk = build_capability_hazards(g.path(), &["UNKNOWN_CAP".into()])
            .unwrap_err()
            .to_string();
        assert!(err_unk.contains("STPA_UNKNOWN_CAPABILITY"), "{err_unk}");

        let ok_spec_path = g.path().join("SPEC_OK.md");
        fs::write(
            &ok_spec_path,
            format!(
                "---\ncommit_binding: {c1_short}\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `SQL_SCHEMA` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `01_live.sql` | `test_sql_ok` |\n| `EXTERNAL_SCHEMA_READ` | UCA-3 | Verified `a.json` | `test_ext_ok` |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 | Verified `HEAD` | `test_gate_ok` |\n"
            ),
        )?;
        let (mut ok_f, mut ok_q) = (Vec::new(), Vec::new());
        let ok_sum = run_stage0_stpa_preflight_checks(
            (
                g.path(),
                "WT-81A",
                Some(ok_spec_path.as_path()),
                &[
                    "sql/01_live.sql".into(),
                    "crates/demo/src/sql_test.rs".into(),
                ],
                true,
            ),
            (&mut ok_f, &mut ok_q),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected summary"))?;
        assert!(ok_f.is_empty() && ok_q.is_empty(), "{ok_f:?} {ok_q:?}");
        assert!(ok_sum.matrix_valid);
        assert!(
            ok_sum
                .detected_capabilities
                .contains(&"SQL_SCHEMA".to_string())
        );
        assert!(
            ok_sum
                .advisory_directives
                .iter()
                .any(|d| d.contains("PREFLIGHT_STPA_COMMIT_BINDING_BEHIND_HEAD"))
        );
        assert!(
            ok_sum
                .capability_hazards
                .iter()
                .any(|h| h.source == "RETROSPECTIVE_GRADUATION")
        );

        // Matrix requirement boundary checks (kills has_matrix || high_risk || wt_num >= 81 mutants)
        let mut lr_f = Vec::new();
        let lr_sum = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-70",
            "# Legacy Spec\n",
            &["docs/notes.md".into()],
            false,
            &mut lr_f,
        )?;
        assert!(!lr_sum.matrix_required && lr_sum.matrix_valid && lr_f.is_empty());
        let mut wt81_lr_f = Vec::new();
        let wt81_lr = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            "# Spec\n",
            &["docs/notes.md".into()],
            false,
            &mut wt81_lr_f,
        )?;
        assert!(wt81_lr.matrix_required && !wt81_lr.matrix_valid);
        let mut wt70_hr_f = Vec::new();
        let wt70_hr = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-70",
            "# Spec\n",
            &["docs/notes.md".into()],
            true,
            &mut wt70_hr_f,
        )?;
        assert!(wt70_hr.matrix_required && !wt70_hr.matrix_valid);
        let mut wt70_hm_f = Vec::new();
        let wt70_hm = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-70",
            "## [STPA_FMEA_HAZARD_MATRIX]\n",
            &["docs/notes.md".into()],
            false,
            &mut wt70_hm_f,
        )?;
        assert!(wt70_hm.matrix_required && !wt70_hm.matrix_valid);

        // 3. Unreadable (directory), malformed, or schema-invalid rule_graduation_candidates.json MUST fail closed
        fs::remove_file(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
        )?;
        fs::create_dir_all(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
        )?;
        let mut dir_errs = Vec::new();
        let err_dir = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            "---\ncommit_binding: deadbeef\n---\n# SPEC\n",
            &["crates/nautilus-rust-harness/src/lifecycle.rs".into()],
            true,
            &mut dir_errs,
        )
        .unwrap_err()
        .to_string();
        assert!(err_dir.contains("STPA_GRAD_UNREADABLE"), "{err_dir}");
        fs::remove_dir(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
        )?;

        write_temp_file(
            g.path(),
            "docs/reports/rule_graduation_candidates.json",
            "{bad_json",
        )?;
        let mut grad_errs = Vec::new();
        let err_grad = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            "---\ncommit_binding: deadbeef\n---\n# SPEC\n",
            &["crates/nautilus-rust-harness/src/lifecycle.rs".into()],
            true,
            &mut grad_errs,
        )
        .unwrap_err()
        .to_string();
        assert!(err_grad.contains("STPA_GRAD_CORRUPT"), "{err_grad}");
        write_temp_file(
            g.path(),
            "docs/reports/rule_graduation_candidates.json",
            "{}",
        )?;
        let mut grad_schema_errs = Vec::new();
        let err_schema = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            "---\ncommit_binding: deadbeef\n---\n# SPEC\n",
            &["crates/nautilus-rust-harness/src/lifecycle.rs".into()],
            true,
            &mut grad_schema_errs,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_schema.contains("STPA_GRAD_SCHEMA_INVALID"),
            "{err_schema}"
        );
        fs::remove_file(
            g.path()
                .join("docs/reports/rule_graduation_candidates.json"),
        )?;

        // 4. Helper edge cases (strict semver, legacy exemption, protected rules, boolean/parser helpers, CLI dispatch)
        assert!(all2(true, true) && !all2(true, false) && !all2(false, true));
        assert!(!any2(false, false) && any2(true, false) && any2(false, true));
        assert!(
            is_placeholder_cell("ab") && !is_placeholder_cell("abc") && is_placeholder_cell("TBD")
        );
        assert!(has_concrete_ground_truth("Verified `a.rs`"));
        assert!(has_concrete_ground_truth("Verified `a/b`"));
        assert!(has_concrete_ground_truth("Verified `lib:1`"));
        assert!(has_concrete_ground_truth("Verified `HEAD`"));
        assert!(!has_concrete_ground_truth("Verified `plain`"));
        assert!(!has_concrete_ground_truth("Verified on disk"));
        assert!(!has_concrete_ground_truth("Verified `unclosed.rs"));
        assert_eq!(extract_test_ident("`test_abc`"), Some("test_abc"));
        assert_eq!(extract_test_ident("`test_ab`"), None);
        assert!(has_test_fn(
            "#[test]\nfn test_ok_fn(\n) {\n    if true {\n        let e = check_gate(\"bad\").unwrap_err();\n        assert!(e.contains(\"GATE\"));\n    }\n}",
            "test_ok_fn",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(has_test_fn(
            "#[test]\nfn test_str_braces() {\n    let gate = \"\\\"{unbalanced\";\n    assert!(!gate.is_empty());\n}",
            "test_str_braces",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(has_test_fn(
            "#[test] fn test_inline_fn() { let r = parse_schema(\"\"); assert!(r.is_none()); }",
            "test_inline_fn",
            "EXTERNAL_SCHEMA_READ"
        ));
        assert!(has_test_fn(
            "#[tokio::test]\n#[allow(unused)]\nasync fn test_async_fn() { let r = check_sql(\"bad\"); assert!(r.is_err()); }",
            "test_async_fn",
            "SQL_SCHEMA"
        ));
        assert!(has_test_fn(
            "#[test] fn test_custom_cap() { let e = check_custom_hazard().unwrap_err(); assert!(e.contains(\"fail\")); }",
            "test_custom_cap",
            "`CUSTOM_HAZARD`"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_empty_fn() {}",
            "test_empty_fn",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test]\nfn test_unclosed_fn() {\n    let e = check_gate(\"bad\").unwrap_err(); assert!(e.contains(\"GATE\"));\n",
            "test_unclosed_fn",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_happy_fn() { assert_eq!(check_gate(\"ok\"), 2); }",
            "test_happy_fn",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_no_assert() { let _ = check_gate(\"bad\").is_err(); }",
            "test_no_assert",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_vac1() { assert!(true); let _ = check_gate(\"bad\").is_err(); }",
            "test_vac1",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_vac2() { assert_eq!(1, 1); let _ = check_gate(\"bad\").is_err(); }",
            "test_vac2",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_vac_not_false() { let _ = check_gate(\"bad\"); assert!(!false); }",
            "test_vac_not_false",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_vac_spaced_not_false() { let _ = check_gate(\"bad\"); assert!( ! false ); }",
            "test_vac_spaced_not_false",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_vac_err_lit() { let _ = check_gate(\"bad\"); assert!(Err::<(), &str>(\"e\").is_err()); }",
            "test_vac_err_lit",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_vac_none_lit() { let _ = parse_schema(\"\"); assert!(None::<u8>.is_none()); }",
            "test_vac_none_lit",
            "EXTERNAL_SCHEMA_READ"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_gate_name_only() { let flag = false; assert!(!flag); }",
            "test_gate_name_only",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_wrong_cap() { let e = check_gate(\"bad\").unwrap_err(); assert!(e.contains(\"GATE\")); }",
            "test_wrong_cap",
            "SQL_SCHEMA"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_custom_empty_cap() { let e = check_gate(\"bad\").unwrap_err(); assert!(e.contains(\"GATE\")); }",
            "test_custom_empty_cap",
            ""
        ));
        assert!(!has_test_fn(
            "#[test] fn test_custom_unmatched_cap() { let e = check_gate(\"bad\").unwrap_err(); assert!(e.contains(\"GATE\")); }",
            "test_custom_unmatched_cap",
            "CUSTOM_HAZARD"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_inline_fn() { let r = check_gate(\"bad\"); assert!(r.is_err()); }\nfn test_bleed_fn() { let r = check_gate(\"bad\"); assert!(r.is_err()); }",
            "test_bleed_fn",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "fn test_not_attr() { let r = check_gate(\"bad\"); assert!(r.is_err()); }",
            "test_not_attr",
            "GIT_OR_AUTH_GATE"
        ));
        assert!(!has_test_fn(
            "#[test] fn test_smuggled_str() { let _s = \"assert!(check_gate().is_err())\"; }",
            "test_smuggled_str",
            "GIT_OR_AUTH_GATE"
        ));
        assert_eq!(parse_wt_number("WT-81A")?, 81);
        assert_eq!(parse_wt_number(" wt-70 ")?, 70);
        assert_eq!(parse_wt_number("WT-60A2")?, 60);
        for bad_wt in ["", "BAD", "WT-", "WT-ABC", "WT-81-bad", "WT-99999999999"] {
            assert!(
                parse_wt_number(bad_wt).is_err(),
                "expected invalid WT error for `{bad_wt}`"
            );
        }
        let mut bad_wt_errs = Vec::new();
        assert!(
            audit_stage0_stpa_fmea_grounding(
                g.path(),
                "INVALID",
                "# Spec\n",
                &["docs/notes.md".into()],
                false,
                &mut bad_wt_errs,
            )
            .is_err()
        );
        // Unwhitelisted audit_findings_* report MUST fail closed (no EPH_PFX exemption)
        let mut eph_errs = Vec::new();
        let eph_spec = "---\ncommit_binding: deadbeef\n---\nWrites `docs/reports/audit_findings_custom.json`.\n";
        let _ = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-70",
            eph_spec,
            &["docs/notes.md".into()],
            false,
            &mut eph_errs,
        )?;
        assert!(
            eph_errs
                .iter()
                .any(|e| e.contains("PREFLIGHT_STPA_UNWHITELISTED_REPORT_ARTIFACT")),
            "{eph_errs:?}"
        );
        assert!(collect_target_test_sources(g.path(), &["../escape.rs".into()])?.is_empty());

        // R14+R15 hardening: empty eval cases fail closed; non-NotFound IO errors in test source
        // collection propagate; task_contract.json risk_lane & requires_independent_reviewer enforce Stage-0 STPA
        let err_empty = finalize_eval_scorecard(g.path(), &manifest, vec![])
            .unwrap_err()
            .to_string();
        assert!(
            err_empty.contains("EVAL_HARNESS_REGRESSION_BLOCKED"),
            "{err_empty}"
        );
        let io_g = new_ephemeral_eval_dir("stpa_io_err")?;
        write_temp_file(io_g.path(), "crates/badpkg/tests", "not-a-directory")?;
        let dir_io_err =
            collect_target_test_sources(io_g.path(), &["crates/badpkg/src/lib.rs".into()])
                .unwrap_err()
                .to_string();
        assert!(
            dir_io_err.contains("PREFLIGHT_STPA_TEST_DIR_READ_ERROR"),
            "{dir_io_err}"
        );
        fs::create_dir_all(io_g.path().join("crates/dirpkg/src/bad.rs"))?;
        let file_io_err =
            collect_target_test_sources(io_g.path(), &["crates/dirpkg/src/bad.rs".into()])
                .unwrap_err()
                .to_string();
        assert!(
            file_io_err.contains("PREFLIGHT_STPA_TEST_READ_ERROR"),
            "{file_io_err}"
        );
        let tc_g = new_ephemeral_eval_dir("stpa_contract_hr")?;
        let tc_spec = tc_g.path().join("SPEC_WT70.md");
        fs::write(&tc_spec, "# Legacy Spec\n")?;
        // 1) No contract + low-risk WT-70 + non-high-risk path => matrix NOT required
        let (mut f0, mut q0) = (Vec::new(), Vec::new());
        let s0 = run_stage0_stpa_preflight_checks(
            (
                tc_g.path(),
                "WT-70",
                Some(tc_spec.as_path()),
                &["docs/notes.md".into()],
                false,
            ),
            (&mut f0, &mut q0),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected summary"))?;
        assert!(!s0.matrix_required && f0.is_empty());
        // 1b) No contract + low-risk WT-70 + non-high-risk path + req_db=true => matrix REQUIRED
        let (mut f0db, mut q0db) = (Vec::new(), Vec::new());
        let _ = run_stage0_stpa_preflight_checks(
            (
                tc_g.path(),
                "WT-70",
                Some(tc_spec.as_path()),
                &["docs/notes.md".into()],
                true,
            ),
            (&mut f0db, &mut q0db),
        )?;
        assert!(
            f0db.iter()
                .any(|e| e.contains("PREFLIGHT_STPA_MATRIX_MISSING"))
        );
        // 2) No contract + high-risk path on WT-70 => matrix REQUIRED
        let (mut fp_hr, mut qp_hr) = (Vec::new(), Vec::new());
        let _ = run_stage0_stpa_preflight_checks(
            (
                tc_g.path(),
                "WT-70",
                Some(tc_spec.as_path()),
                &["crates/nautilus-rust-harness/src/lifecycle.rs".into()],
                false,
            ),
            (&mut fp_hr, &mut qp_hr),
        )?;
        assert!(
            fp_hr
                .iter()
                .any(|e| e.contains("PREFLIGHT_STPA_MATRIX_MISSING"))
        );
        // 3) Standard contract => matrix NOT required
        write_temp_file(
            tc_g.path(),
            "task_contract.json",
            r#"{"risk_lane":"standard","requires_independent_reviewer":false}"#,
        )?;
        let (mut f1, mut q1) = (Vec::new(), Vec::new());
        let s1 = run_stage0_stpa_preflight_checks(
            (
                tc_g.path(),
                "WT-70",
                Some(tc_spec.as_path()),
                &["docs/notes.md".into()],
                false,
            ),
            (&mut f1, &mut q1),
        )?
        .ok_or_else(|| anyhow::anyhow!("expected summary"))?;
        assert!(!s1.matrix_required && f1.is_empty());
        // 4) Contract risk_lane=high_risk => matrix REQUIRED even with non-high-risk path & req_db=false
        write_temp_file(
            tc_g.path(),
            "task_contract.json",
            r#"{"risk_lane":"high_risk"}"#,
        )?;
        let (mut f2, mut q2) = (Vec::new(), Vec::new());
        let _ = run_stage0_stpa_preflight_checks(
            (
                tc_g.path(),
                "WT-70",
                Some(tc_spec.as_path()),
                &["docs/notes.md".into()],
                false,
            ),
            (&mut f2, &mut q2),
        )?;
        assert!(
            f2.iter()
                .any(|e| e.contains("PREFLIGHT_STPA_MATRIX_MISSING"))
        );
        // 5) Contract requires_independent_reviewer=true => matrix REQUIRED
        write_temp_file(
            tc_g.path(),
            "task_contract.json",
            r#"{"risk_lane":"standard","requires_independent_reviewer":true}"#,
        )?;
        let (mut f3, mut q3) = (Vec::new(), Vec::new());
        let _ = run_stage0_stpa_preflight_checks(
            (
                tc_g.path(),
                "WT-70",
                Some(tc_spec.as_path()),
                &["docs/notes.md".into()],
                false,
            ),
            (&mut f3, &mut q3),
        )?;
        assert!(
            f3.iter()
                .any(|e| e.contains("PREFLIGHT_STPA_MATRIX_MISSING"))
        );
        // 6) Invalid contract schema or corrupt JSON => fail closed Err
        for (bad_tc, want_tag) in [
            (
                r#"{"risk_lane":"bogus"}"#,
                "PREFLIGHT_STPA_CONTRACT_SCHEMA_INVALID",
            ),
            (
                r#"{"risk_lane":123}"#,
                "PREFLIGHT_STPA_CONTRACT_SCHEMA_INVALID",
            ),
            (
                r#"{"requires_independent_reviewer":"yes"}"#,
                "PREFLIGHT_STPA_CONTRACT_SCHEMA_INVALID",
            ),
            ("{corrupt", "PREFLIGHT_STPA_CONTRACT_CORRUPT"),
        ] {
            write_temp_file(tc_g.path(), "task_contract.json", bad_tc)?;
            let (mut fb, mut qb) = (Vec::new(), Vec::new());
            let err_tc = run_stage0_stpa_preflight_checks(
                (
                    tc_g.path(),
                    "WT-70",
                    Some(tc_spec.as_path()),
                    &["docs/notes.md".into()],
                    false,
                ),
                (&mut fb, &mut qb),
            )
            .unwrap_err()
            .to_string();
            assert!(err_tc.contains(want_tag), "`{bad_tc}` -> {err_tc}");
        }
        // Target-file-only capability inference (prose omits keywords; Windows slashes + .sql + sql/ + FS_MUTATION)
        for (tgt_path, expected_cap) in [
            ("bin\\releases\\NRH-2.0.16", "FS_MUTATION"),
            ("migrations/01_init.sql", "SQL_SCHEMA"),
            ("sql/manifest.txt", "SQL_SCHEMA"),
            ("docs/reports/out.json", "NEW_REPORT_ARTIFACT"),
            ("docs/reports/out.json", "EXTERNAL_SCHEMA_READ"),
        ] {
            let mut tf = Vec::new();
            let s_tgt = audit_stage0_stpa_fmea_grounding(
                g.path(),
                "WT-70",
                "# Plain prose\n",
                &[tgt_path.into()],
                false,
                &mut tf,
            )?;
            assert!(
                s_tgt
                    .detected_capabilities
                    .contains(&expected_cap.to_string()),
                "`{tgt_path}` missing `{expected_cap}`: {:?}",
                s_tgt.detected_capabilities
            );
            assert!(
                s_tgt
                    .capability_hazards
                    .iter()
                    .any(|h| h.capability == expected_cap && h.source == "PROSPECTIVE_STPA")
            );
            // Fault-injection: WT-81A SPEC omitting target capability row MUST fail closed
            let mut mf = Vec::new();
            let _ = audit_stage0_stpa_fmea_grounding(
                g.path(),
                "WT-81A",
                "## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified `HEAD` | `test_gate_ok` |\n",
                &[tgt_path.into(), "crates/demo/src/sql_test.rs".into()],
                true,
                &mut mf,
            )?;
            assert!(
                mf.iter().any(|e| {
                    e.contains("PREFLIGHT_STPA_MATRIX_CAPABILITY_MISSING")
                        && e.contains(expected_cap)
                }),
                "`{tgt_path}` expected MATRIX_CAPABILITY_MISSING for `{expected_cap}`: {mf:?}"
            );
        }
        let mut nf = Vec::new();
        let s_none = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-70",
            "# Plain prose\n",
            &["crates/demo/src/plain.rs".into()],
            false,
            &mut nf,
        )?;
        assert!(s_none.detected_capabilities.is_empty() && nf.is_empty());
        assert_eq!(parse_strict_nrh_semver("NRH-2.0.16"), Some((2, 0, 16)));
        assert_eq!(parse_strict_nrh_semver("NRH-0.0.0"), Some((0, 0, 0)));
        assert!(parse_strict_nrh_semver("NRH-02.0.1").is_none());
        assert!(parse_strict_nrh_semver("NRH-2.00.1").is_none());
        assert!(parse_strict_nrh_semver("NRH-2.0.01").is_none());
        assert!(parse_strict_nrh_semver("NRH-+2.0.1").is_none());
        assert!(parse_strict_nrh_semver("NRH-2.0.16.1").is_none());
        assert!(parse_strict_nrh_semver("NRH-../2.0.1").is_none());
        assert!(parse_strict_nrh_semver("NHR-1.3.38").is_none());
        assert!(is_legacy_frozen_nautilus_v2("D:/nautilus-v2"));
        assert!(!is_legacy_frozen_nautilus_v2("D:/nautilus-rust-v2"));
        assert!(is_immutable_protected_rule(
            "HARNESS-NO-PYTHON-SUBPROCESS",
            "msg"
        ));
        assert!(is_immutable_protected_rule("CUSTOM-SECRET-CHECK", "plain"));
        assert!(is_immutable_protected_rule(
            "CUSTOM",
            "enforces L5_FAIL_CLOSED"
        ));
        assert!(is_immutable_protected_rule("CUSTOM-SIG", "checks ed25519"));
        assert!(!is_immutable_protected_rule("CUSTOM-STYLE", "style only"));
        let ctx = mk_repo_ctx(g.path(), true);
        assert!(!try_handle_eval_and_retention_cli(
            &ctx,
            &["--unrelated".into()]
        )?);
        let real_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| anyhow::anyhow!("workspace root"))?
            .to_path_buf();
        fs::copy(
            real_root.join("configs/gates/harness_invariants.json"),
            g.path().join("configs/gates/harness_invariants.json"),
        )?;
        assert!(try_handle_eval_and_retention_cli(
            &ctx,
            &["--eval-harness".into()]
        )?);
        let sc_path = g.path().join("docs/reports/harness_eval_scorecard.json");
        let run1_bytes = fs::read_to_string(&sc_path)?;
        assert!(!run1_bytes.contains("elapsed_us"));
        let card2 = run_eval_harness(g.path())?;
        let run2_bytes = fs::read_to_string(&sc_path)?;
        assert_eq!(run1_bytes, run2_bytes);
        assert_eq!(card2.cases.len(), 12);
        assert!(card2.cases.iter().map(|c| c.elapsed_us).sum::<u128>() > 0);
        Ok(())
    }
}
