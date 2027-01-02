//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Two-layer Aerospace STPA/FMEA Stage-0 Pre-Flight gate, --eval-harness historical regression mini-suite, rule retirement advisor, and --prune-releases vault retention hygiene
//! @q2_coupling: Upstream(crates/nautilus-rust-harness/src/lifecycle.rs) -> Downstream(crates/nautilus-rust-harness/src/architecture_db_sync.rs, crates/nautilus-rust-harness/src/cia_boundary_adapters.rs, crates/nautilus-rust-harness/src/escalation_gate.rs, crates/nautilus-rust-harness/src/git_worktree.rs, crates/nautilus-rust-harness/src/learning_release.rs, crates/nautilus-rust-harness/src/quality_audit.rs, crates/nautilus-rust-harness/src/semantic_gates.rs, crates/nautilus-rust-harness/src/universal_gates.rs)
//! @q3_bounds: keep_last in [3, 20] (default 5); dry-run default on --prune-releases; non-semver release dirs never deleted; advisory-only retirement protecting L5_FAIL_CLOSED/security rules; zero unsafe; zero new deps
//! @q4_test: crates/nautilus-rust-harness/src/harness_eval_suite.rs::test_wt81a_eval_suite_stpa_and_prune_releases_invariants

use crate::{
    architecture_db_sync as ads,
    c3_evaluator::{split_rust_diff_prod_and_inline_tests, summarize_inline_test_diff},
    cia_boundary_adapters as cia,
    config::{RepoContext, get_arg_value},
    escalation_gate as esc, git_worktree as gw,
    learning_loop_engine::write_file_atomic,
    learning_release::{ProjectRuntimePin, RustRuntimeRegistry, audit_always_on_rules_entropy},
    process_io as pio, quality_audit as qa, semantic_gates as sg, universal_gates as ug,
};
use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use harness_core_pure::{
    architecture_ssot::commit_sha_matches, halt_gate_rules::is_release_metadata_only_path,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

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
const EPH_PFX: &str = "preflight_receipt_|audit_findings_|cia_checklist_|reviewer_attestation_|mutation_|handoff_5section_";
const EVAL_META: &str = "EVAL-01-LINT1-FAIL-OPEN|WT-80B|manifest+ast;EVAL-02-LINT2-DESTRUCTIVE-SQL|WT-80C|code_hygiene;EVAL-03-LINT3-INLINE-TEST-SPLIT|WT-76A|inline_split;EVAL-04-LINT4-METADATA-ONLY-GUARD|WT-80B|metadata;EVAL-05-RC5-PG-ESCALATION-GATE|WT-80B|escalation;EVAL-06-RC6-DIAMOND-MERGE-PROVENANCE|WT-80B|diamond;EVAL-07-WT79B-Q2-COUPLING-TRAVERSAL|WT-79B|q2_path;EVAL-08-WT80D-Q2-COUPLING-RANGE|WT-80D|q2_range;EVAL-09-ALWAYS-ON-TOKEN-CEILING|WT-70|entropy;EVAL-10-EARS-AMBIGUITY-ZERO|WT-54|ears;EVAL-11-HIGH-RISK-PATH-SYMMETRY|WT-71|high_risk;EVAL-12-WT81A-STAGE0-STPA-MATRIX|WT-81A|stage0_stpa";

/// Result of a single positive + negative historical regression case in `--eval-harness`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalCaseResult {
    pub case_id: String,
    pub origin_wt: String,
    pub positive_caught: bool,
    pub false_positive: bool,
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
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("[{tag}_UNREADABLE] `{}`", p.display())),
    }
}

fn read_json<T: DeserializeOwned>(p: &Path, tag: &str) -> Result<T> {
    read_opt_json(p, tag)?.with_context(|| format!("[{tag}_UNREADABLE] `{}`", p.display()))
}

/// Thin-Dispatcher CLI entrypoint for `--eval-harness` and `--prune-releases` (`REQ-WT81A-05`).
pub fn try_handle_eval_and_retention_cli(repo: &RepoContext, args: &[String]) -> Result<bool> {
    if args.iter().any(|a| a == "--eval-harness") {
        let c = run_eval_harness(&repo.repo_root)?;
        let n = c.cases.iter().filter(|x| x.positive_caught).count();
        let (t, pct, fp) = (c.total_cases, c.catch_rate_pct, c.false_positive_count);
        let (tok, r, g) = (
            c.always_on_tokens,
            c.retire_candidates.len(),
            c.graph_freshness.directives.len(),
        );
        println!("🧪 [EVAL_HARNESS] {n}/{t} ({pct:.1}%) | fp={fp} | tok={tok} | ret={r} | gd={g}");
        return Ok(true);
    }
    if args.iter().any(|a| a == "--prune-releases") {
        let kl = parse_keep_last_arg(args)?;
        let r = run_prune_releases(repo, kl, args.iter().any(|a| a == "--apply"))?;
        let (am, p, c) = (
            r.apply_mode,
            r.protected_releases.len(),
            r.prune_candidates.len(),
        );
        let (d, i) = (r.deleted_releases.len(), r.ignored_non_semver_entries.len());
        println!(
            "🧹 [PRUNE_RELEASES] apply={am} | keep={kl} | prot={p} | cand={c} | del={d} | ign={i}"
        );
        if i > 0 {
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
    get_arg_value(args, "--keep-last")
        .filter(|v| !v.starts_with("--"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| (MIN_KEEP_LAST_RELEASES..=MAX_KEEP_LAST_RELEASES).contains(n))
        .ok_or_else(|| anyhow::anyhow!("[PRUNE_RELEASES_INVALID_KEEP_LAST] Expected 3..=20."))
}

fn is_legacy_frozen_nautilus_v2(raw_path: &str) -> bool {
    let n = raw_path.trim().replace('\\', "/").to_ascii_lowercase();
    n.contains("nautilus-v2") && !n.contains("nautilus-rust-v2")
}

fn parse_strict_nrh_semver(name: &str) -> Option<(u64, u64, u64)> {
    let mut it = name.strip_prefix("NRH-")?.split('.');
    let num = |s: &str| -> Option<u64> {
        let ok = !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s.len() == 1 || !s.starts_with('0'));
        ok.then(|| s.parse().ok()).flatten()
    };
    let (a, b, c) = (num(it.next()?)?, num(it.next()?)?, num(it.next()?)?);
    it.next().is_none().then_some((a, b, c))
}

/// Evaluates and optionally applies central release vault retention hygiene (`REQ-WT81A-03`).
pub fn run_prune_releases(
    repo: &RepoContext,
    keep_last: usize,
    apply: bool,
) -> Result<ReleaseRetentionReport> {
    let ok = (MIN_KEEP_LAST_RELEASES..=MAX_KEEP_LAST_RELEASES).contains(&keep_last);
    anyhow::ensure!(ok, "[PRUNE_RELEASES_INVALID_KEEP_LAST] `{keep_last}`.");
    let orig = !apply || repo.is_harness_flow;
    anyhow::ensure!(orig, "[PRUNE_RELEASES_NON_HARNESS_ORIGIN]");
    let hf = &repo.harness_flow_root;
    let rp = hf.join("harness/config/rust_runtime_registry.json");
    let reg: RustRuntimeRegistry = read_json(&rp, "PRUNE_RELEASES_REGISTRY")?;
    let mut prot = BTreeSet::new();
    let mut add = |v: &str, t: &str| -> Result<()> {
        anyhow::ensure!(parse_strict_nrh_semver(v).is_some(), "[{t}] `{v}`");
        prot.insert(v.to_string());
        Ok(())
    };
    for v in [reg.latest_active_runtime.trim(), reg.active_version.trim()] {
        add(v, "PRUNE_RELEASES_INVALID_ACTIVE_VERSION")?;
    }
    for p in &reg.registered_projects {
        if is_legacy_frozen_nautilus_v2(p) {
            continue;
        }
        let lp = Path::new(p).join(".agents/harness_runtime_lock.json");
        let pin: ProjectRuntimePin = read_json(&lp, "PRUNE_RELEASES_LOCKFILE")?;
        let pv = pin.runtime_version_pin.trim();
        add(pv, "PRUNE_RELEASES_LOCKFILE_INVALID_PIN")?;
    }
    let rel_dir = hf.join("bin/releases");
    let (mut dirs, mut ign) = (Vec::new(), Vec::new());
    for entry in fs::read_dir(&rel_dir).context("[PRUNE_RELEASES_VAULT_UNREADABLE]")? {
        let e = entry.context("[PRUNE_RELEASES_DIR_ENTRY_ERROR]")?;
        let name = e.file_name().to_string_lossy().into_owned();
        let ft = e.file_type().context("[PRUNE_RELEASES_STAT_ERROR]")?;
        if ft.is_dir()
            && let Some(v) = parse_strict_nrh_semver(&name)
        {
            dirs.push((v, name));
        } else {
            ign.push(name);
        }
    }
    ign.sort();
    dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    prot.extend(dirs.iter().take(keep_last).map(|(_, n)| n.clone()));
    let mut cand: Vec<String> = dirs
        .into_iter()
        .filter_map(|(_, n)| (!prot.contains(&n)).then_some(n))
        .collect();
    cand.sort();
    let mut del = Vec::new();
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
        keep_last,
        protected_releases: prot.into_iter().collect(),
        prune_candidates: cand,
        deleted_releases: del,
        ignored_non_semver_entries: ign,
    })
}

fn new_ephemeral_eval_dir(tag: &str) -> Result<pio::TempDirCleanupGuard> {
    let seq = EVAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("nrh_wt81a_{tag}_{}_{seq}_{ns}", std::process::id()));
    fs::create_dir_all(&dir).context("[EVAL_TMP_CREATE_FAILED]")?;
    Ok(pio::TempDirCleanupGuard::new(dir, Some("EVAL_TMP_CLEANUP")))
}

fn write_temp_file(root: &Path, rel: &str, body: &str) -> Result<()> {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(fs::write(&p, body)?)
}

fn git_seq(dir: &Path, script: &str) -> Result<()> {
    for step in script.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let mut cmd = Command::new("git");
        cmd.args(step.split_whitespace()).current_dir(dir);
        let opts =
            pio::FileCaptureOptions::simple(pio::StreamCapture::File, pio::StreamCapture::File);
        let r =
            pio::run_command_file_captured(&mut cmd, opts, |_| {}).context("[EVAL_GIT_SPAWN]")?;
        anyhow::ensure!(r.status.success(), "[EVAL_GIT_FAILED] `git {step}`");
    }
    Ok(())
}

fn run_all_12_eval_cases(manifest: &ug::HarnessInvariantManifest) -> Result<Vec<EvalCaseResult>> {
    let meta: Vec<_> = EVAL_META.split(';').collect();
    let (mut out, mut t0) = (Vec::with_capacity(12), Instant::now());
    let mut add = |i: usize, pos: bool, fp: bool| {
        let mut p = meta[i].split('|');
        out.push(EvalCaseResult {
            case_id: p.next().unwrap_or("").into(),
            origin_wt: p.next().unwrap_or("").into(),
            positive_caught: pos,
            false_positive: fp,
            elapsed_us: t0.elapsed().as_micros(),
            detail: p.next().unwrap_or("").into(),
        });
        t0 = Instant::now();
    };
    let mk_git = |tag: &str| -> Result<pio::TempDirCleanupGuard> {
        let g = new_ephemeral_eval_dir(tag)?;
        git_seq(g.path(), "init; config user.email e@h; config user.name E")?;
        Ok(g)
    };
    let g = new_ephemeral_eval_dir("lint1")?;
    let (d, rel) = (g.path(), "crates/nautilus-rust-harness/src/sample.rs");
    let pat = ug::HarnessInvariantManifest {
        forbidden_patterns: manifest.forbidden_patterns.clone(),
        ..Default::default()
    };
    let (ut, em) = (BTreeSet::from([rel.to_string()]), BTreeMap::new());
    let chk1 = |src: &str| -> Result<bool> {
        write_temp_file(d, rel, src)?;
        let (mut mf, mut af) = (Vec::new(), Vec::new());
        ug::evaluate_invariant_manifest(d, "configs/gates/harness_invariants.json", &pat, &mut mf)?;
        sg::audit_ast_fail_open_on_safety_domain(d, &em, &ut, &mut af);
        Ok(mf
            .iter()
            .chain(&af)
            .any(|f| f.severity == ug::FindingSeverity::Blocked))
    };
    let (sv, tv) = ("security_ok", "true");
    let b1 = format!("pub fn f({sv}: Option<bool>) -> bool {{ {sv}.unwrap_or({tv}) }}\n");
    let o1 = "pub fn f(o: Option<bool>) -> Result<bool, &'static str> { o.ok_or(\"e\") }\n";
    add(0, chk1(&b1)?, chk1(o1)?);
    let g = new_ephemeral_eval_dir("lint2")?;
    let (d, ddl, mut ds) = (g.path(), format!("{} TABLE users", "DROP"), Vec::new());
    let (p_rs, t_rs) = ("crates/demo/src/prod.rs", "crates/demo/tests/it_test.rs");
    let bad2 = format!("pub fn b() -> &'static str {{ \"{ddl}\" }}\n");
    let ok2 = format!(
        "pub fn ok() -> usize {{ 1 }}\n#[cfg(test)]\nmod tests {{ #[test] fn t() {{ let _q = \"{ddl}\"; }} }}\n"
    );
    let it2 = format!("#[test] fn t() {{ let _q = \"{ddl}\"; }}\n");
    write_temp_file(d, p_rs, &bad2)?;
    qa::audit_code_hygiene_and_safety_boundaries(d, &mut ds)?;
    let p2 = ds
        .iter()
        .any(|s| s.contains("DESTRUCTIVE_COMMAND_VIOLATION"));
    write_temp_file(d, p_rs, &ok2)?;
    write_temp_file(d, t_rs, &it2)?;
    ds.clear();
    qa::audit_code_hygiene_and_safety_boundaries(d, &mut ds)?;
    add(
        1,
        p2,
        ds.iter()
            .any(|s| s.contains("DESTRUCTIVE_COMMAND_VIOLATION")),
    );
    let df3 = "@@ -1,7 +1,7 @@\n pub fn a() -> i32 { 1 }\n #[cfg(test)]\n mod tests {\n     #[test]\n     fn t() { assert_eq!(a(), 1); }\n+    fn t2() { assert_eq!(a(), 1); }\n }\n";
    let (_, th) = split_rust_diff_prod_and_inline_tests(df3, Some(2));
    let p3 = th.as_deref().is_some_and(|t| {
        !t.trim().is_empty()
            && summarize_inline_test_diff("crates/demo/src/a.rs", t).contains("a.rs")
    });
    let df3o = "@@ -1,2 +1,2 @@\n-pub fn a() -> i32 { 1 }\n+pub fn a() -> i32 { 2 }\n";
    let (pr3, e3) = split_rust_diff_prod_and_inline_tests(df3o, Some(3));
    add(2, p3, pr3.trim().is_empty() || e3.is_some());
    let g = mk_git("lint4")?;
    let (d, s4) = (g.path(), "crates/demo/src/lib.rs");
    let r4 = "docs/reports/harness_eval_scorecard.json";
    write_temp_file(d, s4, "pub fn v() -> i32 { 1 }\n")?;
    git_seq(d, "add .; commit -m init")?;
    write_temp_file(d, s4, "pub fn v() -> i32 { 2 }\n")?;
    git_seq(d, "add crates/demo/src/lib.rs")?;
    let c4 = gw::is_staged_commit_metadata_or_attestation_only;
    let p4 = !c4(d, "WT-81A")? && !is_release_metadata_only_path(s4);
    write_temp_file(d, r4, "{}\n")?;
    git_seq(d, &format!("reset HEAD {s4}; add {r4}"))?;
    add(
        3,
        p4,
        !c4(d, "WT-81A")? || !is_release_metadata_only_path(r4),
    );
    let es_raw = r#"[{"esc_id":"ESC-101","project_id":"harness-flow","source_wt":"WT-80B","severity":"P1","title":"t","details":"d","state":"OPEN"},{"esc_id":"ESC-102","project_id":"harness-flow","source_wt":"WT-80B","severity":"P1","title":"t","details":"d","state":"VERIFIED_IN_SEAL","verified_wt":"WT-80B"}]"#;
    let es: Vec<esc::EscalationRecord> = serde_json::from_str(es_raw)?;
    let (e_tc, b_tc) = (
        serde_json::json!({}),
        serde_json::json!({"resolves_escalations":["ESC-101"]}),
    );
    let p5 = esc::evaluate_preflight_open_escalations(&es[..1], &e_tc, "WT-81A", None).is_err()
        && esc::evaluate_close_prepare_escalation_bindings(&["ESC-102".into()], &es[1..], "WT-81A")
            .is_err();
    let f5 = esc::evaluate_preflight_open_escalations(&es[..1], &b_tc, "WT-81A", None).is_err()
        || esc::evaluate_close_prepare_escalation_bindings(&["ESC-101".into()], &es[..1], "WT-81A")
            .is_err();
    add(4, p5, f5);
    let g = mk_git("rc6")?;
    let d = g.path();
    write_temp_file(d, "a.txt", "base\n")?;
    git_seq(d, "add .; commit -m base")?;
    let vk = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
    let f6 = gw::verify_diamond_merge_provenance(d, &[], &vk)?.is_some();
    git_seq(d, "checkout -b side")?;
    write_temp_file(d, "b.txt", "side\n")?;
    git_seq(d, "add .; commit -m s; checkout -")?;
    write_temp_file(d, "c.txt", "m2\n")?;
    git_seq(d, "add .; commit -m m2; merge --no-ff side -m d")?;
    let e6 = gw::verify_diamond_merge_provenance(d, &[], &vk).err();
    let p6 = e6.is_some_and(|e| e.to_string().contains("DIAMOND_MERGE_UNSIGNED_PARENT"));
    add(5, p6, f6);
    let q2 = new_ephemeral_eval_dir("q2")?;
    let (qd, qf) = (q2.path(), "crates/demo/src/lib.rs");
    write_temp_file(qd, "crates/demo/src/main.rs", "fn main() {}\n")?;
    let c_q2 = |v: &str| {
        let mut errs = Vec::new();
        let m = BTreeMap::from([("@q2_coupling".into(), v.into())]);
        cia::validate_doct_coupling_metadata(qd, qf, &m, &mut errs);
        !errs.is_empty()
    };
    let (b7, o7) = (
        "Upstream(../secret.rs) -> Downstream(a\\b.rs)",
        "Upstream(crates/demo/src/main.rs) -> Downstream(std)",
    );
    let (b8, o8) = (
        "Upstream(module-a..module-e, ../escape) -> Downstream(P1..P6)",
        "Upstream(module-a..module-e, shared_step00..shared_step06) -> Downstream(P1..P6)",
    );
    add(6, c_q2(b7), c_q2(o7));
    add(7, c_q2(b8), c_q2(o8));
    let g = new_ephemeral_eval_dir("entropy")?;
    let d = g.path();
    write_temp_file(d, "AGENTS.md", &"rule ".repeat(5000))?;
    let p9 = audit_always_on_rules_entropy(d)?.blocked;
    write_temp_file(d, "AGENTS.md", "# Compact Governance\n- L5_FAIL_CLOSED\n")?;
    add(8, p9, audit_always_on_rules_entropy(d)?.blocked);
    let b10 = "# SPEC\n## [ASSUMPTIONS_AND_OPEN_QUESTIONS]\n- Origin: TBD\n";
    let o10 = "# SPEC\n## [ASSUMPTIONS_AND_OPEN_QUESTIONS]\n- Origin: Owner | RESOLVED\n- Units & Bounds: 5 | RESOLVED\n- Failure Behavior (IF): Err | RESOLVED\n- Auth / Risk Boundary: high_risk | RESOLVED\n- Cross-Domain Impact: none | RESOLVED\n";
    add(
        9,
        !sg::audit_spec_ambiguity_zero_ears(b10).is_empty(),
        !sg::audit_spec_ambiguity_zero_ears(o10).is_empty(),
    );
    add(
        10,
        sg::any_high_risk_path(["crates/nautilus-rust-harness/src/lifecycle.rs"]),
        sg::any_high_risk_path(["docs/reports/notes.md"]),
    );
    let g = mk_git("stpa12")?;
    let d = g.path();
    write_temp_file(d, "README.md", "eval\n")?;
    git_seq(d, "add .; commit -m init")?;
    let (head, _) = ads::read_head_commit_info(d)?;
    let h = format!("---\ncommit_binding: {}\n---\n", &head[..head.len().min(7)]);
    let tgt = ["crates/nautilus-rust-harness/src/harness_eval_suite.rs".to_string()];
    let b12 = format!("{h}`docs/reports/unlisted_custom_eval.json`\n");
    let b12h = format!(
        "{h}## [STPA_FMEA_HAZARD_MATRIX]\n| Cap | UCA-1 UCA-2 UCA-3 UCA-4 | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n"
    );
    let o12 = format!(
        "{h}`docs/reports/harness_eval_scorecard.json`\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `NEW_REPORT_ARTIFACT` | UCA-1 UCA-2 | Verified `lib.rs` whitelist | `test_wt81a_wh` |\n| `EXTERNAL_SCHEMA_READ` | UCA-3 | Verified live JSON schema | `test_wt81a_ext` |\n| `GIT_OR_AUTH_GATE` | UCA-4 | Verified `HEAD` binding | `test_wt81a_stpa` |\n"
    );
    let chk12 = |sp: &str| -> Result<bool> {
        let mut errs = Vec::new();
        let _ = audit_stage0_stpa_fmea_grounding(d, "WT-81A", sp, &tgt, true, &mut errs)?;
        Ok(!errs.is_empty())
    };
    add(11, chk12(&b12)? && chk12(&b12h)?, chk12(&o12)?);
    Ok(out)
}

fn is_immutable_protected_rule(rule_id: &str, message: &str) -> bool {
    let (id, msg) = (
        rule_id.trim().to_ascii_uppercase(),
        message.to_ascii_uppercase(),
    );
    IMMUTABLE_RULE_IDS.split('|').any(|r| r == id)
        || PROTECTED_KEYS.split('|').any(|k| id.contains(k))
        || msg.contains("L5_FAIL_CLOSED")
        || msg.contains("ED25519")
}

fn jstr<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

fn evaluate_rule_retirement_candidates(
    root: &Path,
    m: &ug::HarnessInvariantManifest,
) -> Result<(Vec<RuleRetirementCandidate>, Option<f64>)> {
    let dp = root.join("docs/reports/defect_and_bug_registry.json");
    let rows: Vec<serde_json::Value> = read_json(&dp, "EVAL_DEFECT_REGISTRY")?;
    let gp = root.join("docs/reports/rule_graduation_candidates.json");
    let g: Option<serde_json::Value> = read_opt_json(&gp, "EVAL_GRADUATION_CANDIDATES")?;
    let left_pct = g
        .as_ref()
        .and_then(|v| v.pointer("/shift_left_metrics/left_catch_ratio")?.as_f64())
        .filter(|v| v.is_finite())
        .map(|v| (v * 1000.0).round() / 10.0);
    let ids: BTreeSet<String> = g
        .as_ref()
        .and_then(|v| v.get("candidates")?.as_array())
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("proposed_rule_id")?.as_str())
        .map(str::to_ascii_uppercase)
        .collect();
    let span = rows
        .iter()
        .map(|r| jstr(r, "wt_id").trim().to_ascii_uppercase())
        .filter(|w| !w.is_empty())
        .collect::<BTreeSet<_>>()
        .len();
    let texts: Vec<String> = rows
        .iter()
        .map(|d| {
            format!(
                "{} {} {}",
                jstr(d, "symptom"),
                jstr(d, "root_cause"),
                jstr(d, "lesson_candidate")
            )
        })
        .collect();
    let mut out = Vec::new();
    for r in &m.forbidden_patterns {
        let skip = span < 30
            || is_immutable_protected_rule(&r.rule_id, &r.message)
            || ids.contains(&r.rule_id.to_ascii_uppercase());
        if skip {
            continue;
        }
        let hit = texts.iter().any(|b| {
            (!r.rule_id.is_empty() && b.contains(&r.rule_id))
                || (!r.contains_all_tokens.is_empty()
                    && r.contains_all_tokens.iter().all(|t| b.contains(t.as_str())))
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
    let (cg, gf) = (
        lv.codegraph_fresh == Some(true),
        lv.graphify_fresh == Some(true),
    );
    let ap = root.join("docs/architecture/living_atlas_status.json");
    let av: Option<serde_json::Value> = read_opt_json(&ap, "EVAL_ATLAS_STATUS")?;
    let asha: Option<String> = av
        .map(|v| jstr(&v, "atlas_commit_sha").trim().to_string())
        .filter(|s| !s.is_empty());
    let af = asha.as_deref().is_some_and(|s| commit_sha_matches(&h, s));
    let sh = &h[..h.len().min(8)];
    let gs = lv.graphify_commit_sha.as_deref().unwrap_or("MISSING");
    let am = asha.as_deref().unwrap_or("MISSING");
    let dirs = [
        (cg, format!("[STALE_CODEGRAPH_INDEX] older than `{sh}`.")),
        (gf, format!("[STALE_GRAPHIFY_INDEX] `{gs}` != `{sh}`.")),
        (af, format!("[STALE_ATLAS_SNAPSHOT] `{am}` != `{sh}`.")),
    ]
    .into_iter()
    .filter_map(|(ok, m)| (!ok).then_some(m))
    .collect();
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
    let (tot, hit) = (
        cases.len(),
        cases.iter().filter(|c| c.positive_caught).count(),
    );
    let fp = cases.iter().filter(|c| c.false_positive).count();
    let pct = (hit as f64 * 1000.0 / tot.max(1) as f64).round() / 10.0;
    let tok = audit_always_on_rules_entropy(root)?.estimated_tokens;
    let (retire, left) = evaluate_rule_retirement_candidates(root, manifest)?;
    let card = HarnessEvalScorecard {
        schema_version: "1.0.0".into(),
        repo_root: root.to_string_lossy().replace('\\', "/"),
        total_cases: tot,
        catch_rate_pct: pct,
        false_positive_count: fp,
        always_on_tokens: tok,
        left_catch_ratio_pct: left,
        graph_freshness: evaluate_live_graph_freshness(root)?,
        retire_candidates: retire,
        cases,
    };
    let out_p = root.join("docs/reports/harness_eval_scorecard.json");
    write_file_atomic(
        &out_p,
        format!("{}\n", serde_json::to_string_pretty(&card)?).as_bytes(),
    )?;
    let pass = pct >= 100.0 && fp == 0;
    anyhow::ensure!(pass, "[EVAL_HARNESS_REGRESSION_BLOCKED] {pct:.1}% fp={fp}");
    Ok(card)
}

/// Executes the `12`-case historical regression mini-suite, rule retirement advisor, and live graph freshness check (`REQ-WT81A-01`, `REQ-WT81A-02`, `REQ-WT81A-04`).
pub fn run_eval_harness(repo_root: &Path) -> Result<HarnessEvalScorecard> {
    let (_, m) = ug::load_repo_invariant_manifest(repo_root)?
        .ok_or_else(|| anyhow::anyhow!("[EVAL_HARNESS_MISSING_MANIFEST] Missing manifest."))?;
    finalize_eval_scorecard(repo_root, &m, run_all_12_eval_cases(&m)?)
}

fn build_capability_hazards(root: &Path, caps: &[String]) -> Result<Vec<CapabilityHazardEntry>> {
    let mut out = Vec::with_capacity(caps.len() + 5);
    for cap in caps {
        let m = match cap.as_str() {
            "FS_MUTATION" => "UCA-1..4: dry-run, non-semver/legacy exclusions, symlink guard.",
            "EXTERNAL_SCHEMA_READ" => "UCA-1..4: verify live JSON schema + NotFound vs Corrupt.",
            "NEW_REPORT_ARTIFACT" => "UCA-1..4: Gate-3 whitelist parity + atomic write.",
            "SQL_SCHEMA" => "UCA-1..4: forward-only transitions, bounded queries, rollback.",
            _ => "UCA-1..4: fail-closed Result, fault-injection tests, GHA offload.",
        };
        out.push(CapabilityHazardEntry {
            capability: cap.clone(),
            hazard_summary: m.into(),
            source: "PROSPECTIVE_STPA".into(),
        });
    }
    let gp = root.join("docs/reports/rule_graduation_candidates.json");
    let Some(v) = read_opt_json::<serde_json::Value>(&gp, "STPA_GRAD")? else {
        return Ok(out);
    };
    let arr = v
        .get("candidates")
        .and_then(|x| x.as_array())
        .ok_or_else(|| anyhow::anyhow!("[STPA_GRAD_SCHEMA_INVALID] Missing `candidates`."))?;
    let mut rows: Vec<_> = arr
        .iter()
        .filter_map(|c| {
            let n = c.get("occurrence_count")?.as_u64()?;
            let cls = c.get("defect_class")?.as_str()?;
            Some((n, cls, jstr(c, "remediation_hint")))
        })
        .collect();
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    for (cnt, cls, hint) in rows.into_iter().take(5) {
        let lo = cls.to_ascii_lowercase();
        let m = if lo.contains("ssot") || lo.contains("parity") {
            "NEW_REPORT_ARTIFACT"
        } else if lo.contains("spec") || lo.contains("graph") {
            "EXTERNAL_SCHEMA_READ"
        } else {
            "GIT_OR_AUTH_GATE"
        };
        if caps.iter().any(|c| c == m) {
            out.push(CapabilityHazardEntry {
                capability: m.into(),
                hazard_summary: format!("{cls} ({cnt}x): {hint}"),
                source: "RETROSPECTIVE_GRADUATION".into(),
            });
        }
    }
    Ok(out)
}

fn validate_stpa_matrix_section(
    sec: &str,
    caps: &[String],
    fail: &mut impl FnMut(&str, &str),
) -> bool {
    let bad = |c: &str| {
        let t = c.trim().trim_matches(['`', '*', '_']).trim();
        t.len() < 3 || matches!(t, "TBD" | "TODO" | "N/A" | "NONE" | "PENDING" | "---")
    };
    let mut rows: Vec<Vec<&str>> = Vec::new();
    for l in sec.lines().map(str::trim) {
        if !(l.starts_with('|') && l.ends_with('|')) {
            continue;
        }
        let cs: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
        let sep = cs
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|x| "-: ".contains(x)));
        if !sep {
            rows.push(cs);
        }
    }
    let Some((hdr, data)) = rows.split_first() else {
        fail("MATRIX_INCOMPLETE", "missing STPA table.");
        return false;
    };
    let (hs, mut ok, mut ucas, mut sc) = (hdr.join(" "), true, BTreeSet::new(), String::new());
    if !(hs.contains("GROUND-TRUTH") && hs.contains("FAULT-INJECTION")) {
        ok = false;
        fail("MATRIX_INCOMPLETE", "missing header columns.");
    }
    if data.is_empty() {
        fail("MATRIX_INCOMPLETE", "has 0 capability rows.");
        return false;
    }
    for (i, r) in data.iter().enumerate() {
        let uca = r
            .get(1)
            .is_some_and(|s| UCA_CLASSES.iter().any(|u| s.contains(u)));
        let v =
            r.len() >= 4 && uca && !bad(r[0]) && !bad(r[2]) && !bad(r[3]) && r[3].contains("TEST_");
        if !v {
            ok = false;
            fail(
                "MATRIX_ROW_INCOMPLETE",
                &format!("row #{} incomplete.", i + 1),
            );
        } else {
            sc.push_str(r[0]);
            sc.push(' ');
            ucas.extend(UCA_CLASSES.iter().copied().filter(|u| r[1].contains(u)));
        }
    }
    for u in UCA_CLASSES.iter().filter(|u| !ucas.contains(**u)) {
        ok = false;
        fail("MATRIX_INCOMPLETE", &format!("rows missing `{u}`."));
    }
    for c in caps.iter().filter(|c| !sc.contains(c.as_str())) {
        ok = false;
        fail("MATRIX_CAPABILITY_MISSING", &format!("missing row `{c}`."));
    }
    ok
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
    let (lo, mut cset) = (spec.to_ascii_lowercase(), BTreeSet::new());
    for (cap, keys) in RULES.split(';').filter_map(|p| p.split_once(':')) {
        if keys.split('|').any(|k| lo.contains(k)) {
            cset.insert(cap.to_string());
        }
    }
    if targets.iter().any(|p| p.ends_with(".sql")) {
        cset.insert("SQL_SCHEMA".into());
    }
    if sg::any_high_risk_path(targets.iter().map(String::as_str)) {
        cset.insert("GIT_OR_AUTH_GATE".into());
    }
    let caps: Vec<String> = cset.into_iter().collect();
    let is_hdr = |l: &str| {
        l.trim().starts_with("##") && l.to_ascii_uppercase().contains("[STPA_FMEA_HAZARD_MATRIX]")
    };
    let has_matrix = spec.lines().any(is_hdr);
    let wt_num: u32 = wt.trim().get(3..).map_or(0, |s| {
        s.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap_or(0)
    });
    let req = has_matrix || high_risk || wt_num >= 81;
    let valid = if req && !has_matrix {
        fail("MATRIX_MISSING", "needs `## [STPA_FMEA_HAZARD_MATRIX]`.");
        false
    } else if req {
        let sec = spec
            .lines()
            .skip_while(|l| !is_hdr(l))
            .skip(1)
            .take_while(|l| !l.trim().starts_with("# ") && !l.trim().starts_with("## "))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_uppercase();
        validate_stpa_matrix_section(&sec, &caps, &mut fail)
    } else {
        true
    };
    let (mut adv, mut bind) = (Vec::new(), None);
    if spec.lines().next().is_some_and(|l| l.trim() == "---") {
        bind = spec
            .lines()
            .skip(1)
            .take_while(|l| l.trim() != "---")
            .find_map(|l| l.trim().strip_prefix("commit_binding:"))
            .map(|v| v.trim().trim_matches(['"', '\'']).trim().to_string())
            .filter(|s| !s.is_empty());
    }
    if let Some(b) = &bind {
        if !(7..=40).contains(&b.len()) || !b.chars().all(|c| c.is_ascii_hexdigit()) {
            fail("COMMIT_BINDING_INVALID", &format!("`{b}` not 7..40 hex."));
        } else if let Ok((h, _)) = ads::read_head_commit_info(root) {
            if !gw::is_rev_ancestor_of_head(root, b) {
                fail("COMMIT_BINDING_NOT_ANCESTOR", b);
            } else if !commit_sha_matches(&h, b) {
                let sh = &h[..h.len().min(8)];
                adv.push(format!(
                    "[PREFLIGHT_STPA_COMMIT_BINDING_BEHIND_HEAD] `{b}` < `{sh}`."
                ));
            }
        } else {
            fail("COMMIT_BINDING_HEAD_UNREADABLE", b);
        }
    } else if req {
        fail("COMMIT_BINDING_MISSING", "lacks `commit_binding`.");
    }
    let norm_targets: BTreeSet<String> = targets
        .iter()
        .map(|p| p.trim().trim_start_matches("./").replace('\\', "/"))
        .collect();
    let core = norm_targets.contains("crates/harness-core-pure/src/lib.rs");
    let mut seen = BTreeSet::new();
    for tok in spec.split(|c: char| c.is_whitespace() || "`'\"()[],;".contains(c)) {
        let rel = tok.trim_start_matches("./").replace('\\', "/");
        let ok_p = rel.starts_with("docs/reports/") && rel.ends_with(".json");
        if !ok_p || rel.contains(['<', '*']) || rel.contains("..") || !seen.insert(rel.clone()) {
            continue;
        }
        let eph = rel.strip_prefix("docs/reports/").is_some_and(|n| {
            !n.contains('/')
                && (n == "rule_graduation_candidates.json"
                    || EPH_PFX.split('|').any(|p| n.starts_with(p)))
        });
        let paired = core && norm_targets.contains(&rel);
        if !(eph || is_release_metadata_only_path(&rel) || paired) {
            fail(
                "UNWHITELISTED_REPORT_ARTIFACT",
                &format!("`{rel}` lacks whitelist."),
            );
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
    let hr = req_db || sg::any_high_risk_path(targets.iter().map(String::as_str));
    let before = failures.len();
    let s = audit_stage0_stpa_fmea_grounding(wt_dir, wt, &raw, targets, hr, failures)?;
    if failures.len() > before {
        qs.push(format!(
            "Populate `## [STPA_FMEA_HAZARD_MATRIX]` for `{wt}`."
        ));
    }
    let (cs, rq, vl, hz) = (
        s.detected_capabilities.join(", "),
        s.matrix_required,
        s.matrix_valid,
        s.capability_hazards.len(),
    );
    println!("🛡️ [STAGE0_STPA_FMEA] `{wt}` caps=[{cs}] | req={rq} | valid={vl} | hazards={hz}");
    Ok(Some(s))
}

#[cfg(test)]
mod tests {
    use super::*;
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
            rows.push(serde_json::json!({
                "wt_id": format!("WT-{i}"),
                "symptom": "unrelated defect",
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
        patterns.push(serde_json::json!({
            "rule_id": "CUSTOM-ADVISORY-STYLE-RULE",
            "scope": "production_only",
            "file_path_contains": [],
            "exclude_path_contains": [],
            "contains_all_tokens": ["legacy_unused_token"],
            "severity": "BLOCKED",
            "waiver_ticket": null,
            "message": "Style advisory"
        }));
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
        run_git_in_dir(g.path(), &["add", "."])?;
        run_git_in_dir(g.path(), &["commit", "-m", "init"])?;
        let (head, _) = ads::read_head_commit_info(g.path())?;
        let head_short = &head[..head.len().min(7)];
        let bad_spec = format!(
            "---\ncommit_binding: {head_short}\n---\nWrites `docs/reports/brand_new_unlisted.json`.\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `NEW_REPORT_ARTIFACT` | UCA-1 UCA-2 | Verified `lib.rs` whitelist | `test_wt81a_wh` |\n| `EXTERNAL_SCHEMA_READ` | UCA-3 | Verified live JSON schema | `test_wt81a_ext` |\n| `GIT_OR_AUTH_GATE` | UCA-4 | Verified `HEAD` binding | `test_wt81a_gate` |\n"
        );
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

        // Negative fixtures: tokens only in heading, unrelated prose, or incomplete row MUST fail closed
        for (label, neg_spec) in [
            (
                "header_only",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Cap | UCA-1 UCA-2 UCA-3 UCA-4 | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n",
            ),
            (
                "prose_only",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\nUCA-1 UCA-2 UCA-3 UCA-4 Ground-Truth Fault-Injection test_fake\n",
            ),
            (
                "tbd_row",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | TBD | `test_wt81a_x` |\n",
            ),
            (
                "missing_test_ref",
                "---\ncommit_binding: deadbeef\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified on disk | manual check |\n",
            ),
        ] {
            let mut ne = Vec::new();
            let ns = audit_stage0_stpa_fmea_grounding(
                g.path(),
                "WT-81A",
                neg_spec,
                &["crates/nautilus-rust-harness/src/lifecycle.rs".into()],
                true,
                &mut ne,
            )?;
            assert!(!ns.matrix_valid, "{label} unexpectedly passed: {ne:?}");
            assert!(!ne.is_empty(), "{label} must emit STPA error");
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
            // verification by rebinding only `commit_binding:` to temp repo `g`'s live HEAD.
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
        let bad_spec = "---\ncommit_binding: not-hex!\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 UCA-3 | Verified on disk | `test_wt81a_gate` |\n";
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

        // Valid Stage-0 STPA check (including SQL_SCHEMA capability, behind-HEAD advisory, and graduation hazards)
        let (c1_head, _) = ads::read_head_commit_info(g.path())?;
        let c1_short = &c1_head[..c1_head.len().min(7)];
        write_temp_file(g.path(), "extra.txt", "second commit\n")?;
        run_git_in_dir(g.path(), &["add", "extra.txt"])?;
        run_git_in_dir(g.path(), &["commit", "-m", "second"])?;
        write_temp_file(
            g.path(),
            "docs/reports/rule_graduation_candidates.json",
            r#"{"candidates":[{"occurrence_count":6,"defect_class":"ssot_parity","remediation_hint":"whitelist"},{"occurrence_count":5,"defect_class":"spec_drift","remediation_hint":"sync"},{"occurrence_count":4,"defect_class":"auth_bypass","remediation_hint":"fail closed"}]}"#,
        )?;
        let ok_spec_path = g.path().join("SPEC_OK.md");
        fs::write(
            &ok_spec_path,
            format!(
                "---\ncommit_binding: {c1_short}\n---\n## [STPA_FMEA_HAZARD_MATRIX]\n| Capability | Hazard | Ground-Truth | Fault-Injection |\n| :--- | :--- | :--- | :--- |\n| `SQL_SCHEMA` | UCA-1 UCA-2 UCA-3 UCA-4 | Verified SQL | `test_sql_ok` |\n| `EXTERNAL_SCHEMA_READ` | UCA-3 | Verified schema | `test_ext_ok` |\n| `GIT_OR_AUTH_GATE` | UCA-1 UCA-2 | Verified gate | `test_gate_ok` |\n"
            ),
        )?;
        let (mut ok_f, mut ok_q) = (Vec::new(), Vec::new());
        let ok_sum = run_stage0_stpa_preflight_checks(
            (
                g.path(),
                "WT-81A",
                Some(ok_spec_path.as_path()),
                &["sql/01_live.sql".into()],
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

        // Low-risk legacy WT (<81) without matrix is non-required and passes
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

        // 3. Malformed or schema-invalid rule_graduation_candidates.json MUST fail Stage-0 STPA preflight closed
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

        // 4. Helper edge cases (strict semver leading-zero/sign/traversal, legacy exemption, protected rules, CLI dispatch)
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
        assert!(is_immutable_protected_rule(
            "CUSTOM",
            "enforces L5_FAIL_CLOSED"
        ));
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
        assert!(
            g.path()
                .join("docs/reports/harness_eval_scorecard.json")
                .is_file()
        );
        Ok(())
    }
}
