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
const PROTECTED_KEYS: &str = "PGPASSWORD|SECRET|PYTHON|FAIL-OPEN|SILENT-OK|ED25519|PROVENANCE";
const STPA_TOKENS: &str = "UCA-1|UCA-2|UCA-3|UCA-4|GROUND-TRUTH|FAULT-INJECTION";
const EPH_PFX: &str =
    "preflight_receipt_|cia_checklist_|reviewer_attestation_|mutation_|handoff_5section_";
const EVAL_META: [(&str, &str, &str); 12] = [
    ("EVAL-01-LINT1-FAIL-OPEN", "WT-80B", "manifest+ast"),
    ("EVAL-02-LINT2-DESTRUCTIVE-SQL", "WT-80C", "code_hygiene"),
    ("EVAL-03-LINT3-INLINE-TEST-SPLIT", "WT-76A", "inline_split"),
    ("EVAL-04-LINT4-METADATA-ONLY-GUARD", "WT-80B", "metadata"),
    ("EVAL-05-RC5-PG-ESCALATION-GATE", "WT-80B", "escalation"),
    ("EVAL-06-RC6-DIAMOND-MERGE-PROVENANCE", "WT-80B", "diamond"),
    ("EVAL-07-WT79B-Q2-COUPLING-TRAVERSAL", "WT-79B", "q2_path"),
    ("EVAL-08-WT80D-Q2-COUPLING-RANGE", "WT-80D", "q2_range"),
    ("EVAL-09-ALWAYS-ON-TOKEN-CEILING", "WT-70", "entropy"),
    ("EVAL-10-EARS-AMBIGUITY-ZERO", "WT-54", "ears"),
    ("EVAL-11-HIGH-RISK-PATH-SYMMETRY", "WT-71", "high_risk"),
    ("EVAL-12-WT81A-STAGE0-STPA-MATRIX", "WT-81A", "stage0_stpa"),
];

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

fn read_json<T: DeserializeOwned>(p: &Path, tag: &str) -> Result<T> {
    let e = || anyhow::anyhow!("[{tag}_UNREADABLE] `{}`", p.display());
    read_opt_json(p, tag)?.ok_or_else(e)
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

/// Thin-Dispatcher CLI entrypoint for `--eval-harness` and `--prune-releases` (`REQ-WT81A-05`).
pub fn try_handle_eval_and_retention_cli(repo: &RepoContext, args: &[String]) -> Result<bool> {
    if args.iter().any(|a| a == "--eval-harness") {
        let c = run_eval_harness(&repo.repo_root)?;
        let n = c.cases.iter().filter(|x| x.positive_caught).count();
        let ret = c.retire_candidates.len();
        let gd = c.graph_freshness.directives.len();
        println!(
            "🧪 [EVAL_HARNESS] {n}/{} ({:.1}%) | fp={} | tok={} | ret={ret} | gd={gd}",
            c.total_cases, c.catch_rate_pct, c.false_positive_count, c.always_on_tokens
        );
        return Ok(true);
    }
    if args.iter().any(|a| a == "--prune-releases") {
        let r = run_prune_releases(
            repo,
            parse_keep_last_arg(args)?,
            args.iter().any(|a| a == "--apply"),
        )?;
        let pr = r.protected_releases.len();
        let ca = r.prune_candidates.len();
        let dl = r.deleted_releases.len();
        let ig = r.ignored_non_semver_entries.len();
        println!(
            "🧹 [PRUNE_RELEASES] apply={} | keep={} | prot={pr} | cand={ca} | del={dl} | ign={ig}",
            r.apply_mode, r.keep_last
        );
        if ig > 0 {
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
    let r = name
        .strip_prefix("NRH-")
        .filter(|s| !s.contains(['/', '\\']) && !s.contains(".."))?;
    let mut it = r.split('.');
    let (a, b, c) = (
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    );
    it.next().is_none().then_some((a, b, c))
}

/// Evaluates and optionally applies central release vault retention hygiene (`REQ-WT81A-03`).
pub fn run_prune_releases(
    repo: &RepoContext,
    keep_last: usize,
    apply: bool,
) -> Result<ReleaseRetentionReport> {
    if !(MIN_KEEP_LAST_RELEASES..=MAX_KEEP_LAST_RELEASES).contains(&keep_last) {
        anyhow::bail!("[PRUNE_RELEASES_INVALID_KEEP_LAST] `{keep_last}` outside [3, 20].");
    }
    if apply && !repo.is_harness_flow {
        anyhow::bail!("[PRUNE_RELEASES_NON_HARNESS_ORIGIN] `--apply` requires `harness-flow`.");
    }
    let hf = &repo.harness_flow_root;
    let rp = hf.join("harness/config/rust_runtime_registry.json");
    let reg: RustRuntimeRegistry = read_json(&rp, "PRUNE_RELEASES_REGISTRY")?;
    let mut protected = BTreeSet::new();
    let mut add_ver = |ver: &str, err: String| -> Result<()> {
        anyhow::ensure!(parse_strict_nrh_semver(ver).is_some(), "{err}");
        protected.insert(ver.to_string());
        Ok(())
    };
    for v in [reg.latest_active_runtime.trim(), reg.active_version.trim()] {
        add_ver(v, format!("[PRUNE_RELEASES_INVALID_ACTIVE_VERSION] `{v}`"))?;
    }
    for proj in &reg.registered_projects {
        if is_legacy_frozen_nautilus_v2(proj) {
            continue;
        }
        let lp = Path::new(proj).join(".agents/harness_runtime_lock.json");
        let pin: ProjectRuntimePin = read_json(&lp, "PRUNE_RELEASES_LOCKFILE")?;
        let pv = pin.runtime_version_pin.trim();
        add_ver(
            pv,
            format!("[PRUNE_RELEASES_LOCKFILE_INVALID_PIN] `{proj}` -> `{pv}`"),
        )?;
    }
    let rel_dir = hf.join("bin/releases");
    let (mut semver_dirs, mut ignored) = (Vec::new(), Vec::new());
    for entry_res in fs::read_dir(&rel_dir).context("[PRUNE_RELEASES_VAULT_UNREADABLE]")? {
        let e = entry_res.context("[PRUNE_RELEASES_DIR_ENTRY_ERROR]")?;
        let name = e.file_name().to_string_lossy().to_string();
        let is_dir = e
            .file_type()
            .context("[PRUNE_RELEASES_STAT_ERROR]")?
            .is_dir();
        if is_dir && let Some(ver) = parse_strict_nrh_semver(&name) {
            semver_dirs.push((ver, name));
        } else {
            ignored.push(name);
        }
    }
    ignored.sort();
    semver_dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    protected.extend(semver_dirs.iter().take(keep_last).map(|(_, n)| n.clone()));
    let mut candidates: Vec<String> = semver_dirs
        .into_iter()
        .filter_map(|(_, n)| (!protected.contains(&n)).then_some(n))
        .collect();
    candidates.sort();
    let mut deleted = Vec::new();
    if apply {
        for rel in &candidates {
            let t = rel_dir.join(rel);
            let m = fs::symlink_metadata(&t).context("[PRUNE_RELEASES_STAT_FAILED]")?;
            anyhow::ensure!(
                !m.file_type().is_symlink() && m.is_dir(),
                "[PRUNE_RELEASES_UNSAFE_TARGET] `{}`",
                t.display()
            );
            fs::remove_dir_all(&t).context("[PRUNE_RELEASES_DELETE_FAILED]")?;
            deleted.push(rel.clone());
        }
    }
    Ok(ReleaseRetentionReport {
        apply_mode: apply,
        keep_last,
        protected_releases: protected.into_iter().collect(),
        prune_candidates: candidates,
        deleted_releases: deleted,
        ignored_non_semver_entries: ignored,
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
    const GIT_INIT: &str = "init; config user.email e@h.local; config user.name E";
    let (mut out, wr, mut t0) = (Vec::with_capacity(12), write_temp_file, Instant::now());
    let mut add = |i: usize, r: (bool, bool)| {
        let (id, wt, det) = EVAL_META[i];
        out.push(EvalCaseResult {
            case_id: id.into(),
            origin_wt: wt.into(),
            positive_caught: r.0,
            false_positive: r.1,
            elapsed_us: t0.elapsed().as_micros(),
            detail: det.into(),
        });
        t0 = Instant::now();
    };
    let g = new_ephemeral_eval_dir("lint1")?;
    let (d, rel) = (g.path(), "crates/nautilus-rust-harness/src/sample.rs");
    let pat = ug::HarnessInvariantManifest {
        forbidden_patterns: manifest.forbidden_patterns.clone(),
        ..ug::HarnessInvariantManifest::default()
    };
    let (untracked, empty) = (BTreeSet::from([rel.to_string()]), BTreeMap::new());
    let b1 = concat!(
        "pub fn f(sec",
        "urity_ok: Option<bool>) -> bool { sec",
        "urity_ok.unwrap_or(",
        "true) }\n"
    );
    let o1 = "pub fn f(opt: Option<bool>) -> Result<bool, &'static str> { opt.ok_or(\"e\") }\n";
    let chk1 = |src: &str| -> Result<bool> {
        wr(d, rel, src)?;
        let (mut mf, mut af) = (Vec::new(), Vec::new());
        ug::evaluate_invariant_manifest(d, "configs/gates/harness_invariants.json", &pat, &mut mf)?;
        sg::audit_ast_fail_open_on_safety_domain(d, &empty, &untracked, &mut af);
        Ok(mf
            .iter()
            .chain(&af)
            .any(|f| f.severity == ug::FindingSeverity::Blocked))
    };
    add(0, (chk1(b1)?, chk1(o1)?));
    let g = new_ephemeral_eval_dir("lint2")?;
    let (d, ddl, mut dirs) = (g.path(), concat!("DROP ", "TABLE users"), Vec::new());
    let (p_rs, t_rs) = ("crates/demo/src/prod.rs", "crates/demo/tests/it_test.rs");
    let has_ddl = |v: &[String]| {
        v.iter()
            .any(|s| s.contains("DESTRUCTIVE_COMMAND_VIOLATION"))
    };
    let s1 = format!("pub fn b() -> &'static str {{ \"{ddl}\" }}\n");
    let s2 = format!(
        "pub fn ok() -> usize {{ 1 }}\n#[cfg(test)]\nmod tests {{ #[test] fn t() {{ let _q = \"{ddl}\"; }} }}\n"
    );
    let s3 = format!("#[test] fn t() {{ let _q = \"{ddl}\"; }}\n");
    wr(d, p_rs, &s1)?;
    qa::audit_code_hygiene_and_safety_boundaries(d, &mut dirs)?;
    let p2 = has_ddl(&dirs);
    wr(d, p_rs, &s2)?;
    wr(d, t_rs, &s3)?;
    dirs.clear();
    qa::audit_code_hygiene_and_safety_boundaries(d, &mut dirs)?;
    add(1, (p2, has_ddl(&dirs)));
    let d_test = "@@ -1,7 +1,7 @@\n pub fn a() -> i32 { 1 }\n #[cfg(test)]\n mod tests {\n     #[test]\n     fn t() { assert_eq!(a(), 1); }\n+    fn t2() { assert_eq!(a(), 1); }\n }\n";
    let (_, th) = split_rust_diff_prod_and_inline_tests(d_test, Some(2));
    let p3 = th.as_deref().is_some_and(|t| {
        !t.trim().is_empty()
            && summarize_inline_test_diff("crates/demo/src/a.rs", t).contains("a.rs")
    });
    let (prod, e3) = split_rust_diff_prod_and_inline_tests(
        "@@ -1,2 +1,2 @@\n-pub fn a() -> i32 { 1 }\n+pub fn a() -> i32 { 2 }\n",
        Some(3),
    );
    add(2, (p3, prod.trim().is_empty() || e3.is_some()));
    let g = new_ephemeral_eval_dir("lint4")?;
    let (d, s4, r4) = (
        g.path(),
        "crates/demo/src/lib.rs",
        "docs/reports/harness_eval_scorecard.json",
    );
    git_seq(d, GIT_INIT)?;
    wr(d, s4, "pub fn v() -> i32 { 1 }\n")?;
    git_seq(d, "add .; commit -m init")?;
    wr(d, s4, "pub fn v() -> i32 { 2 }\n")?;
    git_seq(d, "add crates/demo/src/lib.rs")?;
    let chk4 = gw::is_staged_commit_metadata_or_attestation_only;
    let p4 = !chk4(d, "WT-81A")? && !is_release_metadata_only_path(s4);
    wr(d, r4, "{}\n")?;
    git_seq(d, &format!("reset HEAD {s4}; add {r4}"))?;
    let f4 = !chk4(d, "WT-81A")? || !is_release_metadata_only_path(r4);
    add(3, (p4, f4));
    let open: esc::EscalationRecord = serde_json::from_value(serde_json::json!({
        "esc_id": "ESC-101", "project_id": "harness-flow", "source_wt": "WT-80B",
        "severity": "P1", "title": "t", "details": "d", "state": "OPEN"
    }))?;
    let sld = esc::EscalationRecord {
        esc_id: "ESC-102".into(),
        state: esc::EscalationState::VerifiedInSeal,
        verified_wt: Some("WT-80B".into()),
        ..open.clone()
    };
    let e_tc = serde_json::json!({});
    let b_tc = serde_json::json!({"resolves_escalations":["ESC-101"]});
    let ep = esc::evaluate_preflight_open_escalations;
    let ec = esc::evaluate_close_prepare_escalation_bindings;
    let p5 = ep(&[open.clone()], &e_tc, "WT-81A", None).is_err()
        && ec(&["ESC-102".into()], &[sld], "WT-81A").is_err();
    let f5 = ep(&[open.clone()], &b_tc, "WT-81A", None).is_err()
        || ec(&["ESC-101".into()], &[open], "WT-81A").is_err();
    add(4, (p5, f5));
    let g = new_ephemeral_eval_dir("rc6")?;
    let d = g.path();
    git_seq(d, GIT_INIT)?;
    wr(d, "a.txt", "base\n")?;
    git_seq(d, "add .; commit -m base")?;
    let vk = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
    let f6 = gw::verify_diamond_merge_provenance(d, &[], &vk)?.is_some();
    git_seq(d, "checkout -b side")?;
    wr(d, "b.txt", "side\n")?;
    git_seq(d, "add .; commit -m s; checkout -")?;
    wr(d, "c.txt", "m2\n")?;
    git_seq(d, "add .; commit -m m2; merge --no-ff side -m d")?;
    let err6 = gw::verify_diamond_merge_provenance(d, &[], &vk).err();
    let p6 = err6.is_some_and(|e| e.to_string().contains("DIAMOND_MERGE_UNSIGNED_PARENT"));
    add(5, (p6, f6));
    let q2 = new_ephemeral_eval_dir("q2")?;
    let (qd, qf) = (q2.path(), "crates/demo/src/lib.rs");
    wr(qd, "crates/demo/src/main.rs", "fn main() {}\n")?;
    for (idx, bv, ov) in [
        (
            6,
            "Upstream(../secret.rs) -> Downstream(a\\b.rs)",
            "Upstream(crates/demo/src/main.rs) -> Downstream(std)",
        ),
        (
            7,
            "Upstream(module-a..module-e, ../escape) -> Downstream(P1..P6)",
            "Upstream(module-a..module-e, shared_step00..shared_step06) -> Downstream(P1..P6)",
        ),
    ] {
        let (mut bd, mut od, k) = (Vec::new(), Vec::new(), "@q2_coupling".to_string());
        cia::validate_doct_coupling_metadata(
            qd,
            qf,
            &BTreeMap::from([(k.clone(), bv.into())]),
            &mut bd,
        );
        cia::validate_doct_coupling_metadata(qd, qf, &BTreeMap::from([(k, ov.into())]), &mut od);
        add(idx, (!bd.is_empty(), !od.is_empty()));
    }
    let g = new_ephemeral_eval_dir("entropy")?;
    let d = g.path();
    wr(d, "AGENTS.md", &"rule ".repeat(5000))?;
    let p9 = audit_always_on_rules_entropy(d)?.blocked;
    wr(d, "AGENTS.md", "# Compact Governance\n- L5_FAIL_CLOSED\n")?;
    add(8, (p9, audit_always_on_rules_entropy(d)?.blocked));
    let b10 = "# SPEC\n## [ASSUMPTIONS_AND_OPEN_QUESTIONS]\n- Origin: TBD\n";
    let o10 = "# SPEC\n## [ASSUMPTIONS_AND_OPEN_QUESTIONS]\n- Origin: Owner | RESOLVED\n- Units & Bounds: 5 | RESOLVED\n- Failure Behavior (IF): Err | RESOLVED\n- Auth / Risk Boundary: high_risk | RESOLVED\n- Cross-Domain Impact: none | RESOLVED\n";
    let p10 = !sg::audit_spec_ambiguity_zero_ears(b10).is_empty();
    let f10 = !sg::audit_spec_ambiguity_zero_ears(o10).is_empty();
    add(9, (p10, f10));
    let p11 = sg::any_high_risk_path(["crates/nautilus-rust-harness/src/lifecycle.rs"]);
    let f11 = sg::any_high_risk_path(["docs/reports/notes.md"]);
    add(10, (p11, f11));
    let g = new_ephemeral_eval_dir("stpa12")?;
    let d = g.path();
    git_seq(d, GIT_INIT)?;
    wr(d, "README.md", "eval\n")?;
    git_seq(d, "add .; commit -m init")?;
    let (head, _) = ads::read_head_commit_info(d)?;
    let s = &head[..head.len().min(7)];
    let tgt = ["crates/nautilus-rust-harness/src/harness_eval_suite.rs".to_string()];
    let b12 = format!("---\ncommit_binding: {s}\n---\n`docs/reports/unlisted_custom_eval.json`\n");
    let o12 = format!(
        "---\ncommit_binding: {s}\n---\n`docs/reports/harness_eval_scorecard.json`\n## [STPA_FMEA_HAZARD_MATRIX]\n| Cap | UCA-1 UCA-2 UCA-3 UCA-4 | Ground-Truth | Fault-Injection |\n"
    );
    let (mut be, mut oe) = (Vec::new(), Vec::new());
    let _ = audit_stage0_stpa_fmea_grounding(d, "WT-81A", &b12, &tgt, true, &mut be)?;
    let _ = audit_stage0_stpa_fmea_grounding(d, "WT-81A", &o12, &tgt, true, &mut oe)?;
    add(11, (!be.is_empty(), !oe.is_empty()));
    Ok(out)
}

fn is_immutable_protected_rule(rule_id: &str, message: &str) -> bool {
    let (id, msg) = (rule_id.to_ascii_uppercase(), message.to_ascii_uppercase());
    PROTECTED_KEYS.split('|').any(|k| id.contains(k))
        || msg.contains("L5_FAIL_CLOSED")
        || msg.contains("ED25519")
}

fn jstr<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

fn evaluate_rule_retirement_candidates(
    repo_root: &Path,
    manifest: &ug::HarnessInvariantManifest,
) -> Result<(Vec<RuleRetirementCandidate>, Option<f64>)> {
    let dp = repo_root.join("docs/reports/defect_and_bug_registry.json");
    let rows: Vec<serde_json::Value> = read_json(&dp, "EVAL_DEFECT_REGISTRY")?;
    let gp = repo_root.join("docs/reports/rule_graduation_candidates.json");
    let grad: Option<serde_json::Value> = read_opt_json(&gp, "EVAL_GRADUATION_CANDIDATES")?;
    let left_pct = grad
        .as_ref()
        .and_then(|v| v.pointer("/shift_left_metrics/left_catch_ratio")?.as_f64())
        .filter(|v| v.is_finite())
        .map(|v| (v * 1000.0).round() / 10.0);
    let mut grad_ids = BTreeSet::new();
    if let Some(arr) = grad.as_ref().and_then(|v| v.get("candidates")?.as_array()) {
        for c in arr {
            if let Some(id) = c.get("proposed_rule_id").and_then(|v| v.as_str()) {
                grad_ids.insert(id.to_ascii_uppercase());
            }
        }
    }
    let wts: BTreeSet<_> = rows
        .iter()
        .map(|r| jstr(r, "wt_id").trim().to_ascii_uppercase())
        .filter(|w| !w.is_empty())
        .collect();
    let wt_span = wts.len();
    let mut retire = Vec::new();
    for r in &manifest.forbidden_patterns {
        let up = r.rule_id.to_ascii_uppercase();
        if wt_span < 30
            || is_immutable_protected_rule(&r.rule_id, &r.message)
            || grad_ids.contains(&up)
        {
            continue;
        }
        let hit = rows.iter().any(|d| {
            let b = format!(
                "{} {} {}",
                jstr(d, "symptom"),
                jstr(d, "root_cause"),
                jstr(d, "lesson_candidate")
            );
            (!r.rule_id.is_empty() && b.contains(&r.rule_id))
                || (!r.contains_all_tokens.is_empty()
                    && r.contains_all_tokens.iter().all(|t| b.contains(t.as_str())))
        });
        if !hit {
            retire.push(RuleRetirementCandidate {
                rule_id: r.rule_id.clone(),
                hit_count: 0,
                distinct_wt_span: wt_span,
                rationale: format!("Advisory-only: 0 hits across {wt_span} WTs; unlinked."),
            });
        }
    }
    Ok((retire, left_pct))
}

fn evaluate_live_graph_freshness(repo_root: &Path) -> Result<GraphFreshnessEval> {
    let (head_sha, head_epoch) = ads::read_head_commit_info(repo_root)?;
    let live = ads::read_graph_freshness(repo_root, &head_sha, Some(head_epoch))?;
    let cg = live.codegraph_fresh == Some(true);
    let gf = live.graphify_fresh == Some(true);
    let ap = repo_root.join("docs/architecture/living_atlas_status.json");
    let av: Option<serde_json::Value> = read_opt_json(&ap, "EVAL_ATLAS_STATUS")?;
    let atlas_sha = av
        .and_then(|v| {
            v.get("atlas_commit_sha")?
                .as_str()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty());
    let af = atlas_sha
        .as_deref()
        .is_some_and(|s| commit_sha_matches(&head_sha, s));
    let sh = &head_sha[..head_sha.len().min(8)];
    let gs = live.graphify_commit_sha.as_deref().unwrap_or("MISSING");
    let asha = atlas_sha.as_deref().unwrap_or("MISSING");
    let mut dirs = Vec::new();
    if !cg {
        dirs.push(format!("[STALE_CODEGRAPH_INDEX] older than `{sh}`."));
    }
    if !gf {
        dirs.push(format!("[STALE_GRAPHIFY_INDEX] `{gs}` != `{sh}`."));
    }
    if !af {
        dirs.push(format!("[STALE_ATLAS_SNAPSHOT] `{asha}` != `{sh}`."));
    }
    Ok(GraphFreshnessEval {
        head_commit_sha: Some(head_sha),
        codegraph_fresh: cg,
        graphify_commit_sha: live.graphify_commit_sha,
        graphify_fresh: gf,
        atlas_commit_sha: atlas_sha,
        atlas_fresh: af,
        directives: dirs,
    })
}

fn finalize_eval_scorecard(
    repo_root: &Path,
    manifest: &ug::HarnessInvariantManifest,
    cases: Vec<EvalCaseResult>,
) -> Result<HarnessEvalScorecard> {
    let total_cases = cases.len();
    let caught = cases.iter().filter(|c| c.positive_caught).count();
    let false_positive_count = cases.iter().filter(|c| c.false_positive).count();
    let catch_rate_pct = (caught as f64 * 1000.0 / total_cases.max(1) as f64).round() / 10.0;
    let entropy = audit_always_on_rules_entropy(repo_root)?;
    let (retire_candidates, left_catch_ratio_pct) =
        evaluate_rule_retirement_candidates(repo_root, manifest)?;
    let scorecard = HarnessEvalScorecard {
        schema_version: "1.0.0".into(),
        repo_root: repo_root.to_string_lossy().replace('\\', "/"),
        total_cases,
        catch_rate_pct,
        false_positive_count,
        always_on_tokens: entropy.estimated_tokens,
        left_catch_ratio_pct,
        graph_freshness: evaluate_live_graph_freshness(repo_root)?,
        retire_candidates,
        cases,
    };
    let body = format!("{}\n", serde_json::to_string_pretty(&scorecard)?);
    write_file_atomic(
        &repo_root.join("docs/reports/harness_eval_scorecard.json"),
        body.as_bytes(),
    )?;
    let ok = catch_rate_pct >= 100.0 && false_positive_count == 0;
    anyhow::ensure!(
        ok,
        "[EVAL_HARNESS_REGRESSION_BLOCKED] {catch_rate_pct:.1}% fp={false_positive_count}"
    );
    Ok(scorecard)
}

/// Executes the `12`-case historical regression mini-suite, rule retirement advisor, and live graph freshness check (`REQ-WT81A-01`, `REQ-WT81A-02`, `REQ-WT81A-04`).
pub fn run_eval_harness(repo_root: &Path) -> Result<HarnessEvalScorecard> {
    let (_, m) = ug::load_repo_invariant_manifest(repo_root)?
        .ok_or_else(|| anyhow::anyhow!("[EVAL_HARNESS_MISSING_MANIFEST] Missing manifest."))?;
    finalize_eval_scorecard(repo_root, &m, run_all_12_eval_cases(&m)?)
}

fn detect_spec_capabilities(spec_text: &str, spec_targets: &[String]) -> Vec<String> {
    const CAP_RULES: &str = "FS_MUTATION:remove_dir|prune|delete|bin/releases|fs_mutation;EXTERNAL_SCHEMA_READ:.json|schema|lockfile|external_schema_read;NEW_REPORT_ARTIFACT:docs/reports/|new_report_artifact;SQL_SCHEMA:sql_schema;GIT_OR_AUTH_GATE:ed25519|provenance|preflight|git_or_auth_gate";
    let (lo, mut caps) = (spec_text.to_ascii_lowercase(), BTreeSet::new());
    for pair in CAP_RULES.split(';') {
        if let Some((cap, keys)) = pair.split_once(':')
            && keys.split('|').any(|k| lo.contains(k))
        {
            caps.insert(cap.to_string());
        }
    }
    if spec_targets.iter().any(|p| p.ends_with(".sql")) {
        caps.insert("SQL_SCHEMA".into());
    }
    if sg::any_high_risk_path(spec_targets.iter().map(String::as_str)) {
        caps.insert("GIT_OR_AUTH_GATE".into());
    }
    caps.into_iter().collect()
}

fn build_capability_hazards(repo_root: &Path, caps: &[String]) -> Vec<CapabilityHazardEntry> {
    let mut out = Vec::with_capacity(caps.len() + 5);
    let mut push = |cap: &str, msg: String, src: &str| {
        out.push(CapabilityHazardEntry {
            capability: cap.into(),
            hazard_summary: msg,
            source: src.into(),
        });
    };
    for cap in caps {
        let m = match cap.as_str() {
            "FS_MUTATION" => "UCA-1..4: dry-run, non-semver/legacy exclusions, symlink guard.",
            "EXTERNAL_SCHEMA_READ" => "UCA-1..4: verify live JSON schema + NotFound vs Corrupt.",
            "NEW_REPORT_ARTIFACT" => "UCA-1..4: Gate-3 whitelist parity + atomic write.",
            "SQL_SCHEMA" => "UCA-1..4: forward-only transitions, bounded queries, rollback.",
            _ => "UCA-1..4: fail-closed Result, fault-injection tests, GHA offload.",
        };
        push(cap, m.into(), "PROSPECTIVE_STPA");
    }
    let gp = repo_root.join("docs/reports/rule_graduation_candidates.json");
    if let Ok(Some(val)) = read_opt_json::<serde_json::Value>(&gp, "STPA_GRAD")
        && let Some(arr) = val.get("candidates").and_then(|v| v.as_array())
    {
        let mut rows: Vec<_> = arr
            .iter()
            .filter_map(|c| {
                let n = c.get("occurrence_count")?.as_u64()? as usize;
                let cls = c.get("defect_class")?.as_str()?;
                let h = c
                    .get("remediation_hint")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                Some((n, cls, h))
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
                push(
                    m,
                    format!("{cls} ({cnt}x): {hint}"),
                    "RETROSPECTIVE_GRADUATION",
                );
            }
        }
    }
    out
}

fn audit_stage0_stpa_fmea_grounding(
    repo_root: &Path,
    wt_id: &str,
    spec_text: &str,
    spec_targets: &[String],
    is_high_risk: bool,
    failures: &mut Vec<String>,
) -> Result<Stage0StpaSummary> {
    let mut fail = |t: &str, m: String| failures.push(format!("[PREFLIGHT_STPA_{t}] {m}"));
    let capabilities = detect_spec_capabilities(spec_text, spec_targets);
    let is_hdr = |l: &str| {
        l.trim().starts_with("##") && l.to_ascii_uppercase().contains("[STPA_FMEA_HAZARD_MATRIX]")
    };
    let has_matrix = spec_text.lines().any(is_hdr);
    let u = wt_id.trim().to_ascii_uppercase();
    let wt_num: u32 = u
        .strip_prefix("WT-")
        .and_then(|s| {
            s.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .ok()
        })
        .unwrap_or(0);
    let matrix_required = has_matrix || is_high_risk || wt_num >= 81;
    let mut matrix_valid = true;
    if matrix_required && !has_matrix {
        matrix_valid = false;
        fail(
            "MATRIX_MISSING",
            format!("`{wt_id}` needs `## [STPA_FMEA_HAZARD_MATRIX]`."),
        );
    } else if matrix_required {
        let mut sec = String::new();
        for l in spec_text.lines().skip_while(|l| !is_hdr(l)).skip(1) {
            if l.trim().starts_with("## ") || l.trim().starts_with("# ") {
                break;
            }
            sec.push_str(&l.to_ascii_uppercase());
            sec.push('\n');
        }
        for tok in STPA_TOKENS.split('|').filter(|tok| !sec.contains(*tok)) {
            matrix_valid = false;
            fail("MATRIX_INCOMPLETE", format!("`{wt_id}` missing `{tok}`."));
        }
    }
    let mut adv = Vec::new();
    let mut bind = None;
    if spec_text.lines().next().is_some_and(|l| l.trim() == "---") {
        for l in spec_text.lines().skip(1).take_while(|l| l.trim() != "---") {
            if let Some(v) = l.trim().strip_prefix("commit_binding:") {
                let s = v.trim().trim_matches(['"', '\'']).trim().to_string();
                if !s.is_empty() {
                    bind = Some(s);
                }
            }
        }
    }
    if let Some(b) = &bind {
        if !(7..=40).contains(&b.len()) || !b.chars().all(|c| c.is_ascii_hexdigit()) {
            fail("COMMIT_BINDING_INVALID", format!("`{b}` not 7..40 hex."));
        } else if repo_root.join(".git").exists() {
            if !gw::is_rev_ancestor_of_head(repo_root, b) {
                fail(
                    "COMMIT_BINDING_NOT_ANCESTOR",
                    format!("`{b}` not HEAD ancestor."),
                );
            } else if let Ok((h, _)) = ads::read_head_commit_info(repo_root)
                && !commit_sha_matches(&h, b)
            {
                let sh = &h[..h.len().min(8)];
                adv.push(format!(
                    "[PREFLIGHT_STPA_COMMIT_BINDING_BEHIND_HEAD] `{b}` < `{sh}`."
                ));
            }
        }
    } else if matrix_required {
        adv.push("[PREFLIGHT_STPA_COMMIT_BINDING_MISSING] SPEC lacks `commit_binding`.".into());
    }
    let touches_core = spec_targets
        .iter()
        .any(|p| p.replace('\\', "/") == "crates/harness-core-pure/src/lib.rs");
    let mut seen = BTreeSet::new();
    for tok in spec_text.split(|c: char| c.is_whitespace() || "`'\"()[],;".contains(c)) {
        let rel = tok.trim_start_matches("./").replace('\\', "/");
        if !rel.starts_with("docs/reports/")
            || !rel.ends_with(".json")
            || rel.contains(['<', '*'])
            || rel.contains("..")
            || !seen.insert(rel.clone())
        {
            continue;
        }
        let eph = rel
            .strip_prefix("docs/reports/")
            .is_some_and(|n| EPH_PFX.split('|').any(|p| n.starts_with(p)));
        let listed = is_release_metadata_only_path(&rel) || repo_root.join(&rel).is_file();
        if !eph && !listed && !touches_core {
            fail(
                "UNWHITELISTED_REPORT_ARTIFACT",
                format!("New `{rel}` lacks Gate-3 whitelist."),
            );
        }
    }
    Ok(Stage0StpaSummary {
        capability_hazards: build_capability_hazards(repo_root, &capabilities),
        detected_capabilities: capabilities,
        matrix_required,
        matrix_valid,
        spec_commit_binding: bind,
        advisory_directives: adv,
    })
}

/// Runs Prospective Stage-0 STPA/FMEA capability grounding inside `lifecycle.rs::run_preflight_wt` (`REQ-WT81A-04`).
pub fn run_stage0_stpa_preflight_checks(
    ctx: (&Path, &str, Option<&Path>, &[String], bool),
    out: (&mut Vec<String>, &mut Vec<String>),
) -> Result<Option<Stage0StpaSummary>> {
    let ((wt_dir, wt_id, spec_opt, spec_targets, req_db), (failures, qs)) = (ctx, out);
    let Some(sp) = spec_opt else {
        return Ok(None);
    };
    let raw = fs::read_to_string(sp).context("[PREFLIGHT_STPA_SPEC_READ_ERROR]")?;
    let hr = req_db || sg::any_high_risk_path(spec_targets.iter().map(String::as_str));
    let before = failures.len();
    let s = audit_stage0_stpa_fmea_grounding(wt_dir, wt_id, &raw, spec_targets, hr, failures)?;
    if failures.len() > before {
        qs.push(format!(
            "Populate `## [STPA_FMEA_HAZARD_MATRIX]` for `{wt_id}`."
        ));
    }
    let cs = s.detected_capabilities.join(", ");
    let (rq, vl, hz) = (
        s.matrix_required,
        s.matrix_valid,
        s.capability_hazards.len(),
    );
    println!("🛡️ [STAGE0_STPA_FMEA] `{wt_id}` caps=[{cs}] | req={rq} | valid={vl} | hazards={hz}");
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
        let rep = run_prune_releases(&ctx, 3, false)?;
        assert!(rep.protected_releases.contains(&"NRH-2.0.10".to_string()));
        assert!(rep.protected_releases.contains(&"NRH-2.0.16".to_string()));
        assert_eq!(rep.prune_candidates, vec!["NRH-2.0.1", "NRH-2.0.5"]);
        assert!(rep.deleted_releases.is_empty());

        // Fault injection: corrupt lockfile in active project MUST fail closed
        fs::write(
            active_proj.join(".agents/harness_runtime_lock.json"),
            "{bad_json",
        )?;
        let err = run_prune_releases(&ctx, 3, false).unwrap_err().to_string();
        assert!(err.contains("PRUNE_RELEASES_LOCKFILE_CORRUPT"), "{err}");

        // Fault injection: missing lockfile in active project MUST fail closed
        fs::remove_file(active_proj.join(".agents/harness_runtime_lock.json"))?;
        let err2 = run_prune_releases(&ctx, 3, false).unwrap_err().to_string();
        assert!(
            err2.contains("PRUNE_RELEASES_LOCKFILE_UNREADABLE"),
            "{err2}"
        );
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
                "NRH-2.0.5",
                "NRH-2.0.9",
                "NRH-2.0.10",
                "NRH-2.0.15",
                "NRH-2.0.16",
            ],
        )?;
        let ctx = mk_repo_ctx(&hf, true);
        let rep = run_prune_releases(&ctx, 3, true)?;
        assert_eq!(rep.ignored_non_semver_entries, vec!["NHR-1.3.38"]);
        assert!(hf.join("bin/releases/NHR-1.3.38").is_dir());
        assert!(rep.protected_releases.contains(&"NRH-2.0.10".to_string()));
        assert!(rep.protected_releases.contains(&"NRH-2.0.15".to_string()));
        assert!(rep.protected_releases.contains(&"NRH-2.0.16".to_string()));
        assert_eq!(rep.deleted_releases, vec!["NRH-2.0.5", "NRH-2.0.9"]);
        assert!(!hf.join("bin/releases/NRH-2.0.5").exists());
        assert!(!hf.join("bin/releases/NRH-2.0.9").exists());
        assert!(hf.join("bin/releases/NRH-2.0.10").is_dir());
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
        fs::write(
            g.path().join("configs/gates/harness_invariants.json"),
            r#"{
              "schema_version":"1.0.0",
              "serialize_workspace_tests":false,
              "forbidden_patterns":[
                {"rule_id":"HARNESS-NO-FAIL-OPEN-UNWRAP-OR-TRUE-SECURITY","scope":"production_only","file_path_contains":[],"exclude_path_contains":[],"contains_all_tokens":["security",".unwrap_or(true)"],"severity":"BLOCKED","waiver_ticket":null,"message":"L5_FAIL_CLOSED"},
                {"rule_id":"CUSTOM-ADVISORY-STYLE-RULE","scope":"production_only","file_path_contains":[],"exclude_path_contains":[],"contains_all_tokens":["legacy_unused_token"],"severity":"BLOCKED","waiver_ticket":null,"message":"Style advisory"}
              ],
              "required_call_edges":[],
              "config_bounds":[],
              "required_key_separations":[],
              "sibling_literal_ignore":[]
            }"#,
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
        assert!(!retire.iter().any(|r| r.rule_id.contains("FAIL-OPEN")));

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
        let g = new_ephemeral_eval_dir("stage0_probe")?;
        let bad_spec = "---\ncommit_binding: deadbeef\n---\nWrites `docs/reports/brand_new_unlisted.json`.\n## [STPA_FMEA_HAZARD_MATRIX]\nUCA-1 UCA-2 UCA-3 UCA-4 Ground-Truth Fault-Injection\n";
        let mut errs = Vec::new();
        let summary = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            bad_spec,
            &["crates/nautilus-rust-harness/src/harness_eval_suite.rs".into()],
            true,
            &mut errs,
        )?;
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

        // Allowed when crates/harness-core-pure/src/lib.rs is included in target_files
        let mut ok_errs = Vec::new();
        let _ = audit_stage0_stpa_fmea_grounding(
            g.path(),
            "WT-81A",
            bad_spec,
            &[
                "crates/harness-core-pure/src/lib.rs".into(),
                "crates/nautilus-rust-harness/src/harness_eval_suite.rs".into(),
            ],
            true,
            &mut ok_errs,
        )?;
        assert!(ok_errs.is_empty(), "{ok_errs:?}");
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

        // Verify Stage-0 STPA rejects missing UCA-4 and invalid commit_binding hex
        let g = new_ephemeral_eval_dir("stpa_fail")?;
        let bad_spec = "---\ncommit_binding: not-hex!\n---\n## [STPA_FMEA_HAZARD_MATRIX]\nUCA-1 UCA-2 UCA-3 Ground-Truth Fault-Injection\n";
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

        // 3. Helper edge cases (semver traversal, legacy exemption, protected rules, CLI unhandled)
        assert!(parse_strict_nrh_semver("NRH-2.0.16").is_some());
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
        Ok(())
    }
}
