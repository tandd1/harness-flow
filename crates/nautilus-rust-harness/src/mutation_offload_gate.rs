//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Fail-closed GitHub Actions diff mutation offload verifier (`HARNESS_MUTATION_OFFLOAD=github_actions`) and Pure-Rust CI receipt emitter (`--emit-mutation-ci-receipt`)
//! @q2_coupling: Upstream(mutation_freeze_gate.rs, lifecycle.rs) -> Downstream(harness_core_pure::{mutation_offload, mutation_policy}, mutation_freeze_gate, ast_policy_gate, universal_gates, gh CLI, git)
//! @q3_bounds: Exact HEAD SHA + LF-normalized diff SHA-256 + MutationPolicySsot SHA-256 + run_id + repository binding; dirty worktree rejected fail-closed; local verified cache written only after full re-verification
//! @q4_test: crates/nautilus-rust-harness/src/mutation_offload_gate.rs::test_wt73_mutation_offload_gate_fail_closed_and_pass_flow

use crate::config::RepoContext;
use crate::mutation_freeze_gate::{
    MUTATION_CACHE_SCHEMA_VERSION, MutationGateCacheReceipt, MutationInvocationOptions,
    MutationOutcomeEvaluation, check_mutation_tools_available, clear_mutation_cache,
    collect_crates_prod_rust_diff, current_utc_rfc3339_stamp, derive_scoped_nextest_filter,
    discover_mutant_files_from_list_json, execute_cargo_mutants_once, is_mutation_eval_passing,
    is_program_on_path, load_mutation_policy_from_baseline,
    merge_scoped_and_targeted_fallback_eval, parse_env_truthy, required_threshold_for_touched_rs,
    resolve_mutants_jobs, resolve_mutation_cache_path, resolve_mutation_progress_path,
    resolve_mutation_target_filter_for_repo, resolve_nextest_test_threads,
    save_verified_mutation_cache, verify_scoped_filter_covers_all_modules,
};
use crate::universal_gates::{AuditFinding, FindingSeverity, resolve_git_branch_base};
use anyhow::{Context, Result};
use harness_core_pure::mutation_offload::{
    MUTATION_CI_RECEIPT_FILENAME, MUTATION_CI_RECEIPT_SCHEMA_VERSION,
    MUTATION_OFFLOAD_WORKFLOW_FILE, MUTATION_OFFLOAD_WORKFLOW_NAME, MutationCiReceipt,
    MutationOffloadExpectations, MutationOffloadMode, canonical_mutation_policy_payload,
    is_expected_mutation_offload_workflow, mutation_ci_artifact_name, normalize_github_repo_slug,
    parse_mutation_offload_mode, validate_mutation_ci_receipt,
};
use harness_core_pure::mutation_policy::{
    MutationPolicySsot, Pass2Decision, decide_pass2_fallback, parse_opt_in_copy_target_env,
    resolve_dal_arid_exclusions, resolve_sccache_wrapper_mode,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Resolves a per-run scratch temp directory STRICTLY outside `repo_root` (preventing recursive tree-copy panics
/// inside `cargo-mutants`) on the repository's drive when distinct from the OS temp drive (`SPEC_WT62A` R2.2).
pub fn resolve_mutants_scratch_tmp_dir(repo_root: &Path, wt_id: &str) -> PathBuf {
    let wt_slug: String = wt_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let safe_slug = if wt_slug.is_empty() {
        "wt".to_string()
    } else {
        wt_slug
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let leaf = format!(
        "harness_mutants_tmp_{safe_slug}_{}_{nanos}",
        std::process::id()
    );
    let os_tmp = std::env::temp_dir();
    let repo_prefix = repo_root.components().next();
    let os_prefix = os_tmp.components().next();
    if let (Some(std::path::Component::Prefix(rp)), Some(std::path::Component::Prefix(op))) =
        (repo_prefix, os_prefix)
        && !rp
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&op.as_os_str().to_string_lossy())
    {
        let mut drive_root = PathBuf::from(rp.as_os_str());
        drive_root.push(std::path::MAIN_SEPARATOR_STR);
        let candidate = drive_root.join(".harness_mutants_tmp").join(&leaf);
        if !candidate.starts_with(repo_root) {
            return candidate;
        }
    }
    os_tmp.join(leaf)
}

/// RAII cleanup guard removing temporary artifact download directories on drop.
struct TempDirCleanupGuard(PathBuf);

impl Drop for TempDirCleanupGuard {
    fn drop(&mut self) {
        if self.0.exists() {
            let _removed = fs::remove_dir_all(&self.0);
        }
    }
}

/// Minimal `gh run list --json` wire item for the mutation offload workflow.
#[derive(Debug, Clone, Deserialize)]
struct GhRunListItem {
    #[serde(rename = "databaseId")]
    database_id: u64,
    status: String,
    #[serde(default)]
    conclusion: String,
    #[serde(rename = "workflowName", default)]
    workflow_name: String,
    #[serde(rename = "headSha", default)]
    head_sha: String,
    #[serde(default)]
    url: String,
}

/// Shared offload parameters passed from [`crate::mutation_freeze_gate`] to avoid bloating its line count.
pub(crate) struct MutationOffloadCheckContext<'a> {
    pub(crate) repo_root: &'a Path,
    pub(crate) wt_id: &'a str,
    pub(crate) touched_rs: &'a [String],
    pub(crate) diff_patch: &'a str,
    pub(crate) policy: &'a MutationPolicySsot,
    pub(crate) required_threshold: f64,
    pub(crate) cache_key_sha256: &'a str,
    pub(crate) cache_path: Option<&'a Path>,
    pub(crate) per_file_cache_path: Option<&'a Path>,
}

/// Computes lowercase SHA-256 hex over LF-normalized UTF-8 text (`\r\n` -> `\n`) for Windows/Linux parity.
fn sha256_lf_hex(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n");
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn compute_policy_sha256_hex(policy: &MutationPolicySsot) -> Result<String> {
    let canonical = canonical_mutation_policy_payload(policy).map_err(|e| anyhow::anyhow!(e))?;
    Ok(sha256_lf_hex(&canonical))
}

fn resolve_git_oid(repo_root: &Path, rev: &str) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", rev])
        .output()
        .with_context(|| format!("Failed executing `git rev-parse {rev}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("`git rev-parse --verify {rev}` failed: {}", stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_ascii_lowercase())
}

fn resolve_origin_repo_slug(repo_root: &Path) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["remote", "get-url", "origin"])
        .output()
        .context("Failed executing `git remote get-url origin`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!(
            "[MUTATION_OFFLOAD_NO_ORIGIN] Could not read `origin` remote URL: {}",
            stderr.trim()
        );
    }
    let raw_url = String::from_utf8_lossy(&out.stdout);
    normalize_github_repo_slug(&raw_url).map_err(|e| anyhow::anyhow!(e))
}

/// Returns a list of uncommitted/untracked working-tree paths that affect mutation testing inputs.
fn list_uncommitted_mutation_inputs(repo_root: &Path) -> Result<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["status", "--porcelain", "--untracked-files=all"])
        .output()
        .context("Failed executing `git status --porcelain`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("`git status --porcelain` failed: {}", stderr.trim());
    }
    let mut dirty_inputs = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.len() < 4 {
            continue;
        }
        let raw_path = line[3..].trim();
        let path_part = raw_path
            .split(" -> ")
            .last()
            .unwrap_or(raw_path)
            .trim_matches('"')
            .replace('\\', "/");
        let affects_mutation = path_part.starts_with("crates/")
            || path_part == "Cargo.toml"
            || path_part == "Cargo.lock"
            || path_part == "rust-toolchain.toml"
            || path_part == ".config/nextest.toml"
            || path_part == "harness/config/lint_ssot_baseline.toml"
            || path_part.starts_with(".cargo/");
        if affects_mutation {
            dirty_inputs.push(path_part);
        }
    }
    dirty_inputs.sort();
    dirty_inputs.dedup();
    Ok(dirty_inputs)
}

fn push_blocked_and_clear(
    ctx: &MutationOffloadCheckContext<'_>,
    findings: &mut Vec<AuditFinding>,
    rule_id: &str,
    location: &str,
    message: String,
) {
    clear_mutation_cache(ctx.cache_path);
    crate::ast_policy_gate::clear_per_file_mutation_cache(ctx.per_file_cache_path);
    findings.push(AuditFinding {
        severity: FindingSeverity::Blocked,
        rule_id: rule_id.to_string(),
        location: location.to_string(),
        message,
        waiver_ticket: None,
    });
}

fn make_temp_download_dir(wt_id: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let safe_wt: String = wt_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    std::env::temp_dir().join(format!(
        "nrh_gha_mutation_offload_{safe_wt}_{}_{nanos}",
        std::process::id()
    ))
}

/// Checks `HARNESS_MUTATION_OFFLOAD`; when `local`/unset returns `Ok(false)` to continue local execution.
/// When `github_actions`/`gha`, verifies the pinned GitHub Actions receipt fail-closed and returns `Ok(true)`.
pub(crate) fn try_run_github_actions_mutation_offload(
    repo_root: &Path,
    wt_id: &str,
    touched_rs: &[String],
    diff_patch: &str,
    policy: &MutationPolicySsot,
    cache_key_sha256: &str,
    findings: &mut Vec<AuditFinding>,
) -> Result<bool> {
    let cache_path = resolve_mutation_cache_path(repo_root, wt_id);
    let per_file_cache_path =
        crate::ast_policy_gate::resolve_per_file_mutation_cache_path(repo_root, wt_id);
    let ctx = MutationOffloadCheckContext {
        repo_root,
        wt_id,
        touched_rs,
        diff_patch,
        policy,
        required_threshold: required_threshold_for_touched_rs(touched_rs),
        cache_key_sha256,
        cache_path: cache_path.as_deref(),
        per_file_cache_path: per_file_cache_path.as_deref(),
    };
    let mode_raw = std::env::var("HARNESS_MUTATION_OFFLOAD").ok();
    try_run_github_actions_mutation_offload_with_runner(
        &ctx,
        mode_raw.as_deref(),
        &|repo_root, head_sha| query_gh_runs_for_commit(repo_root, head_sha),
        &|repo_root, run_id, artifact_name, dest_dir| {
            download_gh_artifact(repo_root, run_id, artifact_name, dest_dir)
        },
        findings,
    )
}

fn query_gh_runs_for_commit(repo_root: &Path, head_sha: &str) -> Result<String> {
    let out = Command::new("gh")
        .current_dir(repo_root)
        .args([
            "run",
            "list",
            "--workflow",
            MUTATION_OFFLOAD_WORKFLOW_FILE,
            "--commit",
            head_sha,
            "--json",
            "databaseId,status,conclusion,workflowName,headSha,url",
        ])
        .output()
        .context("Failed executing `gh run list` for mutation offload workflow")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("`gh run list` exited non-zero: {}", stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn download_gh_artifact(
    repo_root: &Path,
    run_id: u64,
    artifact_name: &str,
    dest_dir: &Path,
) -> Result<()> {
    let run_id_str = run_id.to_string();
    let out = Command::new("gh")
        .current_dir(repo_root)
        .args([
            "run",
            "download",
            &run_id_str,
            "--name",
            artifact_name,
            "--dir",
        ])
        .arg(dest_dir)
        .output()
        .with_context(|| format!("Failed executing `gh run download {run_id}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!(
            "`gh run download {run_id} --name {artifact_name}` failed: {}",
            stderr.trim()
        );
    }
    Ok(())
}

type RunQueryFn<'a> = &'a dyn Fn(&Path, &str) -> Result<String>;
type ArtifactDownloadFn<'a> = &'a dyn Fn(&Path, u64, &str, &Path) -> Result<()>;

fn try_run_github_actions_mutation_offload_with_runner(
    ctx: &MutationOffloadCheckContext<'_>,
    mode_raw: Option<&str>,
    query_runs: RunQueryFn<'_>,
    download_artifact: ArtifactDownloadFn<'_>,
    findings: &mut Vec<AuditFinding>,
) -> Result<bool> {
    let mode = match parse_mutation_offload_mode(mode_raw) {
        Ok(m) => m,
        Err(msg) => {
            push_blocked_and_clear(
                ctx,
                findings,
                "MUTATION_OFFLOAD_INVALID_MODE",
                "HARNESS_MUTATION_OFFLOAD",
                msg,
            );
            return Ok(true);
        }
    };
    if mode == MutationOffloadMode::Local {
        return Ok(false);
    }

    let dirty_inputs = match list_uncommitted_mutation_inputs(ctx.repo_root) {
        Ok(d) => d,
        Err(err) => {
            push_blocked_and_clear(
                ctx,
                findings,
                "MUTATION_OFFLOAD_GIT_ERROR",
                ctx.wt_id,
                format!("[MUTATION_OFFLOAD_GIT_ERROR] {err}"),
            );
            return Ok(true);
        }
    };
    if !dirty_inputs.is_empty() {
        push_blocked_and_clear(
            ctx,
            findings,
            "MUTATION_OFFLOAD_DIRTY_WORKTREE",
            ctx.wt_id,
            format!(
                "[MUTATION_OFFLOAD_DIRTY_WORKTREE] Uncommitted mutation inputs exist locally ({}). Commit & push HEAD to GitHub Actions before verifying `HARNESS_MUTATION_OFFLOAD=github_actions`.",
                dirty_inputs.join(", ")
            ),
        );
        return Ok(true);
    }

    let head_sha = match resolve_git_oid(ctx.repo_root, "HEAD") {
        Ok(sha) => sha,
        Err(err) => {
            push_blocked_and_clear(
                ctx,
                findings,
                "MUTATION_OFFLOAD_GIT_ERROR",
                ctx.wt_id,
                format!("[MUTATION_OFFLOAD_GIT_ERROR] {err}"),
            );
            return Ok(true);
        }
    };
    let expected_repo = match resolve_origin_repo_slug(ctx.repo_root) {
        Ok(slug) => slug,
        Err(err) => {
            push_blocked_and_clear(
                ctx,
                findings,
                "MUTATION_OFFLOAD_ORIGIN_ERROR",
                "origin",
                err.to_string(),
            );
            return Ok(true);
        }
    };
    let expected_diff_sha = sha256_lf_hex(ctx.diff_patch);
    let expected_policy_sha = compute_policy_sha256_hex(ctx.policy)?;

    let runs_json = match query_runs(ctx.repo_root, &head_sha) {
        Ok(raw) => raw,
        Err(err) => {
            push_blocked_and_clear(
                ctx,
                findings,
                "MUTATION_OFFLOAD_GH_ERROR",
                MUTATION_OFFLOAD_WORKFLOW_FILE,
                format!("[MUTATION_OFFLOAD_GH_ERROR] {err}"),
            );
            return Ok(true);
        }
    };
    let runs: Vec<GhRunListItem> = match serde_json::from_str(&runs_json) {
        Ok(parsed) => parsed,
        Err(err) => {
            push_blocked_and_clear(
                ctx,
                findings,
                "MUTATION_OFFLOAD_GH_ERROR",
                MUTATION_OFFLOAD_WORKFLOW_FILE,
                format!("[MUTATION_OFFLOAD_GH_ERROR] Invalid JSON from `gh run list`: {err}"),
            );
            return Ok(true);
        }
    };
    let matching_run = runs
        .into_iter()
        .find(|r| !r.head_sha.is_empty() && r.head_sha.eq_ignore_ascii_case(&head_sha));
    let Some(run) = matching_run else {
        push_blocked_and_clear(
            ctx,
            findings,
            "MUTATION_OFFLOAD_RUN_MISSING",
            MUTATION_OFFLOAD_WORKFLOW_FILE,
            format!(
                "[MUTATION_OFFLOAD_RUN_MISSING] No `{MUTATION_OFFLOAD_WORKFLOW_FILE}` GitHub Actions run found for HEAD `{head_sha}`. Push branch to `origin` and wait for completion."
            ),
        );
        return Ok(true);
    };
    if !is_expected_mutation_offload_workflow(&run.workflow_name) {
        push_blocked_and_clear(
            ctx,
            findings,
            "MUTATION_OFFLOAD_WORKFLOW_MISMATCH",
            MUTATION_OFFLOAD_WORKFLOW_FILE,
            format!(
                "[MUTATION_OFFLOAD_WORKFLOW_MISMATCH] GitHub Actions run {} for `{head_sha}` belongs to workflow `{}` (expected `{MUTATION_OFFLOAD_WORKFLOW_NAME}`).",
                run.database_id, run.workflow_name
            ),
        );
        return Ok(true);
    }
    if run.status != "completed" {
        push_blocked_and_clear(
            ctx,
            findings,
            "MUTATION_OFFLOAD_RUN_PENDING",
            MUTATION_OFFLOAD_WORKFLOW_FILE,
            format!(
                "[MUTATION_OFFLOAD_RUN_PENDING] GitHub Actions run {} for `{head_sha}` is `{}` ({}). Wait for completion before auditing.",
                run.database_id, run.status, run.url
            ),
        );
        return Ok(true);
    }
    if run.conclusion != "success" {
        push_blocked_and_clear(
            ctx,
            findings,
            "MUTATION_OFFLOAD_RUN_FAILED",
            MUTATION_OFFLOAD_WORKFLOW_FILE,
            format!(
                "[MUTATION_OFFLOAD_RUN_FAILED] GitHub Actions run {} for `{head_sha}` ended with conclusion `{}` ({}).",
                run.database_id, run.conclusion, run.url
            ),
        );
        return Ok(true);
    }

    let tmp_dir = make_temp_download_dir(ctx.wt_id);
    fs::create_dir_all(&tmp_dir)?;
    let _cleanup = TempDirCleanupGuard(tmp_dir.clone());
    let artifact_name = mutation_ci_artifact_name(&head_sha);
    if let Err(err) = download_artifact(ctx.repo_root, run.database_id, &artifact_name, &tmp_dir) {
        push_blocked_and_clear(
            ctx,
            findings,
            "MUTATION_OFFLOAD_ARTIFACT_DOWNLOAD_FAILED",
            &artifact_name,
            format!("[MUTATION_OFFLOAD_ARTIFACT_DOWNLOAD_FAILED] {err}"),
        );
        return Ok(true);
    }

    let receipt_path = tmp_dir.join(MUTATION_CI_RECEIPT_FILENAME);
    let receipt_raw = match fs::read_to_string(&receipt_path) {
        Ok(raw) => raw,
        Err(err) => {
            push_blocked_and_clear(
                ctx,
                findings,
                "MUTATION_OFFLOAD_RECEIPT_INVALID",
                MUTATION_CI_RECEIPT_FILENAME,
                format!(
                    "[MUTATION_OFFLOAD_RECEIPT_INVALID] Missing `{MUTATION_CI_RECEIPT_FILENAME}` in artifact `{artifact_name}`: {err}"
                ),
            );
            return Ok(true);
        }
    };
    let receipt: MutationCiReceipt = match serde_json::from_str(&receipt_raw) {
        Ok(r) => r,
        Err(err) => {
            push_blocked_and_clear(
                ctx,
                findings,
                "MUTATION_OFFLOAD_RECEIPT_INVALID",
                MUTATION_CI_RECEIPT_FILENAME,
                format!(
                    "[MUTATION_OFFLOAD_RECEIPT_INVALID] Malformed `{MUTATION_CI_RECEIPT_FILENAME}` JSON: {err}"
                ),
            );
            return Ok(true);
        }
    };

    if !is_expected_mutation_offload_workflow(&receipt.workflow_name) {
        push_blocked_and_clear(
            ctx,
            findings,
            "MUTATION_OFFLOAD_WORKFLOW_MISMATCH",
            MUTATION_CI_RECEIPT_FILENAME,
            format!(
                "[MUTATION_OFFLOAD_WORKFLOW_MISMATCH] Receipt workflow_name `{}` != expected `{MUTATION_OFFLOAD_WORKFLOW_NAME}`.",
                receipt.workflow_name
            ),
        );
        return Ok(true);
    }

    let expectations = MutationOffloadExpectations {
        expected_repository: expected_repo,
        expected_run_id: run.database_id,
        expected_head_sha: head_sha.clone(),
        expected_diff_patch_sha256: expected_diff_sha,
        expected_policy_sha256: expected_policy_sha,
        expected_touched_rs: ctx.touched_rs.to_vec(),
        required_threshold: ctx.required_threshold,
    };
    if let Err(reason) = validate_mutation_ci_receipt(&receipt, &expectations) {
        push_blocked_and_clear(
            ctx,
            findings,
            "MUTATION_OFFLOAD_RECEIPT_REJECTED",
            MUTATION_CI_RECEIPT_FILENAME,
            reason,
        );
        return Ok(true);
    }

    if let Some(cp) = ctx.cache_path {
        let local_cache = MutationGateCacheReceipt {
            schema_version: MUTATION_CACHE_SCHEMA_VERSION.to_string(),
            wt_id: ctx.wt_id.to_string(),
            cache_key_sha256: ctx.cache_key_sha256.to_string(),
            touched_rs: ctx.touched_rs.to_vec(),
            baseline_ok: receipt.baseline_ok,
            passed: true,
            total_viable: receipt.total_viable,
            caught: receipt.caught,
            timeout: receipt.timeout,
            missed: receipt.missed,
            unviable: receipt.unviable,
            kill_rate: receipt.kill_rate,
            required_threshold: ctx.required_threshold,
            safety_branch_missed: Vec::new(),
            recorded_at: current_utc_rfc3339_stamp(),
        };
        save_verified_mutation_cache(cp, &local_cache)?;
    }

    let short_sha: String = head_sha.chars().take(12).collect();
    findings.push(AuditFinding {
        severity: FindingSeverity::Verified,
        rule_id: "DIFF_MUTATION_GATE_OFFLOAD_GHA_PASSED".to_string(),
        location: format!("crates/ ({} touched .rs)", ctx.touched_rs.len()),
        message: format!(
            "Diff mutation gate OFFLOAD GHA PASSED [run:{}, head:{short_sha}]: kill_rate={:.1}% >= {:.0}% (caught={}, timeout={}, missed={}, unviable={}) ({}).",
            run.database_id,
            receipt.kill_rate * 100.0,
            ctx.required_threshold * 100.0,
            receipt.caught,
            receipt.timeout,
            receipt.missed,
            receipt.unviable,
            run.url
        ),
        waiver_ticket: None,
    });
    Ok(true)
}

fn get_cli_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|idx| args.get(idx + 1))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Dispatches `--emit-mutation-ci-receipt` for GitHub Actions diff mutation offload (`SPEC_WT73` R2).
///
/// Returns `Ok(true)` if `--emit-mutation-ci-receipt` was handled, `Ok(false)` otherwise.
pub fn try_handle_mutation_offload_cli(repo: &RepoContext, args: &[String]) -> Result<bool> {
    if !args.iter().any(|a| a == "--emit-mutation-ci-receipt") {
        return Ok(false);
    }
    let output_rel = get_cli_flag_value(args, "--output")
        .unwrap_or_else(|| format!(".harness/{MUTATION_CI_RECEIPT_FILENAME}"));
    let output_path = if Path::new(&output_rel).is_absolute() {
        PathBuf::from(&output_rel)
    } else {
        repo.repo_root.join(&output_rel)
    };
    let receipt = emit_mutation_ci_receipt(&repo.repo_root, &repo.harness_flow_root, &output_path)?;
    println!(
        "✅ [MUTATION_CI_RECEIPT_EMITTED] path={} applicable={} passed={} kill_rate={:.1}% (caught={}, timeout={}, missed={}, unviable={})",
        output_path.display(),
        receipt.applicable,
        receipt.passed,
        receipt.kill_rate * 100.0,
        receipt.caught,
        receipt.timeout,
        receipt.missed,
        receipt.unviable
    );
    Ok(true)
}

fn run_ci_diff_mutation_eval(
    repo_root: &Path,
    policy: &MutationPolicySsot,
    diff_patch: &str,
    touched_rs: &[String],
) -> Result<MutationOutcomeEvaluation> {
    if let Err(missing_tools) = check_mutation_tools_available("cargo", "cargo") {
        anyhow::bail!("[MUTATION_CI_TOOLS_MISSING] {}", missing_tools.join(", "));
    }
    let cpu_count = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let env_opt = |k: &str| std::env::var(k).ok();
    let jobs = resolve_mutants_jobs(env_opt("HARNESS_MUTANTS_JOBS").as_deref(), cpu_count)?;
    let nextest_threads =
        resolve_nextest_test_threads(env_opt("NEXTEST_TEST_THREADS").as_deref(), cpu_count, jobs)?;
    let copy_target =
        parse_opt_in_copy_target_env(env_opt("HARNESS_MUTANTS_COPY_TARGET").as_deref())
            .map_err(|e| anyhow::anyhow!(e))?;
    let use_sccache = resolve_sccache_wrapper_mode(
        env_opt("HARNESS_MUTANTS_SCCACHE").as_deref(),
        is_program_on_path("sccache"),
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let full_override = parse_env_truthy(env_opt("HARNESS_MUTATION_FULL_SUITE").as_deref());
    let exclusions = resolve_dal_arid_exclusions(touched_rs, policy, full_override)
        .map_err(|e| anyhow::anyhow!(e))?;

    let harness_dir = repo_root.join(".harness");
    fs::create_dir_all(&harness_dir)?;
    let patch_path = harness_dir.join("wt_diff_ci.patch");
    fs::write(&patch_path, diff_patch)?;
    let out_dir = harness_dir.join("mutants_out_ci");

    let manifest_raw = fs::read_to_string(repo_root.join("Cargo.toml"))?;
    let has_nextest_profile = manifest_raw.contains("[profile.nextest]");
    let has_mutants_nextest_profile = fs::read_to_string(repo_root.join(".config/nextest.toml"))
        .is_ok_and(|raw| raw.contains("[profile.mutants]"));

    let mutant_files = if full_override {
        touched_rs.to_vec()
    } else {
        discover_mutant_files_from_list_json(
            repo_root,
            "cargo",
            &patch_path,
            &exclusions.exclude_globs,
            &exclusions.exclude_regexes,
            touched_rs,
        )
    };
    let target_filter = resolve_mutation_target_filter_for_repo(repo_root, touched_rs)?;
    let candidate_scoped = derive_scoped_nextest_filter(&mutant_files, full_override);
    let active_scoped = candidate_scoped.filter(|expr| {
        verify_scoped_filter_covers_all_modules(repo_root, "cargo", expr, target_filter)
    });
    let progress_path = resolve_mutation_progress_path(repo_root, "CI-OFFLOAD");

    let run_once = |filter: Option<&str>, examine_re: Option<&str>, skip_baseline: bool| {
        let opts = MutationInvocationOptions {
            examine_re,
            exclude_globs: &exclusions.exclude_globs,
            exclude_regexes: &exclusions.exclude_regexes,
            skip_baseline,
            copy_target,
            target_filter,
        };
        execute_cargo_mutants_once(
            repo_root,
            "CI-OFFLOAD",
            "cargo",
            &patch_path,
            &out_dir,
            progress_path.as_deref(),
            has_nextest_profile,
            has_mutants_nextest_profile,
            jobs,
            nextest_threads,
            filter,
            &opts,
            use_sccache,
            touched_rs,
        )
    };

    let first_attempt = run_once(active_scoped.as_deref(), None, false);
    let final_attempt = if active_scoped.is_some() {
        match first_attempt {
            Ok(Ok(pass1_eval)) => match decide_pass2_fallback(
                is_mutation_eval_passing(&pass1_eval),
                pass1_eval.timeout_saturated,
                pass1_eval.baseline_ok,
                pass1_eval.caught.saturating_add(pass1_eval.timeout),
                pass1_eval.missed,
                &pass1_eval.missed_details,
                touched_rs,
                policy,
            ) {
                Pass2Decision::SkipAlreadyPassing
                | Pass2Decision::SkipTimeoutSaturated
                | Pass2Decision::FailFastBudgetExceeded { .. } => Ok(Ok(pass1_eval)),
                Pass2Decision::RunTargetedCrateScoped {
                    target_re,
                    crate_filter,
                    skip_baseline,
                } => match run_once(crate_filter.as_deref(), Some(&target_re), skip_baseline) {
                    Ok(Ok(pass2_eval)) => {
                        match merge_scoped_and_targeted_fallback_eval(&pass1_eval, &pass2_eval) {
                            Ok(merged) => Ok(Ok(merged)),
                            Err(_) => run_once(None, None, false),
                        }
                    }
                    _ => run_once(None, None, false),
                },
                Pass2Decision::RunUnfilteredFallback => run_once(None, None, false),
            },
            Ok(Err(_)) | Err(_) => run_once(None, None, false),
        }
    } else {
        first_attempt
    };

    match final_attempt {
        Ok(Ok(eval)) => Ok(eval),
        Ok(Err(finding)) => anyhow::bail!("[{}] {}", finding.rule_id, finding.message),
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_github_ci_metadata(
    repo_root: &Path,
    head_sha: &str,
    is_github_actions: bool,
    env_repo: Option<&str>,
    env_workflow: Option<&str>,
    env_run_id: Option<&str>,
    env_run_attempt: Option<&str>,
    env_github_sha: Option<&str>,
) -> Result<(String, String, u64, u32)> {
    if let Some(gh_sha) = env_github_sha.map(str::trim).filter(|s| !s.is_empty())
        && !gh_sha.eq_ignore_ascii_case(head_sha)
    {
        anyhow::bail!(
            "[MUTATION_CI_GITHUB_SHA_MISMATCH] GITHUB_SHA `{gh_sha}` != local git HEAD `{head_sha}`."
        );
    }
    let repository = match env_repo
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        Some(r) => r,
        None => resolve_origin_repo_slug(repo_root)?,
    };
    let workflow_name = env_workflow
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| "Harness OS Diff Mutation Offload".to_string());
    let run_id = match env_run_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let parsed = raw.parse::<u64>().map_err(|_| {
                anyhow::anyhow!(
                    "[MUTATION_CI_INVALID_RUN_ID] GITHUB_RUN_ID `{raw}` is not a valid u64."
                )
            })?;
            if parsed == 0 {
                anyhow::bail!("[MUTATION_CI_INVALID_RUN_ID] GITHUB_RUN_ID must be > 0.");
            }
            parsed
        }
        None if is_github_actions => {
            anyhow::bail!(
                "[MUTATION_CI_INVALID_RUN_ID] GITHUB_RUN_ID is required when GITHUB_ACTIONS=true."
            );
        }
        None => 0,
    };
    let run_attempt = match env_run_attempt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let parsed = raw.parse::<u32>().map_err(|_| {
                anyhow::anyhow!(
                    "[MUTATION_CI_INVALID_RUN_ATTEMPT] GITHUB_RUN_ATTEMPT `{raw}` is not a valid u32."
                )
            })?;
            if parsed == 0 {
                anyhow::bail!("[MUTATION_CI_INVALID_RUN_ATTEMPT] GITHUB_RUN_ATTEMPT must be > 0.");
            }
            parsed
        }
        None => 1,
    };
    Ok((repository, workflow_name, run_id, run_attempt))
}

fn ci_env_applies_to_repo(repo_root: &Path, github_workspace: Option<&str>) -> bool {
    let Some(ws_raw) = github_workspace.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let ws_path = Path::new(ws_raw);
    let norm_repo = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let norm_ws = fs::canonicalize(ws_path).unwrap_or_else(|_| ws_path.to_path_buf());
    norm_repo == norm_ws
}

fn emit_mutation_ci_receipt(
    repo_root: &Path,
    control_plane_root: &Path,
    output_path: &Path,
) -> Result<MutationCiReceipt> {
    let head_sha = resolve_git_oid(repo_root, "HEAD")?;
    let branch_base_opt = resolve_git_branch_base(repo_root).map(|oid| oid.to_ascii_lowercase());
    let policy = load_mutation_policy_from_baseline(repo_root, control_plane_root)
        .map_err(|(code, msg)| anyhow::anyhow!("[{code}] {msg}"))?;
    let policy_sha256 = compute_policy_sha256_hex(&policy)?;
    let (diff_patch, touched_rs) = collect_crates_prod_rust_diff(repo_root)?;
    let diff_patch_sha256 = sha256_lf_hex(&diff_patch);
    let required_threshold = required_threshold_for_touched_rs(&touched_rs);

    let env_opt = |k: &str| std::env::var(k).ok();
    let use_ci_env = ci_env_applies_to_repo(repo_root, env_opt("GITHUB_WORKSPACE").as_deref());
    let ci_var = |k: &str| {
        if use_ci_env { env_opt(k) } else { None }
    };
    let is_gha = parse_env_truthy(ci_var("GITHUB_ACTIONS").as_deref());
    let (repository, workflow_name, run_id, run_attempt) = resolve_github_ci_metadata(
        repo_root,
        &head_sha,
        is_gha,
        ci_var("GITHUB_REPOSITORY").as_deref(),
        ci_var("GITHUB_WORKFLOW").as_deref(),
        ci_var("GITHUB_RUN_ID").as_deref(),
        ci_var("GITHUB_RUN_ATTEMPT").as_deref(),
        ci_var("GITHUB_SHA").as_deref(),
    )?;

    let applicable = !diff_patch.trim().is_empty() && !touched_rs.is_empty();
    let base_sha = match branch_base_opt {
        Some(oid) => oid,
        None if applicable => {
            anyhow::bail!(
                "[MUTATION_CI_MISSING_BASE_SHA] Could not resolve branch merge-base for non-empty crates diff at HEAD `{head_sha}`."
            );
        }
        None => head_sha.clone(),
    };

    let receipt = if !applicable {
        MutationCiReceipt {
            schema_version: MUTATION_CI_RECEIPT_SCHEMA_VERSION.to_string(),
            repository,
            workflow_name,
            run_id,
            run_attempt,
            head_sha,
            base_sha,
            diff_patch_sha256,
            policy_sha256,
            touched_rs,
            applicable: false,
            baseline_ok: true,
            total_viable: 0,
            caught: 0,
            timeout: 0,
            missed: 0,
            unviable: 0,
            kill_rate: 1.0,
            required_threshold,
            timeout_saturated: false,
            missed_details: Vec::new(),
            safety_branch_missed: Vec::new(),
            passed: true,
            emitted_at: current_utc_rfc3339_stamp(),
        }
    } else {
        let eval = run_ci_diff_mutation_eval(repo_root, &policy, &diff_patch, &touched_rs)?;
        let passed = is_mutation_eval_passing(&eval);
        MutationCiReceipt {
            schema_version: MUTATION_CI_RECEIPT_SCHEMA_VERSION.to_string(),
            repository,
            workflow_name,
            run_id,
            run_attempt,
            head_sha,
            base_sha,
            diff_patch_sha256,
            policy_sha256,
            touched_rs,
            applicable: true,
            baseline_ok: eval.baseline_ok,
            total_viable: eval.total_viable,
            caught: eval.caught,
            timeout: eval.timeout,
            missed: eval.missed,
            unviable: eval.unviable,
            kill_rate: eval.kill_rate,
            required_threshold: eval.required_threshold,
            timeout_saturated: eval.timeout_saturated,
            missed_details: eval.missed_details,
            safety_branch_missed: eval.safety_branch_missed,
            passed,
            emitted_at: current_utc_rfc3339_stamp(),
        }
    };

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&receipt)?;
    fs::write(output_path, format!("{json}\n"))?;

    if receipt.applicable && !receipt.passed {
        anyhow::bail!(
            "[MUTATION_CI_GATE_FAILED] Remote diff mutation gate failed: kill_rate={:.1}% < {:.0}% or safety_branch_missed={} or baseline_ok={} or timeout_saturated={}. Missed: {}",
            receipt.kill_rate * 100.0,
            receipt.required_threshold * 100.0,
            receipt.safety_branch_missed.len(),
            receipt.baseline_ok,
            receipt.timeout_saturated,
            receipt.missed_details.join(" ; ")
        );
    }
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_git_repo(tag: &str) -> Result<(PathBuf, String)> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nrh_wt73_offload_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join("crates/demo/src"))?;
        fs::create_dir_all(dir.join("harness/config"))?;
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/demo\"]\n",
        )?;
        fs::write(
            dir.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )?;
        fs::write(
            dir.join("crates/demo/src/lib.rs"),
            "pub fn v() -> i32 { 1 }\n",
        )?;
        let src_baseline = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../harness/config/lint_ssot_baseline.toml");
        fs::copy(
            src_baseline,
            dir.join("harness/config/lint_ssot_baseline.toml"),
        )?;

        let run_git = |args: &[&str]| -> Result<()> {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            Ok(())
        };
        run_git(&["init", "-b", "main"])?;
        run_git(&["config", "user.name", "Test"])?;
        run_git(&["config", "user.email", "test@example.com"])?;
        run_git(&[
            "remote",
            "add",
            "origin",
            "https://github.com/tandd1/harness-flow.git",
        ])?;
        run_git(&["add", "."])?;
        run_git(&["commit", "-m", "init"])?;
        let head = resolve_git_oid(&dir, "HEAD")?;
        Ok((dir, head))
    }

    #[test]
    fn test_wt73_mutation_offload_gate_fail_closed_and_pass_flow() -> Result<()> {
        // 1. LF normalization SHA-256 parity
        assert_eq!(sha256_lf_hex("a\r\nb\r\n"), sha256_lf_hex("a\nb\n"));

        let (dir, head_sha) = make_temp_git_repo("flow")?;
        let _cleanup = TempDirCleanupGuard(dir.clone());
        let policy = MutationPolicySsot::default();
        let policy_sha = compute_policy_sha256_hex(&policy)?;
        let diff_patch = "diff --git a/crates/demo/src/lib.rs b/crates/demo/src/lib.rs\n+pub fn v() -> i32 { 2 }\n";
        let diff_sha = sha256_lf_hex(diff_patch);
        let touched = vec!["crates/demo/src/lib.rs".to_string()];
        let cache_file = dir.join(".harness/cache_receipt.json");
        let per_file_cache = dir.join(".harness/per_file_cache.json");
        let cache_key = "1".repeat(64);

        let ctx = MutationOffloadCheckContext {
            repo_root: &dir,
            wt_id: "WT-73",
            touched_rs: &touched,
            diff_patch,
            policy: &policy,
            required_threshold: 0.75,
            cache_key_sha256: &cache_key,
            cache_path: Some(&cache_file),
            per_file_cache_path: Some(&per_file_cache),
        };

        let noop_query = |_: &Path, _: &str| -> Result<String> { Ok("[]".to_string()) };
        let noop_dl = |_: &Path, _: u64, _: &str, _: &Path| -> Result<()> { Ok(()) };

        // 2. Local / unset mode returns Ok(false) and adds 0 findings
        let mut findings = Vec::new();
        assert!(!try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            None,
            &noop_query,
            &noop_dl,
            &mut findings,
        )?);
        assert!(findings.is_empty());

        assert!(!try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("local"),
            &noop_query,
            &noop_dl,
            &mut findings,
        )?);
        assert!(findings.is_empty());

        // 3. Invalid mode fails closed and clears stale caches
        fs::create_dir_all(dir.join(".harness"))?;
        fs::write(&cache_file, "stale")?;
        fs::write(&per_file_cache, "stale")?;
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("invalid_runner"),
            &noop_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(
            findings.last().unwrap().rule_id,
            "MUTATION_OFFLOAD_INVALID_MODE"
        );
        assert!(!cache_file.exists());
        assert!(!per_file_cache.exists());

        // 4. Dirty docs file does NOT block, but dirty crates/ file DOES block
        fs::create_dir_all(dir.join("docs"))?;
        fs::write(dir.join("docs/note.md"), "ok\n")?;
        assert!(list_uncommitted_mutation_inputs(&dir)?.is_empty());
        fs::write(
            dir.join("crates/demo/src/lib.rs"),
            "pub fn v() -> i32 { 99 }\n",
        )?;
        assert_eq!(
            list_uncommitted_mutation_inputs(&dir)?,
            vec!["crates/demo/src/lib.rs".to_string()]
        );
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &noop_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_DIRTY_WORKTREE");

        // Restore clean crates/demo/src/lib.rs
        fs::write(
            dir.join("crates/demo/src/lib.rs"),
            "pub fn v() -> i32 { 1 }\n",
        )?;

        // 5. gh query error -> MUTATION_OFFLOAD_GH_ERROR
        findings.clear();
        let err_query = |_: &Path, _: &str| -> Result<String> { anyhow::bail!("gh offline") };
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("gha"),
            &err_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_GH_ERROR");

        // 6. No matching run (including empty headSha) -> MUTATION_OFFLOAD_RUN_MISSING
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &noop_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_RUN_MISSING");

        let empty_sha_query = |_: &Path, _: &str| -> Result<String> {
            Ok(r#"[{"databaseId":100,"status":"completed","conclusion":"success","headSha":"","url":"https://github.com/tandd1/harness-flow/actions/runs/100"}]"#.to_string())
        };
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &empty_sha_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_RUN_MISSING");

        // 7. Pending run -> MUTATION_OFFLOAD_RUN_PENDING
        let pending_json = format!(
            r#"[{{"databaseId":101,"status":"in_progress","conclusion":"","workflowName":"{MUTATION_OFFLOAD_WORKFLOW_NAME}","headSha":"{head_sha}","url":"https://github.com/tandd1/harness-flow/actions/runs/101"}}]"#
        );
        let pending_query = move |_: &Path, _: &str| -> Result<String> { Ok(pending_json.clone()) };
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &pending_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_RUN_PENDING");

        // 8. Failed run -> MUTATION_OFFLOAD_RUN_FAILED
        let failed_json = format!(
            r#"[{{"databaseId":102,"status":"completed","conclusion":"failure","workflowName":"{MUTATION_OFFLOAD_WORKFLOW_NAME}","headSha":"{head_sha}","url":"https://github.com/tandd1/harness-flow/actions/runs/102"}}]"#
        );
        let failed_query = move |_: &Path, _: &str| -> Result<String> { Ok(failed_json.clone()) };
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &failed_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_RUN_FAILED");

        // 9. Artifact download failure -> MUTATION_OFFLOAD_ARTIFACT_DOWNLOAD_FAILED
        let ok_json = format!(
            r#"[{{"databaseId":555,"status":"completed","conclusion":"success","workflowName":"{MUTATION_OFFLOAD_WORKFLOW_NAME}","headSha":"{head_sha}","url":"https://github.com/tandd1/harness-flow/actions/runs/555"}}]"#
        );
        let ok_query = move |_: &Path, _: &str| -> Result<String> { Ok(ok_json.clone()) };
        let err_dl = |_: &Path, _: u64, _: &str, _: &Path| -> Result<()> {
            anyhow::bail!("artifact expired")
        };
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &ok_query,
            &err_dl,
            &mut findings,
        )?);
        assert_eq!(
            findings[0].rule_id,
            "MUTATION_OFFLOAD_ARTIFACT_DOWNLOAD_FAILED"
        );

        // 10. Missing receipt file in artifact -> MUTATION_OFFLOAD_RECEIPT_INVALID
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &ok_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_RECEIPT_INVALID");

        // 11. Tampered receipt (wrong diff_patch_sha256) -> MUTATION_OFFLOAD_RECEIPT_REJECTED
        let mut receipt = MutationCiReceipt {
            schema_version: MUTATION_CI_RECEIPT_SCHEMA_VERSION.to_string(),
            repository: "tandd1/harness-flow".to_string(),
            workflow_name: "Harness OS Diff Mutation Offload".to_string(),
            run_id: 555,
            run_attempt: 1,
            head_sha: head_sha.clone(),
            base_sha: head_sha.clone(),
            diff_patch_sha256: "f".repeat(64),
            policy_sha256: policy_sha.clone(),
            touched_rs: touched.clone(),
            applicable: true,
            baseline_ok: true,
            total_viable: 10,
            caught: 9,
            timeout: 0,
            missed: 1,
            unviable: 0,
            kill_rate: 0.9,
            required_threshold: 0.75,
            timeout_saturated: false,
            missed_details: vec!["crates/demo/src/lib.rs:1:v".into()],
            safety_branch_missed: Vec::new(),
            passed: true,
            emitted_at: "epoch-1766640000Z".to_string(),
        };
        let tampered_raw = serde_json::to_string(&receipt)?;
        let tampered_dl = move |_: &Path, _: u64, _: &str, dest: &Path| -> Result<()> {
            fs::write(dest.join(MUTATION_CI_RECEIPT_FILENAME), &tampered_raw)?;
            Ok(())
        };
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &ok_query,
            &tampered_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_RECEIPT_REJECTED");

        // 12. Valid receipt -> DIFF_MUTATION_GATE_OFFLOAD_GHA_PASSED + local cache written
        receipt.diff_patch_sha256 = diff_sha;
        let valid_raw = serde_json::to_string(&receipt)?;
        let valid_dl = move |_: &Path, _: u64, _: &str, dest: &Path| -> Result<()> {
            fs::write(dest.join(MUTATION_CI_RECEIPT_FILENAME), &valid_raw)?;
            Ok(())
        };
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &ok_query,
            &valid_dl,
            &mut findings,
        )?);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, FindingSeverity::Verified);
        assert_eq!(findings[0].rule_id, "DIFF_MUTATION_GATE_OFFLOAD_GHA_PASSED");
        assert!(cache_file.is_file());
        let saved_cache: MutationGateCacheReceipt =
            serde_json::from_str(&fs::read_to_string(&cache_file)?)?;
        assert!(saved_cache.passed);
        assert_eq!(saved_cache.cache_key_sha256, cache_key);
        assert_eq!(saved_cache.caught, 9);

        // 13. CLI dispatch (`--emit-mutation-ci-receipt`) for non-applicable clean main repo
        assert!(ci_env_applies_to_repo(&dir, None));
        assert!(ci_env_applies_to_repo(&dir, Some(&dir.to_string_lossy())));
        assert!(!ci_env_applies_to_repo(
            &dir,
            Some(&std::env::temp_dir().to_string_lossy())
        ));
        let mut repo_ctx = RepoContext::from_repo_root(dir.clone());
        repo_ctx.harness_flow_root = dir.clone();
        assert!(!try_handle_mutation_offload_cli(&repo_ctx, &[])?);
        let out_rel = ".harness/test_emitted_receipt.json";
        assert!(try_handle_mutation_offload_cli(
            &repo_ctx,
            &[
                "--emit-mutation-ci-receipt".to_string(),
                "--output".to_string(),
                out_rel.to_string(),
            ],
        )?);
        let emitted: MutationCiReceipt =
            serde_json::from_str(&fs::read_to_string(dir.join(out_rel))?)?;
        assert_eq!(emitted.schema_version, MUTATION_CI_RECEIPT_SCHEMA_VERSION);
        assert_eq!(emitted.head_sha, head_sha);
        assert!(!emitted.applicable);
        assert!(emitted.passed);

        // 14. CI metadata fail-closed checks
        let (m_repo, m_wf, m_run_id, m_att) = resolve_github_ci_metadata(
            &dir,
            &head_sha,
            true,
            Some("Tandd1/Harness-Flow"),
            Some("Custom WF"),
            Some("4242"),
            Some("2"),
            Some(&head_sha),
        )?;
        assert_eq!(m_repo, "tandd1/harness-flow");
        assert_eq!(m_wf, "Custom WF");
        assert_eq!(m_run_id, 4242);
        assert_eq!(m_att, 2);
        assert!(
            resolve_github_ci_metadata(
                &dir,
                &head_sha,
                true,
                None,
                None,
                Some("42"),
                None,
                Some(&"0".repeat(40)),
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_CI_GITHUB_SHA_MISMATCH")
        );
        assert!(
            resolve_github_ci_metadata(&dir, &head_sha, true, None, None, None, None, None)
                .unwrap_err()
                .to_string()
                .contains("MUTATION_CI_INVALID_RUN_ID")
        );
        assert!(
            resolve_github_ci_metadata(&dir, &head_sha, false, None, None, Some("0"), None, None)
                .unwrap_err()
                .to_string()
                .contains("MUTATION_CI_INVALID_RUN_ID")
        );
        assert!(
            resolve_github_ci_metadata(
                &dir,
                &head_sha,
                false,
                None,
                None,
                Some("abc"),
                None,
                None,
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_CI_INVALID_RUN_ID")
        );
        assert!(
            resolve_github_ci_metadata(&dir, &head_sha, false, None, None, None, Some("0"), None,)
                .unwrap_err()
                .to_string()
                .contains("MUTATION_CI_INVALID_RUN_ATTEMPT")
        );
        assert!(
            resolve_github_ci_metadata(
                &dir,
                &head_sha,
                false,
                None,
                None,
                None,
                Some("bad"),
                None,
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_CI_INVALID_RUN_ATTEMPT")
        );
        Ok(())
    }

    #[test]
    fn test_wt73_offload_gate_boundary_and_safety_branch_killers() -> Result<()> {
        let (dir, head_sha) = make_temp_git_repo("killers")?;
        let _cleanup = TempDirCleanupGuard(dir.clone());

        // 1. Kill `TempDirCleanupGuard::drop` mutant (`()`): verify directory is deleted on drop.
        let ephem = make_temp_download_dir("WT-73-DROP");
        assert!(ephem.starts_with(std::env::temp_dir()));
        assert!(
            ephem
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.contains("nrh_gha_mutation_offload_WT_73_DROP_"))
        );
        fs::create_dir_all(&ephem)?;
        assert!(ephem.exists());
        {
            let _guard = TempDirCleanupGuard(ephem.clone());
            assert!(ephem.exists());
        }
        assert!(!ephem.exists());

        // 2. Kill `resolve_mutants_scratch_tmp_dir` boundary check: must be outside repo_root.
        let scratch = resolve_mutants_scratch_tmp_dir(&dir, "WT-73");
        assert!(!scratch.starts_with(&dir));

        // 3. Kill `list_uncommitted_mutation_inputs` `||` -> `&&` mutants for every watched path.
        let watched_paths = [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".config/nextest.toml",
            "harness/config/lint_ssot_baseline.toml",
            ".cargo/config.toml",
        ];
        for rel in watched_paths {
            let full = dir.join(rel);
            let backup = fs::read(&full).ok();
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&full, "# dirty-test\n")?;
            let dirty = list_uncommitted_mutation_inputs(&dir)?;
            assert!(
                dirty.iter().any(|p| p == rel),
                "expected `{rel}` in dirty mutation inputs, got {dirty:?}"
            );
            if let Some(prev) = backup {
                fs::write(&full, prev)?;
            } else {
                fs::remove_file(&full)?;
            }
        }
        assert!(list_uncommitted_mutation_inputs(&dir)?.is_empty());

        // 4. Kill safety-branch mutant on `try_run_github_actions_mutation_offload_with_runner`:
        //    non-empty DIFFERENT headSha MUST NOT match (`&&` -> `||` would wrongly accept it!).
        let policy = MutationPolicySsot::default();
        let diff_patch = "diff --git a/crates/demo/src/lib.rs b/crates/demo/src/lib.rs\n+pub fn v() -> i32 { 2 }\n";
        let touched = vec!["crates/demo/src/lib.rs".to_string()];
        let cache_key = "2".repeat(64);
        let ctx = MutationOffloadCheckContext {
            repo_root: &dir,
            wt_id: "WT-73",
            touched_rs: &touched,
            diff_patch,
            policy: &policy,
            required_threshold: 0.75,
            cache_key_sha256: &cache_key,
            cache_path: None,
            per_file_cache_path: None,
        };
        let wrong_sha = if head_sha.starts_with('0') {
            "f".repeat(40)
        } else {
            "0".repeat(40)
        };
        let wrong_sha_json = format!(
            r#"[{{"databaseId":777,"status":"completed","conclusion":"success","headSha":"{wrong_sha}","url":"https://github.com/tandd1/harness-flow/actions/runs/777"}}]"#
        );
        let wrong_sha_query =
            move |_: &Path, _: &str| -> Result<String> { Ok(wrong_sha_json.clone()) };
        let noop_dl = |_: &Path, _: u64, _: &str, _: &Path| -> Result<()> { Ok(()) };
        let mut findings = Vec::new();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &wrong_sha_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_RUN_MISSING");

        // 5. Kill `resolve_github_ci_metadata` whitespace-only `GITHUB_SHA` filter branch.
        let (repo_slug, wf, run_id, att) = resolve_github_ci_metadata(
            &dir,
            &head_sha,
            false,
            None,
            None,
            None,
            None,
            Some("   "),
        )?;
        assert_eq!(repo_slug, "tandd1/harness-flow");
        assert!(!wf.is_empty());
        assert_eq!(run_id, 0);
        assert_eq!(att, 1);

        // 6. Workflow-name parity fail-closed checks (both GHA run metadata and receipt JSON).
        let wrong_wf_json = format!(
            r#"[{{"databaseId":888,"status":"completed","conclusion":"success","workflowName":"Other CI Workflow","headSha":"{head_sha}","url":"https://github.com/tandd1/harness-flow/actions/runs/888"}}]"#
        );
        let wrong_wf_query =
            move |_: &Path, _: &str| -> Result<String> { Ok(wrong_wf_json.clone()) };
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &wrong_wf_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_WORKFLOW_MISMATCH");

        let ok_wf_json = format!(
            r#"[{{"databaseId":889,"status":"completed","conclusion":"success","workflowName":"{MUTATION_OFFLOAD_WORKFLOW_NAME}","headSha":"{head_sha}","url":"https://github.com/tandd1/harness-flow/actions/runs/889"}}]"#
        );
        let ok_wf_query = move |_: &Path, _: &str| -> Result<String> { Ok(ok_wf_json.clone()) };
        let forged_wf_receipt = MutationCiReceipt {
            schema_version: MUTATION_CI_RECEIPT_SCHEMA_VERSION.to_string(),
            repository: "tandd1/harness-flow".to_string(),
            workflow_name: "Forged Workflow".to_string(),
            run_id: 889,
            run_attempt: 1,
            head_sha: head_sha.clone(),
            base_sha: head_sha,
            diff_patch_sha256: sha256_lf_hex(diff_patch),
            policy_sha256: compute_policy_sha256_hex(&policy)?,
            touched_rs: touched.clone(),
            applicable: true,
            baseline_ok: true,
            total_viable: 10,
            caught: 9,
            timeout: 0,
            missed: 1,
            unviable: 0,
            kill_rate: 0.9,
            required_threshold: 0.75,
            timeout_saturated: false,
            missed_details: vec!["crates/demo/src/lib.rs:1:v".into()],
            safety_branch_missed: Vec::new(),
            passed: true,
            emitted_at: "epoch-1766640000Z".to_string(),
        };
        let forged_wf_raw = serde_json::to_string(&forged_wf_receipt)?;
        let forged_wf_dl = move |_: &Path, _: u64, _: &str, dest: &Path| -> Result<()> {
            fs::write(dest.join(MUTATION_CI_RECEIPT_FILENAME), &forged_wf_raw)?;
            Ok(())
        };
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &ok_wf_query,
            &forged_wf_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_WORKFLOW_MISMATCH");

        Ok(())
    }
}
