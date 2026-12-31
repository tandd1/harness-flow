//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Fail-closed GitHub Actions diff mutation offload verifier (`HARNESS_MUTATION_OFFLOAD=github_actions`) and Pure-Rust CI receipt emitter (`--emit-mutation-ci-receipt`)
//! @q2_coupling: Upstream(mutation_freeze_gate.rs, lifecycle.rs) -> Downstream(harness_core_pure::{mutation_offload, mutation_policy}, mutation_freeze_gate, ast_policy_gate, universal_gates, gh CLI, git)
//! @q3_bounds: Exact HEAD SHA + LF-normalized diff SHA-256 + MutationPolicySsot SHA-256 + run_id + repository binding; dirty worktree rejected fail-closed; local verified cache written only after full re-verification
//! @q4_test: crates/nautilus-rust-harness/src/mutation_offload_gate.rs::test_wt73_mutation_offload_gate_fail_closed_and_pass_flow

use crate::ast_policy_gate::{
    PerFileRawCounts, compute_workspace_env_fingerprint_sha256,
    extract_per_file_counts_from_mutants_out, load_per_file_mutation_cache,
    save_per_file_mutation_cache,
};
use crate::config::RepoContext;
use crate::learning_loop_engine::write_file_atomic;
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
use crate::process_io::TempDirCleanupGuard;
use crate::universal_gates::{AuditFinding, FindingSeverity, resolve_git_branch_base};
use crate::vault_crypto::compute_sha256_hex;
use anyhow::{Context, Result};
use harness_core_pure::mutation_offload::{
    CachedFileMutationSummary, MAX_MUTATION_SHARDS, MUTATION_CI_RECEIPT_FILENAME,
    MUTATION_CI_RECEIPT_SCHEMA_VERSION, MUTATION_OFFLOAD_WORKFLOW_FILE,
    MUTATION_OFFLOAD_WORKFLOW_NAME, MUTATION_SHARD_RECEIPT_SCHEMA_VERSION, MutationCiReceipt,
    MutationOffloadExpectations, MutationOffloadMode, MutationOffloadTelemetry,
    MutationShardReceipt, MutationShardSpec, ShardFileCounts, canonical_mutation_policy_payload,
    is_expected_mutation_offload_workflow, merge_mutation_shard_receipts,
    mutation_ci_artifact_name, normalize_github_repo_slug, parse_mutation_offload_mode,
    parse_shard_spec, plan_mutation_shard_count, validate_mutation_ci_receipt,
};
use harness_core_pure::mutation_policy::{
    MutationPolicySsot, Pass2Decision, decide_pass2_fallback, parse_opt_in_copy_target_env,
    resolve_dal_arid_exclusions, resolve_sccache_wrapper_mode,
};
use harness_core_pure::policy_graduation::{
    PER_FILE_MUTATION_CACHE_SCHEMA_VERSION, PerFileMutationCache, PerFileMutationEntry,
    select_reusable_per_file_entries, split_unified_diff_by_file,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MUTATION_SHARD_PLAN_SCHEMA_VERSION: &str = "1.0.0";
const CI_PER_FILE_CACHE_WT_ID: &str = "CI-OFFLOAD";
const ANCESTOR_FAST_SKIP_MAX_DEPTH: usize = 5;
const MUTATION_OFFLOAD_TELEMETRY_REL_PATH: &str = ".harness/mutation_offload_telemetry.json";
const MUTATION_OFFLOAD_TELEMETRY_SCHEMA_VERSION: &str = "1.0.0";

/// Deterministic matrix shard plan emitted by `--plan-mutation-shards` (`SPEC_WT74A` R2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MutationShardPlan {
    /// Plan schema version (`1.0.0`).
    pub schema_version: String,
    /// Exact 40-hex lowercase commit SHA planned.
    pub head_sha: String,
    /// Exact 40-hex lowercase branch merge-base SHA.
    pub base_sha: String,
    /// Lowercase 64-hex SHA-256 of the full LF-normalized `crates/` production `.rs` diff patch.
    pub diff_patch_sha256: String,
    /// Lowercase 64-hex SHA-256 of canonical serialized [`MutationPolicySsot`].
    pub policy_sha256: String,
    /// Lowercase 64-hex SHA-256 of workspace environment + integration tests fingerprint.
    pub workspace_env_sha256: String,
    /// Full sorted production `.rs` files in the diff.
    pub touched_rs: Vec<String>,
    /// True when production `.rs` diff is non-empty.
    pub applicable: bool,
    /// Total viable mutants discovered for `files_to_mutate`.
    pub total_mutants: usize,
    /// Number of parallel matrix shards (`1..=MAX_MUTATION_SHARDS`).
    pub shard_total: usize,
    /// Zero-based shard indices (`0..shard_total`) for GitHub Actions `matrix.shard`.
    pub shard_indices: Vec<usize>,
    /// Touched `.rs` files satisfied via verified per-file cache hits.
    pub cache_hit_files: Vec<String>,
    /// Touched `.rs` files requiring live mutation in CI.
    pub cache_miss_files: Vec<String>,
    /// Sorted subset of `touched_rs` to mutate live (equal to `cache_miss_files`).
    pub files_to_mutate: Vec<String>,
    /// Verified cached per-file mutation entries merged during `--merge-mutation-ci-receipts`.
    pub reusable_entries: Vec<PerFileMutationEntry>,
    /// Current SHA-256 blob hashes for every file in `touched_rs`.
    pub blob_hashes: BTreeMap<String, String>,
    /// Current SHA-256 diff-hunk hashes for every file in `touched_rs`.
    pub hunk_hashes: BTreeMap<String, String>,
}

/// Learning-loop ROI telemetry persisted locally on verified GHA offload PASS (`SPEC_WT74A` R4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MutationOffloadTelemetryRecord {
    /// Telemetry schema version (`1.0.0`).
    pub schema_version: String,
    /// Worktree identifier.
    pub wt_id: String,
    /// Local HEAD SHA audited.
    pub head_sha: String,
    /// Commit SHA of the verified GitHub Actions run (equals `head_sha` or identical-diff ancestor).
    pub resolved_run_head_sha: String,
    /// Verified GitHub Actions run ID.
    pub run_id: u64,
    /// Number of parallel matrix shards merged.
    pub shard_total: u32,
    /// Number of touched `.rs` files satisfied via per-file cache hit.
    pub cache_hit_files: usize,
    /// Number of touched `.rs` files mutated live in CI.
    pub cache_miss_files: usize,
    /// Wall-clock shard duration in seconds reported by the receipt.
    pub elapsed_secs: u64,
    /// True when resolved via fail-closed identical-diff ancestor fast-skip.
    pub fast_skipped: bool,
    /// Total viable mutants verified.
    pub total_viable: usize,
    /// Caught mutants verified.
    pub caught: usize,
    /// Timed-out mutants verified.
    pub timeout: usize,
    /// Missed mutants verified.
    pub missed: usize,
    /// Verified kill rate in `[0.0, 1.0]`.
    pub kill_rate: f64,
    /// UTC timestamp when recorded.
    pub recorded_at: String,
}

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

fn list_recent_ancestor_commits(repo_root: &Path, max_depth: usize) -> Vec<String> {
    let limit = max_depth.clamp(1, 16).to_string();
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-list", "--max-count", &limit, "HEAD"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn collect_crates_prod_rust_diff_at_rev(
    repo_root: &Path,
    base_ref: &str,
    rev: &str,
) -> Result<(String, Vec<String>)> {
    let range = format!("{base_ref}...{rev}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["diff", "--unified=3", &range, "--", "crates/"])
        .output()
        .with_context(|| format!("Failed executing `git diff {range} -- crates/`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("`git diff {range} -- crates/` failed: {}", stderr.trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut combined_diff = String::new();
    let mut touched_files = BTreeSet::new();
    let mut keep_current = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git a/") {
            let b_path = rest
                .split(" b/")
                .nth(1)
                .unwrap_or("")
                .trim()
                .replace('\\', "/");
            keep_current = b_path.starts_with("crates/")
                && b_path.ends_with(".rs")
                && !b_path.contains("/tests/");
            if keep_current {
                touched_files.insert(b_path);
            }
        }
        if keep_current {
            combined_diff.push_str(line);
            combined_diff.push('\n');
        }
    }
    Ok((combined_diff, touched_files.into_iter().collect()))
}

fn persist_mutation_offload_telemetry(
    repo_root: &Path,
    record: &MutationOffloadTelemetryRecord,
) -> Result<()> {
    let dest = repo_root.join(MUTATION_OFFLOAD_TELEMETRY_REL_PATH);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let payload = serde_json::to_string_pretty(record)?;
    write_file_atomic(&dest, format!("{payload}\n").as_bytes())
}

fn parse_matching_gh_run(runs_json: &str, target_sha: &str) -> Result<Option<GhRunListItem>> {
    let runs: Vec<GhRunListItem> = serde_json::from_str(runs_json)
        .map_err(|err| anyhow::anyhow!("Invalid JSON from `gh run list`: {err}"))?;
    let matching: Vec<GhRunListItem> = runs
        .into_iter()
        .filter(|r| !r.head_sha.is_empty() && r.head_sha.eq_ignore_ascii_case(target_sha))
        .collect();
    if let Some(passed) = matching.iter().find(|r| {
        r.status.eq_ignore_ascii_case("completed") && r.conclusion.eq_ignore_ascii_case("success")
    }) {
        return Ok(Some(passed.clone()));
    }
    if let Some(non_cancelled) = matching.iter().find(|r| {
        !r.conclusion.eq_ignore_ascii_case("cancelled")
            && !r.status.eq_ignore_ascii_case("cancelled")
    }) {
        return Ok(Some(non_cancelled.clone()));
    }
    Ok(matching.into_iter().next())
}

fn try_run_github_actions_mutation_offload_with_runner(
    ctx: &MutationOffloadCheckContext<'_>,
    mode_raw: Option<&str>,
    query_runs: RunQueryFn<'_>,
    download_artifact: ArtifactDownloadFn<'_>,
    findings: &mut Vec<AuditFinding>,
) -> Result<bool> {
    let mode_unset = mode_raw.map(str::trim).filter(|s| !s.is_empty()).is_none();
    if mode_unset && !ctx.touched_rs.is_empty() {
        let workflow_path = ctx
            .repo_root
            .join(".github")
            .join("workflows")
            .join(MUTATION_OFFLOAD_WORKFLOW_FILE);
        let workflow_present = match fs::metadata(&workflow_path) {
            Ok(meta) => meta.is_file(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                push_blocked_and_clear(
                    ctx,
                    findings,
                    "MUTATION_OFFLOAD_MODE_UNSET",
                    "HARNESS_MUTATION_OFFLOAD",
                    format!(
                        "[MUTATION_OFFLOAD_MODE_UNSET] Failed inspecting `{}`: {err}",
                        workflow_path.display()
                    ),
                );
                return Ok(true);
            }
        };
        if workflow_present {
            push_blocked_and_clear(
                ctx,
                findings,
                "MUTATION_OFFLOAD_MODE_UNSET",
                "HARNESS_MUTATION_OFFLOAD",
                format!(
                    "[MUTATION_OFFLOAD_MODE_UNSET] `.github/workflows/{MUTATION_OFFLOAD_WORKFLOW_FILE}` is configured for this repo; explicitly set `HARNESS_MUTATION_OFFLOAD=github_actions` (recommended, ~8 min CI) or `HARNESS_MUTATION_OFFLOAD=local` (~65 min local) instead of silently defaulting to local."
                ),
            );
            return Ok(true);
        }
    }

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
    let head_match = match parse_matching_gh_run(&runs_json, &head_sha) {
        Ok(m) => m,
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

    // GAP-S1 fail-closed ancestor fast-skip: when HEAD is a docs/attestation-only commit skipped by
    // workflow `paths:` filter, search contiguous ancestors ONLY while their crates/ prod .rs diff
    // yields the EXACT same `diff_patch_sha256` and `touched_rs`.
    let mut resolved_sha = head_sha.clone();
    let mut fast_skipped = false;
    let mut base_unresolved = false;
    let matching_run = if let Some(run) = head_match {
        Some(run)
    } else if let Some(base_ref) = resolve_git_branch_base(ctx.repo_root) {
        let mut found = None;
        for ancestor_sha in
            list_recent_ancestor_commits(ctx.repo_root, ANCESTOR_FAST_SKIP_MAX_DEPTH)
        {
            let Ok((anc_diff, anc_touched)) =
                collect_crates_prod_rust_diff_at_rev(ctx.repo_root, &base_ref, &ancestor_sha)
            else {
                break;
            };
            if sha256_lf_hex(&anc_diff) != expected_diff_sha || anc_touched != ctx.touched_rs {
                // Hard fail-closed stop: never skip past a commit that altered production Rust code.
                break;
            }
            let Ok(anc_runs_json) = query_runs(ctx.repo_root, &ancestor_sha) else {
                break;
            };
            if let Ok(Some(anc_run)) = parse_matching_gh_run(&anc_runs_json, &ancestor_sha) {
                resolved_sha = ancestor_sha;
                fast_skipped = true;
                found = Some(anc_run);
                break;
            }
        }
        found
    } else {
        base_unresolved = true;
        None
    };

    let Some(run) = matching_run else {
        let base_note = if base_unresolved {
            " Ancestor fast-skip stopped fail-closed: git branch merge-base unresolved (refusing to substitute `main`)."
        } else {
            ""
        };
        push_blocked_and_clear(
            ctx,
            findings,
            "MUTATION_OFFLOAD_RUN_MISSING",
            MUTATION_OFFLOAD_WORKFLOW_FILE,
            format!(
                "[MUTATION_OFFLOAD_RUN_MISSING] No `{MUTATION_OFFLOAD_WORKFLOW_FILE}` GitHub Actions run found for HEAD `{head_sha}`.{base_note} Push branch to `origin` and wait for completion."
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
                "[MUTATION_OFFLOAD_WORKFLOW_MISMATCH] GitHub Actions run {} for `{resolved_sha}` belongs to workflow `{}` (expected `{MUTATION_OFFLOAD_WORKFLOW_NAME}`).",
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
                "[MUTATION_OFFLOAD_RUN_PENDING] GitHub Actions run {} for `{resolved_sha}` is `{}` ({}). Wait for completion before auditing.",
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
                "[MUTATION_OFFLOAD_RUN_FAILED] GitHub Actions run {} for `{resolved_sha}` ended with conclusion `{}` ({}).",
                run.database_id, run.conclusion, run.url
            ),
        );
        return Ok(true);
    }

    let tmp_dir = make_temp_download_dir(ctx.wt_id);
    fs::create_dir_all(&tmp_dir)?;
    let _cleanup = TempDirCleanupGuard::new(tmp_dir.clone(), None);
    let artifact_name = mutation_ci_artifact_name(&resolved_sha);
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
        expected_head_sha: resolved_sha.clone(),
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

    let recorded_at = current_utc_rfc3339_stamp();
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
            recorded_at: recorded_at.clone(),
        };
        save_verified_mutation_cache(cp, &local_cache)?;
    }

    let (shard_total, cache_hit_files, cache_miss_files, elapsed_secs) =
        if let Some(t) = &receipt.telemetry {
            (
                t.shard_total.max(1),
                t.cache_hit_files,
                t.cache_miss_files,
                t.elapsed_secs,
            )
        } else {
            (1, 0, ctx.touched_rs.len(), 0)
        };
    let telemetry_record = MutationOffloadTelemetryRecord {
        schema_version: MUTATION_OFFLOAD_TELEMETRY_SCHEMA_VERSION.to_string(),
        wt_id: ctx.wt_id.to_string(),
        head_sha,
        resolved_run_head_sha: resolved_sha.clone(),
        run_id: run.database_id,
        shard_total,
        cache_hit_files,
        cache_miss_files,
        elapsed_secs,
        fast_skipped,
        total_viable: receipt.total_viable,
        caught: receipt.caught,
        timeout: receipt.timeout,
        missed: receipt.missed,
        kill_rate: receipt.kill_rate,
        recorded_at,
    };
    persist_mutation_offload_telemetry(ctx.repo_root, &telemetry_record)?;

    let short_sha: String = resolved_sha.chars().take(12).collect();
    findings.push(AuditFinding {
        severity: FindingSeverity::Verified,
        rule_id: "DIFF_MUTATION_GATE_OFFLOAD_GHA_PASSED".to_string(),
        location: format!("crates/ ({} touched .rs)", ctx.touched_rs.len()),
        message: format!(
            "Diff mutation gate OFFLOAD GHA PASSED [run:{}, head:{short_sha}, shards:{shard_total}, cache_hits:{cache_hit_files}, elapsed:{elapsed_secs}s, fast_skipped:{fast_skipped}]: kill_rate={:.1}% >= {:.0}% (caught={}, timeout={}, missed={}, unviable={}) ({}).",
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

fn resolve_repo_rel_or_abs(repo_root: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        repo_root.join(p)
    }
}

/// Dispatches `--plan-mutation-shards`, `--emit-mutation-ci-receipt`, and `--merge-mutation-ci-receipts`
/// for GitHub Actions diff mutation offload (`SPEC_WT73` R2, `SPEC_WT74A` R2).
pub fn try_handle_mutation_offload_cli(repo: &RepoContext, args: &[String]) -> Result<bool> {
    if args.iter().any(|a| a == "--plan-mutation-shards") {
        let max_shards = match get_cli_flag_value(args, "--max-shards") {
            Some(raw) => raw.parse::<usize>().map_err(|_| {
                anyhow::anyhow!("[MUTATION_PLAN_INVALID_MAX_SHARDS] Invalid --max-shards `{raw}`.")
            })?,
            None => 6,
        };
        let per_file_cache_path = get_cli_flag_value(args, "--per-file-cache")
            .map(|p| resolve_repo_rel_or_abs(&repo.repo_root, &p));
        let output_rel = get_cli_flag_value(args, "--output")
            .unwrap_or_else(|| ".harness/mutation_plan.json".to_string());
        let output_path = resolve_repo_rel_or_abs(&repo.repo_root, &output_rel);
        let plan = plan_mutation_shards_for_ci(
            &repo.repo_root,
            &repo.harness_flow_root,
            max_shards,
            per_file_cache_path.as_deref(),
            &output_path,
        )?;
        println!(
            "✅ [MUTATION_SHARDS_PLANNED] path={} applicable={} total_mutants={} shard_total={} cache_hits={} cache_misses={}",
            output_path.display(),
            plan.applicable,
            plan.total_mutants,
            plan.shard_total,
            plan.cache_hit_files.len(),
            plan.cache_miss_files.len()
        );
        return Ok(true);
    }

    if args.iter().any(|a| a == "--merge-mutation-ci-receipts") {
        let shards_dir_raw = get_cli_flag_value(args, "--shards-dir").ok_or_else(|| {
            anyhow::anyhow!("[MUTATION_MERGE_MISSING_SHARDS_DIR] Missing required --shards-dir.")
        })?;
        let shards_dir = resolve_repo_rel_or_abs(&repo.repo_root, &shards_dir_raw);
        let plan_path = get_cli_flag_value(args, "--plan")
            .map(|p| resolve_repo_rel_or_abs(&repo.repo_root, &p));
        let per_file_cache_out = get_cli_flag_value(args, "--per-file-cache-out")
            .map(|p| resolve_repo_rel_or_abs(&repo.repo_root, &p));
        let output_rel = get_cli_flag_value(args, "--output")
            .unwrap_or_else(|| format!(".harness/{MUTATION_CI_RECEIPT_FILENAME}"));
        let output_path = resolve_repo_rel_or_abs(&repo.repo_root, &output_rel);
        let receipt = merge_mutation_ci_receipts_on_disk(
            &repo.repo_root,
            &repo.harness_flow_root,
            &shards_dir,
            plan_path.as_deref(),
            per_file_cache_out.as_deref(),
            &output_path,
        )?;
        println!(
            "✅ [MUTATION_CI_RECEIPT_MERGED] path={} applicable={} passed={} kill_rate={:.1}% (caught={}, timeout={}, missed={}, unviable={})",
            output_path.display(),
            receipt.applicable,
            receipt.passed,
            receipt.kill_rate * 100.0,
            receipt.caught,
            receipt.timeout,
            receipt.missed,
            receipt.unviable
        );
        return Ok(true);
    }

    if !args.iter().any(|a| a == "--emit-mutation-ci-receipt") {
        return Ok(false);
    }
    let output_rel = get_cli_flag_value(args, "--output")
        .unwrap_or_else(|| format!(".harness/{MUTATION_CI_RECEIPT_FILENAME}"));
    let output_path = resolve_repo_rel_or_abs(&repo.repo_root, &output_rel);
    if let Some(shard_raw) = get_cli_flag_value(args, "--shard") {
        let plan_path = get_cli_flag_value(args, "--plan")
            .map(|p| resolve_repo_rel_or_abs(&repo.repo_root, &p));
        let shard_receipt = emit_mutation_shard_receipt(
            &repo.repo_root,
            &repo.harness_flow_root,
            &shard_raw,
            plan_path.as_deref(),
            &output_path,
        )?;
        println!(
            "✅ [MUTATION_SHARD_RECEIPT_EMITTED] shard={}/{} path={} applicable={} baseline_ok={} elapsed={}s (caught={}, timeout={}, missed={}, unviable={})",
            shard_receipt.shard_index,
            shard_receipt.shard_total,
            output_path.display(),
            shard_receipt.applicable,
            shard_receipt.baseline_ok,
            shard_receipt.elapsed_secs,
            shard_receipt.caught,
            shard_receipt.timeout,
            shard_receipt.missed,
            shard_receipt.unviable
        );
        return Ok(true);
    }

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

fn raw_counts_to_shard_map(
    raw: BTreeMap<String, PerFileRawCounts>,
) -> BTreeMap<String, ShardFileCounts> {
    raw.into_iter()
        .map(|(k, v)| {
            (
                k,
                ShardFileCounts {
                    caught: v.caught,
                    timeout: v.timeout,
                    missed: v.missed,
                    unviable: v.unviable,
                },
            )
        })
        .collect()
}

fn merge_pass1_and_pass2_per_file_counts(
    pass1: &BTreeMap<String, ShardFileCounts>,
    pass2: &BTreeMap<String, ShardFileCounts>,
) -> BTreeMap<String, ShardFileCounts> {
    let mut merged = pass1.clone();
    for (rel, p2) in pass2 {
        let Some(p1) = merged.get_mut(rel) else {
            // Fail-closed: unexpected file in Pass-2 cannot be trusted for per-file cache reuse.
            continue;
        };
        let p2_viable = p2
            .caught
            .saturating_add(p2.timeout)
            .saturating_add(p2.missed);
        if p2_viable <= p1.missed {
            p1.caught = p1.caught.saturating_add(p2.caught);
            p1.timeout = p1.timeout.saturating_add(p2.timeout);
            p1.unviable = p1.unviable.saturating_add(p2.unviable);
            p1.missed = p1
                .missed
                .saturating_sub(p2.caught.saturating_add(p2.timeout));
        } else {
            // Conservative: mark file with missed > 0 so it will not be falsely cached.
            p1.missed = p1.missed.max(p2.missed.max(1));
        }
    }
    merged
}

fn build_exact_missed_mutants_regex(
    missed_lines: &[String],
    expected_missed: usize,
    max_regex_len: usize,
) -> Option<String> {
    if expected_missed == 0 || missed_lines.len() != expected_missed {
        return None;
    }
    let mut terms = Vec::with_capacity(missed_lines.len());
    for raw in missed_lines {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut escaped = String::with_capacity(trimmed.len() + 16);
        escaped.push('^');
        for ch in trimmed.chars() {
            if matches!(
                ch,
                '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
            ) {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        escaped.push('$');
        terms.push(escaped);
    }
    let joined = terms.join("|");
    (joined.len() <= max_regex_len).then_some(joined)
}

fn read_exact_missed_mutants_regex_from_out_dir(
    out_dir: &Path,
    expected_missed: usize,
    max_regex_len: usize,
) -> Option<String> {
    let nested = out_dir.join("mutants.out").join("missed.txt");
    let path = if nested.is_file() {
        nested
    } else {
        out_dir.join("missed.txt")
    };
    let raw = fs::read_to_string(path).ok()?;
    let lines: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    build_exact_missed_mutants_regex(&lines, expected_missed, max_regex_len)
}

fn count_viable_mutants_from_list_json(
    repo_root: &Path,
    mutants_program: &str,
    patch_path: &Path,
    exclude_globs: &[String],
    exclude_regexes: &[String],
) -> Result<usize> {
    let patch_arg = patch_path.to_str().unwrap_or(".harness/wt_diff_plan.patch");
    let mut args = vec![
        "mutants".to_string(),
        "--list".to_string(),
        "--json".to_string(),
        "--in-diff".to_string(),
        patch_arg.to_string(),
    ];
    for g in exclude_globs
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--exclude".to_string());
        args.push(g.to_string());
    }
    for r in exclude_regexes
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--exclude-re".to_string());
        args.push(r.to_string());
    }
    let out = Command::new(mutants_program)
        .args(&args)
        .current_dir(repo_root)
        .env_remove("NEXTEST_PROFILE")
        .env_remove("NEXTEST_TEST_THREADS")
        .env_remove("HARNESS_MUTATION_NO_CACHE")
        .env_remove("HARNESS_MUTATION_FULL_SUITE")
        .env_remove("HARNESS_MUTANTS_JOBS")
        .output()
        .context("Failed executing `cargo mutants --list --json` during shard planning")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!(
            "[MUTATION_PLAN_LIST_FAILED] `cargo mutants --list --json` failed: {}",
            stderr.trim()
        );
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).context(
        "[MUTATION_PLAN_LIST_INVALID_JSON] Invalid JSON from `cargo mutants --list --json`",
    )?;
    let arr = val.as_array().ok_or_else(|| {
        anyhow::anyhow!(
            "[MUTATION_PLAN_LIST_INVALID_JSON] Expected JSON array from `cargo mutants --list --json`."
        )
    })?;
    Ok(arr.len())
}

struct TouchedFileHashes {
    blob_hashes: BTreeMap<String, String>,
    hunk_hashes: BTreeMap<String, String>,
    sources: BTreeMap<String, String>,
    split: BTreeMap<String, String>,
}

fn compute_file_hashes_and_sources(
    repo_root: &Path,
    touched_rs: &[String],
    diff_patch: &str,
) -> Result<TouchedFileHashes> {
    let split = split_unified_diff_by_file(diff_patch);
    let mut blob_hashes = BTreeMap::new();
    let mut hunk_hashes = BTreeMap::new();
    let mut sources = BTreeMap::new();
    for rel in touched_rs {
        let norm = rel.trim().replace('\\', "/");
        let abs = repo_root.join(&norm);
        if abs.is_file() {
            let bytes = fs::read(&abs)?;
            blob_hashes.insert(norm.clone(), compute_sha256_hex(&bytes));
            sources.insert(norm.clone(), String::from_utf8_lossy(&bytes).into_owned());
        }
        if let Some(hunk) = split.get(&norm) {
            hunk_hashes.insert(norm, compute_sha256_hex(hunk.as_bytes()));
        }
    }
    Ok(TouchedFileHashes {
        blob_hashes,
        hunk_hashes,
        sources,
        split,
    })
}

fn assemble_incremental_diff(
    files_to_mutate: &[String],
    split: &BTreeMap<String, String>,
) -> Option<String> {
    let mut out = String::new();
    for rel in files_to_mutate {
        let section = split.get(rel)?;
        out.push_str(section);
    }
    Some(out)
}

fn plan_mutation_shards_for_ci(
    repo_root: &Path,
    control_plane_root: &Path,
    max_shards: usize,
    per_file_cache_path: Option<&Path>,
    output_path: &Path,
) -> Result<MutationShardPlan> {
    plan_mutation_shards_with_counter(
        repo_root,
        control_plane_root,
        max_shards,
        per_file_cache_path,
        output_path,
        &|root, patch_path, globs, regexes| {
            count_viable_mutants_from_list_json(root, "cargo", patch_path, globs, regexes)
        },
    )
}

type MutantCounterFn<'a> = &'a dyn Fn(&Path, &Path, &[String], &[String]) -> Result<usize>;

fn plan_mutation_shards_with_counter(
    repo_root: &Path,
    control_plane_root: &Path,
    max_shards: usize,
    per_file_cache_path: Option<&Path>,
    output_path: &Path,
    count_mutants: MutantCounterFn<'_>,
) -> Result<MutationShardPlan> {
    if max_shards == 0 || max_shards > MAX_MUTATION_SHARDS {
        anyhow::bail!(
            "[MUTATION_PLAN_INVALID_MAX_SHARDS] max_shards={max_shards} must be in 1..={MAX_MUTATION_SHARDS}."
        );
    }
    let head_sha = resolve_git_oid(repo_root, "HEAD")?;
    let branch_base_opt = resolve_git_branch_base(repo_root).map(|oid| oid.to_ascii_lowercase());
    let policy = load_mutation_policy_from_baseline(repo_root, control_plane_root)
        .map_err(|(code, msg)| anyhow::anyhow!("[{code}] {msg}"))?;
    let policy_sha256 = compute_policy_sha256_hex(&policy)?;
    let workspace_env_sha256 =
        compute_workspace_env_fingerprint_sha256(repo_root, control_plane_root)?;
    let (diff_patch, touched_rs) = collect_crates_prod_rust_diff(repo_root)?;
    let diff_patch_sha256 = sha256_lf_hex(&diff_patch);
    let applicable = !diff_patch.trim().is_empty() && !touched_rs.is_empty();
    let base_sha = match branch_base_opt {
        Some(oid) => oid,
        None if applicable => {
            anyhow::bail!(
                "[MUTATION_PLAN_MISSING_BASE_SHA] Could not resolve branch merge-base for non-empty crates diff at HEAD `{head_sha}`."
            );
        }
        None => head_sha.clone(),
    };

    let TouchedFileHashes {
        blob_hashes,
        hunk_hashes,
        sources,
        split,
    } = compute_file_hashes_and_sources(repo_root, &touched_rs, &diff_patch)?;
    let no_cache = parse_env_truthy(std::env::var("HARNESS_MUTATION_NO_CACHE").ok().as_deref());
    let cached_map = if no_cache || !applicable {
        BTreeMap::new()
    } else {
        per_file_cache_path
            .and_then(|p| load_per_file_mutation_cache(p, CI_PER_FILE_CACHE_WT_ID))
            .map(|c| c.entries)
            .unwrap_or_default()
    };

    let (mut reusable_entries, mut files_to_mutate) = if applicable {
        select_reusable_per_file_entries(
            &touched_rs,
            &cached_map,
            &blob_hashes,
            &hunk_hashes,
            &sources,
            &workspace_env_sha256,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    files_to_mutate.sort();

    // Fail-closed: if any file slated for live mutation is missing a split diff section, invalidate cache reuse.
    let active_diff_opt = if files_to_mutate.is_empty() {
        Some(String::new())
    } else {
        assemble_incremental_diff(&files_to_mutate, &split)
    };
    let active_diff = match active_diff_opt {
        Some(diff) => diff,
        None => {
            reusable_entries.clear();
            files_to_mutate = touched_rs.clone();
            diff_patch
        }
    };

    let mut cache_hit_files: Vec<String> = reusable_entries
        .iter()
        .map(|e| e.relative_path.clone())
        .collect();
    cache_hit_files.sort();
    let cache_miss_files = files_to_mutate.clone();

    let (total_mutants, shard_total) =
        if !applicable || files_to_mutate.is_empty() || max_shards == 1 {
            (0, 1)
        } else {
            let full_override =
                parse_env_truthy(std::env::var("HARNESS_MUTATION_FULL_SUITE").ok().as_deref());
            let exclusions = resolve_dal_arid_exclusions(&files_to_mutate, &policy, full_override)
                .map_err(|e| anyhow::anyhow!(e))?;
            let harness_dir = repo_root.join(".harness");
            fs::create_dir_all(&harness_dir)?;
            let patch_path = harness_dir.join("wt_diff_ci_plan.patch");
            fs::write(&patch_path, &active_diff)?;
            let count = count_mutants(
                repo_root,
                &patch_path,
                &exclusions.exclude_globs,
                &exclusions.exclude_regexes,
            )?;
            (count, plan_mutation_shard_count(count, max_shards))
        };

    let plan = MutationShardPlan {
        schema_version: MUTATION_SHARD_PLAN_SCHEMA_VERSION.to_string(),
        head_sha,
        base_sha,
        diff_patch_sha256,
        policy_sha256,
        workspace_env_sha256,
        touched_rs,
        applicable,
        total_mutants,
        shard_total,
        shard_indices: (0..shard_total).collect(),
        cache_hit_files,
        cache_miss_files,
        files_to_mutate,
        reusable_entries,
        blob_hashes,
        hunk_hashes,
    };

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&plan)?;
    fs::write(output_path, format!("{json}\n"))?;
    Ok(plan)
}

fn validate_plan_against_repo(
    plan: &MutationShardPlan,
    head_sha: &str,
    diff_patch_sha256: &str,
    policy_sha256: &str,
    touched_rs: &[String],
    applicable: bool,
) -> Result<()> {
    if plan.schema_version != MUTATION_SHARD_PLAN_SCHEMA_VERSION {
        anyhow::bail!(
            "[MUTATION_PLAN_SCHEMA_MISMATCH] Plan schema_version `{}` != `{MUTATION_SHARD_PLAN_SCHEMA_VERSION}`.",
            plan.schema_version
        );
    }
    if plan.head_sha != head_sha {
        anyhow::bail!(
            "[MUTATION_PLAN_HEAD_MISMATCH] Plan head_sha `{}` != current HEAD `{head_sha}`.",
            plan.head_sha
        );
    }
    if plan.diff_patch_sha256 != diff_patch_sha256 {
        anyhow::bail!(
            "[MUTATION_PLAN_DIFF_MISMATCH] Plan diff_patch_sha256 `{}` != current `{diff_patch_sha256}`.",
            plan.diff_patch_sha256
        );
    }
    if plan.policy_sha256 != policy_sha256 {
        anyhow::bail!(
            "[MUTATION_PLAN_POLICY_MISMATCH] Plan policy_sha256 `{}` != current `{policy_sha256}`.",
            plan.policy_sha256
        );
    }
    if plan.touched_rs != touched_rs || plan.applicable != applicable {
        anyhow::bail!(
            "[MUTATION_PLAN_TOUCHED_MISMATCH] Plan touched_rs/applicable diverges from current checkout."
        );
    }
    Ok(())
}

fn run_ci_diff_mutation_eval(
    repo_root: &Path,
    policy: &MutationPolicySsot,
    diff_patch: &str,
    touched_rs: &[String],
    shard: Option<MutationShardSpec>,
) -> Result<(MutationOutcomeEvaluation, BTreeMap<String, ShardFileCounts>)> {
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
    let shard_tag = shard
        .map(|s| format!("_s{}", s.shard_index))
        .unwrap_or_default();
    let patch_path = harness_dir.join(format!("wt_diff_ci{shard_tag}.patch"));
    fs::write(&patch_path, diff_patch)?;
    let out_dir = harness_dir.join(format!("mutants_out_ci{shard_tag}"));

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
    let shard_tuple = shard.map(|s| (s.shard_index, s.shard_total));

    let run_once = |filter: Option<&str>,
                    examine_re: Option<&str>,
                    skip_baseline: bool,
                    run_shard: Option<(usize, usize)>| {
        let opts = MutationInvocationOptions {
            examine_re,
            exclude_globs: &exclusions.exclude_globs,
            exclude_regexes: &exclusions.exclude_regexes,
            skip_baseline,
            copy_target,
            target_filter,
            shard: run_shard,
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

    let first_attempt = run_once(active_scoped.as_deref(), None, false, shard_tuple);
    let mut final_per_file = raw_counts_to_shard_map(
        extract_per_file_counts_from_mutants_out(&out_dir).unwrap_or_default(),
    );

    let final_attempt = if active_scoped.is_some() {
        match first_attempt {
            Ok(Ok(pass1_eval)) => {
                // Capture exact per-mutant Pass-1 lines before Pass-2 overwrites `out_dir`,
                // ensuring sharded Pass-2 re-tests ONLY this shard's missed mutants (zero overlap).
                let pass1_exact_re = if shard_tuple.is_some() {
                    read_exact_missed_mutants_regex_from_out_dir(&out_dir, pass1_eval.missed, 8192)
                } else {
                    None
                };
                match decide_pass2_fallback(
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
                    } => {
                        let pass2_attempt = match (shard_tuple.is_some(), pass1_exact_re.as_deref())
                        {
                            (true, Some(exact_re)) => run_once(
                                crate_filter.as_deref(),
                                Some(exact_re),
                                skip_baseline,
                                None,
                            ),
                            (true, None) => Err(anyhow::anyhow!(
                                "[MUTATION_SHARD_EXACT_RE_UNAVAILABLE] Falling back to shard-scoped unfiltered run."
                            )),
                            (false, _) => run_once(
                                crate_filter.as_deref(),
                                Some(&target_re),
                                skip_baseline,
                                None,
                            ),
                        };
                        match pass2_attempt {
                            Ok(Ok(pass2_eval)) => {
                                let pass2_per_file = raw_counts_to_shard_map(
                                    extract_per_file_counts_from_mutants_out(&out_dir)
                                        .unwrap_or_default(),
                                );
                                match merge_scoped_and_targeted_fallback_eval(
                                    &pass1_eval,
                                    &pass2_eval,
                                ) {
                                    Ok(merged) => {
                                        final_per_file = merge_pass1_and_pass2_per_file_counts(
                                            &final_per_file,
                                            &pass2_per_file,
                                        );
                                        Ok(Ok(merged))
                                    }
                                    Err(_) => {
                                        let res = run_once(None, None, false, shard_tuple);
                                        final_per_file = raw_counts_to_shard_map(
                                            extract_per_file_counts_from_mutants_out(&out_dir)
                                                .unwrap_or_default(),
                                        );
                                        res
                                    }
                                }
                            }
                            _ => {
                                let res = run_once(None, None, false, shard_tuple);
                                final_per_file = raw_counts_to_shard_map(
                                    extract_per_file_counts_from_mutants_out(&out_dir)
                                        .unwrap_or_default(),
                                );
                                res
                            }
                        }
                    }
                    Pass2Decision::RunUnfilteredFallback => {
                        let res = run_once(None, None, false, shard_tuple);
                        final_per_file = raw_counts_to_shard_map(
                            extract_per_file_counts_from_mutants_out(&out_dir).unwrap_or_default(),
                        );
                        res
                    }
                }
            }
            Ok(Err(_)) | Err(_) => {
                let res = run_once(None, None, false, shard_tuple);
                final_per_file = raw_counts_to_shard_map(
                    extract_per_file_counts_from_mutants_out(&out_dir).unwrap_or_default(),
                );
                res
            }
        }
    } else {
        first_attempt
    };

    match final_attempt {
        Ok(Ok(eval)) => Ok((eval, final_per_file)),
        Ok(Err(finding)) => anyhow::bail!("[{}] {}", finding.rule_id, finding.message),
        Err(err) => Err(err),
    }
}

fn emit_mutation_shard_receipt(
    repo_root: &Path,
    control_plane_root: &Path,
    shard_raw: &str,
    plan_path: Option<&Path>,
    output_path: &Path,
) -> Result<MutationShardReceipt> {
    let started = Instant::now();
    let spec = parse_shard_spec(shard_raw).map_err(|e| anyhow::anyhow!(e))?;
    let head_sha = resolve_git_oid(repo_root, "HEAD")?;
    let branch_base_opt = resolve_git_branch_base(repo_root).map(|oid| oid.to_ascii_lowercase());
    let policy = load_mutation_policy_from_baseline(repo_root, control_plane_root)
        .map_err(|(code, msg)| anyhow::anyhow!("[{code}] {msg}"))?;
    let policy_sha256 = compute_policy_sha256_hex(&policy)?;
    let (diff_patch, touched_rs) = collect_crates_prod_rust_diff(repo_root)?;
    let diff_patch_sha256 = sha256_lf_hex(&diff_patch);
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

    let (active_files, active_diff) = if let Some(pp) = plan_path {
        let raw = fs::read_to_string(pp)
            .with_context(|| format!("Failed reading shard plan `{}`", pp.display()))?;
        let plan: MutationShardPlan = serde_json::from_str(&raw)
            .with_context(|| format!("Malformed shard plan JSON `{}`", pp.display()))?;
        validate_plan_against_repo(
            &plan,
            &head_sha,
            &diff_patch_sha256,
            &policy_sha256,
            &touched_rs,
            applicable,
        )?;
        if plan.shard_total != spec.shard_total {
            anyhow::bail!(
                "[MUTATION_PLAN_SHARD_TOTAL_MISMATCH] Plan shard_total={} != CLI shard_total={}.",
                plan.shard_total,
                spec.shard_total
            );
        }
        if plan.files_to_mutate.is_empty() {
            (Vec::new(), String::new())
        } else {
            let split = split_unified_diff_by_file(&diff_patch);
            let sub_diff =
                assemble_incremental_diff(&plan.files_to_mutate, &split).ok_or_else(|| {
                    anyhow::anyhow!(
                        "[MUTATION_PLAN_DIFF_SPLIT_MISSING] Planned file missing from current unified diff."
                    )
                })?;
            (plan.files_to_mutate, sub_diff)
        }
    } else {
        (touched_rs.clone(), diff_patch)
    };

    let receipt = if !applicable || active_files.is_empty() {
        MutationShardReceipt {
            schema_version: MUTATION_SHARD_RECEIPT_SCHEMA_VERSION.to_string(),
            repository,
            workflow_name,
            run_id,
            run_attempt,
            head_sha,
            base_sha,
            diff_patch_sha256,
            policy_sha256,
            touched_rs,
            shard_index: spec.shard_index,
            shard_total: spec.shard_total,
            applicable,
            baseline_ok: true,
            total_viable: 0,
            caught: 0,
            timeout: 0,
            missed: 0,
            unviable: 0,
            missed_details: Vec::new(),
            safety_branch_missed: Vec::new(),
            per_file_counts: BTreeMap::new(),
            elapsed_secs: started.elapsed().as_secs(),
            emitted_at: current_utc_rfc3339_stamp(),
        }
    } else {
        let (eval, mut per_file_counts) =
            run_ci_diff_mutation_eval(repo_root, &policy, &active_diff, &active_files, Some(spec))?;
        for rel in &active_files {
            per_file_counts.entry(rel.clone()).or_default();
        }
        MutationShardReceipt {
            schema_version: MUTATION_SHARD_RECEIPT_SCHEMA_VERSION.to_string(),
            repository,
            workflow_name,
            run_id,
            run_attempt,
            head_sha,
            base_sha,
            diff_patch_sha256,
            policy_sha256,
            touched_rs,
            shard_index: spec.shard_index,
            shard_total: spec.shard_total,
            applicable: true,
            baseline_ok: eval.baseline_ok,
            total_viable: eval.total_viable,
            caught: eval.caught,
            timeout: eval.timeout,
            missed: eval.missed,
            unviable: eval.unviable,
            missed_details: eval.missed_details,
            safety_branch_missed: eval.safety_branch_missed,
            per_file_counts,
            elapsed_secs: started.elapsed().as_secs(),
            emitted_at: current_utc_rfc3339_stamp(),
        }
    };

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&receipt)?;
    fs::write(output_path, format!("{json}\n"))?;
    Ok(receipt)
}

fn merge_mutation_ci_receipts_on_disk(
    repo_root: &Path,
    control_plane_root: &Path,
    shards_dir: &Path,
    plan_path: Option<&Path>,
    per_file_cache_out: Option<&Path>,
    output_path: &Path,
) -> Result<MutationCiReceipt> {
    let head_sha = resolve_git_oid(repo_root, "HEAD")?;
    let policy = load_mutation_policy_from_baseline(repo_root, control_plane_root)
        .map_err(|(code, msg)| anyhow::anyhow!("[{code}] {msg}"))?;
    let policy_sha256 = compute_policy_sha256_hex(&policy)?;
    let workspace_env_sha256 =
        compute_workspace_env_fingerprint_sha256(repo_root, control_plane_root)?;
    let (diff_patch, touched_rs) = collect_crates_prod_rust_diff(repo_root)?;
    let diff_patch_sha256 = sha256_lf_hex(&diff_patch);
    let applicable = !diff_patch.trim().is_empty() && !touched_rs.is_empty();
    let required_threshold = required_threshold_for_touched_rs(&touched_rs);

    let mut shard_files: Vec<PathBuf> = fs::read_dir(shards_dir)
        .with_context(|| format!("Failed reading shards directory `{}`", shards_dir.display()))?
        .filter_map(|e| e.ok().map(|de| de.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("shard_receipt_") && n.ends_with(".json"))
        })
        .collect();
    shard_files.sort();
    if shard_files.is_empty() {
        anyhow::bail!(
            "[MUTATION_MERGE_NO_SHARD_FILES] No `shard_receipt_*.json` files found in `{}`.",
            shards_dir.display()
        );
    }

    let mut shards: Vec<MutationShardReceipt> = Vec::with_capacity(shard_files.len());
    for sf in &shard_files {
        let raw = fs::read_to_string(sf)
            .with_context(|| format!("Failed reading shard receipt `{}`", sf.display()))?;
        let sr: MutationShardReceipt = serde_json::from_str(&raw)
            .with_context(|| format!("Malformed shard receipt `{}`", sf.display()))?;
        if sr.head_sha != head_sha
            || sr.diff_patch_sha256 != diff_patch_sha256
            || sr.policy_sha256 != policy_sha256
            || sr.touched_rs != touched_rs
            || sr.applicable != applicable
        {
            anyhow::bail!(
                "[MUTATION_MERGE_CHECKOUT_MISMATCH] Shard receipt `{}` does not match current repo HEAD/diff/policy.",
                sf.display()
            );
        }
        shards.push(sr);
    }

    let TouchedFileHashes {
        blob_hashes,
        hunk_hashes,
        ..
    } = compute_file_hashes_and_sources(repo_root, &touched_rs, &diff_patch)?;
    let mut verified_plan: Option<MutationShardPlan> = None;
    let mut cached_summaries: Vec<CachedFileMutationSummary> = Vec::new();
    if let Some(pp) = plan_path {
        let raw = fs::read_to_string(pp)
            .with_context(|| format!("Failed reading shard plan `{}`", pp.display()))?;
        let plan: MutationShardPlan = serde_json::from_str(&raw)
            .with_context(|| format!("Malformed shard plan `{}`", pp.display()))?;
        validate_plan_against_repo(
            &plan,
            &head_sha,
            &diff_patch_sha256,
            &policy_sha256,
            &touched_rs,
            applicable,
        )?;
        if plan.workspace_env_sha256 != workspace_env_sha256 {
            anyhow::bail!(
                "[MUTATION_MERGE_WORKSPACE_ENV_MISMATCH] Plan workspace_env_sha256 diverges from current workspace."
            );
        }
        if plan.shard_total != shards.len() {
            anyhow::bail!(
                "[MUTATION_MERGE_PLAN_SHARD_COUNT_MISMATCH] Plan expected {} shard(s), found {}.",
                plan.shard_total,
                shards.len()
            );
        }
        for entry in &plan.reusable_entries {
            if entry.workspace_env_sha256 != workspace_env_sha256
                || entry.missed != 0
                || entry.safety_branch_missed_count != 0
                || blob_hashes.get(&entry.relative_path) != Some(&entry.file_blob_sha256)
                || hunk_hashes.get(&entry.relative_path) != Some(&entry.diff_hunk_sha256)
            {
                anyhow::bail!(
                    "[MUTATION_MERGE_CACHED_ENTRY_INVALID] Cached entry `{}` failed fail-closed digest re-verification.",
                    entry.relative_path
                );
            }
            cached_summaries.push(CachedFileMutationSummary {
                relative_path: entry.relative_path.clone(),
                caught: entry.caught,
                timeout: entry.timeout,
                missed: entry.missed,
                unviable: entry.unviable,
            });
        }
        verified_plan = Some(plan);
    }

    let merged = merge_mutation_shard_receipts(
        &shards,
        &cached_summaries,
        required_threshold,
        current_utc_rfc3339_stamp(),
    )
    .map_err(|e| anyhow::anyhow!(e))?;

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&merged)?;
    fs::write(output_path, format!("{json}\n"))?;

    if let Some(cache_out) = per_file_cache_out {
        if merged.passed && merged.applicable {
            let mut entries: BTreeMap<String, PerFileMutationEntry> = BTreeMap::new();
            if let Some(plan) = &verified_plan {
                for entry in &plan.reusable_entries {
                    entries.insert(entry.relative_path.clone(), entry.clone());
                }
            }
            let mut live_agg: BTreeMap<String, ShardFileCounts> = BTreeMap::new();
            for sr in &shards {
                for (rel, counts) in &sr.per_file_counts {
                    let agg = live_agg.entry(rel.clone()).or_default();
                    agg.caught = agg.caught.saturating_add(counts.caught);
                    agg.timeout = agg.timeout.saturating_add(counts.timeout);
                    agg.missed = agg.missed.saturating_add(counts.missed);
                    agg.unviable = agg.unviable.saturating_add(counts.unviable);
                }
            }
            for (rel, counts) in live_agg {
                let prefix = format!("{rel}:");
                let has_missed_detail =
                    merged.missed_details.iter().any(|d| d.starts_with(&prefix));
                if counts.missed == 0
                    && !has_missed_detail
                    && let (Some(blob), Some(hunk)) = (blob_hashes.get(&rel), hunk_hashes.get(&rel))
                {
                    let total_viable = counts.caught.saturating_add(counts.timeout);
                    entries.insert(
                        rel.clone(),
                        PerFileMutationEntry {
                            relative_path: rel,
                            file_blob_sha256: blob.clone(),
                            diff_hunk_sha256: hunk.clone(),
                            workspace_env_sha256: workspace_env_sha256.clone(),
                            total_viable,
                            caught: counts.caught,
                            timeout: counts.timeout,
                            missed: 0,
                            unviable: counts.unviable,
                            safety_branch_missed_count: 0,
                        },
                    );
                }
            }
            let cache = PerFileMutationCache {
                schema_version: PER_FILE_MUTATION_CACHE_SCHEMA_VERSION.to_string(),
                wt_id: CI_PER_FILE_CACHE_WT_ID.to_string(),
                entries,
            };
            save_per_file_mutation_cache(cache_out, &cache)?;
        } else {
            crate::ast_policy_gate::clear_per_file_mutation_cache(Some(cache_out));
        }
    }

    if merged.applicable && !merged.passed {
        anyhow::bail!(
            "[MUTATION_CI_GATE_FAILED] Merged diff mutation gate failed: kill_rate={:.1}% < {:.0}% or safety_branch_missed={} or baseline_ok={} or timeout_saturated={}. Missed: {}",
            merged.kill_rate * 100.0,
            merged.required_threshold * 100.0,
            merged.safety_branch_missed.len(),
            merged.baseline_ok,
            merged.timeout_saturated,
            merged.missed_details.join(" ; ")
        );
    }
    Ok(merged)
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

    let started = Instant::now();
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
            telemetry: Some(MutationOffloadTelemetry {
                shard_total: 1,
                cache_hit_files: 0,
                cache_miss_files: 0,
                elapsed_secs: started.elapsed().as_secs(),
                fast_skipped: false,
            }),
        }
    } else {
        let (eval, _per_file) =
            run_ci_diff_mutation_eval(repo_root, &policy, &diff_patch, &touched_rs, None)?;
        let passed = is_mutation_eval_passing(&eval);
        let cache_miss_files = touched_rs.len();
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
            telemetry: Some(MutationOffloadTelemetry {
                shard_total: 1,
                cache_hit_files: 0,
                cache_miss_files,
                elapsed_secs: started.elapsed().as_secs(),
                fast_skipped: false,
            }),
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
        let _cleanup = TempDirCleanupGuard::new(dir.clone(), None);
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
            telemetry: None,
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
        let _cleanup = TempDirCleanupGuard::new(dir.clone(), None);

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
            let _guard = TempDirCleanupGuard::new(ephem.clone(), None);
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
            telemetry: None,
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

    #[test]
    fn test_wt74a_matrix_sharding_cache_fast_skip_and_telemetry() -> Result<()> {
        let (dir, base_sha) = make_temp_git_repo("wt74a")?;
        let _cleanup = TempDirCleanupGuard::new(dir.clone(), None);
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

        // Branch off main so merge-base resolves cleanly to `base_sha`.
        run_git(&["checkout", "-b", "feat/wt74a-demo"])?;
        fs::write(
            dir.join("crates/demo/src/alpha.rs"),
            "pub fn a() -> i32 { 2 }\n",
        )?;
        fs::write(
            dir.join("crates/demo/src/beta.rs"),
            "pub fn b(x: i32) -> i32 { x + 1 }\n",
        )?;
        run_git(&["add", "."])?;
        run_git(&["commit", "-m", "feat: touch two independent rust modules"])?;
        let code_sha = resolve_git_oid(&dir, "HEAD")?;
        assert_ne!(code_sha, base_sha);

        // 1. Cold plan with injected mutant counter (80 mutants -> 4 shards).
        let plan_path = dir.join(".harness/plan_cold.json");
        let cold_plan =
            plan_mutation_shards_with_counter(&dir, &dir, 6, None, &plan_path, &|_, _, _, _| {
                Ok(80)
            })?;
        assert!(cold_plan.applicable);
        assert_eq!(cold_plan.head_sha, code_sha);
        assert_eq!(cold_plan.total_mutants, 80);
        assert_eq!(cold_plan.shard_total, 4);
        assert_eq!(cold_plan.shard_indices, vec![0, 1, 2, 3]);
        assert!(cold_plan.cache_hit_files.is_empty());
        assert_eq!(cold_plan.files_to_mutate.len(), 2);

        // Invalid max_shards rejected fail-closed.
        assert!(
            plan_mutation_shards_with_counter(&dir, &dir, 0, None, &plan_path, &|_, _, _, _| Ok(1))
                .unwrap_err()
                .to_string()
                .contains("MUTATION_PLAN_INVALID_MAX_SHARDS")
        );

        // 2. Partial per-file cache hit (beta.rs cached with 0 missed, alpha.rs mutated live across 2 shards).
        let cache_in_path = dir.join(".harness/ci_per_file_cache_in.json");
        let helper_rel = "crates/demo/src/beta.rs".to_string();
        let lib_rel = "crates/demo/src/alpha.rs".to_string();
        let mut seed_entries = BTreeMap::new();
        seed_entries.insert(
            helper_rel.clone(),
            PerFileMutationEntry {
                relative_path: helper_rel.clone(),
                file_blob_sha256: cold_plan.blob_hashes[&helper_rel].clone(),
                diff_hunk_sha256: cold_plan.hunk_hashes[&helper_rel].clone(),
                workspace_env_sha256: cold_plan.workspace_env_sha256.clone(),
                total_viable: 4,
                caught: 4,
                timeout: 0,
                missed: 0,
                unviable: 1,
                safety_branch_missed_count: 0,
            },
        );
        save_per_file_mutation_cache(
            &cache_in_path,
            &PerFileMutationCache {
                schema_version: PER_FILE_MUTATION_CACHE_SCHEMA_VERSION.to_string(),
                wt_id: CI_PER_FILE_CACHE_WT_ID.to_string(),
                entries: seed_entries,
            },
        )?;
        let partial_plan_path = dir.join(".harness/plan_partial.json");
        let partial_plan = plan_mutation_shards_with_counter(
            &dir,
            &dir,
            6,
            Some(&cache_in_path),
            &partial_plan_path,
            &|_, _, _, _| Ok(30),
        )?;
        assert_eq!(partial_plan.shard_total, 2);
        assert_eq!(partial_plan.shard_indices, vec![0, 1]);
        assert_eq!(partial_plan.cache_hit_files, vec![helper_rel.clone()]);
        assert_eq!(partial_plan.files_to_mutate, vec![lib_rel.clone()]);

        // 3. Merge 2 shard receipts + 1 cached file -> PASS + write-through per-file cache!
        let shards_dir = dir.join(".harness/shards_ok");
        fs::create_dir_all(&shards_dir)?;
        let make_shard = |idx: usize, caught: usize, missed: usize| MutationShardReceipt {
            schema_version: MUTATION_SHARD_RECEIPT_SCHEMA_VERSION.to_string(),
            repository: "tandd1/harness-flow".to_string(),
            workflow_name: MUTATION_OFFLOAD_WORKFLOW_NAME.to_string(),
            run_id: 9001,
            run_attempt: 1,
            head_sha: code_sha.clone(),
            base_sha: base_sha.clone(),
            diff_patch_sha256: partial_plan.diff_patch_sha256.clone(),
            policy_sha256: partial_plan.policy_sha256.clone(),
            touched_rs: partial_plan.touched_rs.clone(),
            shard_index: idx,
            shard_total: 2,
            applicable: true,
            baseline_ok: true,
            total_viable: caught + missed,
            caught,
            timeout: 0,
            missed,
            unviable: 0,
            missed_details: (0..missed)
                .map(|m| format!("{lib_rel}:{}:mut{m}", m + 1))
                .collect(),
            safety_branch_missed: Vec::new(),
            per_file_counts: BTreeMap::from([(
                lib_rel.clone(),
                ShardFileCounts {
                    caught,
                    timeout: 0,
                    missed,
                    unviable: 0,
                },
            )]),
            elapsed_secs: if idx == 0 { 120 } else { 185 },
            emitted_at: "epoch-1766640100Z".to_string(),
        };
        fs::write(
            shards_dir.join("shard_receipt_0.json"),
            serde_json::to_string_pretty(&make_shard(0, 3, 0))?,
        )?;
        fs::write(
            shards_dir.join("shard_receipt_1.json"),
            serde_json::to_string_pretty(&make_shard(1, 3, 0))?,
        )?;

        let merged_out = dir.join(".harness/merged_receipt.json");
        let cache_out = dir.join(".harness/ci_per_file_cache_out.json");
        let mut repo_ctx = RepoContext::from_repo_root(dir.clone());
        repo_ctx.harness_flow_root = dir.clone();
        assert!(try_handle_mutation_offload_cli(
            &repo_ctx,
            &[
                "--merge-mutation-ci-receipts".to_string(),
                "--shards-dir".to_string(),
                shards_dir.to_string_lossy().to_string(),
                "--plan".to_string(),
                partial_plan_path.to_string_lossy().to_string(),
                "--per-file-cache-out".to_string(),
                cache_out.to_string_lossy().to_string(),
                "--output".to_string(),
                merged_out.to_string_lossy().to_string(),
            ],
        )?);
        let merged: MutationCiReceipt = serde_json::from_str(&fs::read_to_string(&merged_out)?)?;
        assert!(merged.passed);
        assert_eq!(merged.caught, 10); // 4 cached + 3 + 3
        assert_eq!(merged.unviable, 1); // 1 cached
        let tele = merged.telemetry.as_ref().unwrap();
        assert_eq!(tele.shard_total, 2);
        assert_eq!(tele.cache_hit_files, 1);
        assert_eq!(tele.cache_miss_files, 1);
        assert_eq!(tele.elapsed_secs, 185);
        assert!(!tele.fast_skipped);

        // Both files must now be persisted in `cache_out`, yielding a 100% cache hit on re-plan!
        let saved_pf = load_per_file_mutation_cache(&cache_out, CI_PER_FILE_CACHE_WT_ID).unwrap();
        assert_eq!(saved_pf.entries.len(), 2);
        let full_hit_plan_path = dir.join(".harness/plan_full_hit.json");
        let full_hit_plan = plan_mutation_shards_with_counter(
            &dir,
            &dir,
            6,
            Some(&cache_out),
            &full_hit_plan_path,
            &|_, _, _, _| anyhow::bail!("counter must NOT run on 100% cache hit"),
        )?;
        assert_eq!(full_hit_plan.cache_hit_files.len(), 2);
        assert!(full_hit_plan.files_to_mutate.is_empty());
        assert_eq!(full_hit_plan.shard_total, 1);

        // 4. `--emit-mutation-ci-receipt --shard 0/1 --plan <100% hit>` completes immediately without cargo-mutants!
        let shard_fast_out = dir.join(".harness/shard_fast_0.json");
        assert!(try_handle_mutation_offload_cli(
            &repo_ctx,
            &[
                "--emit-mutation-ci-receipt".to_string(),
                "--shard".to_string(),
                "0/1".to_string(),
                "--plan".to_string(),
                full_hit_plan_path.to_string_lossy().to_string(),
                "--output".to_string(),
                shard_fast_out.to_string_lossy().to_string(),
            ],
        )?);
        let fast_shard: MutationShardReceipt =
            serde_json::from_str(&fs::read_to_string(&shard_fast_out)?)?;
        assert_eq!(fast_shard.shard_index, 0);
        assert_eq!(fast_shard.shard_total, 1);
        assert!(fast_shard.baseline_ok);
        assert_eq!(fast_shard.total_viable, 0);

        // 5. Merge failure (kill_rate below threshold) writes receipt, clears stale cache_out, and errors!
        let shards_fail_dir = dir.join(".harness/shards_fail");
        fs::create_dir_all(&shards_fail_dir)?;
        fs::write(
            shards_fail_dir.join("shard_receipt_0.json"),
            serde_json::to_string_pretty(&make_shard(0, 0, 5))?,
        )?;
        fs::write(
            shards_fail_dir.join("shard_receipt_1.json"),
            serde_json::to_string_pretty(&make_shard(1, 0, 5))?,
        )?;
        let fail_out = dir.join(".harness/merged_fail.json");
        let merge_err = merge_mutation_ci_receipts_on_disk(
            &dir,
            &dir,
            &shards_fail_dir,
            Some(&partial_plan_path),
            Some(&cache_out),
            &fail_out,
        )
        .unwrap_err()
        .to_string();
        assert!(merge_err.contains("MUTATION_CI_GATE_FAILED"));
        assert!(fail_out.is_file());
        assert!(!cache_out.exists());

        // 6. GAP-S1 fail-closed ancestor fast-skip + GAP-S4 telemetry persistence!
        //    Commit a docs-only attestation on top of `code_sha`: HEAD has no GHA run, ancestor `code_sha` has PASS run.
        fs::create_dir_all(dir.join("docs/reports"))?;
        fs::write(dir.join("docs/reports/attest.json"), "{\"ok\":true}\n")?;
        run_git(&["add", "."])?;
        run_git(&["commit", "-m", "chore: attestation only"])?;
        let docs_sha = resolve_git_oid(&dir, "HEAD")?;
        assert_ne!(docs_sha, code_sha);

        let (head_diff, head_touched) = collect_crates_prod_rust_diff(&dir)?;
        let policy = load_mutation_policy_from_baseline(&dir, &dir).unwrap();
        let cache_key = "a".repeat(64);
        let ctx = MutationOffloadCheckContext {
            repo_root: &dir,
            wt_id: "WT-74A",
            touched_rs: &head_touched,
            diff_patch: &head_diff,
            policy: &policy,
            required_threshold: 0.75,
            cache_key_sha256: &cache_key,
            cache_path: None,
            per_file_cache_path: None,
        };
        let code_sha_for_q = code_sha.clone();
        let anc_query = move |_: &Path, sha: &str| -> Result<String> {
            if sha.eq_ignore_ascii_case(&code_sha_for_q) {
                Ok(format!(
                    r#"[{{"databaseId":9001,"status":"completed","conclusion":"success","workflowName":"{MUTATION_OFFLOAD_WORKFLOW_NAME}","headSha":"{code_sha_for_q}","url":"https://github.com/tandd1/harness-flow/actions/runs/9001"}}]"#
                ))
            } else {
                Ok("[]".to_string())
            }
        };
        let merged_json = serde_json::to_string(&merged)?;
        let anc_dl = move |_: &Path, _: u64, _: &str, dest: &Path| -> Result<()> {
            fs::write(dest.join(MUTATION_CI_RECEIPT_FILENAME), &merged_json)?;
            Ok(())
        };
        let mut findings = Vec::new();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("github_actions"),
            &anc_query,
            &anc_dl,
            &mut findings,
        )?);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, FindingSeverity::Verified);
        assert_eq!(findings[0].rule_id, "DIFF_MUTATION_GATE_OFFLOAD_GHA_PASSED");
        assert!(findings[0].message.contains("shards:2"));
        assert!(findings[0].message.contains("cache_hits:1"));
        assert!(findings[0].message.contains("elapsed:185s"));
        assert!(findings[0].message.contains("fast_skipped:true"));

        let tele_path = dir.join(MUTATION_OFFLOAD_TELEMETRY_REL_PATH);
        assert!(tele_path.is_file());
        let saved_tele: MutationOffloadTelemetryRecord =
            serde_json::from_str(&fs::read_to_string(&tele_path)?)?;
        assert_eq!(saved_tele.head_sha, docs_sha);
        assert_eq!(saved_tele.resolved_run_head_sha, code_sha);
        assert_eq!(saved_tele.shard_total, 2);
        assert_eq!(saved_tele.cache_hit_files, 1);
        assert_eq!(saved_tele.elapsed_secs, 185);
        assert!(saved_tele.fast_skipped);

        // 7. Fail-closed boundary: modify crates/demo/src/lib.rs in a new commit -> ancestor `code_sha` MUST NOT be reused!
        fs::write(
            dir.join("crates/demo/src/lib.rs"),
            "pub fn v() -> i32 { 999 }\n",
        )?;
        run_git(&["add", "."])?;
        run_git(&["commit", "-m", "feat: modify rust code"])?;
        let (new_diff, new_touched) = collect_crates_prod_rust_diff(&dir)?;
        let ctx_changed = MutationOffloadCheckContext {
            repo_root: &dir,
            wt_id: "WT-74A",
            touched_rs: &new_touched,
            diff_patch: &new_diff,
            policy: &policy,
            required_threshold: 0.75,
            cache_key_sha256: &cache_key,
            cache_path: None,
            per_file_cache_path: None,
        };
        findings.clear();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx_changed,
            Some("github_actions"),
            &anc_query,
            &anc_dl,
            &mut findings,
        )?);
        assert_eq!(findings[0].severity, FindingSeverity::Blocked);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_RUN_MISSING");

        // 8. Pass-2 per-file counts merge conservation + conservative overflow + unexpected file checks.
        let p1 = BTreeMap::from([(
            lib_rel.clone(),
            ShardFileCounts {
                caught: 5,
                timeout: 0,
                missed: 2,
                unviable: 0,
            },
        )]);
        let p2 = BTreeMap::from([
            (
                lib_rel.clone(),
                ShardFileCounts {
                    caught: 1,
                    timeout: 1,
                    missed: 0,
                    unviable: 1,
                },
            ),
            (
                "crates/demo/src/unexpected.rs".to_string(),
                ShardFileCounts {
                    caught: 1,
                    timeout: 0,
                    missed: 0,
                    unviable: 0,
                },
            ),
        ]);
        let pm = merge_pass1_and_pass2_per_file_counts(&p1, &p2);
        assert_eq!(pm[&lib_rel].caught, 6);
        assert_eq!(pm[&lib_rel].timeout, 1);
        assert_eq!(pm[&lib_rel].unviable, 1);
        assert_eq!(pm[&lib_rel].missed, 0);
        assert!(!pm.contains_key("crates/demo/src/unexpected.rs"));
        let p2_over = BTreeMap::from([(
            lib_rel.clone(),
            ShardFileCounts {
                caught: 5,
                timeout: 0,
                missed: 0,
                unviable: 0,
            },
        )]);
        assert!(merge_pass1_and_pass2_per_file_counts(&p1, &p2_over)[&lib_rel].missed >= 1);

        // 9. Fail-closed `validate_plan_against_repo` & CLI validation killers.
        assert!(
            validate_plan_against_repo(
                &partial_plan,
                &partial_plan.head_sha,
                &partial_plan.diff_patch_sha256,
                &partial_plan.policy_sha256,
                &partial_plan.touched_rs,
                partial_plan.applicable,
            )
            .is_ok()
        );
        let mut bad_plan = partial_plan.clone();
        bad_plan.schema_version = "9.9.9".into();
        assert!(
            validate_plan_against_repo(
                &bad_plan,
                &partial_plan.head_sha,
                &partial_plan.diff_patch_sha256,
                &partial_plan.policy_sha256,
                &partial_plan.touched_rs,
                true,
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_PLAN_SCHEMA_MISMATCH")
        );
        assert!(
            validate_plan_against_repo(
                &partial_plan,
                &"0".repeat(40),
                &partial_plan.diff_patch_sha256,
                &partial_plan.policy_sha256,
                &partial_plan.touched_rs,
                true,
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_PLAN_HEAD_MISMATCH")
        );
        assert!(
            validate_plan_against_repo(
                &partial_plan,
                &partial_plan.head_sha,
                &"0".repeat(64),
                &partial_plan.policy_sha256,
                &partial_plan.touched_rs,
                true,
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_PLAN_DIFF_MISMATCH")
        );
        assert!(
            validate_plan_against_repo(
                &partial_plan,
                &partial_plan.head_sha,
                &partial_plan.diff_patch_sha256,
                &"0".repeat(64),
                &partial_plan.touched_rs,
                true,
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_PLAN_POLICY_MISMATCH")
        );
        assert!(
            validate_plan_against_repo(
                &partial_plan,
                &partial_plan.head_sha,
                &partial_plan.diff_patch_sha256,
                &partial_plan.policy_sha256,
                &partial_plan.touched_rs,
                false,
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_PLAN_TOUCHED_MISMATCH")
        );

        // Missing --shards-dir and invalid --max-shards fail closed in CLI dispatcher.
        assert!(
            try_handle_mutation_offload_cli(
                &repo_ctx,
                &["--merge-mutation-ci-receipts".to_string()],
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_MERGE_MISSING_SHARDS_DIR")
        );
        assert!(
            try_handle_mutation_offload_cli(
                &repo_ctx,
                &[
                    "--plan-mutation-shards".to_string(),
                    "--max-shards".to_string(),
                    "not_a_num".to_string(),
                ],
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_PLAN_INVALID_MAX_SHARDS")
        );
        // CLI `--plan-mutation-shards --max-shards 1` works end-to-end without spawning cargo-mutants.
        let cli_plan_out = dir.join(".harness/cli_plan_out.json");
        assert!(try_handle_mutation_offload_cli(
            &repo_ctx,
            &[
                "--plan-mutation-shards".to_string(),
                "--max-shards".to_string(),
                "1".to_string(),
                "--output".to_string(),
                cli_plan_out.to_string_lossy().to_string(),
            ],
        )?);
        let cli_plan: MutationShardPlan =
            serde_json::from_str(&fs::read_to_string(&cli_plan_out)?)?;
        assert_eq!(cli_plan.shard_total, 1);

        // 10. Exact Pass-2 shard-isolated missed-mutant regex builder & disk reader invariants.
        assert_eq!(build_exact_missed_mutants_regex(&[], 0, 128), None);
        assert_eq!(build_exact_missed_mutants_regex(&[], 1, 128), None);
        assert_eq!(
            build_exact_missed_mutants_regex(&["a".to_string(), "b".to_string()], 1, 128),
            None
        );
        assert_eq!(
            build_exact_missed_mutants_regex(&["   ".to_string()], 1, 128),
            None
        );
        let tricky = "crates/a.rs:1:2: replace || with && + * ? (x) [0] {1} ^ $ \\ in f";
        let expected_esc =
            r"^crates/a\.rs:1:2: replace \|\| with && \+ \* \? \(x\) \[0\] \{1\} \^ \$ \\ in f$";
        assert_eq!(
            build_exact_missed_mutants_regex(&[tricky.to_string()], 1, expected_esc.len()),
            Some(expected_esc.to_string())
        );
        assert_eq!(
            build_exact_missed_mutants_regex(&[tricky.to_string()], 1, expected_esc.len() - 1),
            None
        );
        assert_eq!(
            build_exact_missed_mutants_regex(&[tricky.to_string()], 1, expected_esc.len() + 1),
            Some(expected_esc.to_string())
        );
        let multi = build_exact_missed_mutants_regex(&["m1".to_string(), "m2".to_string()], 2, 64)
            .expect("two exact lines");
        assert_eq!(multi, "^m1$|^m2$");

        let exact_out = dir.join(".harness/test_exact_missed_out");
        assert_eq!(
            read_exact_missed_mutants_regex_from_out_dir(&exact_out, 1, 256),
            None
        );
        fs::create_dir_all(&exact_out)?;
        fs::write(exact_out.join("missed.txt"), "m_flat\n\n")?;
        assert_eq!(
            read_exact_missed_mutants_regex_from_out_dir(&exact_out, 1, 256),
            Some("^m_flat$".to_string())
        );
        fs::create_dir_all(exact_out.join("mutants.out"))?;
        fs::write(
            exact_out.join("mutants.out").join("missed.txt"),
            "m_nested_1\nm_nested_2\n",
        )?;
        assert_eq!(
            read_exact_missed_mutants_regex_from_out_dir(&exact_out, 2, 256),
            Some("^m_nested_1$|^m_nested_2$".to_string())
        );
        assert_eq!(
            read_exact_missed_mutants_regex_from_out_dir(&exact_out, 1, 256),
            None
        );

        // 11. Clean up temporary .harness artifacts created by test.
        assert!(list_recent_ancestor_commits(&dir, 5).len() >= 2);
        assert!(parse_matching_gh_run("invalid json", &code_sha).is_err());

        Ok(())
    }

    #[test]
    fn test_wt74a_pass1_local_mutation_killers() -> Result<()> {
        // 1. Kill `raw_counts_to_shard_map` (3 mutants)
        let raw_map = BTreeMap::from([(
            "crates/demo/src/a.rs".to_string(),
            PerFileRawCounts {
                caught: 7,
                timeout: 1,
                missed: 2,
                unviable: 3,
            },
        )]);
        let shard_map = raw_counts_to_shard_map(raw_map);
        assert_eq!(shard_map.len(), 1);
        assert_eq!(
            shard_map.get("crates/demo/src/a.rs"),
            Some(&ShardFileCounts {
                caught: 7,
                timeout: 1,
                missed: 2,
                unviable: 3,
            })
        );

        // 2. Kill `assemble_incremental_diff` (2 mutants)
        let split = BTreeMap::from([
            ("a.rs".to_string(), "diff-a\n".to_string()),
            ("b.rs".to_string(), "diff-b\n".to_string()),
        ]);
        assert_eq!(
            assemble_incremental_diff(&["a.rs".to_string(), "b.rs".to_string()], &split),
            Some("diff-a\ndiff-b\n".to_string())
        );
        assert_eq!(
            assemble_incremental_diff(&["a.rs".to_string(), "missing.rs".to_string()], &split),
            None
        );

        // 3. No-crates-diff repo kills `applicable == false` guards in `plan_mutation_shards_with_counter`
        //    and `emit_mutation_shard_receipt` (lines 1252, 1255, 1270, 1630, 1633, 1694).
        let (no_diff_dir, no_diff_head) = make_temp_git_repo("wt74a_nodiff")?;
        let _cleanup_nodiff = TempDirCleanupGuard::new(no_diff_dir.clone(), None);
        let no_diff_plan_path = no_diff_dir.join(".harness/plan_nodiff.json");
        let no_diff_plan = plan_mutation_shards_with_counter(
            &no_diff_dir,
            &no_diff_dir,
            MAX_MUTATION_SHARDS,
            None,
            &no_diff_plan_path,
            &|_, _, _, _| anyhow::bail!("counter must not run when not applicable"),
        )?;
        assert!(!no_diff_plan.applicable);
        assert_eq!(no_diff_plan.base_sha, no_diff_head);
        assert_eq!(no_diff_plan.shard_total, 1);
        assert!(no_diff_plan.reusable_entries.is_empty());

        let no_diff_shard_out = no_diff_dir.join(".harness/shard_nodiff_0.json");
        let no_diff_shard = emit_mutation_shard_receipt(
            &no_diff_dir,
            &no_diff_dir,
            "0/1",
            None,
            &no_diff_shard_out,
        )?;
        assert!(!no_diff_shard.applicable);
        assert_eq!(no_diff_shard.base_sha, no_diff_head);
        assert_eq!(no_diff_shard.total_viable, 0);
        assert!(no_diff_shard.baseline_ok);

        // 4. `max_shards` exact boundary (`MAX_MUTATION_SHARDS` vs `MAX_MUTATION_SHARDS + 1`) kills line 1238.
        assert!(
            plan_mutation_shards_with_counter(
                &no_diff_dir,
                &no_diff_dir,
                MAX_MUTATION_SHARDS + 1,
                None,
                &no_diff_plan_path,
                &|_, _, _, _| Ok(1),
            )
            .unwrap_err()
            .to_string()
            .contains("MUTATION_PLAN_INVALID_MAX_SHARDS")
        );

        // 5. Repo with crates diff including non-.rs (`Cargo.toml`) and `/tests/` kills lines 485-486.
        let (dir, base_sha) = make_temp_git_repo("wt74a_killers")?;
        let _cleanup = TempDirCleanupGuard::new(dir.clone(), None);
        let run_git = |args: &[&str]| -> Result<()> {
            let st = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .status()?;
            anyhow::ensure!(st.success(), "git {args:?} failed");
            Ok(())
        };
        run_git(&["checkout", "-b", "feat/wt74a-killers"])?;
        fs::create_dir_all(dir.join("crates/demo/src"))?;
        fs::create_dir_all(dir.join("crates/demo/tests"))?;
        fs::write(
            dir.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\n",
        )?;
        fs::write(
            dir.join("crates/demo/src/alpha.rs"),
            "pub fn a() -> i32 { 1 }\n",
        )?;
        fs::write(
            dir.join("crates/demo/src/beta.rs"),
            "pub fn b() -> i32 { 2 }\n",
        )?;
        fs::write(
            dir.join("crates/demo/tests/it.rs"),
            "#[test] fn t() { assert_eq!(1, 1); }\n",
        )?;
        run_git(&["add", "."])?;
        run_git(&["commit", "-m", "feat: alpha beta toml and test"])?;
        let code_sha = resolve_git_oid(&dir, "HEAD")?;

        let (rev_diff, rev_touched) =
            collect_crates_prod_rust_diff_at_rev(&dir, &base_sha, &code_sha)?;
        assert_eq!(
            rev_touched,
            vec![
                "crates/demo/src/alpha.rs".to_string(),
                "crates/demo/src/beta.rs".to_string(),
            ]
        );
        assert!(!rev_diff.contains("Cargo.toml"));
        assert!(!rev_diff.contains("tests/it.rs"));

        // 6. `try_run_github_actions_mutation_offload_with_runner` line 644 (`||` -> `&&` on touched_rs mismatch)
        fs::create_dir_all(dir.join("docs/reports"))?;
        fs::write(dir.join("docs/reports/only_doc.txt"), "doc\n")?;
        run_git(&["add", "."])?;
        run_git(&["commit", "-m", "docs: only"])?;
        let (head_diff, _) = collect_crates_prod_rust_diff(&dir)?;
        let policy = load_mutation_policy_from_baseline(&dir, &dir).unwrap();
        let cache_key = "b".repeat(64);
        let mismatched_touched = vec!["crates/demo/src/other.rs".to_string()];
        let ctx_mismatch = MutationOffloadCheckContext {
            repo_root: &dir,
            wt_id: "WT-74A",
            touched_rs: &mismatched_touched,
            diff_patch: &head_diff,
            policy: &policy,
            required_threshold: 0.75,
            cache_key_sha256: &cache_key,
            cache_path: None,
            per_file_cache_path: None,
        };
        let code_sha_q = code_sha.clone();
        let q = move |_: &Path, sha: &str| -> Result<String> {
            if sha.eq_ignore_ascii_case(&code_sha_q) {
                Ok(format!(
                    r#"[{{"databaseId":123,"status":"completed","conclusion":"success","workflowName":"{MUTATION_OFFLOAD_WORKFLOW_NAME}","headSha":"{code_sha_q}","url":"https://github.com/tandd1/harness-flow/actions/runs/123"}}]"#
                ))
            } else {
                Ok("[]".to_string())
            }
        };
        let dl = |_: &Path, _: u64, _: &str, _: &Path| -> Result<()> {
            anyhow::bail!("download must not run when touched_rs mismatches")
        };
        let mut findings = Vec::new();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx_mismatch,
            Some("github_actions"),
            &q,
            &dl,
            &mut findings,
        )?);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_RUN_MISSING");

        // 6b. C3 P1 fail-closed regression: when merge-base cannot be resolved (no `main` ref),
        //     ancestor fast-skip MUST emit `MUTATION_OFFLOAD_BASE_UNRESOLVED` instead of substituting `main`.
        let (orphan_dir, _) = make_temp_git_repo("wt74a_no_base")?;
        let _cleanup_orphan = TempDirCleanupGuard::new(orphan_dir.clone(), None);
        let run_orphan_git = |args: &[&str]| -> Result<()> {
            let st = Command::new("git")
                .arg("-C")
                .arg(&orphan_dir)
                .args(args)
                .status()?;
            anyhow::ensure!(st.success(), "git {args:?} failed");
            Ok(())
        };
        run_orphan_git(&["branch", "-m", "main", "orphan-only"])?;
        fs::create_dir_all(orphan_dir.join("docs"))?;
        fs::write(orphan_dir.join("docs/note.txt"), "hi\n")?;
        run_orphan_git(&["add", "."])?;
        run_orphan_git(&["commit", "-m", "docs: orphan"])?;
        let ctx_no_base = MutationOffloadCheckContext {
            repo_root: &orphan_dir,
            wt_id: "WT-74A",
            touched_rs: &rev_touched,
            diff_patch: &head_diff,
            policy: &policy,
            required_threshold: 0.75,
            cache_key_sha256: &cache_key,
            cache_path: None,
            per_file_cache_path: None,
        };
        let mut no_base_findings = Vec::new();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx_no_base,
            Some("github_actions"),
            &|_, _| Ok("[]".to_string()),
            &dl,
            &mut no_base_findings,
        )?);
        assert_eq!(no_base_findings.len(), 1);
        assert_eq!(no_base_findings[0].severity, FindingSeverity::Blocked);
        assert_eq!(no_base_findings[0].rule_id, "MUTATION_OFFLOAD_RUN_MISSING");
        assert!(
            no_base_findings[0]
                .message
                .contains("git branch merge-base unresolved")
        );

        // 7. `merge_mutation_ci_receipts_on_disk` shard filename filter + every single tamper field
        //    (kills lines 1784, 1786, 1804-1807, 1851-1854).
        let cur_head = resolve_git_oid(&dir, "HEAD")?;
        let env_sha = compute_workspace_env_fingerprint_sha256(&dir, &dir)?;
        let hashes = compute_file_hashes_and_sources(&dir, &rev_touched, &head_diff)?;
        let alpha_rel = "crates/demo/src/alpha.rs".to_string();
        let beta_rel = "crates/demo/src/beta.rs".to_string();
        let cache_in_path = dir.join(".harness/k_cache_in.json");
        save_per_file_mutation_cache(
            &cache_in_path,
            &PerFileMutationCache {
                schema_version: PER_FILE_MUTATION_CACHE_SCHEMA_VERSION.to_string(),
                wt_id: CI_PER_FILE_CACHE_WT_ID.to_string(),
                entries: BTreeMap::from([(
                    beta_rel.clone(),
                    PerFileMutationEntry {
                        relative_path: beta_rel.clone(),
                        file_blob_sha256: hashes.blob_hashes[&beta_rel].clone(),
                        diff_hunk_sha256: hashes.hunk_hashes[&beta_rel].clone(),
                        workspace_env_sha256: env_sha,
                        total_viable: 4,
                        caught: 4,
                        timeout: 0,
                        missed: 0,
                        unviable: 0,
                        safety_branch_missed_count: 0,
                    },
                )]),
            },
        )?;
        let plan_path = dir.join(".harness/k_plan.json");
        let plan = plan_mutation_shards_with_counter(
            &dir,
            &dir,
            6,
            Some(&cache_in_path),
            &plan_path,
            &|_, _, _, _| Ok(10),
        )?;
        assert_eq!(plan.shard_total, 1);

        let valid_shard = MutationShardReceipt {
            schema_version: MUTATION_SHARD_RECEIPT_SCHEMA_VERSION.to_string(),
            repository: "tandd1/harness-flow".to_string(),
            workflow_name: MUTATION_OFFLOAD_WORKFLOW_NAME.to_string(),
            run_id: 9090,
            run_attempt: 1,
            head_sha: cur_head,
            base_sha,
            diff_patch_sha256: plan.diff_patch_sha256.clone(),
            policy_sha256: plan.policy_sha256.clone(),
            touched_rs: plan.touched_rs.clone(),
            shard_index: 0,
            shard_total: 1,
            applicable: true,
            baseline_ok: true,
            total_viable: 3,
            caught: 3,
            timeout: 0,
            missed: 0,
            unviable: 0,
            missed_details: Vec::new(),
            safety_branch_missed: Vec::new(),
            per_file_counts: BTreeMap::from([(
                alpha_rel,
                ShardFileCounts {
                    caught: 3,
                    timeout: 0,
                    missed: 0,
                    unviable: 0,
                },
            )]),
            elapsed_secs: 42,
            emitted_at: "epoch-1766640100Z".to_string(),
        };

        let sdir = dir.join(".harness/k_shards");
        fs::create_dir_all(sdir.join("shard_receipt_dir.json"))?;
        fs::write(sdir.join("shard_receipt_wrong.txt"), "not json")?;
        fs::write(sdir.join("other.json"), "{}")?;
        fs::write(
            sdir.join("shard_receipt_0.json"),
            serde_json::to_string_pretty(&valid_shard)?,
        )?;
        let out_ok = dir.join(".harness/k_merged_ok.json");
        let merged_ok =
            merge_mutation_ci_receipts_on_disk(&dir, &dir, &sdir, Some(&plan_path), None, &out_ok)?;
        assert!(merged_ok.passed);

        // Tamper each checkout-match field on shard_receipt_0 individually -> MUTATION_MERGE_CHECKOUT_MISMATCH
        let shard_mutators: [(&str, fn(&mut MutationShardReceipt)); 5] = [
            ("head_sha", |s| s.head_sha = "0".repeat(40)),
            ("diff_patch_sha256", |s| {
                s.diff_patch_sha256 = "0".repeat(64);
            }),
            ("policy_sha256", |s| s.policy_sha256 = "0".repeat(64)),
            ("touched_rs", |s| {
                s.touched_rs.push("crates/x/src/lib.rs".into());
            }),
            ("applicable", |s| s.applicable = false),
        ];
        for (name, mutate) in shard_mutators {
            let tdir = dir.join(format!(".harness/k_shard_tamper_{name}"));
            fs::create_dir_all(&tdir)?;
            let mut bad = valid_shard.clone();
            mutate(&mut bad);
            fs::write(
                tdir.join("shard_receipt_0.json"),
                serde_json::to_string_pretty(&bad)?,
            )?;
            let err = merge_mutation_ci_receipts_on_disk(&dir, &dir, &tdir, None, None, &out_ok)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("MUTATION_MERGE_CHECKOUT_MISMATCH"),
                "shard tamper {name} unexpected err: {err}"
            );
        }

        // Tamper each cached-entry digest field on plan.reusable_entries[0] -> MUTATION_MERGE_CACHED_ENTRY_INVALID
        let entry_mutators: [(&str, fn(&mut PerFileMutationEntry)); 5] = [
            ("workspace_env", |e| e.workspace_env_sha256 = "0".repeat(64)),
            ("missed", |e| e.missed = 1),
            ("safety_branch", |e| e.safety_branch_missed_count = 1),
            ("blob_hash", |e| e.file_blob_sha256 = "0".repeat(64)),
            ("hunk_hash", |e| e.diff_hunk_sha256 = "0".repeat(64)),
        ];
        for (name, mutate) in entry_mutators {
            let mut bad_plan = plan.clone();
            mutate(&mut bad_plan.reusable_entries[0]);
            let bad_plan_path = dir.join(format!(".harness/k_plan_tamper_{name}.json"));
            fs::write(&bad_plan_path, serde_json::to_string_pretty(&bad_plan)?)?;
            let err = merge_mutation_ci_receipts_on_disk(
                &dir,
                &dir,
                &sdir,
                Some(&bad_plan_path),
                None,
                &out_ok,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("MUTATION_MERGE_CACHED_ENTRY_INVALID"),
                "plan entry tamper {name} unexpected err: {err}"
            );
        }

        Ok(())
    }

    #[test]
    fn test_wt78b_unset_offload_mode_blocks_with_workflow_and_prefers_success_run() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "nrh_wt78b_offload_f10_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(dir.join(".github/workflows"))?;
        fs::write(
            dir.join(".github/workflows")
                .join(MUTATION_OFFLOAD_WORKFLOW_FILE),
            "name: Mutation Offload\n",
        )?;
        let policy = MutationPolicySsot::default();
        let touched = vec!["crates/demo/src/lib.rs".to_string()];
        let cache_key = "a".repeat(64);
        let ctx = MutationOffloadCheckContext {
            repo_root: &dir,
            wt_id: "WT-78B",
            touched_rs: &touched,
            diff_patch: "+pub fn f() -> i32 { 1 }\n",
            policy: &policy,
            required_threshold: 0.75,
            cache_key_sha256: &cache_key,
            cache_path: None,
            per_file_cache_path: None,
        };
        let noop_query = |_: &Path, _: &str| -> Result<String> { Ok("[]".to_string()) };
        let noop_dl = |_: &Path, _: u64, _: &str, _: &Path| -> Result<()> { Ok(()) };

        // 1. REQ-WT78B-07: Unset env with workflow present fails closed (prevents accidental 65m local run)
        let mut findings = Vec::new();
        assert!(try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            None,
            &noop_query,
            &noop_dl,
            &mut findings,
        )?);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "MUTATION_OFFLOAD_MODE_UNSET");

        // Explicit `local` still opts in cleanly
        findings.clear();
        assert!(!try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            Some("local"),
            &noop_query,
            &noop_dl,
            &mut findings,
        )?);
        assert!(findings.is_empty());

        // 2. REQ-WT78B-07: parse_matching_gh_run prefers completed/success over newer cancelled duplicate
        let target_sha = "b".repeat(40);
        let runs_json = format!(
            r#"[
                {{"databaseId": 999, "status": "completed", "conclusion": "cancelled", "workflowName": "x", "headSha": "{target_sha}", "url": "https://example/999"}},
                {{"databaseId": 777, "status": "completed", "conclusion": "success", "workflowName": "x", "headSha": "{target_sha}", "url": "https://example/777"}}
            ]"#
        );
        let chosen = parse_matching_gh_run(&runs_json, &target_sha)?
            .context("expected matching success run")?;
        assert_eq!(chosen.database_id, 777);

        // When only a cancelled run exists, it is still returned (no silent None)
        let only_cancelled = format!(
            r#"[{{"databaseId": 888, "status": "completed", "conclusion": "cancelled", "workflowName": "x", "headSha": "{target_sha}", "url": "https://example/888"}}]"#
        );
        let fallback = parse_matching_gh_run(&only_cancelled, &target_sha)?
            .context("expected cancelled run fallback")?;
        assert_eq!(fallback.database_id, 888);

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt78b_mutation_offload_branch_kills() -> Result<()> {
        let target_sha = "c".repeat(40);
        let runs_conclusion_cancelled = format!(
            r#"[
                {{"databaseId": 101, "status": "completed", "conclusion": "cancelled", "workflowName": "x", "headSha": "{target_sha}", "url": "https://example/101"}},
                {{"databaseId": 102, "status": "in_progress", "conclusion": "", "workflowName": "x", "headSha": "{target_sha}", "url": "https://example/102"}}
            ]"#
        );
        assert_eq!(
            parse_matching_gh_run(&runs_conclusion_cancelled, &target_sha)?
                .context("expected in_progress")?
                .database_id,
            102
        );
        let runs_status_cancelled = format!(
            r#"[
                {{"databaseId": 201, "status": "cancelled", "conclusion": "", "workflowName": "x", "headSha": "{target_sha}", "url": "https://example/201"}},
                {{"databaseId": 202, "status": "completed", "conclusion": "failure", "workflowName": "x", "headSha": "{target_sha}", "url": "https://example/202"}}
            ]"#
        );
        assert_eq!(
            parse_matching_gh_run(&runs_status_cancelled, &target_sha)?
                .context("expected failure")?
                .database_id,
            202
        );

        let dir =
            std::env::temp_dir().join(format!("nrh_wt78b_offload_dir_{}", std::process::id()));
        let _cleanup = fs::remove_dir_all(&dir);
        fs::create_dir_all(
            dir.join(".github")
                .join("workflows")
                .join(MUTATION_OFFLOAD_WORKFLOW_FILE),
        )?;
        let policy = MutationPolicySsot::default();
        let touched = vec!["crates/a/src/lib.rs".to_string()];
        let cache_key = "a".repeat(64);
        let ctx = MutationOffloadCheckContext {
            repo_root: &dir,
            wt_id: "WT-78B",
            touched_rs: &touched,
            diff_patch: "",
            policy: &policy,
            required_threshold: 0.75,
            cache_key_sha256: &cache_key,
            cache_path: None,
            per_file_cache_path: None,
        };
        let noop_q = |_: &Path, _: &str| -> Result<String> { Ok("[]".to_string()) };
        let noop_d = |_: &Path, _: u64, _: &str, _: &Path| -> Result<()> { Ok(()) };
        let mut findings = Vec::new();
        assert!(!try_run_github_actions_mutation_offload_with_runner(
            &ctx,
            None,
            &noop_q,
            &noop_d,
            &mut findings,
        )?);
        assert!(findings.is_empty());
        #[cfg(unix)]
        {
            let bd = std::env::temp_dir().join(format!("nrh_wt78b_os_{}", std::process::id()));
            let _rm1 = fs::remove_dir_all(&bd);
            fs::create_dir_all(bd.join(".github"))?;
            fs::write(bd.join(".github/workflows"), b"f")?;
            let bc = MutationOffloadCheckContext {
                repo_root: &bd,
                ..ctx
            };
            let mut bf = Vec::new();
            assert!(try_run_github_actions_mutation_offload_with_runner(
                &bc, None, &noop_q, &noop_d, &mut bf
            )?);
            assert!(bf.iter().any(|f| f.rule_id == "MUTATION_OFFLOAD_MODE_UNSET"
                && f.message.contains("Failed inspecting")));
            let _rm2 = fs::remove_dir_all(&bd);
        }
        let _cleanup = fs::remove_dir_all(&dir);
        Ok(())
    }
}
