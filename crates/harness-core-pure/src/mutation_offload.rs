//! @module: HARNESS_CORE_PURE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O GitHub Actions mutation offload mode parser, canonical receipt schema, repo slug normalizer, timeout-saturation evaluator, and fail-closed receipt validator
//! @q2_coupling: Upstream(harness-core-pure::lib, nautilus-rust-harness::{mutation_offload_gate, mutation_freeze_gate}) -> Downstream(harness_core_pure::{domain, mutation_policy}, std, serde, serde_json; zero I/O)
//! @q3_bounds: Schema 1.0.0; 40-hex commit SHAs; 64-hex SHA-256 digests; kill_rate finite in [0.0, 1.0] within 1e-9; timeout_ratio <= 0.20 when timeout >= 3; safety_branch_missed == 0; fail-closed on any tamper or mismatch
//! @q4_test: crates/harness-core-pure/src/mutation_offload.rs::test_wt73_mutation_offload_mode_slug_and_receipt_invariants

use crate::domain::CommitSha;
use crate::mutation_policy::MutationPolicySsot;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Canonical schema version for GitHub Actions diff-mutation offload receipts (`SPEC_WT73` R1).
pub const MUTATION_CI_RECEIPT_SCHEMA_VERSION: &str = "1.0.0";
/// Canonical schema version for per-shard GitHub Actions diff-mutation receipts (`SPEC_WT74A` R1).
pub const MUTATION_SHARD_RECEIPT_SCHEMA_VERSION: &str = "1.0.0";
/// Maximum permitted parallel GitHub Actions mutation shards (`SPEC_WT74A` R1).
pub const MAX_MUTATION_SHARDS: usize = 16;
/// Canonical workflow filename executed on GitHub Actions for mutation offload (`SPEC_WT73` R3).
pub const MUTATION_OFFLOAD_WORKFLOW_FILE: &str = "harness_flow_mutation_offload.yml";
/// Canonical workflow display name declared in `.github/workflows/harness_flow_mutation_offload.yml`.
pub const MUTATION_OFFLOAD_WORKFLOW_NAME: &str = "Harness OS Diff Mutation Offload";
/// Canonical GitHub Actions artifact name prefix (`<prefix><head_sha>`).
pub const MUTATION_CI_RECEIPT_ARTIFACT_PREFIX: &str = "harness-mutation-ci-receipt-";
/// Canonical receipt filename uploaded inside the GitHub Actions artifact.
pub const MUTATION_CI_RECEIPT_FILENAME: &str = "mutation_ci_receipt.json";
/// Maximum permissible timeout fraction of viable mutants before fail-closed saturation triggers.
pub const MAX_OFFLOAD_TIMEOUT_RATIO: f64 = 0.20;
/// Minimum timeout sample count required before timeout saturation triggers.
pub const MIN_OFFLOAD_TIMEOUT_SATURATION_SAMPLES: usize = 3;
/// Allowed floating-point tolerance when cross-checking receipt `kill_rate` against recomputed counts.
const KILL_RATE_EPSILON: f64 = 1e-9;

/// Execution mode for Layer 3B diff mutation testing (`HARNESS_MUTATION_OFFLOAD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationOffloadMode {
    /// Default local `cargo-mutants` execution with per-file incremental cache.
    Local,
    /// Fail-closed remote verification of a pinned GitHub Actions mutation receipt artifact.
    GitHubActions,
}

/// Parses `HARNESS_MUTATION_OFFLOAD` fail-closed (`L5_FAIL_CLOSED`, `SPEC_WT73` R1).
pub fn parse_mutation_offload_mode(raw: Option<&str>) -> Result<MutationOffloadMode, String> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(MutationOffloadMode::Local);
    };
    match val.to_ascii_lowercase().as_str() {
        "local" => Ok(MutationOffloadMode::Local),
        "github_actions" | "gha" => Ok(MutationOffloadMode::GitHubActions),
        other => Err(format!(
            "[MUTATION_OFFLOAD_INVALID_MODE] Unsupported HARNESS_MUTATION_OFFLOAD=`{other}`. Expected `local`, `github_actions`, or `gha`."
        )),
    }
}

/// Returns true iff `workflow_name` matches the canonical mutation offload workflow name or filename.
pub fn is_expected_mutation_offload_workflow(workflow_name: &str) -> bool {
    let trimmed = workflow_name.trim();
    trimmed.eq_ignore_ascii_case(MUTATION_OFFLOAD_WORKFLOW_NAME)
        || trimmed.eq_ignore_ascii_case(MUTATION_OFFLOAD_WORKFLOW_FILE)
}

/// Pure zero-I/O timeout saturation check (`L5_FAIL_CLOSED`).
///
/// Mirrors `mutation_freeze_gate::is_timeout_saturated` as the single mathematical SSOT.
pub fn is_timeout_saturated_pure(caught: usize, timeout: usize, total_viable: usize) -> bool {
    if timeout < MIN_OFFLOAD_TIMEOUT_SATURATION_SAMPLES {
        return false;
    }
    if caught == 0 {
        return true;
    }
    (timeout as f64 / total_viable.max(1) as f64) > MAX_OFFLOAD_TIMEOUT_RATIO
}

/// Returns true iff `s` is exactly 64 lowercase hexadecimal ASCII characters (SHA-256 hex).
pub fn is_valid_64_lower_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical deterministic JSON payload for hashing [`MutationPolicySsot`] across OSes (`SPEC_WT73` R1).
pub fn canonical_mutation_policy_payload(policy: &MutationPolicySsot) -> Result<String, String> {
    serde_json::to_string(policy)
        .map_err(|e| format!("[MUTATION_POLICY_SERIALIZE_ERROR] Failed serializing policy: {e}"))
}

/// Computes the deterministic GitHub Actions artifact name bound to `head_sha`.
pub fn mutation_ci_artifact_name(head_sha: &str) -> String {
    format!("{MUTATION_CI_RECEIPT_ARTIFACT_PREFIX}{}", head_sha.trim())
}

/// Normalizes a GitHub `origin` remote URL into lowercase `owner/repo` slug (`L5_FAIL_CLOSED`).
///
/// Supports `https://github.com/owner/repo(.git)` and `git@github.com:owner/repo(.git)`.
pub fn normalize_github_repo_slug(remote_url: &str) -> Result<String, String> {
    let trimmed = remote_url.trim();
    let path_part = if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://github.com/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("ssh://git@github.com/") {
        rest
    } else {
        return Err(format!(
            "[MUTATION_OFFLOAD_UNSUPPORTED_REMOTE] Remote URL `{trimmed}` is not a recognized GitHub repository URL."
        ));
    };

    let without_git = path_part
        .trim_end_matches('/')
        .strip_suffix(".git")
        .unwrap_or_else(|| path_part.trim_end_matches('/'));
    let segments: Vec<&str> = without_git.split('/').collect();
    if segments.len() != 2 || segments[0].is_empty() || segments[1].is_empty() {
        return Err(format!(
            "[MUTATION_OFFLOAD_INVALID_REPO_SLUG] Could not extract `owner/repo` from `{trimmed}`."
        ));
    }
    let valid_seg = |seg: &str| {
        seg.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && seg != "."
            && seg != ".."
    };
    if !valid_seg(segments[0]) || !valid_seg(segments[1]) {
        return Err(format!(
            "[MUTATION_OFFLOAD_INVALID_REPO_SLUG] Invalid characters in GitHub repo slug `{without_git}`."
        ));
    }
    Ok(format!(
        "{}/{}",
        segments[0].to_ascii_lowercase(),
        segments[1].to_ascii_lowercase()
    ))
}

/// Fail-closed GitHub Actions diff mutation receipt emitted by `--emit-mutation-ci-receipt` (`SPEC_WT73`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MutationCiReceipt {
    /// Receipt schema version; must match [`MUTATION_CI_RECEIPT_SCHEMA_VERSION`].
    pub schema_version: String,
    /// GitHub repository slug (`owner/repo`).
    pub repository: String,
    /// GitHub Actions workflow name.
    pub workflow_name: String,
    /// GitHub Actions numeric run ID (`GITHUB_RUN_ID`).
    pub run_id: u64,
    /// GitHub Actions run attempt (`GITHUB_RUN_ATTEMPT`).
    pub run_attempt: u32,
    /// Exact 40-hex lowercase commit SHA audited on GitHub Actions (`HEAD`).
    pub head_sha: String,
    /// Exact 40-hex lowercase branch merge-base commit SHA (`origin/main`).
    pub base_sha: String,
    /// Lowercase 64-hex SHA-256 of the LF-normalized `crates/` production `.rs` diff patch.
    pub diff_patch_sha256: String,
    /// Lowercase 64-hex SHA-256 of canonical serialized [`MutationPolicySsot`].
    pub policy_sha256: String,
    /// Sorted repo-relative production `.rs` files evaluated.
    pub touched_rs: Vec<String>,
    /// True when production `.rs` diff was non-empty and `cargo-mutants` ran.
    pub applicable: bool,
    /// True only when baseline test execution succeeded cleanly.
    pub baseline_ok: bool,
    /// Total viable mutants evaluated (`caught + timeout + missed`).
    pub total_viable: usize,
    /// Mutants killed directly by failing tests.
    pub caught: usize,
    /// Mutants that timed out (counted as caught unless saturated).
    pub timeout: usize,
    /// Mutants that survived the test suite.
    pub missed: usize,
    /// Mutants that failed to compile (excluded from viable denominator).
    pub unviable: usize,
    /// Finite kill rate in `[0.0, 1.0]`.
    pub kill_rate: f64,
    /// Required kill-rate threshold (`0.85` core / `0.75` standard).
    pub required_threshold: f64,
    /// True when timeout saturation triggered.
    pub timeout_saturated: bool,
    /// Human-readable `file:line:mutation` descriptions for all missed mutants.
    pub missed_details: Vec<String>,
    /// Subset of missed mutants located on safety / `L5_FAIL_CLOSED` branches.
    pub safety_branch_missed: Vec<String>,
    /// Claimed overall verdict (always independently re-verified by [`validate_mutation_ci_receipt`]).
    pub passed: bool,
    /// UTC timestamp when the receipt was emitted.
    pub emitted_at: String,
    /// Optional additive execution & speedup telemetry for Learning Loop ROI tracking (`SPEC_WT74A` R1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<MutationOffloadTelemetry>,
}

/// Additive speedup & caching telemetry embedded in [`MutationCiReceipt`] (`SPEC_WT74A` R1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MutationOffloadTelemetry {
    /// Total parallel shards merged into this receipt (`1` for single-job runs).
    pub shard_total: u32,
    /// Number of touched `.rs` files satisfied via verified per-file cache hits.
    pub cache_hit_files: usize,
    /// Number of touched `.rs` files mutated live in CI.
    pub cache_miss_files: usize,
    /// Wall-clock duration in seconds (max shard duration for sharded runs).
    pub elapsed_secs: u64,
    /// True when local verifier resolved an identical-diff ancestor run on a docs/attestation commit.
    pub fast_skipped: bool,
}

/// Parsed 0-indexed `cargo-mutants` shard coordinate (`0 <= shard_index < shard_total <= 16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationShardSpec {
    /// Zero-based shard index passed to `cargo mutants --shard <index>/<total>`.
    pub shard_index: usize,
    /// Total shard count (`1..=MAX_MUTATION_SHARDS`).
    pub shard_total: usize,
}

/// Per-file raw outcome counts emitted by a shard for fail-closed per-file cache synthesis (`SPEC_WT74A`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ShardFileCounts {
    /// Caught mutants in this file within the shard.
    pub caught: usize,
    /// Timed-out mutants in this file within the shard.
    pub timeout: usize,
    /// Missed mutants in this file within the shard.
    pub missed: usize,
    /// Unviable mutants in this file within the shard.
    pub unviable: usize,
}

/// Verified per-file cached mutation summary merged with live shards (`SPEC_WT74A` R1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CachedFileMutationSummary {
    /// Repo-relative production `.rs` file path (must belong to `touched_rs`).
    pub relative_path: String,
    /// Caught mutants previously proven for this exact file & workspace fingerprint.
    pub caught: usize,
    /// Timed-out mutants previously proven for this file.
    pub timeout: usize,
    /// Missed mutants (MUST be `0` to be eligible for fail-closed cache reuse).
    pub missed: usize,
    /// Unviable mutants previously observed for this file.
    pub unviable: usize,
}

/// Per-shard mutation execution receipt uploaded by each GitHub Actions matrix job (`SPEC_WT74A` R1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MutationShardReceipt {
    /// Shard receipt schema version; must match [`MUTATION_SHARD_RECEIPT_SCHEMA_VERSION`].
    pub schema_version: String,
    /// GitHub repository slug (`owner/repo`).
    pub repository: String,
    /// GitHub Actions workflow name.
    pub workflow_name: String,
    /// GitHub Actions numeric run ID (`GITHUB_RUN_ID`).
    pub run_id: u64,
    /// GitHub Actions run attempt (`GITHUB_RUN_ATTEMPT`).
    pub run_attempt: u32,
    /// Exact 40-hex lowercase commit SHA audited (`HEAD`).
    pub head_sha: String,
    /// Exact 40-hex lowercase merge-base SHA (`origin/main`).
    pub base_sha: String,
    /// Lowercase 64-hex SHA-256 of the full LF-normalized `crates/` production `.rs` diff patch.
    pub diff_patch_sha256: String,
    /// Lowercase 64-hex SHA-256 of canonical serialized [`MutationPolicySsot`].
    pub policy_sha256: String,
    /// Sorted repo-relative production `.rs` files in the full diff.
    pub touched_rs: Vec<String>,
    /// Zero-based index of this shard (`0 <= shard_index < shard_total`).
    pub shard_index: usize,
    /// Total number of shards in the matrix (`1..=MAX_MUTATION_SHARDS`).
    pub shard_total: usize,
    /// True when the full diff had applicable production `.rs` changes.
    pub applicable: bool,
    /// True when baseline tests passed on this shard.
    pub baseline_ok: bool,
    /// Viable mutants evaluated in this shard (`caught + timeout + missed`).
    pub total_viable: usize,
    /// Caught mutants in this shard.
    pub caught: usize,
    /// Timed-out mutants in this shard.
    pub timeout: usize,
    /// Missed mutants in this shard.
    pub missed: usize,
    /// Unviable mutants in this shard.
    pub unviable: usize,
    /// Human-readable descriptions for every missed mutant in this shard.
    pub missed_details: Vec<String>,
    /// Missed mutants located on `L5_FAIL_CLOSED` safety branches in this shard.
    pub safety_branch_missed: Vec<String>,
    /// Per-file outcome breakdown observed by this shard.
    pub per_file_counts: BTreeMap<String, ShardFileCounts>,
    /// Wall-clock duration of this shard in seconds.
    pub elapsed_secs: u64,
    /// UTC timestamp when this shard receipt was emitted.
    pub emitted_at: String,
}

/// Parses a 0-indexed `cargo-mutants` shard coordinate `<k>/<N>` fail-closed (`SPEC_WT74A` R1).
pub fn parse_shard_spec(raw: &str) -> Result<MutationShardSpec, String> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() != 2 {
        return Err(format!(
            "[MUTATION_SHARD_SPEC_INVALID] Expected `<k>/<N>` (e.g. `0/4`), got `{trimmed}`."
        ));
    }
    let shard_index = parts[0].trim().parse::<usize>().map_err(|_| {
        format!(
            "[MUTATION_SHARD_SPEC_INVALID] Invalid shard index `{}` in `{trimmed}`.",
            parts[0]
        )
    })?;
    let shard_total = parts[1].trim().parse::<usize>().map_err(|_| {
        format!(
            "[MUTATION_SHARD_SPEC_INVALID] Invalid shard total `{}` in `{trimmed}`.",
            parts[1]
        )
    })?;
    if shard_total == 0 || shard_total > MAX_MUTATION_SHARDS {
        return Err(format!(
            "[MUTATION_SHARD_SPEC_INVALID] shard_total={shard_total} must be in 1..={MAX_MUTATION_SHARDS}."
        ));
    }
    if shard_index >= shard_total {
        return Err(format!(
            "[MUTATION_SHARD_SPEC_INVALID] shard_index={shard_index} must be < shard_total={shard_total} (0-indexed)."
        ));
    }
    Ok(MutationShardSpec {
        shard_index,
        shard_total,
    })
}

/// Deterministically chooses parallel GitHub Actions shard count from viable mutant count (`SPEC_WT74A` R1).
pub fn plan_mutation_shard_count(viable_mutants: usize, max_shards: usize) -> usize {
    let cap = max_shards.clamp(1, MAX_MUTATION_SHARDS);
    let ideal = if viable_mutants <= 25 {
        1
    } else if viable_mutants <= 60 {
        2
    } else if viable_mutants <= 120 {
        4
    } else {
        6
    };
    ideal.min(cap)
}

/// Pure fail-closed merger combining `0..N-1` [`MutationShardReceipt`]s and verified cached per-file
/// summaries into a single canonical [`MutationCiReceipt`] (`SPEC_WT74A` R1, `FM-1..FM-6`).
pub fn merge_mutation_shard_receipts(
    shards: &[MutationShardReceipt],
    cached_reusable: &[CachedFileMutationSummary],
    required_threshold: f64,
    emitted_at: String,
) -> Result<MutationCiReceipt, String> {
    if shards.is_empty() {
        return Err("[MUTATION_MERGE_EMPTY_SHARDS] At least one shard receipt is required.".into());
    }
    if !required_threshold.is_finite() || !(0.0..=1.0).contains(&required_threshold) {
        return Err(
            "[MUTATION_MERGE_INVALID_THRESHOLD] required_threshold must be finite in [0.0, 1.0]."
                .into(),
        );
    }
    let first = &shards[0];
    if first.schema_version != MUTATION_SHARD_RECEIPT_SCHEMA_VERSION {
        return Err(format!(
            "[MUTATION_MERGE_SCHEMA_MISMATCH] Shard schema_version `{}` != `{MUTATION_SHARD_RECEIPT_SCHEMA_VERSION}`.",
            first.schema_version
        ));
    }
    if first.shard_total == 0 || first.shard_total > MAX_MUTATION_SHARDS {
        return Err(format!(
            "[MUTATION_MERGE_INVALID_SHARD_TOTAL] shard_total={} must be in 1..={MAX_MUTATION_SHARDS}.",
            first.shard_total
        ));
    }
    if shards.len() != first.shard_total {
        return Err(format!(
            "[MUTATION_MERGE_SHARD_COUNT_MISMATCH] Received {} shard receipt(s), expected {}.",
            shards.len(),
            first.shard_total
        ));
    }
    if CommitSha::parse(&first.head_sha).is_err() {
        return Err("[MUTATION_MERGE_INVALID_HEAD_SHA] head_sha must be 40 lowercase hex.".into());
    }
    if CommitSha::parse(&first.base_sha).is_err() {
        return Err("[MUTATION_MERGE_INVALID_BASE_SHA] base_sha must be 40 lowercase hex.".into());
    }
    if !is_valid_64_lower_hex(&first.diff_patch_sha256) {
        return Err(
            "[MUTATION_MERGE_INVALID_DIFF_SHA] diff_patch_sha256 must be 64 lowercase hex.".into(),
        );
    }
    if !is_valid_64_lower_hex(&first.policy_sha256) {
        return Err(
            "[MUTATION_MERGE_INVALID_POLICY_SHA] policy_sha256 must be 64 lowercase hex.".into(),
        );
    }

    let touched_set: BTreeSet<&str> = first.touched_rs.iter().map(String::as_str).collect();
    let mut seen_indices: BTreeSet<usize> = BTreeSet::new();
    let mut live_files: BTreeSet<String> = BTreeSet::new();
    let mut baseline_ok = true;
    let mut caught = 0usize;
    let mut timeout = 0usize;
    let mut missed = 0usize;
    let mut unviable = 0usize;
    let mut max_elapsed_secs = 0u64;
    let mut missed_details: Vec<String> = Vec::new();
    let mut safety_branch_missed: Vec<String> = Vec::new();

    for shard in shards {
        if shard.schema_version != first.schema_version
            || shard.shard_total != first.shard_total
            || !shard
                .repository
                .trim()
                .eq_ignore_ascii_case(first.repository.trim())
            || !shard
                .workflow_name
                .trim()
                .eq_ignore_ascii_case(first.workflow_name.trim())
            || shard.run_id != first.run_id
            || shard.run_attempt != first.run_attempt
            || shard.head_sha != first.head_sha
            || shard.base_sha != first.base_sha
            || shard.diff_patch_sha256 != first.diff_patch_sha256
            || shard.policy_sha256 != first.policy_sha256
            || shard.touched_rs != first.touched_rs
            || shard.applicable != first.applicable
        {
            return Err(format!(
                "[MUTATION_MERGE_PROVENANCE_MISMATCH] Shard {}/{} metadata diverges from shard 0.",
                shard.shard_index, shard.shard_total
            ));
        }
        if shard.shard_index >= first.shard_total {
            return Err(format!(
                "[MUTATION_MERGE_INDEX_OUT_OF_RANGE] shard_index={} >= shard_total={}.",
                shard.shard_index, first.shard_total
            ));
        }
        if !seen_indices.insert(shard.shard_index) {
            return Err(format!(
                "[MUTATION_MERGE_DUPLICATE_SHARD] Duplicate shard_index={}.",
                shard.shard_index
            ));
        }
        let shard_sum = shard
            .caught
            .checked_add(shard.timeout)
            .and_then(|v| v.checked_add(shard.missed));
        if shard_sum != Some(shard.total_viable) {
            return Err(format!(
                "[MUTATION_MERGE_SHARD_COUNT_TAMPER] Shard {} total_viable={} != caught+timeout+missed.",
                shard.shard_index, shard.total_viable
            ));
        }
        if shard.missed != shard.missed_details.len() {
            return Err(format!(
                "[MUTATION_MERGE_MISSED_DETAILS_MISMATCH] Shard {} missed={} != missed_details.len()={}.",
                shard.shard_index,
                shard.missed,
                shard.missed_details.len()
            ));
        }
        let mut pf_caught = 0usize;
        let mut pf_timeout = 0usize;
        let mut pf_missed = 0usize;
        let mut pf_unviable = 0usize;
        for (file_rel, counts) in &shard.per_file_counts {
            if !touched_set.contains(file_rel.as_str()) {
                return Err(format!(
                    "[MUTATION_MERGE_PER_FILE_OUT_OF_SCOPE] Shard {} per_file_counts contains untracked file `{file_rel}`.",
                    shard.shard_index
                ));
            }
            pf_caught = pf_caught
                .checked_add(counts.caught)
                .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] per_file caught overflow".to_string())?;
            pf_timeout = pf_timeout
                .checked_add(counts.timeout)
                .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] per_file timeout overflow".to_string())?;
            pf_missed = pf_missed
                .checked_add(counts.missed)
                .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] per_file missed overflow".to_string())?;
            pf_unviable = pf_unviable.checked_add(counts.unviable).ok_or_else(|| {
                "[MUTATION_MERGE_OVERFLOW] per_file unviable overflow".to_string()
            })?;
            live_files.insert(file_rel.clone());
        }
        if pf_caught != shard.caught
            || pf_timeout != shard.timeout
            || pf_missed != shard.missed
            || pf_unviable != shard.unviable
        {
            return Err(format!(
                "[MUTATION_MERGE_PER_FILE_CONSERVATION_MISMATCH] Shard {} per_file_counts totals ({pf_caught},{pf_timeout},{pf_missed},{pf_unviable}) != shard totals ({},{},{},{}).",
                shard.shard_index, shard.caught, shard.timeout, shard.missed, shard.unviable
            ));
        }
        baseline_ok &= shard.baseline_ok;
        caught = caught
            .checked_add(shard.caught)
            .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] caught overflow".to_string())?;
        timeout = timeout
            .checked_add(shard.timeout)
            .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] timeout overflow".to_string())?;
        missed = missed
            .checked_add(shard.missed)
            .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] missed overflow".to_string())?;
        unviable = unviable
            .checked_add(shard.unviable)
            .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] unviable overflow".to_string())?;
        max_elapsed_secs = max_elapsed_secs.max(shard.elapsed_secs);
        missed_details.extend(shard.missed_details.iter().cloned());
        safety_branch_missed.extend(shard.safety_branch_missed.iter().cloned());
    }

    let mut seen_cached: BTreeSet<&str> = BTreeSet::new();
    for entry in cached_reusable {
        if !touched_set.contains(entry.relative_path.as_str()) {
            return Err(format!(
                "[MUTATION_MERGE_CACHE_UNTRACKED_FILE] Cached file `{}` is not in touched_rs.",
                entry.relative_path
            ));
        }
        if !seen_cached.insert(entry.relative_path.as_str()) {
            return Err(format!(
                "[MUTATION_MERGE_CACHE_DUPLICATE_FILE] Duplicate cached file `{}`.",
                entry.relative_path
            ));
        }
        if live_files.contains(&entry.relative_path) {
            return Err(format!(
                "[MUTATION_MERGE_CACHE_LIVE_OVERLAP] Cached file `{}` was also mutated live in a shard.",
                entry.relative_path
            ));
        }
        if entry.missed > 0 {
            return Err(format!(
                "[MUTATION_MERGE_CACHE_HAS_MISSED] Cached file `{}` has missed={} > 0.",
                entry.relative_path, entry.missed
            ));
        }
        caught = caught
            .checked_add(entry.caught)
            .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] cached caught overflow".to_string())?;
        timeout = timeout
            .checked_add(entry.timeout)
            .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] cached timeout overflow".to_string())?;
        unviable = unviable
            .checked_add(entry.unviable)
            .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] cached unviable overflow".to_string())?;
    }

    for touched in &touched_set {
        if !live_files.contains(*touched) && !seen_cached.contains(*touched) {
            return Err(format!(
                "[MUTATION_MERGE_INCOMPLETE_COVERAGE] Touched file `{touched}` is missing from both live shard per_file_counts and cached_reusable."
            ));
        }
    }

    let total_viable = caught
        .checked_add(timeout)
        .and_then(|v| v.checked_add(missed))
        .ok_or_else(|| "[MUTATION_MERGE_OVERFLOW] total_viable overflow".to_string())?;
    let timeout_saturated = is_timeout_saturated_pure(caught, timeout, total_viable);
    let kill_rate = if total_viable == 0 {
        1.0
    } else {
        (caught.saturating_add(timeout)) as f64 / total_viable as f64
    };
    let passed = !first.applicable
        || (baseline_ok
            && !timeout_saturated
            && safety_branch_missed.is_empty()
            && kill_rate >= required_threshold);

    let cache_hit_files = cached_reusable.len();
    let cache_miss_files = first.touched_rs.len().saturating_sub(cache_hit_files);

    Ok(MutationCiReceipt {
        schema_version: MUTATION_CI_RECEIPT_SCHEMA_VERSION.to_string(),
        repository: first.repository.clone(),
        workflow_name: first.workflow_name.clone(),
        run_id: first.run_id,
        run_attempt: first.run_attempt,
        head_sha: first.head_sha.clone(),
        base_sha: first.base_sha.clone(),
        diff_patch_sha256: first.diff_patch_sha256.clone(),
        policy_sha256: first.policy_sha256.clone(),
        touched_rs: first.touched_rs.clone(),
        applicable: first.applicable,
        baseline_ok,
        total_viable,
        caught,
        timeout,
        missed,
        unviable,
        kill_rate,
        required_threshold,
        timeout_saturated,
        missed_details,
        safety_branch_missed,
        passed,
        emitted_at,
        telemetry: Some(MutationOffloadTelemetry {
            shard_total: first.shard_total as u32,
            cache_hit_files,
            cache_miss_files,
            elapsed_secs: max_elapsed_secs,
            fast_skipped: false,
        }),
    })
}

/// Local expectations cross-checked against a downloaded [`MutationCiReceipt`] (`L5_FAIL_CLOSED`).
#[derive(Debug, Clone, PartialEq)]
pub struct MutationOffloadExpectations {
    /// Expected normalized `owner/repo` slug derived from local `git remote get-url origin`.
    pub expected_repository: String,
    /// Expected GitHub Actions `databaseId` from which the artifact was downloaded.
    pub expected_run_id: u64,
    /// Expected local 40-hex `HEAD` commit SHA.
    pub expected_head_sha: String,
    /// Expected 64-hex SHA-256 of the local LF-normalized `crates/` production `.rs` diff patch.
    pub expected_diff_patch_sha256: String,
    /// Expected 64-hex SHA-256 of the local [`MutationPolicySsot`].
    pub expected_policy_sha256: String,
    /// Expected sorted local production `.rs` paths touched by the diff.
    pub expected_touched_rs: Vec<String>,
    /// Expected kill-rate threshold (`0.85` core / `0.75` standard).
    pub required_threshold: f64,
}

/// Independently verifies provenance, digest bindings, count conservation, and kill-rate thresholds
/// on a downloaded [`MutationCiReceipt`] (`L5_FAIL_CLOSED`, `SPEC_WT73` R1).
pub fn validate_mutation_ci_receipt(
    receipt: &MutationCiReceipt,
    expected: &MutationOffloadExpectations,
) -> Result<(), String> {
    if receipt.schema_version != MUTATION_CI_RECEIPT_SCHEMA_VERSION {
        return Err(format!(
            "[MUTATION_OFFLOAD_SCHEMA_MISMATCH] Receipt schema_version `{}` != expected `{MUTATION_CI_RECEIPT_SCHEMA_VERSION}`.",
            receipt.schema_version
        ));
    }
    if CommitSha::parse(&receipt.head_sha).is_err()
        || CommitSha::parse(&expected.expected_head_sha).is_err()
    {
        return Err(
            "[MUTATION_OFFLOAD_INVALID_HEAD_SHA] head_sha must be 40 lowercase hex characters."
                .to_string(),
        );
    }
    if CommitSha::parse(&receipt.base_sha).is_err() {
        return Err(
            "[MUTATION_OFFLOAD_INVALID_BASE_SHA] base_sha must be 40 lowercase hex characters."
                .to_string(),
        );
    }
    if !is_valid_64_lower_hex(&receipt.diff_patch_sha256)
        || !is_valid_64_lower_hex(&expected.expected_diff_patch_sha256)
    {
        return Err(
            "[MUTATION_OFFLOAD_INVALID_DIFF_SHA] diff_patch_sha256 must be 64 lowercase hex characters."
                .to_string(),
        );
    }
    if !is_valid_64_lower_hex(&receipt.policy_sha256)
        || !is_valid_64_lower_hex(&expected.expected_policy_sha256)
    {
        return Err(
            "[MUTATION_OFFLOAD_INVALID_POLICY_SHA] policy_sha256 must be 64 lowercase hex characters."
                .to_string(),
        );
    }
    if expected.expected_run_id == 0 || receipt.run_id != expected.expected_run_id {
        return Err(format!(
            "[MUTATION_OFFLOAD_RUN_ID_MISMATCH] Receipt run_id={} != verified GitHub run_id={}.",
            receipt.run_id, expected.expected_run_id
        ));
    }
    if !receipt
        .repository
        .trim()
        .eq_ignore_ascii_case(expected.expected_repository.trim())
    {
        return Err(format!(
            "[MUTATION_OFFLOAD_REPO_MISMATCH] Receipt repository `{}` != expected `{}`.",
            receipt.repository, expected.expected_repository
        ));
    }
    if receipt.head_sha != expected.expected_head_sha {
        return Err(format!(
            "[MUTATION_OFFLOAD_HEAD_SHA_MISMATCH] Receipt head_sha `{}` != local HEAD `{}`.",
            receipt.head_sha, expected.expected_head_sha
        ));
    }
    if receipt.diff_patch_sha256 != expected.expected_diff_patch_sha256 {
        return Err(format!(
            "[MUTATION_OFFLOAD_DIFF_SHA_MISMATCH] Receipt diff_patch_sha256 `{}` != local `{}`.",
            receipt.diff_patch_sha256, expected.expected_diff_patch_sha256
        ));
    }
    if receipt.policy_sha256 != expected.expected_policy_sha256 {
        return Err(format!(
            "[MUTATION_OFFLOAD_POLICY_SHA_MISMATCH] Receipt policy_sha256 `{}` != local `{}`.",
            receipt.policy_sha256, expected.expected_policy_sha256
        ));
    }
    if receipt.touched_rs != expected.expected_touched_rs {
        return Err(format!(
            "[MUTATION_OFFLOAD_TOUCHED_FILES_MISMATCH] Receipt touched_rs ({}) != local ({}).",
            receipt.touched_rs.len(),
            expected.expected_touched_rs.len()
        ));
    }
    if !receipt.applicable {
        return Err(
            "[MUTATION_OFFLOAD_NOT_APPLICABLE] Receipt marked applicable=false despite non-empty local Rust diff."
                .to_string(),
        );
    }
    if !receipt.baseline_ok {
        return Err(
            "[MUTATION_OFFLOAD_BASELINE_FAILED] Remote CI receipt did not record baseline_ok=true."
                .to_string(),
        );
    }
    let expected_total = receipt
        .caught
        .checked_add(receipt.timeout)
        .and_then(|v| v.checked_add(receipt.missed));
    if expected_total != Some(receipt.total_viable) {
        return Err(format!(
            "[MUTATION_OFFLOAD_COUNT_TAMPER] total_viable={} != caught({}) + timeout({}) + missed({}).",
            receipt.total_viable, receipt.caught, receipt.timeout, receipt.missed
        ));
    }
    if receipt.missed != receipt.missed_details.len() {
        return Err(format!(
            "[MUTATION_OFFLOAD_MISSED_DETAILS_MISMATCH] missed={} != missed_details.len()={}.",
            receipt.missed,
            receipt.missed_details.len()
        ));
    }
    if receipt.timeout_saturated
        || is_timeout_saturated_pure(receipt.caught, receipt.timeout, receipt.total_viable)
    {
        return Err(format!(
            "[MUTATION_OFFLOAD_TIMEOUT_SATURATED] Remote CI mutation run suffered timeout saturation (timeout={}/{}, caught={}).",
            receipt.timeout, receipt.total_viable, receipt.caught
        ));
    }
    if !receipt.safety_branch_missed.is_empty() {
        return Err(format!(
            "[MUTATION_OFFLOAD_SAFETY_BRANCH_MISSED] {} missed mutant(s) on L5_FAIL_CLOSED safety branches: {}",
            receipt.safety_branch_missed.len(),
            receipt.safety_branch_missed.join(" ; ")
        ));
    }
    if !expected.required_threshold.is_finite()
        || !(0.0..=1.0).contains(&expected.required_threshold)
    {
        return Err(
            "[MUTATION_OFFLOAD_INVALID_THRESHOLD] Expected required_threshold must be finite in [0.0, 1.0]."
                .to_string(),
        );
    }
    if !receipt.kill_rate.is_finite() || !(0.0..=1.0).contains(&receipt.kill_rate) {
        return Err(
            "[MUTATION_OFFLOAD_INVALID_KILL_RATE] Receipt kill_rate must be finite in [0.0, 1.0]."
                .to_string(),
        );
    }
    let recomputed_kill_rate = if receipt.total_viable == 0 {
        1.0
    } else {
        (receipt.caught.saturating_add(receipt.timeout)) as f64 / receipt.total_viable as f64
    };
    if (receipt.kill_rate - recomputed_kill_rate).abs() > KILL_RATE_EPSILON {
        return Err(format!(
            "[MUTATION_OFFLOAD_KILL_RATE_TAMPER] Receipt kill_rate={:.6} != recomputed {:.6}.",
            receipt.kill_rate, recomputed_kill_rate
        ));
    }
    if !receipt.required_threshold.is_finite()
        || receipt.required_threshold + KILL_RATE_EPSILON < expected.required_threshold
    {
        return Err(format!(
            "[MUTATION_OFFLOAD_THRESHOLD_LOWERED] Receipt required_threshold={:.2} < local required {:.2}.",
            receipt.required_threshold, expected.required_threshold
        ));
    }
    if recomputed_kill_rate < expected.required_threshold {
        return Err(format!(
            "[MUTATION_OFFLOAD_KILL_RATE_BELOW_THRESHOLD] Recomputed kill_rate {:.1}% < required {:.0}%.",
            recomputed_kill_rate * 100.0,
            expected.required_threshold * 100.0
        ));
    }
    if !receipt.passed {
        return Err(
            "[MUTATION_OFFLOAD_RECEIPT_FAILED] Remote CI receipt recorded passed=false."
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_receipt() -> MutationCiReceipt {
        MutationCiReceipt {
            schema_version: MUTATION_CI_RECEIPT_SCHEMA_VERSION.to_string(),
            repository: "tandd1/harness-flow".to_string(),
            workflow_name: "Harness OS Diff Mutation Offload".to_string(),
            run_id: 99887766,
            run_attempt: 1,
            head_sha: "a".repeat(40),
            base_sha: "b".repeat(40),
            diff_patch_sha256: "c".repeat(64),
            policy_sha256: "d".repeat(64),
            touched_rs: vec!["crates/harness-core-pure/src/mutation_offload.rs".to_string()],
            applicable: true,
            baseline_ok: true,
            total_viable: 20,
            caught: 18,
            timeout: 1,
            missed: 1,
            unviable: 2,
            kill_rate: 19.0 / 20.0,
            required_threshold: 0.85,
            timeout_saturated: false,
            missed_details: vec!["crates/harness-core-pure/src/mutation_offload.rs:42:foo".into()],
            safety_branch_missed: Vec::new(),
            passed: true,
            emitted_at: "epoch-1766640000Z".to_string(),
            telemetry: None,
        }
    }

    fn sample_expectations() -> MutationOffloadExpectations {
        MutationOffloadExpectations {
            expected_repository: "tandd1/harness-flow".to_string(),
            expected_run_id: 99887766,
            expected_head_sha: "a".repeat(40),
            expected_diff_patch_sha256: "c".repeat(64),
            expected_policy_sha256: "d".repeat(64),
            expected_touched_rs: vec![
                "crates/harness-core-pure/src/mutation_offload.rs".to_string(),
            ],
            required_threshold: 0.85,
        }
    }

    #[test]
    fn test_wt73_mutation_offload_mode_slug_and_receipt_invariants() {
        // 1. Mode parsing
        assert_eq!(
            parse_mutation_offload_mode(None),
            Ok(MutationOffloadMode::Local)
        );
        assert_eq!(
            parse_mutation_offload_mode(Some("   ")),
            Ok(MutationOffloadMode::Local)
        );
        assert_eq!(
            parse_mutation_offload_mode(Some("LOCAL")),
            Ok(MutationOffloadMode::Local)
        );
        assert_eq!(
            parse_mutation_offload_mode(Some("github_actions")),
            Ok(MutationOffloadMode::GitHubActions)
        );
        assert_eq!(
            parse_mutation_offload_mode(Some(" GHA ")),
            Ok(MutationOffloadMode::GitHubActions)
        );
        let bad_mode = parse_mutation_offload_mode(Some("colab")).unwrap_err();
        assert!(bad_mode.contains("MUTATION_OFFLOAD_INVALID_MODE"));

        // 2. Timeout saturation pure helper
        assert!(!is_timeout_saturated_pure(10, 2, 12));
        assert!(is_timeout_saturated_pure(0, 3, 3));
        assert!(is_timeout_saturated_pure(5, 3, 10));
        assert!(!is_timeout_saturated_pure(17, 3, 20));

        // 3. Artifact name & policy payload & 64-hex validator
        assert_eq!(
            mutation_ci_artifact_name(&"a".repeat(40)),
            format!("harness-mutation-ci-receipt-{}", "a".repeat(40))
        );
        let payload = canonical_mutation_policy_payload(&MutationPolicySsot::default()).unwrap();
        assert!(payload.contains("max_pass2_fallback_mutants"));
        assert!(is_valid_64_lower_hex(&"0123456789abcdef".repeat(4)));
        assert!(!is_valid_64_lower_hex(&"A".repeat(64)));
        assert!(!is_valid_64_lower_hex(&"a".repeat(63)));

        // 4. Repo slug normalization
        assert_eq!(
            normalize_github_repo_slug("https://github.com/Tandd1/Harness-Flow.git"),
            Ok("tandd1/harness-flow".to_string())
        );
        assert_eq!(
            normalize_github_repo_slug("http://github.com/owner/repo/"),
            Ok("owner/repo".to_string())
        );
        assert_eq!(
            normalize_github_repo_slug("git@github.com:owner/repo.git"),
            Ok("owner/repo".to_string())
        );
        assert_eq!(
            normalize_github_repo_slug("ssh://git@github.com/owner/repo"),
            Ok("owner/repo".to_string())
        );
        assert!(
            normalize_github_repo_slug("https://gitlab.com/owner/repo.git")
                .unwrap_err()
                .contains("MUTATION_OFFLOAD_UNSUPPORTED_REMOTE")
        );
        assert!(
            normalize_github_repo_slug("https://github.com/only-owner")
                .unwrap_err()
                .contains("MUTATION_OFFLOAD_INVALID_REPO_SLUG")
        );
        assert!(
            normalize_github_repo_slug("https://github.com/owner/bad$repo")
                .unwrap_err()
                .contains("MUTATION_OFFLOAD_INVALID_REPO_SLUG")
        );
        assert!(
            normalize_github_repo_slug("https://github.com/../repo")
                .unwrap_err()
                .contains("MUTATION_OFFLOAD_INVALID_REPO_SLUG")
        );

        // 5. Valid receipt passes (case-insensitive repository match)
        let mut valid = sample_receipt();
        valid.repository = "Tandd1/Harness-Flow".to_string();
        assert_eq!(
            validate_mutation_ci_receipt(&valid, &sample_expectations()),
            Ok(())
        );

        // Zero viable mutants with baseline_ok=true yields recomputed kill_rate 1.0
        let mut zero_viable = sample_receipt();
        zero_viable.total_viable = 0;
        zero_viable.caught = 0;
        zero_viable.timeout = 0;
        zero_viable.missed = 0;
        zero_viable.missed_details.clear();
        zero_viable.kill_rate = 1.0;
        assert_eq!(
            validate_mutation_ci_receipt(&zero_viable, &sample_expectations()),
            Ok(())
        );
    }

    #[test]
    fn test_wt73_validate_receipt_rejects_every_tamper_and_mismatch() {
        let exp = sample_expectations();

        let mut r = sample_receipt();
        r.schema_version = "2.0.0".into();
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("SCHEMA_MISMATCH")
        );

        let mut r = sample_receipt();
        r.head_sha = "not-hex".into();
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("INVALID_HEAD_SHA")
        );

        let mut r = sample_receipt();
        r.base_sha = "not-hex".into();
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("INVALID_BASE_SHA")
        );

        let mut r = sample_receipt();
        r.diff_patch_sha256 = "short".into();
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("INVALID_DIFF_SHA")
        );

        let mut r = sample_receipt();
        r.policy_sha256 = "short".into();
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("INVALID_POLICY_SHA")
        );

        let mut r = sample_receipt();
        r.run_id = 123;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("RUN_ID_MISMATCH")
        );

        let mut exp_zero_run = sample_expectations();
        exp_zero_run.expected_run_id = 0;
        let mut r_zero_run = sample_receipt();
        r_zero_run.run_id = 0;
        assert!(
            validate_mutation_ci_receipt(&r_zero_run, &exp_zero_run)
                .unwrap_err()
                .contains("RUN_ID_MISMATCH")
        );

        let mut r = sample_receipt();
        r.repository = "evil/harness-flow".into();
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("REPO_MISMATCH")
        );

        let mut r = sample_receipt();
        r.head_sha = "f".repeat(40);
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("HEAD_SHA_MISMATCH")
        );

        let mut r = sample_receipt();
        r.diff_patch_sha256 = "e".repeat(64);
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("DIFF_SHA_MISMATCH")
        );

        let mut r = sample_receipt();
        r.policy_sha256 = "e".repeat(64);
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("POLICY_SHA_MISMATCH")
        );

        let mut r = sample_receipt();
        r.touched_rs = vec!["crates/other/src/lib.rs".into()];
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("TOUCHED_FILES_MISMATCH")
        );

        let mut r = sample_receipt();
        r.applicable = false;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("NOT_APPLICABLE")
        );

        let mut r = sample_receipt();
        r.baseline_ok = false;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("BASELINE_FAILED")
        );

        let mut r = sample_receipt();
        r.total_viable = 25;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("COUNT_TAMPER")
        );

        let mut r = sample_receipt();
        r.missed_details.clear();
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("MISSED_DETAILS_MISMATCH")
        );

        let mut r = sample_receipt();
        r.timeout_saturated = true;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("TIMEOUT_SATURATED")
        );

        // Even if receipt lies timeout_saturated=false, independent math rejects 5/20 = 25% > 20%
        let mut r = sample_receipt();
        r.caught = 14;
        r.timeout = 5;
        r.missed = 1;
        r.total_viable = 20;
        r.timeout_saturated = false;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("TIMEOUT_SATURATED")
        );

        let mut r = sample_receipt();
        r.safety_branch_missed = vec!["file.rs:10:fail_closed".into()];
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("SAFETY_BRANCH_MISSED")
        );

        let mut exp_bad_thresh = sample_expectations();
        exp_bad_thresh.required_threshold = f64::NAN;
        assert!(
            validate_mutation_ci_receipt(&sample_receipt(), &exp_bad_thresh)
                .unwrap_err()
                .contains("INVALID_THRESHOLD")
        );

        let mut r = sample_receipt();
        r.kill_rate = f64::NAN;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("INVALID_KILL_RATE")
        );

        let mut r = sample_receipt();
        r.kill_rate = 0.99;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("KILL_RATE_TAMPER")
        );

        let mut r = sample_receipt();
        r.required_threshold = 0.75;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("THRESHOLD_LOWERED")
        );

        let mut r = sample_receipt();
        r.caught = 16;
        r.timeout = 0;
        r.missed = 4;
        r.total_viable = 20;
        r.kill_rate = 16.0 / 20.0;
        r.missed_details = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("KILL_RATE_BELOW_THRESHOLD")
        );

        let mut r = sample_receipt();
        r.passed = false;
        assert!(
            validate_mutation_ci_receipt(&r, &exp)
                .unwrap_err()
                .contains("RECEIPT_FAILED")
        );
    }

    #[test]
    fn test_wt73_mutation_offload_boundary_and_safety_branch_killers() {
        // Exact timeout ratio boundary 3/15 == 0.20 must NOT be saturated (kills `>` -> `>=`).
        assert!(!is_timeout_saturated_pure(12, 3, 15));
        assert!(is_timeout_saturated_pure(11, 4, 15));

        // One valid segment + one invalid segment in repo slug (kills `||` -> `&&`).
        assert!(normalize_github_repo_slug("https://github.com/tandd1/bad$repo.git").is_err());
        assert!(
            normalize_github_repo_slug("https://github.com/bad$owner/harness-flow.git").is_err()
        );

        // Finite out-of-range expected threshold and receipt kill_rate (kills `||` -> `&&`).
        let mut exp_oob = sample_expectations();
        exp_oob.required_threshold = 1.25;
        assert!(
            validate_mutation_ci_receipt(&sample_receipt(), &exp_oob)
                .unwrap_err()
                .contains("INVALID_THRESHOLD")
        );
        let mut r_oob = sample_receipt();
        r_oob.kill_rate = 1.25;
        assert!(
            validate_mutation_ci_receipt(&r_oob, &sample_expectations())
                .unwrap_err()
                .contains("INVALID_KILL_RATE")
        );

        // Exact KILL_RATE_EPSILON tolerance boundary (kills `>` -> `>=` on kill_rate tamper check).
        let mut exp_eps = sample_expectations();
        exp_eps.required_threshold = 0.0;
        let mut r_eps = sample_receipt();
        r_eps.total_viable = 10;
        r_eps.caught = 0;
        r_eps.timeout = 0;
        r_eps.missed = 10;
        r_eps.missed_details = (0..10).map(|i| format!("m{i}")).collect();
        r_eps.required_threshold = 0.0;
        r_eps.kill_rate = KILL_RATE_EPSILON;
        assert!(validate_mutation_ci_receipt(&r_eps, &exp_eps).is_ok());

        // Exact threshold epsilon boundary (kills `<` -> `<=` on threshold check).
        let mut exp_th_eps = sample_expectations();
        exp_th_eps.required_threshold = KILL_RATE_EPSILON;
        let mut r_th_eps = sample_receipt();
        r_th_eps.total_viable = 10;
        r_th_eps.caught = 10;
        r_th_eps.timeout = 0;
        r_th_eps.missed = 0;
        r_th_eps.missed_details.clear();
        r_th_eps.kill_rate = 1.0;
        r_th_eps.required_threshold = 0.0;
        assert!(validate_mutation_ci_receipt(&r_th_eps, &exp_th_eps).is_ok());

        // Exact recomputed_kill_rate == required_threshold boundary (kills `<` -> `<=`).
        let mut exp_exact = sample_expectations();
        exp_exact.required_threshold = 0.8;
        let mut r_exact = sample_receipt();
        r_exact.total_viable = 10;
        r_exact.caught = 8;
        r_exact.timeout = 0;
        r_exact.missed = 2;
        r_exact.missed_details = vec!["a".into(), "b".into()];
        r_exact.kill_rate = 0.8;
        r_exact.required_threshold = 0.8;
        assert!(validate_mutation_ci_receipt(&r_exact, &exp_exact).is_ok());
    }

    #[test]
    fn test_wt73_normalize_github_repo_slug_empty_segment_killers() {
        // Kills `||` -> `&&` on `segments.len() != 2 || segments[0].is_empty() || segments[1].is_empty()`.
        assert!(
            normalize_github_repo_slug("https://github.com/tandd1/harness-flow/extra.git").is_err()
        );
        assert!(normalize_github_repo_slug("https://github.com//harness-flow.git").is_err());
        assert!(normalize_github_repo_slug("https://github.com/tandd1/.git").is_err());
        assert!(is_expected_mutation_offload_workflow(
            MUTATION_OFFLOAD_WORKFLOW_NAME
        ));
        assert!(is_expected_mutation_offload_workflow(
            "  harness_flow_mutation_offload.yml  "
        ));
        assert!(!is_expected_mutation_offload_workflow(""));
        assert!(!is_expected_mutation_offload_workflow("Other CI Workflow"));
    }

    fn sample_shard(idx: usize, total: usize) -> MutationShardReceipt {
        let mut per_file = BTreeMap::new();
        per_file.insert(
            "crates/harness-core-pure/src/mutation_offload.rs".to_string(),
            ShardFileCounts {
                caught: 9,
                timeout: 0,
                missed: 1,
                unviable: 1,
            },
        );
        MutationShardReceipt {
            schema_version: MUTATION_SHARD_RECEIPT_SCHEMA_VERSION.to_string(),
            repository: "tandd1/harness-flow".to_string(),
            workflow_name: MUTATION_OFFLOAD_WORKFLOW_NAME.to_string(),
            run_id: 7777,
            run_attempt: 1,
            head_sha: "a".repeat(40),
            base_sha: "b".repeat(40),
            diff_patch_sha256: "c".repeat(64),
            policy_sha256: "d".repeat(64),
            touched_rs: vec![
                "crates/harness-core-pure/src/mutation_offload.rs".to_string(),
                "crates/nautilus-rust-harness/src/mutation_offload_gate.rs".to_string(),
            ],
            shard_index: idx,
            shard_total: total,
            applicable: true,
            baseline_ok: true,
            total_viable: 10,
            caught: 9,
            timeout: 0,
            missed: 1,
            unviable: 1,
            missed_details: vec![format!("file.rs:{idx}:m")],
            safety_branch_missed: Vec::new(),
            per_file_counts: per_file,
            elapsed_secs: 40 + idx as u64 * 10,
            emitted_at: "epoch-1766640000Z".to_string(),
        }
    }

    #[test]
    fn test_wt74a_shard_planner_and_merger_invariants() {
        // 1. parse_shard_spec boundaries (0-indexed 0 <= k < N <= 16)
        assert_eq!(
            parse_shard_spec("0/4"),
            Ok(MutationShardSpec {
                shard_index: 0,
                shard_total: 4
            })
        );
        assert_eq!(
            parse_shard_spec(" 15 / 16 "),
            Ok(MutationShardSpec {
                shard_index: 15,
                shard_total: 16
            })
        );
        for bad in ["", "0", "0/0", "0/17", "4/4", "5/4", "a/4", "0/b", "0/2/3"] {
            assert!(
                parse_shard_spec(bad).is_err(),
                "expected parse_shard_spec({bad:?}) to fail closed"
            );
        }

        // 2. plan_mutation_shard_count thresholds & cap boundaries
        assert_eq!(plan_mutation_shard_count(0, 6), 1);
        assert_eq!(plan_mutation_shard_count(25, 6), 1);
        assert_eq!(plan_mutation_shard_count(26, 6), 2);
        assert_eq!(plan_mutation_shard_count(60, 6), 2);
        assert_eq!(plan_mutation_shard_count(61, 6), 4);
        assert_eq!(plan_mutation_shard_count(120, 6), 4);
        assert_eq!(plan_mutation_shard_count(121, 6), 6);
        assert_eq!(plan_mutation_shard_count(500, 3), 3);
        assert_eq!(plan_mutation_shard_count(500, 0), 1);

        // 3. Backward-compatible MutationCiReceipt v1.0.0 JSON without `telemetry`
        let v1_json = serde_json::to_string(&sample_receipt()).expect("serialize");
        assert!(!v1_json.contains("\"telemetry\""));
        let decoded: MutationCiReceipt = serde_json::from_str(&v1_json).expect("deserialize");
        assert_eq!(decoded.telemetry, None);

        // 4. Valid 2-shard + cached file merge passes & satisfies validate_mutation_ci_receipt
        let s0 = sample_shard(0, 2);
        let s1 = sample_shard(1, 2);
        let cached = vec![CachedFileMutationSummary {
            relative_path: "crates/nautilus-rust-harness/src/mutation_offload_gate.rs".to_string(),
            caught: 10,
            timeout: 0,
            missed: 0,
            unviable: 3,
        }];
        let merged = merge_mutation_shard_receipts(
            &[s0.clone(), s1.clone()],
            &cached,
            0.85,
            "epoch-1766640100Z".to_string(),
        )
        .expect("valid merge");
        assert!(merged.passed);
        assert_eq!(merged.total_viable, 30);
        assert_eq!(merged.caught, 28);
        assert_eq!(merged.missed, 2);
        assert_eq!(merged.unviable, 5);
        assert_eq!(
            merged.telemetry,
            Some(MutationOffloadTelemetry {
                shard_total: 2,
                cache_hit_files: 1,
                cache_miss_files: 1,
                elapsed_secs: 50,
                fast_skipped: false,
            })
        );
        let exp = MutationOffloadExpectations {
            expected_repository: "tandd1/harness-flow".to_string(),
            expected_run_id: 7777,
            expected_head_sha: "a".repeat(40),
            expected_diff_patch_sha256: "c".repeat(64),
            expected_policy_sha256: "d".repeat(64),
            expected_touched_rs: s0.touched_rs.clone(),
            required_threshold: 0.85,
        };
        assert!(validate_mutation_ci_receipt(&merged, &exp).is_ok());

        // 5. FM-1..FM-6 fail-closed rejections
        assert!(merge_mutation_shard_receipts(&[], &[], 0.85, "t".into()).is_err());
        assert!(merge_mutation_shard_receipts(&[s0.clone()], &[], 0.85, "t".into()).is_err());
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), s0.clone()], &[], 0.85, "t".into())
                .is_err()
        );
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), s1.clone()], &[], f64::NAN, "t".into())
                .is_err()
        );
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), s1.clone()], &[], 1.1, "t".into()).is_err()
        );
        // Exact rule-ID assertions with valid `&cached` so downstream coverage checks
        // cannot mask upstream guard mutants (e.g. line 374 `|| -> &&` on `required_threshold`).
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), s1.clone()], &cached, f64::NAN, "t".into())
                .unwrap_err()
                .contains("MUTATION_MERGE_INVALID_THRESHOLD")
        );
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), s1.clone()], &cached, 1.1, "t".into())
                .unwrap_err()
                .contains("MUTATION_MERGE_INVALID_THRESHOLD")
        );
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), s1.clone()], &cached, -0.1, "t".into())
                .unwrap_err()
                .contains("MUTATION_MERGE_INVALID_THRESHOLD")
        );
        // Line 387 shard_total boundary killers: 0 (invalid), MAX+1 (invalid), exact MAX (valid).
        let mut zero_total = s0.clone();
        zero_total.shard_total = 0;
        assert!(
            merge_mutation_shard_receipts(&[zero_total], &[], 0.85, "t".into())
                .unwrap_err()
                .contains("MUTATION_MERGE_INVALID_SHARD_TOTAL")
        );
        let mut over_max_total = s0.clone();
        over_max_total.shard_total = MAX_MUTATION_SHARDS + 1;
        assert!(
            merge_mutation_shard_receipts(&[over_max_total], &[], 0.85, "t".into())
                .unwrap_err()
                .contains("MUTATION_MERGE_INVALID_SHARD_TOTAL")
        );
        let exact_max_shards: Vec<MutationShardReceipt> = (0..MAX_MUTATION_SHARDS)
            .map(|idx| {
                let mut sr = sample_shard(idx, MAX_MUTATION_SHARDS);
                sr.missed = 0;
                sr.total_viable = sr.caught;
                sr.missed_details.clear();
                if let Some(c) = sr
                    .per_file_counts
                    .get_mut("crates/harness-core-pure/src/mutation_offload.rs")
                {
                    c.missed = 0;
                }
                sr
            })
            .collect();
        let merged_max =
            merge_mutation_shard_receipts(&exact_max_shards, &cached, 0.85, "t".into())
                .expect("exact MAX_MUTATION_SHARDS must pass");
        assert!(merged_max.passed);
        assert_eq!(
            merged_max.telemetry.as_ref().map(|t| t.shard_total),
            u32::try_from(MAX_MUTATION_SHARDS).ok()
        );

        // Every single provenance field mismatch on shard 1 must fail closed individually.
        let provenance_mutators: [(&str, fn(&mut MutationShardReceipt)); 11] = [
            ("schema_version", |s| s.schema_version = "9.9.9".into()),
            ("shard_total", |s| s.shard_total = 3),
            ("repository", |s| s.repository = "other/repo".into()),
            ("workflow_name", |s| s.workflow_name = "Other WF".into()),
            ("run_id", |s| s.run_id = 9999),
            ("run_attempt", |s| s.run_attempt = 2),
            ("head_sha", |s| s.head_sha = "f".repeat(40)),
            ("base_sha", |s| s.base_sha = "f".repeat(40)),
            ("diff_patch_sha256", |s| {
                s.diff_patch_sha256 = "f".repeat(64);
            }),
            ("policy_sha256", |s| s.policy_sha256 = "f".repeat(64)),
            ("applicable", |s| s.applicable = false),
        ];
        for (field, mutate) in provenance_mutators {
            let mut tampered = s1.clone();
            mutate(&mut tampered);
            let err = merge_mutation_shard_receipts(&[s0.clone(), tampered], &[], 0.85, "t".into())
                .expect_err(&format!("expected provenance error for {field}"));
            assert!(
                err.contains("MUTATION_MERGE_PROVENANCE_MISMATCH"),
                "field {field} gave unexpected error: {err}"
            );
        }
        let mut bad_touched = s1.clone();
        bad_touched
            .touched_rs
            .push("crates/extra/src/lib.rs".into());
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), bad_touched], &[], 0.85, "t".into())
                .unwrap_err()
                .contains("MUTATION_MERGE_PROVENANCE_MISMATCH")
        );

        let mut bad_count = s1.clone();
        bad_count.total_viable = 99;
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), bad_count], &[], 0.85, "t".into()).is_err()
        );
        let mut bad_count_cached = s1.clone();
        bad_count_cached.total_viable = 99;
        assert!(
            merge_mutation_shard_receipts(
                &[s0.clone(), bad_count_cached],
                &cached,
                0.85,
                "t".into()
            )
            .unwrap_err()
            .contains("MUTATION_MERGE_SHARD_COUNT_TAMPER")
        );

        let mut bad_details = s1.clone();
        bad_details.missed_details.clear();
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), bad_details], &[], 0.85, "t".into())
                .is_err()
        );
        let mut bad_details_cached = s1.clone();
        bad_details_cached.missed_details.clear();
        assert!(
            merge_mutation_shard_receipts(
                &[s0.clone(), bad_details_cached],
                &cached,
                0.85,
                "t".into()
            )
            .unwrap_err()
            .contains("MUTATION_MERGE_MISSED_DETAILS_MISMATCH")
        );

        // Cached file fail-closed: untracked, duplicate, live overlap, missed > 0
        let untracked = vec![CachedFileMutationSummary {
            relative_path: "crates/other/src/lib.rs".into(),
            caught: 5,
            timeout: 0,
            missed: 0,
            unviable: 0,
        }];
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), s1.clone()], &untracked, 0.85, "t".into())
                .is_err()
        );
        assert!(
            merge_mutation_shard_receipts(
                &[s0.clone(), s1.clone()],
                &[cached[0].clone(), cached[0].clone()],
                0.85,
                "t".into()
            )
            .is_err()
        );
        let overlap = vec![CachedFileMutationSummary {
            relative_path: "crates/harness-core-pure/src/mutation_offload.rs".into(),
            caught: 5,
            timeout: 0,
            missed: 0,
            unviable: 0,
        }];
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), s1.clone()], &overlap, 0.85, "t".into())
                .is_err()
        );
        let mut missed_cached = cached[0].clone();
        missed_cached.missed = 1;
        assert!(
            merge_mutation_shard_receipts(
                &[s0.clone(), s1.clone()],
                &[missed_cached],
                0.85,
                "t".into()
            )
            .is_err()
        );

        // Adversarial per_file_counts conservation, out-of-scope file, omitted live file,
        // and incomplete live+cache coverage checks (C3 Round #2 P1).
        // (a) Omitted per_file_counts on a live shard (even with cache trying to cover that file).
        let mut omitted_pf = s1.clone();
        omitted_pf.per_file_counts.clear();
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), omitted_pf], &cached, 0.85, "t".into())
                .unwrap_err()
                .contains("MUTATION_MERGE_PER_FILE_CONSERVATION_MISMATCH")
        );
        // (b) Single-field per_file_counts count tampering (caught, timeout, missed, unviable).
        let pf_mutators: [(&str, fn(&mut ShardFileCounts)); 4] = [
            ("caught", |c| c.caught += 1),
            ("timeout", |c| c.timeout += 1),
            ("missed", |c| c.missed += 1),
            ("unviable", |c| c.unviable += 1),
        ];
        for (field, mutate) in pf_mutators {
            let mut bad_pf = s1.clone();
            mutate(
                bad_pf
                    .per_file_counts
                    .get_mut("crates/harness-core-pure/src/mutation_offload.rs")
                    .expect("live entry"),
            );
            let err =
                merge_mutation_shard_receipts(&[s0.clone(), bad_pf], &cached, 0.85, "t".into())
                    .expect_err(&format!("expected per-file conservation error for {field}"));
            assert!(
                err.contains("MUTATION_MERGE_PER_FILE_CONSERVATION_MISMATCH"),
                "per-file tamper {field} gave unexpected err: {err}"
            );
        }
        // (c) Out-of-scope live file path in per_file_counts.
        let mut out_of_scope_pf = s1.clone();
        out_of_scope_pf.per_file_counts.insert(
            "crates/rogue/src/lib.rs".to_string(),
            ShardFileCounts::default(),
        );
        assert!(
            merge_mutation_shard_receipts(
                &[s0.clone(), out_of_scope_pf],
                &cached,
                0.85,
                "t".into()
            )
            .unwrap_err()
            .contains("MUTATION_MERGE_PER_FILE_OUT_OF_SCOPE")
        );
        // (d) Incomplete coverage: touched_rs has 2 files, live covers 1, cached covers 0.
        assert!(
            merge_mutation_shard_receipts(&[s0.clone(), s1.clone()], &[], 0.85, "t".into())
                .unwrap_err()
                .contains("MUTATION_MERGE_INCOMPLETE_COVERAGE")
        );

        // Global safety-branch or baseline failure marks passed=false
        let mut safety_s1 = s1.clone();
        safety_s1
            .safety_branch_missed
            .push("file.rs:1:guard".into());
        let failed_safety =
            merge_mutation_shard_receipts(&[s0.clone(), safety_s1], &cached, 0.85, "t".into())
                .expect("merge");
        assert!(!failed_safety.passed);

        // Global kill-rate below valid `required_threshold` independently marks passed=false
        // (baseline_ok=true, timeout=0, safety_branch_missed=[]).
        let failed_threshold =
            merge_mutation_shard_receipts(&[s0.clone(), s1.clone()], &cached, 0.95, "t".into())
                .expect("merge below valid threshold");
        assert!(failed_threshold.baseline_ok);
        assert!(failed_threshold.safety_branch_missed.is_empty());
        assert!(failed_threshold.kill_rate < 0.95);
        assert!(!failed_threshold.passed);
        let mut exp_95 = exp.clone();
        exp_95.required_threshold = 0.95;
        assert!(validate_mutation_ci_receipt(&failed_threshold, &exp_95).is_err());

        // Timeout saturation independently marks passed=false even when kill_rate >= required_threshold
        // (caught=21, timeout=8, missed=1, total_viable=30 -> kill_rate=29/30>=0.85, timeout_ratio=8/30>0.20).
        let mut timeout_s1 = s1.clone();
        timeout_s1.caught = 2;
        timeout_s1.timeout = 8;
        timeout_s1.missed = 0;
        timeout_s1.total_viable = 10;
        timeout_s1.missed_details.clear();
        if let Some(c) = timeout_s1
            .per_file_counts
            .get_mut("crates/harness-core-pure/src/mutation_offload.rs")
        {
            c.caught = 2;
            c.timeout = 8;
            c.missed = 0;
        }
        let failed_timeout_sat =
            merge_mutation_shard_receipts(&[s0.clone(), timeout_s1], &cached, 0.85, "t".into())
                .expect("merge timeout-saturated shards");
        assert!(failed_timeout_sat.baseline_ok);
        assert!(failed_timeout_sat.safety_branch_missed.is_empty());
        assert!(failed_timeout_sat.kill_rate >= 0.85);
        assert!(is_timeout_saturated_pure(
            failed_timeout_sat.caught,
            failed_timeout_sat.timeout,
            failed_timeout_sat.total_viable
        ));
        assert!(!failed_timeout_sat.passed);
        assert!(validate_mutation_ci_receipt(&failed_timeout_sat, &exp).is_err());

        let mut base_s1 = s1;
        base_s1.baseline_ok = false;
        let failed_base = merge_mutation_shard_receipts(&[s0, base_s1], &cached, 0.85, "t".into())
            .expect("merge");
        assert!(!failed_base.passed);
    }
}
