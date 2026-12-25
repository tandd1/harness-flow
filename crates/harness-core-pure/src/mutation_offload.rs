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

/// Canonical schema version for GitHub Actions diff-mutation offload receipts (`SPEC_WT73` R1).
pub const MUTATION_CI_RECEIPT_SCHEMA_VERSION: &str = "1.0.0";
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
}
