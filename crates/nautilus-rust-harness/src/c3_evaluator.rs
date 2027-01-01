//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_SUBPROCESS_CLI, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Tamper-proof cross-model adversarial C3 Evaluator runner (`--run-c3-review`), Clean Context Bundle builder, and `ReviewerAttestationReceiptV2` HMAC-SHA256 verifier
//! @q2_coupling: Upstream(lifecycle.rs, quality_audit.rs) -> Downstream(vault_crypto.rs, git_worktree.rs, config.rs, pg_store.rs, semantic_gates.rs, .harness/c3_transcript_*.log, .harness/c3_rounds_*.jsonl, docs/reports/reviewer_attestation_*.json)
//! @q3_bounds: Clean Context Bundle <= 120 KB (0 bytes Maker transcript.jsonl), piped stdin subprocess timeout 180s with dual-thread stdout/stderr drain, 64-hex HKDF/HMAC-SHA256 (`harness-c3-attestation-v2`), 100% diff paths_checked coverage, 6-axis rubric_checks with path:line citations; fail-closed on missing key, forged HMAC, stale head/tree, or unavailable providers
//! @q4_test: crates/nautilus-rust-harness/src/c3_evaluator.rs::test_wt55_c3_evaluator_v2_gate_and_clean_bundle_invariants

use crate::config::{HarnessRuntimeConfig, StateBackend};
use crate::domain::WorktreeHarnessCardState;
use crate::error_sanitizer::{DEFAULT_AGENT_ERROR_MAX_CHARS, sanitize_agent_error};
use crate::git_worktree::{
    collect_all_reviewable_diff_paths, current_head_sha, is_reviewable_bundle_diff_path,
    list_dirty_non_receipt_files, resolve_diff_base_for_commit, resolve_main_root,
    resolve_worktree_git_dir, run_git_text, verify_reviewer_head_binding,
};
use crate::pg_store::StateStore;
use crate::semantic_gates::{any_high_risk_path, collect_live_diff_paths, normalize_risk_lane};
use crate::vault_crypto::{
    compute_sha256_hex, sign_c3_attestation_payload, verify_c3_attestation_payload,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Canonical schema version for tamper-proof `ReviewerAttestationReceiptV2`.
pub const REVIEWER_ATTESTATION_V2_SCHEMA_VERSION: &str = "2.0.0";
/// Canonical receipt type discriminator for V2 C3 attestation receipts.
pub const REVIEWER_ATTESTATION_V2_RECEIPT_TYPE: &str = "REVIEWER_ATTESTATION_RECEIPT_V2";
/// Legacy V1 receipt type accepted read-only solely for historical `CLOSED_WITH_EVIDENCE` worktrees (`WT-0..54`).
pub const REVIEWER_ATTESTATION_V1_RECEIPT_TYPE: &str = "REVIEWER_ATTESTATION_RECEIPT";
/// Maximum Clean Context Bundle payload size passed over piped stdin (`120 KB`, `SPEC_WT55` Axis 2).
pub const C3_CLEAN_BUNDLE_MAX_BYTES: usize = 120 * 1024;
/// Hard timeout ceiling for each external C3 reviewer CLI subprocess (`180s`, `SPEC_WT55` Axis 2).
pub const C3_SUBPROCESS_TIMEOUT_SECS: u64 = 180;
/// Compile-time embedded 6-axis adversarial prompt template portable across all governed projects (`SPEC_WT55` R4).
pub const EMBEDDED_C3_ADVERSARIAL_PROMPT: &str =
    include_str!("../templates/c3_adversarial_prompt.md");

/// Strict terminal verdict enum emitted by `ReviewerAttestationReceiptV2` (consumed by `WT-56` exhaustive match lints).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewerVerdict {
    /// All 6 adversarial axes passed with `file:line` citations and zero `P0`/`P1` findings.
    #[serde(rename = "APPROVED")]
    Approved,
    /// One or more `P0`/`P1` findings or failed rubric axes block merge.
    #[serde(rename = "REJECTED_P0_P1")]
    RejectedP0P1,
}

impl ReviewerVerdict {
    /// Returns the canonical wire token for this verdict.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "APPROVED",
            Self::RejectedP0P1 => "REJECTED_P0_P1",
        }
    }
}

/// Evaluation status and mandatory `file:line` citations for a single adversarial rubric axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RubricAxisCheck {
    /// Axis status (`"PASS"` or `"FAIL"`).
    pub status: String,
    /// Non-empty list of concrete `path/to/file.rs:line` evidence citations.
    pub citations: Vec<String>,
}

/// Mandatory 6-axis adversarial review rubric embedded in `ReviewerAttestationReceiptV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdversarialRubricChecks {
    /// Axis 1: Cross-layer SSOT parity (Rust, SQL, JSON wire, CLI, Hooks, SPEC).
    pub ssot_cross_layer_parity: RubricAxisCheck,
    /// Axis 2: Zero synthetic fallbacks, silent defaults, or swallowed errors.
    pub zero_synthetic_and_fallback_audit: RubricAxisCheck,
    /// Axis 3: Fail-closed boundary handling and authentication/permission integrity.
    pub fail_closed_and_auth_boundary: RubricAxisCheck,
    /// Axis 4: Production wiring, reachability, and high-risk registry completeness.
    pub wiring_and_reachability: RubricAxisCheck,
    /// Axis 5: Non-tautological assertions and negative/edge-case test coverage.
    pub test_non_tautology_and_edge_cases: RubricAxisCheck,
    /// Axis 6: Exact EARS specification fidelity and `allowed_paths` discipline.
    pub spec_and_scope_fidelity: RubricAxisCheck,
}

impl AdversarialRubricChecks {
    /// Returns all 6 `(axis_name, &RubricAxisCheck)` pairs in canonical order.
    pub fn all_axes(&self) -> [(&'static str, &RubricAxisCheck); 6] {
        [
            ("ssot_cross_layer_parity", &self.ssot_cross_layer_parity),
            (
                "zero_synthetic_and_fallback_audit",
                &self.zero_synthetic_and_fallback_audit,
            ),
            (
                "fail_closed_and_auth_boundary",
                &self.fail_closed_and_auth_boundary,
            ),
            ("wiring_and_reachability", &self.wiring_and_reachability),
            (
                "test_non_tautology_and_edge_cases",
                &self.test_non_tautology_and_edge_cases,
            ),
            ("spec_and_scope_fidelity", &self.spec_and_scope_fidelity),
        ]
    }
}

/// Structured adversarial finding reported by the independent C3 Evaluator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdversarialFinding {
    /// Severity classification (`P0`, `P1`, `P2`, or `KNOWN_DEBT`).
    pub severity: String,
    /// Concrete `path/to/file.rs:line` location of the finding.
    pub file_line: String,
    /// Related rubric axis identifier.
    pub axis: String,
    /// Concise summary of the defect or debt item.
    pub summary: String,
    /// Actionable remediation guidance.
    pub remediation: String,
}

/// Strict JSON output schema expected from the read-only external C3 provider CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C3RawEvaluationOutput {
    /// 6-axis adversarial rubric evaluation with `file:line` citations.
    pub rubric_checks: AdversarialRubricChecks,
    /// Normalized repo-relative paths audited by the reviewer.
    pub paths_checked: Vec<String>,
    /// Blocking `P0`/`P1` findings (must be empty for `APPROVED`).
    pub p0_p1_findings: Vec<AdversarialFinding>,
    /// Non-blocking `P2` deferred polish backlog.
    pub p2_deferred_backlog: Vec<AdversarialFinding>,
    /// Pre-existing technical debt outside the WT diff (`RC-0C`, fed to `WT-57`).
    pub known_debt_candidates: Vec<AdversarialFinding>,
    /// Reviewer terminal verdict (`APPROVED` or `REJECTED_P0_P1`).
    pub verdict: ReviewerVerdict,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Tamper-proof HKDF/HMAC-SHA256 signed V2 C3 Reviewer Attestation Receipt (`SPEC_WT55` R2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerAttestationReceiptV2 {
    /// Schema version (`"2.0.0"`).
    pub schema_version: String,
    /// Receipt type discriminator (`"REVIEWER_ATTESTATION_RECEIPT_V2"`).
    pub receipt_type: String,
    /// Target Worktree ID (`WT-X`).
    pub wt_id: String,
    /// Audited Git commit SHA (`HEAD`).
    pub reviewed_head_sha: String,
    /// Audited Git tree SHA (`git rev-parse <reviewed_head_sha>^{tree}`).
    pub reviewed_tree_sha: String,
    /// Maker model family/identifier that authored the candidate implementation.
    pub maker_model: String,
    /// Maker conversation/session identifier (must differ from `reviewer_session_id`).
    pub maker_conversation_id: String,
    /// Independent reviewer role (`"C3_ARBITER"`).
    pub reviewer_role: String,
    /// Reviewer model identifier used during evaluation.
    pub reviewer_model: String,
    /// External provider CLI executed (`"claude"`, `"codex"`, or `"agy-pro"`).
    pub reviewer_provider: String,
    /// Fresh isolated session identifier for this C3 evaluation run.
    pub reviewer_session_id: String,
    /// Lowercase 64-hex SHA-256 digest of `.harness/c3_transcript_<wt_slug>.log`.
    pub reviewer_transcript_sha256: String,
    /// Whether reviewer provider belongs to a different model family than Maker.
    pub cross_model_family: bool,
    /// Explicit CLI/Owner approval allowing same-family fallback on `high_risk` (`SPEC_WT58` R2).
    #[serde(default, skip_serializing_if = "is_false")]
    pub same_family_fallback_approved: bool,
    /// 6-axis adversarial rubric evaluation.
    pub rubric_checks: AdversarialRubricChecks,
    /// Repo-relative diff paths audited by the reviewer (100% coverage required).
    pub paths_checked: Vec<String>,
    /// Blocking `P0`/`P1` findings (must be empty for `APPROVED`).
    pub p0_p1_findings: Vec<AdversarialFinding>,
    /// Non-blocking `P2` deferred backlog.
    pub p2_deferred_backlog: Vec<AdversarialFinding>,
    /// Pre-existing technical debt candidates outside the WT diff (`WT-57` input).
    pub known_debt_candidates: Vec<AdversarialFinding>,
    /// Terminal verdict (`APPROVED` or `REJECTED_P0_P1`).
    pub verdict: ReviewerVerdict,
    /// UTC timestamp string (ISO-8601 or `epoch:<secs>`).
    pub issued_at_utc: String,
    /// Lowercase 64-hex HMAC-SHA256 signature computed over canonical signing payload via HKDF domain `harness-c3-attestation-v2`.
    pub harness_hmac_sha256: String,
}

/// Append-only per-round C3 evaluation telemetry persisted in `.harness/c3_rounds_<wt_slug>.jsonl` (`G9`, `WT-57` handoff).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct C3RoundRecord {
    /// 1-based monotonic C3 review round counter for this worktree.
    pub round: u32,
    /// Target Worktree ID (`WT-X`).
    pub wt_id: String,
    /// Verdict produced in this round (`APPROVED` or `REJECTED_P0_P1`).
    pub verdict: ReviewerVerdict,
    /// Provider executed (`claude`, `codex`, `agy-pro`).
    pub reviewer_provider: String,
    /// Reviewer model identifier.
    pub reviewer_model: String,
    /// Git HEAD SHA reviewed in this round.
    pub reviewed_head_sha: String,
    /// Count of blocking `P0`/`P1` findings.
    pub p0_p1_count: usize,
    /// Count of deferred `P2` findings.
    pub p2_count: usize,
    /// Count of isolated pre-existing `known_debt_candidates`.
    pub known_debt_count: usize,
    /// SHA-256 digest of the raw reviewer transcript log.
    pub transcript_sha256: String,
    /// UTC timestamp string for this round.
    pub issued_at_utc: String,
}

/// Deterministic raw uncompacted observation provenance receipt persisted at `.harness/c3_observation_<wt_slug>.json` (`SPEC_WT75B` R4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C3ObservationProvenance {
    /// Schema version (`"c3-observation-v1"`).
    pub schema_version: String,
    /// Deterministic raw observation identifier (`obs-<wt_slug>-<sha16>`).
    pub observation_id: String,
    /// Target Worktree ID (`WT-X`).
    pub wt_id: String,
    /// Repository-relative path to the raw uncompacted transcript log.
    pub transcript_rel_path: String,
    /// Full 64-hex SHA-256 digest of the raw uncompacted transcript log.
    pub transcript_sha256: String,
    /// Byte length of the raw uncompacted transcript log.
    pub uncompacted_bytes: usize,
    /// Whether any forbidden compaction summary markers were detected in the raw transcript.
    pub compaction_markers_found: bool,
    /// UTC timestamp string (`epoch:<secs>` or ISO-8601).
    pub issued_at_utc: String,
}

/// Builds the canonical deterministic raw C3 `observation_id` (`obs-<wt_slug>-<sha16>`) (`SPEC_WT75B` R4).
pub fn build_c3_raw_observation_id(wt_id: &str, transcript_sha256: &str) -> String {
    let wt_slug = wt_id.trim().to_ascii_lowercase().replace('-', "");
    let sha_prefix: String = transcript_sha256
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(16)
        .collect();
    format!("obs-{wt_slug}-{sha_prefix}")
}

/// Detects forbidden compacted-summary self-citation tokens (`FM-6` anti-hallucination guard, `SPEC_WT75B` R4).
pub fn contains_compacted_summary_marker(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    [
        "<CONTEXT_SUMMARY>",
        "</CONTEXT_SUMMARY>",
        "[COMPACTED_SUMMARY]",
        "[SUMMARY_ONLY]",
    ]
    .iter()
    .any(|marker| upper.contains(marker))
}

/// Verifies raw uncompacted transcript SHA-256 and `.harness/c3_observation_<wt_slug>.json` `observation_id` binding (`SPEC_WT75B` R4).
pub fn verify_c3_raw_observation_binding(
    target_git_dir: &Path,
    receipt: &ReviewerAttestationReceiptV2,
) -> Result<Option<String>, (String, String)> {
    let wt_slug = receipt.wt_id.trim().to_ascii_lowercase().replace('-', "");
    let harness_dir = target_git_dir.join(".harness");
    let transcript_path = harness_dir.join(format!("c3_transcript_{wt_slug}.log"));
    let obs_path = harness_dir.join(format!("c3_observation_{wt_slug}.json"));
    let expected_obs_id =
        build_c3_raw_observation_id(&receipt.wt_id, &receipt.reviewer_transcript_sha256);

    let inv = |msg: String| {
        (
            "INVALID".to_string(),
            format!("[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] {msg}"),
        )
    };
    let has_t = crate::architecture_db_sync::classify_optional_file_stat(
        fs::metadata(&transcript_path).map(|m| m.is_file()),
        &transcript_path,
        "C3_RAW_TRANSCRIPT_STAT_FAILED",
    )
    .map_err(|e| inv(e.to_string()))?;
    let has_o = crate::architecture_db_sync::classify_optional_file_stat(
        fs::metadata(&obs_path).map(|m| m.is_file()),
        &obs_path,
        "C3_OBSERVATION_STAT_FAILED",
    )
    .map_err(|e| inv(e.to_string()))?;
    match (has_t, has_o) {
        (false, false) => return Ok(None),
        (false, true) => {
            return Err(inv(format!(
                "[C3_RAW_TRANSCRIPT_MISSING] Observation receipt `{}` exists without raw transcript `{}`.",
                obs_path.display(),
                transcript_path.display()
            )));
        }
        (true, false) => {
            return Err(inv(format!(
                "[C3_OBSERVATION_MISSING] Raw transcript `{}` exists without observation receipt `{}`.",
                transcript_path.display(),
                obs_path.display()
            )));
        }
        (true, true) => {}
    }

    let raw_bytes = fs::read(&transcript_path).map_err(|e| {
        inv(format!(
            "[C3_RAW_TRANSCRIPT_UNREADABLE] Failed reading `{}`: {e}",
            transcript_path.display()
        ))
    })?;
    if raw_bytes.is_empty() {
        return Err(inv(format!(
            "[C3_RAW_TRANSCRIPT_TAMPERED] Raw transcript `{}` is empty.",
            transcript_path.display()
        )));
    }
    let actual_sha = compute_sha256_hex(&raw_bytes);
    if !actual_sha.eq_ignore_ascii_case(&receipt.reviewer_transcript_sha256) {
        return Err(inv(format!(
            "[C3_RAW_TRANSCRIPT_TAMPERED] Raw transcript `{}` sha256 `{actual_sha}` != receipt `{}`.",
            transcript_path.display(),
            receipt.reviewer_transcript_sha256
        )));
    }
    let raw_text = String::from_utf8_lossy(&raw_bytes);
    if contains_compacted_summary_marker(&raw_text) {
        return Err(inv(
            "[C3_COMPACTED_SELF_CITATION_FORBIDDEN] Raw C3 transcript contains compacted summary markers."
                .to_string(),
        ));
    }

    let raw_obs = fs::read_to_string(&obs_path).map_err(|e| {
        inv(format!(
            "[C3_OBSERVATION_ID_MISMATCH] Failed reading `{}`: {e}",
            obs_path.display()
        ))
    })?;
    let prov: C3ObservationProvenance = serde_json::from_str(&raw_obs).map_err(|e| {
        inv(format!(
            "[C3_OBSERVATION_ID_MISMATCH] Malformed `{}`: {e}",
            obs_path.display()
        ))
    })?;
    if prov.compaction_markers_found
        || prov.uncompacted_bytes != raw_bytes.len()
        || !prov.observation_id.eq_ignore_ascii_case(&expected_obs_id)
        || !prov.transcript_sha256.eq_ignore_ascii_case(&actual_sha)
        || !prov.wt_id.eq_ignore_ascii_case(&receipt.wt_id)
    {
        return Err(inv(format!(
            "[C3_OBSERVATION_ID_MISMATCH] Observation provenance `{}` failed binding check (expected `{expected_obs_id}`).",
            prov.observation_id
        )));
    }
    Ok(Some(prov.observation_id))
}

/// Supported external read-only C3 reviewer CLI providers (`SPEC_WT55` Q1=A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C3Provider {
    /// Anthropic Claude Code CLI (`claude -p --output-format json --permission-mode plan`).
    Claude,
    /// OpenAI Codex CLI (`codex exec -s read-only -`).
    Codex,
    /// Antigravity CLI fresh-context plan mode (`agy --mode plan --output-format json -p "..."` reading tamper-locked `.harness/c3_bundle_<wt_slug>.md`, optional `HARNESS_C3_AGY_MODEL`).
    AgyPro,
}

impl C3Provider {
    /// Returns the canonical lowercase CLI/receipt identifier for this provider.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::AgyPro => "agy-pro",
        }
    }

    /// Returns the coarse model family identifier used to determine cross-model independence.
    pub fn model_family(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "openai",
            Self::AgyPro => "gemini",
        }
    }

    /// Returns the executable binary name, read-only non-interactive CLI arguments, and model label (`G6`).
    pub fn command_spec(self) -> (&'static str, &'static [&'static str], &'static str) {
        match self {
            Self::Claude => (
                "claude",
                &["-p", "--output-format", "json", "--permission-mode", "plan"],
                "claude-code-c3",
            ),
            Self::Codex => (
                "codex",
                &[
                    "exec",
                    "--ignore-user-config",
                    "--ephemeral",
                    "--json",
                    "-s",
                    "read-only",
                    "-c",
                    "model_reasoning_effort=high",
                    "-",
                ],
                "codex-c3",
            ),
            Self::AgyPro => (
                "agy",
                &["--mode", "plan", "--output-format", "json"],
                "agy-pro-c3",
            ),
        }
    }
}

/// Deterministic Clean Context Bundle assembled for an isolated C3 reviewer session (`SPEC_WT55` R1).
#[derive(Debug, Clone)]
pub struct CleanC3Bundle {
    /// Final prompt + context payload bounded to `<= C3_CLEAN_BUNDLE_MAX_BYTES`.
    pub payload: String,
    /// Required code/config/sql diff paths that must be covered 100% by `paths_checked`.
    pub required_diff_paths: Vec<String>,
    /// True if oversized diff/SSOT content was deterministically truncated to stay `<= 120 KB`.
    pub truncated: bool,
    /// Non-test production diff files clipped or omitted under the `120 KB` ceiling (`REQ-WT76A-03`).
    pub truncated_prod_files: Vec<String>,
    /// Count of bytes copied from any Maker `transcript.jsonl` (invariant: always `0`).
    pub maker_transcript_bytes_included: usize,
}

/// Execution options for `--run-c3-review <WT-X>`.
#[derive(Debug, Clone)]
pub struct C3ReviewOptions {
    /// Requested provider (`"auto"`, `"claude"`, `"codex"`, or `"agy-pro"`).
    pub requested_provider: String,
    /// Maker model name/family (used by `--provider auto` for cross-model selection).
    pub maker_model: String,
    /// Maker conversation ID (must never equal generated `reviewer_session_id`).
    pub maker_conversation_id: String,
    /// Optional explicit output file path (defaults to `docs/reports/reviewer_attestation_<wt_slug>.json`).
    pub output_override: Option<PathBuf>,
    /// Optional explicit timeout in seconds (clamped to `[10, 300]`, default `180`).
    pub timeout_secs: u64,
    /// Explicit approval allowing same-family fallback on `high_risk` (`--allow-same-family-fallback`).
    pub allow_same_family_fallback: bool,
}

/// Summary returned after `--run-c3-review <WT-X>` completes and signs `ReviewerAttestationReceiptV2`.
#[derive(Debug, Clone)]
pub struct C3ReviewExecutionResult {
    /// Signed V2 attestation receipt.
    pub receipt: ReviewerAttestationReceiptV2,
    /// Output path where the JSON receipt was persisted.
    pub receipt_path: PathBuf,
    /// Path to raw reviewer output transcript `.harness/c3_transcript_<wt_slug>.log`.
    pub transcript_path: PathBuf,
    /// Path to append-only `.harness/c3_rounds_<wt_slug>.jsonl`.
    pub rounds_path: PathBuf,
    /// 1-based round number written for this execution.
    pub round: u32,
    /// Ordered fallback diagnostic reasons logged before the winning provider succeeded.
    pub fallback_reasons: Vec<String>,
}

#[derive(Serialize)]
struct SignableReceiptV2<'a> {
    schema_version: &'a str,
    receipt_type: &'a str,
    wt_id: &'a str,
    reviewed_head_sha: &'a str,
    reviewed_tree_sha: &'a str,
    maker_model: &'a str,
    maker_conversation_id: &'a str,
    reviewer_role: &'a str,
    reviewer_model: &'a str,
    reviewer_provider: &'a str,
    reviewer_session_id: &'a str,
    reviewer_transcript_sha256: &'a str,
    cross_model_family: bool,
    #[serde(skip_serializing_if = "is_false")]
    same_family_fallback_approved: bool,
    rubric_checks: &'a AdversarialRubricChecks,
    paths_checked: &'a [String],
    p0_p1_findings: &'a [AdversarialFinding],
    p2_deferred_backlog: &'a [AdversarialFinding],
    known_debt_candidates: &'a [AdversarialFinding],
    verdict: ReviewerVerdict,
    issued_at_utc: &'a str,
}

/// Serializes the canonical field-ordered signing payload of `ReviewerAttestationReceiptV2` (excluding `harness_hmac_sha256`).
pub fn canonical_c3_receipt_signing_bytes(
    receipt: &ReviewerAttestationReceiptV2,
) -> Result<Vec<u8>> {
    let signable = SignableReceiptV2 {
        schema_version: &receipt.schema_version,
        receipt_type: &receipt.receipt_type,
        wt_id: &receipt.wt_id,
        reviewed_head_sha: &receipt.reviewed_head_sha,
        reviewed_tree_sha: &receipt.reviewed_tree_sha,
        maker_model: &receipt.maker_model,
        maker_conversation_id: &receipt.maker_conversation_id,
        reviewer_role: &receipt.reviewer_role,
        reviewer_model: &receipt.reviewer_model,
        reviewer_provider: &receipt.reviewer_provider,
        reviewer_session_id: &receipt.reviewer_session_id,
        reviewer_transcript_sha256: &receipt.reviewer_transcript_sha256,
        cross_model_family: receipt.cross_model_family,
        same_family_fallback_approved: receipt.same_family_fallback_approved,
        rubric_checks: &receipt.rubric_checks,
        paths_checked: &receipt.paths_checked,
        p0_p1_findings: &receipt.p0_p1_findings,
        p2_deferred_backlog: &receipt.p2_deferred_backlog,
        known_debt_candidates: &receipt.known_debt_candidates,
        verdict: receipt.verdict,
        issued_at_utc: &receipt.issued_at_utc,
    };
    serde_json::to_vec(&signable).context("Failed serializing canonical C3 attestation payload")
}

/// Signs a `ReviewerAttestationReceiptV2` in place using HKDF/HMAC-SHA256 from `vault_root` (`L5_FAIL_CLOSED`).
pub fn sign_reviewer_attestation_v2(
    receipt: &mut ReviewerAttestationReceiptV2,
    vault_root: &Path,
) -> Result<String> {
    let canonical = canonical_c3_receipt_signing_bytes(receipt)?;
    let sig = sign_c3_attestation_payload(&canonical, vault_root)?;
    receipt.harness_hmac_sha256 = sig.clone();
    Ok(sig)
}

/// Evaluates whether a `ReviewerGate` status label represents a verified or non-required C3 state (`G3` allowlist).
pub fn is_reviewer_gate_status_verified(status: &str, gate_errors: &[String]) -> bool {
    if !gate_errors.is_empty() {
        return false;
    }
    let trimmed = status.trim();
    trimmed.starts_with("VERIFIED") || trimmed == "NOT_REQUIRED"
}

/// Detects the coarse model family of a Maker model string (`"claude"`, `"openai"`, or `"gemini"`).
pub fn classify_model_family(model_name: &str) -> &'static str {
    let lower = model_name.trim().to_ascii_lowercase();
    if lower.contains("claude")
        || lower.contains("anthropic")
        || lower.contains("sonnet")
        || lower.contains("opus")
    {
        "claude"
    } else if lower.contains("openai")
        || lower.contains("gpt")
        || lower.contains("codex")
        || lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
    {
        "openai"
    } else {
        "gemini"
    }
}

/// Returns `true` when the selected C3 reviewer provider comes from a different model family than the Maker.
pub fn is_cross_model_family(maker_model: &str, provider: C3Provider) -> bool {
    classify_model_family(maker_model) != provider.model_family()
}

/// Selects the ordered cross-model C3 provider fallback chain per `SPEC_WT55` R1 (`Q1=A`).
pub fn select_cross_model_provider_chain(
    maker_model: &str,
    requested_provider: &str,
) -> Result<Vec<C3Provider>> {
    let norm = requested_provider.trim().to_ascii_lowercase();
    match norm.as_str() {
        "" | "auto" => match classify_model_family(maker_model) {
            "claude" => Ok(vec![C3Provider::Codex, C3Provider::AgyPro]),
            "openai" => Ok(vec![C3Provider::Claude, C3Provider::AgyPro]),
            _ => Ok(vec![
                C3Provider::Claude,
                C3Provider::Codex,
                C3Provider::AgyPro,
            ]),
        },
        "claude" => Ok(vec![C3Provider::Claude]),
        "codex" => Ok(vec![C3Provider::Codex]),
        "agy" | "agy-pro" => Ok(vec![C3Provider::AgyPro]),
        other => anyhow::bail!(
            "[C3_INVALID_PROVIDER] Unsupported --provider `{other}` (expected `auto`, `claude`, `codex`, or `agy-pro`)."
        ),
    }
}

fn is_required_c3_diff_path(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    if norm.is_empty()
        || norm.starts_with("docs/")
        || norm.starts_with(".harness/")
        || norm.starts_with(".cloud-harness/")
        || norm.starts_with("graphify-out/")
        || norm.starts_with(".codegraph/")
        || norm.starts_with("bin/releases/")
    {
        return false;
    }
    let lower = norm.to_ascii_lowercase();
    [".rs", ".sql", ".json", ".toml", ".ps1", ".yml", ".yaml"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Collects the sorted list of `.rs`/`.sql`/`.json`/`.toml` files (outside `docs/`) changed up to `reviewed_head_sha`.
pub fn collect_required_c3_diff_paths(
    git_dir: &Path,
    reviewed_head_sha: &str,
) -> Result<Vec<String>> {
    let raw = if let Some(base) = resolve_diff_base_for_commit(git_dir, reviewed_head_sha, false) {
        let range = format!("{base}...{reviewed_head_sha}");
        run_git_text(git_dir, &["diff", "--name-only", &range])?
    } else {
        run_git_text(
            git_dir,
            &[
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "-r",
                "--root",
                reviewed_head_sha,
            ],
        )?
    };
    let mut set = BTreeSet::new();
    for line in raw.lines() {
        let norm = line.trim().replace('\\', "/");
        if is_required_c3_diff_path(&norm) {
            set.insert(norm);
        }
    }
    Ok(set.into_iter().collect())
}

fn is_valid_hex_sha256(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_file_line_citation(citation: &str) -> bool {
    let trimmed = citation.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Some((path_part, line_part)) = trimmed.rsplit_once(':') else {
        return false;
    };
    let path_clean = path_part.trim();
    if path_clean.is_empty() || path_clean.contains(char::is_whitespace) {
        return false;
    }
    let line_clean = line_part.trim();
    let start_digits = line_clean.split('-').next().unwrap_or("");
    let start_digits = start_digits.strip_prefix('L').unwrap_or(start_digits);
    !start_digits.is_empty()
        && start_digits.bytes().all(|b| b.is_ascii_digit())
        && start_digits.parse::<u64>().is_ok_and(|n| n > 0)
}

/// Validates a `ReviewerAttestationReceiptV2` against all 6 fail-closed security & coverage invariants (`SPEC_WT55` R3).
pub fn validate_reviewer_attestation_receipt_v2(
    receipt: &ReviewerAttestationReceiptV2,
    expected_wt_id: &str,
    target_git_dir: &Path,
    expected_rel_path: &str,
    vault_root: &Path,
) -> Result<(), (String, String)> {
    // Structural schema & identity checks
    if receipt.schema_version.trim() != REVIEWER_ATTESTATION_V2_SCHEMA_VERSION {
        return Err((
            "INVALID".to_string(),
            format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] Invalid schema_version `{}` (expected `{REVIEWER_ATTESTATION_V2_SCHEMA_VERSION}`).",
                receipt.schema_version
            ),
        ));
    }
    if receipt.receipt_type.trim() != REVIEWER_ATTESTATION_V2_RECEIPT_TYPE {
        return Err((
            "INVALID".to_string(),
            format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] Invalid receipt_type `{}` (expected `{REVIEWER_ATTESTATION_V2_RECEIPT_TYPE}`).",
                receipt.receipt_type
            ),
        ));
    }
    if !receipt
        .wt_id
        .trim()
        .eq_ignore_ascii_case(expected_wt_id.trim())
    {
        return Err((
            "INVALID".to_string(),
            format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] Receipt wt_id `{}` does not match target `{expected_wt_id}`.",
                receipt.wt_id
            ),
        ));
    }
    if receipt.reviewer_role.trim() != "C3_ARBITER" {
        return Err((
            "INVALID".to_string(),
            format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] reviewer_role `{}` must equal `C3_ARBITER`.",
                receipt.reviewer_role
            ),
        ));
    }
    if receipt.reviewer_model.trim().is_empty()
        || receipt.reviewer_provider.trim().is_empty()
        || receipt.maker_model.trim().is_empty()
        || receipt.issued_at_utc.trim().is_empty()
    {
        return Err((
            "INVALID".to_string(),
            "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] reviewer_model, reviewer_provider, maker_model, and issued_at_utc must be non-empty.".to_string(),
        ));
    }

    // 1. Cryptographic HMAC-SHA256 verification (constant-time via HKDF domain `harness-c3-attestation-v2`)
    let canonical = canonical_c3_receipt_signing_bytes(receipt).map_err(|e| {
        (
            "INVALID".to_string(),
            format!("[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_HMAC_INVALID_OR_FORGED] Failed serializing canonical payload: {e}"),
        )
    })?;
    let hmac_valid =
        verify_c3_attestation_payload(&canonical, &receipt.harness_hmac_sha256, vault_root)
            .map_err(|e| {
                (
                    "INVALID".to_string(),
                    format!("[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_HMAC_INVALID_OR_FORGED] Vault HMAC verification failed closed: {e}"),
                )
            })?;
    if !hmac_valid {
        return Err((
            "INVALID".to_string(),
            "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_HMAC_INVALID_OR_FORGED] harness_hmac_sha256 mismatch or forged V2 receipt.".to_string(),
        ));
    }

    // 2. Fresh-context isolation check
    let rev_sess = receipt.reviewer_session_id.trim();
    let maker_sess = receipt.maker_conversation_id.trim();
    if rev_sess.is_empty()
        || (!maker_sess.is_empty() && rev_sess.eq_ignore_ascii_case(maker_sess))
        || !is_valid_hex_sha256(&receipt.reviewer_transcript_sha256)
    {
        return Err((
            "INVALID".to_string(),
            "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_NOT_FRESH_CONTEXT] reviewer_session_id must be non-empty and distinct from maker_conversation_id, with valid 64-hex reviewer_transcript_sha256.".to_string(),
        ));
    }

    // 3. HEAD & reviewed_tree_sha binding (`G4`: fail-closed if `.git` missing; reviewed_tree_sha == <reviewed_head_sha>^{tree} for delta=0 and delta=1)
    if !target_git_dir.join(".git").exists() {
        return Err((
            "STALE_HEAD".to_string(),
            format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_STALE_HEAD] Target directory `{}` is not a valid Git worktree (`.git` missing); cannot verify HEAD/tree binding or diff coverage.",
                target_git_dir.display()
            ),
        ));
    }
    if let Err(stale_msg) = verify_reviewer_head_binding(
        target_git_dir,
        &receipt.reviewed_head_sha,
        expected_rel_path,
    ) {
        return Err((
            "STALE_HEAD".to_string(),
            format!("[AUDIT_FAIL: REVIEWER_ATTESTATION_STALE_HEAD] {stale_msg}"),
        ));
    }
    let tree_spec = format!("{}^{{tree}}", receipt.reviewed_head_sha.trim());
    let expected_tree = run_git_text(target_git_dir, &["rev-parse", &tree_spec])
        .map(|s| s.trim().to_string())
        .map_err(|e| {
            (
                "STALE_HEAD".to_string(),
                format!("[AUDIT_FAIL: REVIEWER_ATTESTATION_STALE_HEAD] Failed resolving tree SHA for `{tree_spec}`: {e}"),
            )
        })?;
    if !receipt
        .reviewed_tree_sha
        .trim()
        .eq_ignore_ascii_case(&expected_tree)
    {
        return Err((
            "STALE_HEAD".to_string(),
            format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_STALE_HEAD] reviewed_tree_sha `{}` does not match `{tree_spec}` (`{expected_tree}`).",
                receipt.reviewed_tree_sha
            ),
        ));
    }

    // 4. 100% diff coverage in `paths_checked`
    let required_paths =
        collect_required_c3_diff_paths(target_git_dir, receipt.reviewed_head_sha.trim())
            .map_err(|e| {
                (
                    "INVALID".to_string(),
                    format!("[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_INCOMPLETE_DIFF_COVERAGE] Failed collecting diff paths: {e}"),
                )
            })?;
    let checked_norm: BTreeSet<String> = receipt
        .paths_checked
        .iter()
        .map(|p| {
            p.trim()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string()
        })
        .filter(|p| !p.is_empty())
        .collect();
    let missing: Vec<String> = required_paths
        .into_iter()
        .filter(|req| !checked_norm.contains(req))
        .collect();
    if !missing.is_empty() {
        return Err((
            "INVALID".to_string(),
            format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_INCOMPLETE_DIFF_COVERAGE] paths_checked omitted {} required diff file(s): {:?}",
                missing.len(),
                missing
            ),
        ));
    }

    // 5. 6-axis adversarial rubric & path:line citations
    for (axis_name, axis) in receipt.rubric_checks.all_axes() {
        if axis.status.trim() != "PASS" {
            return Err((
                "INVALID".to_string(),
                format!(
                    "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_RUBRIC_AXIS_FAILED] Rubric axis `{axis_name}` has status `{}` (must be `PASS`).",
                    axis.status
                ),
            ));
        }
        if axis.citations.is_empty()
            || axis
                .citations
                .iter()
                .any(|c| !is_valid_file_line_citation(c))
        {
            return Err((
                "INVALID".to_string(),
                format!(
                    "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_RUBRIC_AXIS_FAILED] Rubric axis `{axis_name}` requires non-empty `path:line` citations."
                ),
            ));
        }
        if axis
            .citations
            .iter()
            .any(|c| contains_compacted_summary_marker(c))
        {
            return Err((
                "INVALID".to_string(),
                format!(
                    "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_COMPACTED_SELF_CITATION_FORBIDDEN] Rubric axis `{axis_name}` cites a compacted summary instead of raw evidence."
                ),
            ));
        }
    }

    for finding in receipt
        .p0_p1_findings
        .iter()
        .chain(receipt.p2_deferred_backlog.iter())
        .chain(receipt.known_debt_candidates.iter())
    {
        if contains_compacted_summary_marker(&finding.file_line)
            || contains_compacted_summary_marker(&finding.summary)
            || contains_compacted_summary_marker(&finding.remediation)
        {
            return Err((
                "INVALID".to_string(),
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_COMPACTED_SELF_CITATION_FORBIDDEN] C3 finding references a compacted summary instead of raw observation evidence."
                    .to_string(),
            ));
        }
    }

    // 6. Verdict & zero blocking P0/P1 findings (P2 & known_debt_candidates are explicitly non-blocking)
    if !receipt.p0_p1_findings.is_empty() || receipt.verdict != ReviewerVerdict::Approved {
        return Err((
            "INVALID".to_string(),
            format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_VERDICT_REJECTED] Verdict `{}` with {} blocking P0/P1 finding(s).",
                receipt.verdict.as_str(),
                receipt.p0_p1_findings.len()
            ),
        ));
    }

    Ok(())
}

/// Enforces cross-model independence on `high_risk` worktrees (`SPEC_WT58` R2).
pub fn check_high_risk_cross_model_policy(
    requires_reviewer: bool,
    cross_model_family: bool,
    same_family_fallback_approved: bool,
) -> std::result::Result<(), (String, String)> {
    if requires_reviewer && !cross_model_family && !same_family_fallback_approved {
        return Err((
            "INVALID".to_string(),
            "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_SAME_FAMILY_FORBIDDEN_ON_HIGH_RISK] high_risk worktree requires cross_model_family=true unless explicitly approved via `--allow-same-family-fallback`.".to_string(),
        ));
    }
    Ok(())
}

fn contract_matches_wt_id_local(contract_val: &serde_json::Value, wt_id: &str) -> bool {
    let target = wt_id.trim();
    ["task_id", "work_package_id", "wt_id"]
        .iter()
        .filter_map(|k| contract_val.get(*k).and_then(|v| v.as_str()))
        .any(|v| v.trim().eq_ignore_ascii_case(target))
}

/// Read-only check whether a historical worktree (`WT-0..54`) is already `CLOSED_WITH_EVIDENCE` (`G5`).
/// Never mutates disk files and fails closed (`false`) if DB is unreachable.
fn is_legacy_wt_closed_with_evidence_readonly(repo_root: &Path, wt_id: &str) -> bool {
    let cfg = HarnessRuntimeConfig::for_repo_root(repo_root.to_path_buf());
    match cfg.state_backend {
        StateBackend::FileOnly => {
            let main_root = resolve_main_root(repo_root);
            let state_path = main_root
                .join("docs")
                .join("reports")
                .join("worktree_harness_state.json");
            if !state_path.is_file() {
                return false;
            }
            let Ok(raw) = fs::read_to_string(&state_path) else {
                return false;
            };
            let Ok(cards) = serde_json::from_str::<Vec<WorktreeHarnessCardState>>(&raw) else {
                return false;
            };
            cards.iter().any(|c| {
                c.wt_id.trim().eq_ignore_ascii_case(wt_id.trim())
                    && c.lifecycle_state.trim() == "CLOSED_WITH_EVIDENCE"
            })
        }
        StateBackend::Postgres => {
            let store = StateStore::new(&cfg);
            let Ok(cards) = store.load_cards() else {
                return false;
            };
            cards.iter().any(|c| {
                c.wt_id.trim().eq_ignore_ascii_case(wt_id.trim())
                    && c.lifecycle_state.trim() == "CLOSED_WITH_EVIDENCE"
            })
        }
    }
}

#[derive(Debug, Deserialize)]
struct LegacyV1AttestationView {
    receipt_type: String,
    wt_id: String,
    reviewer_role: String,
    #[serde(default)]
    maker_role: String,
    reviewer_model: String,
    reviewed_head_sha: String,
    verdict: String,
    #[serde(default)]
    findings_summary: String,
}

fn validate_legacy_v1_view(
    r: &LegacyV1AttestationView,
    expected_wt_id: &str,
) -> Result<(), String> {
    if r.receipt_type.trim() != REVIEWER_ATTESTATION_V1_RECEIPT_TYPE {
        return Err(format!(
            "Unexpected legacy receipt_type `{}`.",
            r.receipt_type
        ));
    }
    if !r.wt_id.trim().eq_ignore_ascii_case(expected_wt_id.trim()) {
        return Err(format!(
            "Legacy receipt wt_id `{}` != `{expected_wt_id}`.",
            r.wt_id
        ));
    }
    let rev = r.reviewer_role.trim();
    let maker = r.maker_role.trim();
    if rev.is_empty() || maker.is_empty() || rev.eq_ignore_ascii_case(maker) {
        return Err("Legacy Maker-Checker role invariant failed.".to_string());
    }
    if r.reviewer_model.trim().is_empty()
        || r.reviewed_head_sha.trim().is_empty()
        || r.findings_summary.trim().is_empty()
    {
        return Err("Legacy required attestation fields must be non-empty.".to_string());
    }
    let verdict = r.verdict.trim();
    if verdict != "APPROVED" && verdict != "APPROVED_WITH_DEFERRED_FINDINGS" {
        return Err(format!(
            "Legacy reviewer verdict `{verdict}` is not approved."
        ));
    }
    Ok(())
}

/// Hardened independent C3 Reviewer attestation gate (`SPEC_WT55` R3).
/// Permanently removes the `main_root` fallback; enforces `ReviewerAttestationReceiptV2` HMAC-SHA256 for all active WTs
/// while retaining read-only V1 compatibility strictly for historical `CLOSED_WITH_EVIDENCE` worktrees (`G5`).
pub fn audit_reviewer_attestation_gate_with_vault_root(
    repo_root: &Path,
    wt_id: &str,
    worktree_dir_name: &str,
    vault_root: &Path,
    audit_errors: &mut Vec<String>,
) -> Result<String> {
    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    let main_root = resolve_main_root(repo_root);
    let target_git_dir = resolve_worktree_git_dir(repo_root, worktree_dir_name);

    let mut contract_candidates = vec![target_git_dir.join("task_contract.json")];
    if repo_root != target_git_dir {
        contract_candidates.push(repo_root.join("task_contract.json"));
    }
    if !worktree_dir_name.trim().is_empty() {
        contract_candidates.push(
            main_root
                .join(".worktrees")
                .join(worktree_dir_name)
                .join("task_contract.json"),
        );
    }

    let mut requires_reviewer = false;
    for path in &contract_candidates {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && contract_matches_wt_id_local(&val, wt_id)
        {
            let lane_norm = normalize_risk_lane(
                val.get("risk_lane")
                    .and_then(|v| v.as_str())
                    .unwrap_or("standard"),
            )
            .unwrap_or("high_risk");
            let explicit_flag = val
                .get("requires_independent_reviewer")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let req_db = val
                .get("requires_db_test")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            requires_reviewer = lane_norm == "high_risk" || explicit_flag || req_db;
            break;
        }
    }
    if !requires_reviewer && target_git_dir.join(".git").exists() {
        let live_diff_paths = collect_live_diff_paths(&target_git_dir);
        if any_high_risk_path(live_diff_paths.iter().map(String::as_str)) {
            requires_reviewer = true;
        }
    }

    // Strict target worktree location ONLY (`main_root` fallback permanently removed per SPEC_WT55 R3)
    let receipt_path = target_git_dir
        .join("docs")
        .join("reports")
        .join(format!("reviewer_attestation_{wt_slug}.json"));

    if !receipt_path.exists() {
        if requires_reviewer {
            audit_errors.push(format!(
                "[AUDIT_FAIL: MISSING_REVIEWER_ATTESTATION] `{wt_id}` is on `high_risk` lane and requires an independent Reviewer/C3 Arbiter V2 receipt at `docs/reports/reviewer_attestation_{wt_slug}.json` before Owner signoff."
            ));
            return Ok("MISSING_HIGH_RISK".to_string());
        }
        return Ok("NOT_REQUIRED".to_string());
    }

    let raw = fs::read_to_string(&receipt_path)?;
    let raw_val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            audit_errors.push(format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] Malformed JSON at `{}`: {e}",
                receipt_path.display()
            ));
            return Ok("INVALID".to_string());
        }
    };

    let receipt_type = raw_val
        .get("receipt_type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();

    if receipt_type == REVIEWER_ATTESTATION_V1_RECEIPT_TYPE {
        if !is_legacy_wt_closed_with_evidence_readonly(repo_root, wt_id) {
            audit_errors.push(format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] [C3_LEGACY_V1_FORBIDDEN_FOR_ACTIVE_WT] `{}` uses legacy V1 receipt_type `{REVIEWER_ATTESTATION_V1_RECEIPT_TYPE}`; active worktrees require signed `{REVIEWER_ATTESTATION_V2_RECEIPT_TYPE}`.",
                receipt_path.display()
            ));
            return Ok("INVALID".to_string());
        }
        let legacy: LegacyV1AttestationView = match serde_json::from_value(raw_val) {
            Ok(v) => v,
            Err(e) => {
                audit_errors.push(format!(
                    "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] Malformed legacy V1 JSON at `{}`: {e}",
                    receipt_path.display()
                ));
                return Ok("INVALID".to_string());
            }
        };
        if let Err(msg) = validate_legacy_v1_view(&legacy, wt_id) {
            audit_errors.push(format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] `{}`: {msg}",
                receipt_path.display()
            ));
            return Ok("INVALID".to_string());
        }
        return Ok(format!(
            "VERIFIED ({} / {} / {} [LEGACY_V1_CLOSED])",
            legacy.reviewer_role, legacy.reviewer_model, legacy.verdict
        ));
    }

    let receipt: ReviewerAttestationReceiptV2 = match serde_json::from_value(raw_val) {
        Ok(r) => r,
        Err(e) => {
            audit_errors.push(format!(
                "[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID] Schema violation for `{REVIEWER_ATTESTATION_V2_RECEIPT_TYPE}` at `{}`: {e}",
                receipt_path.display()
            ));
            return Ok("INVALID".to_string());
        }
    };

    let expected_rel_path = format!("docs/reports/reviewer_attestation_{wt_slug}.json");
    if let Err((status, err_msg)) = validate_reviewer_attestation_receipt_v2(
        &receipt,
        wt_id,
        &target_git_dir,
        &expected_rel_path,
        vault_root,
    ) {
        audit_errors.push(format!("`{}`: {err_msg}", receipt_path.display()));
        return Ok(status);
    }
    if let Err((status, err_msg)) = check_high_risk_cross_model_policy(
        requires_reviewer,
        receipt.cross_model_family,
        receipt.same_family_fallback_approved,
    ) {
        audit_errors.push(format!("`{}`: {err_msg}", receipt_path.display()));
        return Ok(status);
    }
    if let Err((status, err_msg)) = verify_c3_raw_observation_binding(&target_git_dir, &receipt) {
        audit_errors.push(format!("`{}`: {err_msg}", receipt_path.display()));
        return Ok(status);
    }

    let head_short: String = receipt.reviewed_head_sha.chars().take(7).collect();
    let p0_p1_cnt = receipt.p0_p1_findings.len();
    let p2_cnt = receipt.p2_deferred_backlog.len();
    Ok(format!(
        "VERIFIED ({} / {} / {} | head={head_short} | P0/P1={p0_p1_cnt}, P2={p2_cnt} | hmac=VALID | {expected_rel_path})",
        receipt.reviewer_role,
        receipt.reviewer_model,
        receipt.verdict.as_str()
    ))
}

fn find_spec_file_for_wt(wt_dir: &Path, wt_id: &str) -> Option<PathBuf> {
    let wt_slug = wt_id.to_ascii_uppercase().replace('-', "");
    let specs_dir = wt_dir.join("docs").join("specs");
    let entries = fs::read_dir(&specs_dir).ok()?;
    let mut matches: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|de| de.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|name| {
                    let upper = name.to_ascii_uppercase();
                    upper.starts_with(&format!("SPEC_{wt_slug}_")) && upper.ends_with(".MD")
                })
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn load_c3_prompt_template(wt_dir: &Path) -> String {
    let override_path = wt_dir
        .join("harness")
        .join("templates")
        .join("c3_adversarial_prompt.md");
    if override_path.is_file()
        && let Ok(custom) = fs::read_to_string(&override_path)
        && !custom.trim().is_empty()
    {
        return custom;
    }
    EMBEDDED_C3_ADVERSARIAL_PROMPT.to_string()
}

fn truncate_utf8_to_bytes(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

fn classify_c3_diff_priority_tier(rel_path: &str) -> u8 {
    let lower = rel_path.trim().replace('\\', "/").to_ascii_lowercase();
    if lower.starts_with("docs/") {
        6
    } else if lower.ends_with(".rs") && !lower.contains("/tests/") && !lower.starts_with("tests/") {
        0
    } else if lower.ends_with(".rs") {
        1
    } else if lower.ends_with(".sql") {
        2
    } else if lower.ends_with(".json") || lower.ends_with(".toml") {
        3
    } else if lower.ends_with(".md") {
        5
    } else {
        4
    }
}

/// Priority-weighted water-fill allocator (`SPEC_WT58` R1, `REQ-WT78A-05`): allocates in 3 strict
/// phases: Phase 0 (`tier == 0 || 2..=4`: prod `.rs`, `.sql`, `.json/.toml`, hooks) -> Phase 1
/// (`tier == 5`: `AGENTS.md` / `.agents/rules/*.md`) -> Phase 2 (`tier == 1 || >= 6`: tests/docs)
/// so huge test diffs never starve production code or governance rules.
pub fn allocate_priority_tiered_diff_budgets(
    entries: &[(u8, usize)],
    total_budget: usize,
) -> Vec<usize> {
    let mut allocs = vec![0usize; entries.len()];
    let mut remaining = total_budget;
    for phase in 0u8..3u8 {
        if remaining == 0 {
            break;
        }
        let mut active: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter_map(|(idx, (t, need))| {
                let in_group = match phase {
                    0 => *t == 0 || (2..=4).contains(t),
                    1 => *t == 5,
                    _ => *t == 1 || *t >= 6,
                };
                (in_group && *need > 0).then_some(idx)
            })
            .collect();
        while !active.is_empty() && remaining > 0 {
            let share = (remaining / active.len()).max(1);
            let mut next_active = Vec::new();
            let mut settled_any = false;
            for idx in active {
                let need = entries[idx].1;
                if need <= share && need <= remaining {
                    allocs[idx] = need;
                    remaining = remaining.saturating_sub(need);
                    settled_any = true;
                } else {
                    next_active.push(idx);
                }
            }
            if !settled_any {
                let final_share = remaining / next_active.len();
                if final_share == 0 {
                    remaining = 0;
                    break;
                }
                for idx in next_active {
                    allocs[idx] = final_share;
                    remaining = remaining.saturating_sub(final_share);
                }
                break;
            }
            active = next_active;
        }
    }
    allocs
}

/// Finds the 1-indexed line number of the first top-level `#[cfg(test)]` attribute in a Rust source file (`SPEC_WT61A` R3.1).
pub fn find_inline_cfg_test_line(src: &str) -> Option<usize> {
    src.lines().enumerate().find_map(|(idx, line)| {
        let trimmed = line.trim();
        (trimmed == "#[cfg(test)]" || trimmed.starts_with("#[cfg(test)] ")).then_some(idx + 1)
    })
}

fn parse_hunk_new_start_line(hunk_header: &str) -> Option<usize> {
    let plus_part = hunk_header.split_once(" +")?.1;
    let digits: String = plus_part
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<usize>().ok()
}

/// Splits a unified git diff of a single `.rs` file into `(production_diff, optional_inline_test_diff)`
/// using `cfg_test_line` (1-indexed), including hunks that straddle the `#[cfg(test)]` boundary,
/// so Tier 0 production lines are never evicted by inline test bloat (`SPEC_WT61A` R3.1).
pub fn split_rust_diff_prod_and_inline_tests(
    diff_chunk: &str,
    cfg_test_line: Option<usize>,
) -> (String, Option<String>) {
    let Some(test_line) = cfg_test_line else {
        return (diff_chunk.to_string(), None);
    };
    let mut header = String::new();
    let mut prod_hunks = String::new();
    let mut test_hunks = String::new();
    let mut in_hunk = false;
    let mut new_line_no: usize = 0;
    let mut current_hunk_hdr = String::new();
    let mut wrote_prod_hdr = false;
    let mut wrote_test_hdr = false;

    for line in diff_chunk.split_inclusive('\n') {
        if line.starts_with("@@ ") {
            in_hunk = true;
            new_line_no = parse_hunk_new_start_line(line).unwrap_or(1);
            current_hunk_hdr = line.to_string();
            wrote_prod_hdr = false;
            wrote_test_hdr = false;
            continue;
        }
        if !in_hunk {
            header.push_str(line);
            continue;
        }
        if new_line_no >= test_line {
            if !wrote_test_hdr {
                test_hunks.push_str(&current_hunk_hdr);
                wrote_test_hdr = true;
            }
            test_hunks.push_str(line);
        } else {
            if !wrote_prod_hdr {
                prod_hunks.push_str(&current_hunk_hdr);
                wrote_prod_hdr = true;
            }
            prod_hunks.push_str(line);
        }
        if line.starts_with('+') || line.starts_with(' ') {
            new_line_no = new_line_no.saturating_add(1);
        }
    }

    if test_hunks.is_empty() {
        return (diff_chunk.to_string(), None);
    }
    let prod_out = if prod_hunks.is_empty() {
        String::new()
    } else {
        format!("{header}{prod_hunks}")
    };
    let test_out = format!("{header}{test_hunks}");
    (prod_out, Some(test_out))
}

/// Produces a deterministic compact summary of omitted inline `#[cfg(test)]` diff hunks listing touched test functions (`SPEC_WT61A` R3.1).
pub fn summarize_inline_test_diff(rel: &str, test_diff: &str) -> String {
    let mut test_fns: Vec<String> = Vec::new();
    for line in test_diff.lines() {
        let Some(added) = line.strip_prefix('+') else {
            continue;
        };
        if added.starts_with("++") {
            continue;
        }
        let trimmed = added.trim_start();
        let after_fn = trimmed
            .strip_prefix("fn ")
            .or_else(|| trimmed.strip_prefix("async fn "))
            .or_else(|| trimmed.strip_prefix("pub fn "))
            .or_else(|| trimmed.strip_prefix("pub(crate) fn "));
        if let Some(rest) = after_fn {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() && !test_fns.contains(&name) {
                test_fns.push(name);
            }
        }
    }
    let fn_summary = if test_fns.is_empty() {
        "inline test edits".to_string()
    } else {
        test_fns.into_iter().take(12).collect::<Vec<_>>().join(", ")
    };
    format!(
        "[INLINE_TEST_DIFF_SUMMARIZED: `{rel}` ({}B omitted under 120KB cap; touched tests: {fn_summary})]\n",
        test_diff.len()
    )
}

/// Builds a Clean Context Bundle (`<= 120 KB`, `0` bytes from Maker `transcript.jsonl`) for isolated C3 evaluation (`SPEC_WT55` R1).
pub fn build_clean_c3_context_bundle(
    wt_dir: &Path,
    wt_id: &str,
    explicit_base_ref: Option<&str>,
) -> Result<CleanC3Bundle> {
    build_clean_c3_context_bundle_inner(wt_dir, wt_id, explicit_base_ref, false)
}

/// Builds a Stage 1 live-diff Clean Context Bundle (`REQ-WT78A-05`).
pub(crate) fn build_stage1_live_c3_context_bundle(
    wt_dir: &Path,
    wt_id: &str,
    explicit_base_ref: Option<&str>,
) -> Result<CleanC3Bundle> {
    build_clean_c3_context_bundle_inner(wt_dir, wt_id, explicit_base_ref, true)
}

fn build_clean_c3_context_bundle_inner(
    wt_dir: &Path,
    wt_id: &str,
    explicit_base_ref: Option<&str>,
    live_working_tree: bool,
) -> Result<CleanC3Bundle> {
    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    let head_sha = current_head_sha(wt_dir)
        .map(|s| s.as_str().to_string())
        .unwrap_or_else(|_| "HEAD".to_string());
    let base_ref = explicit_base_ref
        .map(str::to_string)
        .or_else(|| resolve_diff_base_for_commit(wt_dir, &head_sha, live_working_tree));

    let (required_diff_paths, mut priority_paths) = if live_working_tree {
        (
            crate::git_worktree::collect_live_working_diff_paths(
                wt_dir,
                base_ref.as_deref(),
                &head_sha,
                is_required_c3_diff_path,
            )?,
            crate::git_worktree::collect_live_working_diff_paths(
                wt_dir,
                base_ref.as_deref(),
                &head_sha,
                is_reviewable_bundle_diff_path,
            )?,
        )
    } else {
        (
            collect_required_c3_diff_paths(wt_dir, &head_sha)
                .context("Failed collecting required diff paths for Clean Context Bundle")?,
            collect_all_reviewable_diff_paths(wt_dir, &head_sha)
                .context("Failed collecting all reviewable diff paths for Clean Context Bundle")?,
        )
    };
    // Priority: non-test .rs > tests/*.rs > .sql > .json/.toml > .ps1/.yml/.yaml > .agents/**/*.md & AGENTS.md > docs/
    priority_paths.sort_by_key(|p| (classify_c3_diff_priority_tier(p), p.clone()));

    // Reserve fixed context sections FIRST so a large single-file diff can NEVER evict SPEC, contract, SSOT, or machine reports
    let mut fixed_sections: Vec<(String, String)> = Vec::new();
    fixed_sections.push((
        "ADVERSARIAL_PROMPT".to_string(),
        load_c3_prompt_template(wt_dir),
    ));

    // 1. SPEC + task_contract.json (sized to preserve full EARS + Acceptance Criteria without duplicating in GIT_DIFF)
    // Note: Do NOT pre-omit `templates/c3_adversarial_prompt.md` so edits to the prompt template itself remain visible in `GIT_DIFF`.
    let mut already_inlined_rel: BTreeSet<String> = BTreeSet::new();
    if let Some(spec_path) = find_spec_file_for_wt(wt_dir, wt_id)
        && let Ok(spec_text) = fs::read_to_string(&spec_path)
    {
        if let Ok(rel) = spec_path.strip_prefix(wt_dir) {
            already_inlined_rel.insert(rel.to_string_lossy().replace('\\', "/"));
        }
        let (slice, _) = truncate_utf8_to_bytes(&spec_text, 18 * 1024);
        fixed_sections.push((
            format!(
                "SPEC ({})",
                spec_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("SPEC.md")
            ),
            slice.to_string(),
        ));
    }
    let contract_path = wt_dir.join("task_contract.json");
    if contract_path.is_file()
        && let Ok(contract_text) = fs::read_to_string(&contract_path)
    {
        let (slice, contract_truncated) = truncate_utf8_to_bytes(&contract_text, 6 * 1024);
        if !contract_truncated {
            already_inlined_rel.insert("task_contract.json".to_string());
        }
        fixed_sections.push((
            "TASK_CONTRACT (task_contract.json)".to_string(),
            slice.to_string(),
        ));
        let esc_ctx =
            crate::escalation_gate::load_bound_escalations_c3_context(wt_dir, &contract_text)?;
        if !esc_ctx.trim().is_empty() {
            if esc_ctx.len() > 6 * 1024 {
                anyhow::bail!(
                    "[C3_ESCALATIONS_CONTEXT_OVERFLOW] {} bytes > 6144 byte budget",
                    esc_ctx.len()
                );
            }
            fixed_sections.push((
                "ACTIVE_PG_ESCALATIONS (harness.escalations)".to_string(),
                esc_ctx,
            ));
        }
    }

    // 3. Directly relevant SSOT files present in repo (never touches any transcript.jsonl!)
    let mut ssot_candidates: Vec<PathBuf> = vec![
        wt_dir.join("configs/gates/harness_invariants.json"),
        wt_dir.join("harness/config/rust_runtime_registry.json"),
    ];
    for rel in &required_diff_paths {
        if rel.starts_with("sql/")
            || rel.starts_with("configs/")
            || rel.starts_with("crates/common-icd/")
        {
            ssot_candidates.push(wt_dir.join(rel));
        }
    }
    let mut seen_ssot = BTreeSet::new();
    let mut ssot_block = String::new();
    for path in ssot_candidates {
        let norm = path.to_string_lossy().replace('\\', "/");
        if norm.to_ascii_lowercase().contains("transcript.jsonl") {
            continue;
        }
        if seen_ssot.insert(norm.clone())
            && path.is_file()
            && let Ok(text) = fs::read_to_string(&path)
        {
            let rel = path
                .strip_prefix(wt_dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let entry_hdr = format!("--- SSOT: {rel} ---\n");
            let (slice, file_truncated) = truncate_utf8_to_bytes(&text, 4 * 1024);
            let fits_ssot_block = ssot_block.len() + entry_hdr.len() + slice.len() < 10 * 1024;
            if !file_truncated && fits_ssot_block {
                already_inlined_rel.insert(rel.clone());
            }
            ssot_block.push_str(&entry_hdr);
            ssot_block.push_str(slice);
            ssot_block.push('\n');
        }
    }
    if !ssot_block.trim().is_empty() {
        let (slice, _) = truncate_utf8_to_bytes(&ssot_block, 10 * 1024);
        fixed_sections.push(("SSOT_CONTEXT".to_string(), slice.to_string()));
    }

    // 3b. Non-evictable REQUIRED_PATHS_CHECKED manifest placed immediately after ADVERSARIAL_PROMPT (`SPEC_WT59` R2)
    let required_manifest_body = if required_diff_paths.is_empty() {
        "0 required non-docs code/config files in diff; inspect any reviewable paths shown in GIT_DIFF below."
            .to_string()
    } else {
        let mut lines = Vec::with_capacity(required_diff_paths.len() + 1);
        lines.push(
            "Include 100% of these paths in `paths_checked` (including `[INLINED_ABOVE]` files):"
                .to_string(),
        );
        for rel in &required_diff_paths {
            let tag = if already_inlined_rel.contains(rel.as_str()) {
                "[INLINED_ABOVE]"
            } else {
                "[IN_GIT_DIFF]"
            };
            lines.push(format!("- {rel} {tag}"));
        }
        lines.join("\n")
    };
    let prompt_insert_pos = fixed_sections
        .iter()
        .position(|(title, _)| title == "ADVERSARIAL_PROMPT")
        .map(|i| i + 1)
        .unwrap_or(0);
    fixed_sections.insert(
        prompt_insert_pos,
        (
            format!("REQUIRED_PATHS_CHECKED ({})", required_diff_paths.len()),
            required_manifest_body,
        ),
    );

    // 4. Existing Layer 1-4 audit / mutation reports (if present)
    for report_name in [
        format!("docs/reports/audit_findings_{wt_slug}.json"),
        format!("docs/reports/mutation_report_{wt_slug}.json"),
    ] {
        let p = wt_dir.join(&report_name);
        if p.is_file()
            && let Ok(text) = fs::read_to_string(&p)
        {
            let (slice, _) = truncate_utf8_to_bytes(&text, 4 * 1024);
            fixed_sections.push((format!("MACHINE_REPORT ({report_name})"), slice.to_string()));
        }
    }

    let footer_reserve = 320usize;
    let hard_cap = C3_CLEAN_BUNDLE_MAX_BYTES.saturating_sub(footer_reserve);
    let mut payload = String::new();
    let mut truncated = false;
    let mut truncated_prod_files = Vec::new();

    for (title, body) in fixed_sections {
        let is_pg_esc = title.starts_with("ACTIVE_PG_ESCALATIONS");
        let header = format!("\n\n=== {title} ===\n");
        if payload.len().saturating_add(header.len()) >= hard_cap {
            if is_pg_esc {
                anyhow::bail!("[C3_ESCALATIONS_CONTEXT_TRUNCATED] budget exhausted");
            }
            truncated = true;
            break;
        }
        payload.push_str(&header);
        let remaining = hard_cap.saturating_sub(payload.len());
        let (slice, was_cut) = truncate_utf8_to_bytes(&body, remaining);
        if was_cut && is_pg_esc {
            anyhow::bail!("[C3_ESCALATIONS_CONTEXT_TRUNCATED] cut at {remaining}B");
        }
        payload.push_str(slice);
        if was_cut {
            truncated = true;
            break;
        }
    }

    // 2. Priority-tiered Git Diff: emit code/hooks/tests/configs WITHOUT duplicating already-inlined SPEC/contract/prompt or generated docs/ bloat
    let diff_header = format!(
        "\n\n=== GIT_DIFF (required_paths={}, total_reviewable_paths={}) ===\n",
        required_diff_paths.len(),
        priority_paths.len()
    );
    if payload.len().saturating_add(diff_header.len()) < hard_cap {
        payload.push_str(&diff_header);
        let code_diff_paths: Vec<String> = priority_paths
            .iter()
            .filter(|p| !already_inlined_rel.contains(p.as_str()) && !p.starts_with("docs/"))
            .cloned()
            .collect();
        let docs_summary_paths: Vec<String> = priority_paths
            .iter()
            .filter(|p| p.starts_with("docs/"))
            .cloned()
            .collect();

        // Pre-fetch all code/hook/config diffs; split `crates/*/src/*.rs` production hunks (Tier 0)
        // from inline `#[cfg(test)]` hunks (Tier 1) so test volume can never evict production diffs (`SPEC_WT61A` R3.1).
        let staged_vs_head = if live_working_tree {
            crate::git_worktree::collect_staged_paths_vs_head(wt_dir)?
        } else {
            BTreeSet::new()
        };
        let mut fetched_chunks: Vec<(String, String, u8, bool)> = Vec::new();
        for rel in &code_diff_paths {
            let chunk_pairs = crate::git_worktree::fetch_c3_diff_chunk_for_mode(
                wt_dir,
                base_ref.as_deref(),
                &head_sha,
                rel,
                live_working_tree,
                &staged_vs_head,
            )?;
            let base_tier = classify_c3_diff_priority_tier(rel);
            for (chunk, matching_src) in chunk_pairs {
                if chunk.trim().is_empty() {
                    continue;
                }
                if base_tier == 0 {
                    let cfg_test_line = matching_src.as_deref().and_then(find_inline_cfg_test_line);
                    let (prod_chunk, inline_test_opt) =
                        split_rust_diff_prod_and_inline_tests(&chunk, cfg_test_line);
                    if !prod_chunk.trim().is_empty() {
                        fetched_chunks.push((rel.clone(), prod_chunk, 0, false));
                    }
                    if let Some(test_chunk) = inline_test_opt {
                        fetched_chunks.push((rel.clone(), test_chunk, 1, true));
                    }
                } else {
                    fetched_chunks.push((rel.clone(), chunk, base_tier, false));
                }
            }
        }

        // Compute per-file allocation: priority-weighted tier water-fill (prod `.rs` Tier 0 > tests/inline-tests Tier 1 > .sql > .json/.toml > .md)
        let avail_for_code = hard_cap.saturating_sub(payload.len()).saturating_sub(512);
        let tier_needs: Vec<(u8, usize)> = fetched_chunks
            .iter()
            .map(|(_, c, tier, _)| (*tier, c.len().saturating_add(1)))
            .collect();
        let allocs = allocate_priority_tiered_diff_budgets(&tier_needs, avail_for_code);

        for ((rel, chunk, tier, is_inline_test), cap) in
            fetched_chunks.into_iter().zip(allocs.into_iter())
        {
            let is_summarizable_test = is_inline_test || tier == 1;
            let remaining_budget = hard_cap.saturating_sub(payload.len());
            if remaining_budget < 256 || cap < 128 {
                if is_summarizable_test && remaining_budget >= 160 {
                    let note = summarize_inline_test_diff(&rel, &chunk);
                    let (slice, _) = truncate_utf8_to_bytes(&note, remaining_budget);
                    payload.push_str(slice);
                } else if !is_summarizable_test {
                    truncated_prod_files.push(format!("{rel} (0/{}B)", chunk.len()));
                }
                truncated = true;
                continue;
            }
            let max_for_file = cap.min(remaining_budget);
            if chunk.len() < max_for_file {
                payload.push_str(&chunk);
                payload.push('\n');
            } else if is_summarizable_test {
                let note = summarize_inline_test_diff(&rel, &chunk);
                let (slice, _) = truncate_utf8_to_bytes(&note, max_for_file);
                payload.push_str(slice);
                truncated = true;
            } else {
                let (slice, _) = truncate_utf8_to_bytes(&chunk, max_for_file.saturating_sub(112));
                payload.push_str(slice);
                truncated = true;
                truncated_prod_files.push(format!("{rel} ({}/{}B)", slice.len(), chunk.len()));
                payload.push_str(&format!(
                    "\n[FILE_DIFF_TRUNCATED: `{rel}` emitted {}/{}B within 120KB bundle]\n",
                    slice.len(),
                    chunk.len()
                ));
            }
        }

        if !docs_summary_paths.is_empty() && hard_cap.saturating_sub(payload.len()) >= 256 {
            let note = format!(
                "\n--- DOCS_PATHS_OMITTED_FROM_DIFF ({}): {} ---\n",
                docs_summary_paths.len(),
                docs_summary_paths.join(", ")
            );
            let (slice, _) = truncate_utf8_to_bytes(&note, hard_cap.saturating_sub(payload.len()));
            payload.push_str(slice);
        }
    } else {
        truncated = true;
        truncated_prod_files.push("<GIT_DIFF_SECTION_OMITTED>".to_string());
    }

    if truncated {
        payload.push_str(
            "\n\n[BUNDLE_TRUNCATED_AT_120KB_CEILING: Per-file budgeted diff prioritized non-test .rs > tests/*.rs > .sql > .json/.toml > .ps1/other.]\n",
        );
    }

    Ok(CleanC3Bundle {
        payload,
        required_diff_paths,
        truncated,
        truncated_prod_files,
        maker_transcript_bytes_included: 0,
    })
}

/// Extracts and strictly parses `C3RawEvaluationOutput` from direct JSON, CLI wrapper JSON (`result`/`response`), or fenced JSON output.
pub fn extract_c3_json_from_provider_output(raw_stdout: &str) -> Result<C3RawEvaluationOutput> {
    let trimmed = raw_stdout.trim();
    if trimmed.is_empty() {
        anyhow::bail!("[C3_EMPTY_PROVIDER_OUTPUT] Reviewer provider returned empty stdout.");
    }

    // 1. Direct strict parse
    if let Ok(parsed) = serde_json::from_str::<C3RawEvaluationOutput>(trimmed) {
        return Ok(parsed);
    }

    // 2. Provider CLI JSON envelope (e.g. `claude --output-format json` / `agy --output-format json`)
    if let Ok(envelope) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(parsed) = extract_c3_json_from_value(&envelope)
    {
        return Ok(parsed);
    }

    // 2b. Codex `--json` JSONL event stream: scan lines in reverse so the final assistant message wins (`SPEC_WT58` R1)
    for line in trimmed.lines().rev() {
        let l = line.trim();
        if !l.starts_with('{') {
            continue;
        }
        if let Ok(event) = serde_json::from_str::<serde_json::Value>(l)
            && let Some(parsed) = extract_c3_json_from_value(&event)
        {
            return Ok(parsed);
        }
    }

    // 3. Fenced markdown or outermost JSON object inside raw stdout
    parse_c3_json_from_text_block(trimmed)
}

fn extract_c3_json_from_value(val: &serde_json::Value) -> Option<C3RawEvaluationOutput> {
    if let Ok(direct) = serde_json::from_value::<C3RawEvaluationOutput>(val.clone()) {
        return Some(direct);
    }
    for field in ["result", "response", "content", "output", "text"] {
        if let Some(inner_str) = val.get(field).and_then(|v| v.as_str())
            && let Ok(parsed) = parse_c3_json_from_text_block(inner_str)
        {
            return Some(parsed);
        }
    }
    for nested_key in ["item", "message", "msg", "data"] {
        if let Some(nested) = val.get(nested_key) {
            if nested_key == "item"
                && let Some(item_type) = nested.get("type").and_then(|v| v.as_str())
                && !matches!(item_type, "agent_message" | "message" | "assistant")
            {
                continue;
            }
            if let Some(parsed) = extract_c3_json_from_value(nested) {
                return Some(parsed);
            }
            if let Some(arr) = nested.get("content").and_then(|v| v.as_array()) {
                for part in arr.iter().rev() {
                    if let Some(parsed) = extract_c3_json_from_value(part) {
                        return Some(parsed);
                    }
                }
            }
        }
    }
    None
}

fn parse_c3_json_from_text_block(text: &str) -> Result<C3RawEvaluationOutput> {
    let trimmed = text.trim();
    if let Ok(parsed) = serde_json::from_str::<C3RawEvaluationOutput>(trimmed) {
        return Ok(parsed);
    }

    // Try extracting fenced ```json ... ``` block
    if let Some(fence_start) = trimmed.find("```json") {
        let after = &trimmed[fence_start + "```json".len()..];
        if let Some(fence_end) = after.find("```") {
            let candidate = after[..fence_end].trim();
            if let Ok(parsed) = serde_json::from_str::<C3RawEvaluationOutput>(candidate) {
                return Ok(parsed);
            }
        }
    }

    // Fallback: outermost `{ ... }`
    if let (Some(first), Some(last)) = (trimmed.find('{'), trimmed.rfind('}'))
        && first < last
    {
        let candidate = &trimmed[first..=last];
        return serde_json::from_str::<C3RawEvaluationOutput>(candidate).with_context(|| {
            "[C3_MALFORMED_PROVIDER_JSON] Provider JSON failed strict C3RawEvaluationOutput schema validation"
        });
    }

    anyhow::bail!(
        "[C3_MALFORMED_PROVIDER_JSON] Could not locate valid C3RawEvaluationOutput JSON in provider output."
    )
}

fn execute_provider_subprocess_stdin(
    program: &str,
    args: &[String],
    cwd: &Path,
    stdin_payload: Option<&str>,
    timeout_secs: u64,
) -> Result<(i32, String, String)> {
    let mut cmd = Command::new(program);
    cmd.current_dir(cwd)
        .args(args)
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed spawning C3 provider `{program}`"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("Failed capturing stdout for `{program}`"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("Failed capturing stderr for `{program}`"))?;

    // Spawn pipe reader threads BEFORE writing stdin to eliminate >64KB bidirectional pipe deadlocks
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut rdr = stdout_pipe;
        if let Err(err) = rdr.read_to_end(&mut buf) {
            eprintln!("⚠️ [C3_STDOUT_READ_WARN] {err}");
        }
        String::from_utf8_lossy(&buf).to_string()
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut rdr = stderr_pipe;
        if let Err(err) = rdr.read_to_end(&mut buf) {
            eprintln!("⚠️ [C3_STDERR_READ_WARN] {err}");
        }
        String::from_utf8_lossy(&buf).to_string()
    });

    if let Some(payload) = stdin_payload
        && let Some(mut stdin_pipe) = child.stdin.take()
        && let Err(err) = stdin_pipe.write_all(payload.as_bytes())
        && err.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("⚠️ [C3_STDIN_WRITE_WARN] `{program}` stdin write error: {err}");
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.clamp(10, 300));
    let mut exit_code = -1i32;
    let mut timed_out = false;
    loop {
        if let Some(status) = child.try_wait()? {
            exit_code = status.code().unwrap_or(-1);
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            if let Err(err) = child.kill() {
                eprintln!("⚠️ [C3_KILL_WARN] Failed killing timed-out `{program}`: {err}");
            }
            if let Err(err) = child.wait() {
                eprintln!("⚠️ [C3_WAIT_WARN] Failed reaping timed-out `{program}`: {err}");
            }
            break;
        }
        // Bounded 50ms sync child-process poll inside explicit `deadline` timeout loop (CLI has no tokio runtime).
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(50));
    }

    let stdout_str = out_thread.join().unwrap_or_default();
    let stderr_str = err_thread.join().unwrap_or_default();

    if timed_out {
        anyhow::bail!(
            "[C3_PROVIDER_TIMEOUT] Provider `{program}` exceeded {timeout_secs}s timeout."
        );
    }
    Ok((exit_code, stdout_str, stderr_str))
}

fn extract_session_id_from_value(val: &serde_json::Value) -> Option<String> {
    for key in ["conversation_id", "session_id", "thread_id"] {
        if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(id) = val
        .get("thread")
        .and_then(|t| t.get("id"))
        .and_then(|v| v.as_str())
    {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn extract_provider_session_id(raw_stdout: &str) -> Option<String> {
    let trimmed = raw_stdout.trim();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(sid) = extract_session_id_from_value(&val)
    {
        return Some(sid);
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if l.starts_with('{')
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(l)
            && let Some(sid) = extract_session_id_from_value(&val)
        {
            return Some(sid);
        }
    }
    None
}

/// Appends one `C3RoundRecord` JSON line to `.harness/c3_rounds_<wt_slug>.jsonl` and returns the new 1-based round count (`G9`).
pub fn append_c3_round_record(
    wt_dir: &Path,
    wt_id: &str,
    receipt: &ReviewerAttestationReceiptV2,
) -> Result<(PathBuf, u32)> {
    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    let harness_dir = wt_dir.join(".harness");
    fs::create_dir_all(&harness_dir)?;
    let rounds_path = harness_dir.join(format!("c3_rounds_{wt_slug}.jsonl"));

    let existing_count = if rounds_path.is_file() {
        fs::read_to_string(&rounds_path)?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count() as u32
    } else {
        0
    };
    let next_round = existing_count.saturating_add(1);
    let record = C3RoundRecord {
        round: next_round,
        wt_id: wt_id.to_string(),
        verdict: receipt.verdict,
        reviewer_provider: receipt.reviewer_provider.clone(),
        reviewer_model: receipt.reviewer_model.clone(),
        reviewed_head_sha: receipt.reviewed_head_sha.clone(),
        p0_p1_count: receipt.p0_p1_findings.len(),
        p2_count: receipt.p2_deferred_backlog.len(),
        known_debt_count: receipt.known_debt_candidates.len(),
        transcript_sha256: receipt.reviewer_transcript_sha256.clone(),
        issued_at_utc: receipt.issued_at_utc.clone(),
    };
    let line = serde_json::to_string(&record)?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&rounds_path)?;
    writeln!(f, "{line}")?;
    Ok((rounds_path, next_round))
}

/// Updates `.harness/last_verify_receipt.json` setting `c3_verified` for `current_tree_digest` without forging `overall_verdict` (`G8`).
pub fn update_last_verify_receipt_c3_status(
    repo_root: &Path,
    wt_id: &str,
    current_tree_digest: &str,
    c3_verified: bool,
) -> Result<PathBuf> {
    let harness_dir = repo_root.join(".harness");
    fs::create_dir_all(&harness_dir)?;
    let receipt_path = harness_dir.join("last_verify_receipt.json");

    // Downgrade to `BLOCKED` immediately whenever `!c3_verified`; preserve matching `overall_verdict` ONLY when `c3_verified == true` (never forge `ACCEPTED`)
    let preserved_verdict = if !c3_verified {
        "BLOCKED".to_string()
    } else if receipt_path.is_file()
        && let Ok(raw) = fs::read_to_string(&receipt_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && val.get("tree_digest").and_then(|v| v.as_str()) == Some(current_tree_digest)
    {
        val.get("overall_verdict")
            .and_then(|v| v.as_str())
            .filter(|v| !v.trim().is_empty())
            .unwrap_or("C3_VERIFIED_PENDING_AUDIT")
            .to_string()
    } else {
        "C3_VERIFIED_PENDING_AUDIT".to_string()
    };

    let epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("[STOP_RECEIPT_CLOCK_ERR] System clock precedes UNIX_EPOCH")?
        .as_secs();
    let payload = serde_json::json!({
        "wt_id": wt_id,
        "tree_digest": current_tree_digest,
        "overall_verdict": preserved_verdict,
        "c3_verified": c3_verified,
        "issued_at_utc": format!("epoch:{epoch_secs}"),
    });
    let serialized = serde_json::to_string_pretty(&payload)?;
    crate::learning_loop_engine::write_file_atomic(&receipt_path, serialized.as_bytes())?;
    Ok(receipt_path)
}

/// Resolves the reviewer session ID from provider JSON output and fails closed with `[C3_NOT_FRESH_CONTEXT]`
/// if the provider returned a session ID matching `maker_conversation_id` (zero silent collision masking).
pub fn resolve_fresh_reviewer_session_id(
    raw_stdout: &str,
    provider: C3Provider,
    maker_conversation_id: &str,
    epoch_secs: u64,
    transcript_sha256: &str,
) -> Result<String> {
    let maker_trimmed = maker_conversation_id.trim();
    if let Some(provider_sid) = extract_provider_session_id(raw_stdout) {
        if !maker_trimmed.is_empty() && provider_sid.eq_ignore_ascii_case(maker_trimmed) {
            anyhow::bail!(
                "🛑 [C3_NOT_FRESH_CONTEXT] Provider `{}` returned session_id `{provider_sid}` identical to maker_conversation_id `{maker_trimmed}`; refusing to mask session collision.",
                provider.as_str()
            );
        }
        return Ok(provider_sid);
    }
    let short_hash = &transcript_sha256[..transcript_sha256.len().min(12)];
    Ok(format!(
        "c3-{}-{}-{}-{}",
        provider.as_str(),
        epoch_secs,
        std::process::id(),
        short_hash
    ))
}

fn resolve_provider_model_label(provider: C3Provider, default_label: &str) -> String {
    match provider {
        C3Provider::AgyPro => std::env::var("HARNESS_C3_AGY_MODEL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "agy-plan-default".to_string()),
        C3Provider::Claude | C3Provider::Codex => default_label.to_string(),
    }
}

/// Stage 2 (`0.1s`) fail-closed pre-check exclusively for `--run-c3-review` (`REQ-WT71-04`/`REQ-WT77B-03`/`REQ-WT78A-03`).
fn verify_c3_preconditions_before_invocation(
    wt_dir: &Path,
    wt_id: &str,
    head_tree_oid: &str,
) -> Result<()> {
    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    let dirty: Vec<String> = list_dirty_non_receipt_files(wt_dir)
        .context("Failed checking git cleanliness before C3 invocation")?
        .into_iter()
        .filter(|e| {
            !crate::git_worktree::is_rerunnable_active_wt_attestation_dirty_entry(
                wt_dir, &wt_slug, e,
            )
        })
        .collect();
    if !dirty.is_empty() {
        let preview = dirty.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        anyhow::bail!(
            "🛑 [C3_PRECHECK_DIRTY_WORKTREE] Worktree has {} uncommitted change(s) ({preview}). Run `--sync --verify`, commit all code & Living Doct metadata, and re-run `--audit-quality {wt_id}` before `--run-c3-review {wt_id}`.",
            dirty.len()
        );
    }

    let audit_rel = format!("docs/reports/audit_findings_{wt_slug}.json");
    let audit_path = wt_dir.join(&audit_rel);
    if !audit_path.is_file() {
        anyhow::bail!(
            "🛑 [C3_PRECHECK_AUDIT_MISSING] Missing `{audit_rel}`. Run `--audit-quality {wt_id}` on the committed HEAD before `--run-c3-review {wt_id}`."
        );
    }
    let raw = fs::read_to_string(&audit_path).with_context(|| {
        format!("🛑 [C3_PRECHECK_AUDIT_CORRUPT] Unable to read `{audit_rel}` before C3 review")
    })?;
    let val: serde_json::Value = serde_json::from_str(&raw).with_context(|| {
        format!("🛑 [C3_PRECHECK_AUDIT_CORRUPT] Invalid JSON in `{audit_rel}` before C3 review")
    })?;
    let blocked_count = val
        .get("blocked_count")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "🛑 [C3_PRECHECK_AUDIT_CORRUPT] `{audit_rel}` missing numeric `blocked_count`."
            )
        })?;
    let unverified_count = val
        .get("unverified_count")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "🛑 [C3_PRECHECK_AUDIT_CORRUPT] `{audit_rel}` missing numeric `unverified_count`."
            )
        })?;
    let verified_count = val
        .get("verified_count")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "🛑 [C3_PRECHECK_AUDIT_CORRUPT] `{audit_rel}` missing numeric `verified_count`."
            )
        })?;
    let verdict_raw = val
        .get("terminal_verdict")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "🛑 [C3_PRECHECK_AUDIT_CORRUPT] `{audit_rel}` missing non-empty string `terminal_verdict`."
            )
        })?;
    let verdict_upper = verdict_raw.to_ascii_uppercase();
    let bad_counts = blocked_count > 0 || unverified_count > 0 || verified_count == 0;
    if verdict_upper == "BLOCKED" || bad_counts {
        anyhow::bail!(
            "🛑 [C3_PRECHECK_AUDIT_BLOCKED] `{audit_rel}` reports blocked_count={blocked_count}, unverified_count={unverified_count}, verified_count={verified_count}, verdict={verdict_upper}. Resolve all findings and re-run `--audit-quality {wt_id}` before `--run-c3-review {wt_id}`."
        );
    }
    let v = verdict_upper.as_str();
    if v != "ACCEPTED" && v != "ACCEPTED_WITH_DEFERRED_FINDINGS" && v != "PRE_C3_FAST_PASSED" {
        anyhow::bail!(
            "🛑 [C3_PRECHECK_AUDIT_CORRUPT] `{audit_rel}` has unrecognized `terminal_verdict` `{verdict_raw}` (expected `ACCEPTED`, `ACCEPTED_WITH_DEFERRED_FINDINGS`, or `PRE_C3_FAST_PASSED`). Re-run `--audit-quality {wt_id}`."
        );
    }
    let report_tree = val
        .get("head_tree_oid")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "🛑 [C3_PRECHECK_AUDIT_CORRUPT] `{audit_rel}` missing non-empty string `head_tree_oid`."
            )
        })?;
    if report_tree != "NO_GIT_TREE" && report_tree != head_tree_oid.trim() {
        anyhow::bail!(
            "🛑 [C3_PRECHECK_AUDIT_STALE] `{audit_rel}` was generated for tree `{report_tree}` != current HEAD^{{tree}} `{}`. Re-run `--audit-quality {wt_id}` on the committed HEAD before `--run-c3-review {wt_id}`.",
            head_tree_oid.trim()
        );
    }
    Ok(())
}

/// Executes an isolated cross-model adversarial C3 review (`--run-c3-review <WT-X>`), signs `ReviewerAttestationReceiptV2`,
/// persists raw transcript + append-only round telemetry, and returns execution details (`SPEC_WT55` R1/R2/R4/R5).
pub fn execute_c3_adversarial_review(
    wt_dir: &Path,
    wt_id: &str,
    vault_root: &Path,
    options: &C3ReviewOptions,
) -> Result<C3ReviewExecutionResult> {
    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    let head_sha = current_head_sha(wt_dir)
        .context("Failed reading worktree HEAD SHA before C3 evaluation")?
        .as_str()
        .to_string();
    let tree_spec = format!("{head_sha}^{{tree}}");
    let tree_sha = run_git_text(wt_dir, &["rev-parse", &tree_spec])?
        .trim()
        .to_string();
    verify_c3_preconditions_before_invocation(wt_dir, wt_id, &tree_sha)?;

    let bundle = build_clean_c3_context_bundle(wt_dir, wt_id, None)?;
    crate::telemetry_soak_gate::verify_c3_bundle_not_prod_truncated(&bundle, wt_id)?;
    if bundle.truncated {
        eprintln!(
            "⚠️ [C3_BUNDLE_TRUNCATED] Inline test/docs summary trimmed at {} KB cap.",
            C3_CLEAN_BUNDLE_MAX_BYTES / 1024
        );
    }

    let harness_dir = wt_dir.join(".harness");
    fs::create_dir_all(&harness_dir)?;
    let bundle_rel = format!(".harness/c3_bundle_{wt_slug}.md");
    let bundle_path = wt_dir.join(&bundle_rel);
    fs::write(&bundle_path, bundle.payload.as_bytes())?;

    let providers =
        select_cross_model_provider_chain(&options.maker_model, &options.requested_provider)?;
    let mut fallback_reasons = Vec::new();
    let mut winning: Option<(C3Provider, &'static str, String, C3RawEvaluationOutput)> = None;

    for provider in providers {
        let (bin, base_args, model_label) = provider.command_spec();
        let mut owned_args: Vec<String> = base_args.iter().map(|s| (*s).to_string()).collect();
        let stdin_opt = match provider {
            C3Provider::Claude | C3Provider::Codex => Some(bundle.payload.as_str()),
            C3Provider::AgyPro => {
                if let Ok(custom_model) = std::env::var("HARNESS_C3_AGY_MODEL")
                    && !custom_model.trim().is_empty()
                {
                    owned_args.push("--model".to_string());
                    owned_args.push(custom_model.trim().to_string());
                }
                owned_args.push("-p".to_string());
                owned_args.push(format!(
                    "Read ONLY `{bundle_rel}` in this workspace (do not read any transcript.jsonl) and follow every instruction inside it verbatim. Return ONLY the strict JSON object matching C3RawEvaluationOutput."
                ));
                None
            }
        };
        match execute_provider_subprocess_stdin(
            bin,
            &owned_args,
            wt_dir,
            stdin_opt,
            options.timeout_secs,
        ) {
            Ok((code, stdout_str, stderr_str)) => {
                if code != 0 {
                    let diag = if !stderr_str.trim().is_empty() {
                        stderr_str.trim()
                    } else {
                        stdout_str.trim()
                    };
                    let safe_diag = sanitize_agent_error(diag, 240);
                    let reason = format!(
                        "provider_fallback_reason: `{}` exited with code {code}: {safe_diag}",
                        provider.as_str(),
                    );
                    eprintln!("⚠️ [C3_PROVIDER_FALLBACK] {reason}");
                    fallback_reasons.push(reason);
                    continue;
                }
                match extract_c3_json_from_provider_output(&stdout_str) {
                    Ok(parsed) => {
                        winning = Some((provider, model_label, stdout_str, parsed));
                        break;
                    }
                    Err(parse_err) => {
                        let safe_parse = sanitize_agent_error(&format!("{parse_err:#}"), 240);
                        let reason = format!(
                            "provider_fallback_reason: `{}` output failed strict JSON schema: {safe_parse}",
                            provider.as_str()
                        );
                        eprintln!("⚠️ [C3_PROVIDER_FALLBACK] {reason}");
                        fallback_reasons.push(reason);
                    }
                }
            }
            Err(spawn_err) => {
                let safe_spawn = sanitize_agent_error(&format!("{spawn_err:#}"), 240);
                let reason = format!(
                    "provider_fallback_reason: `{}` unavailable/timed-out: {safe_spawn}",
                    provider.as_str()
                );
                eprintln!("⚠️ [C3_PROVIDER_FALLBACK] {reason}");
                fallback_reasons.push(reason);
            }
        }
    }

    let (provider, model_label, raw_stdout, parsed) = winning.ok_or_else(|| {
        let safe_reasons = sanitize_agent_error(
            &fallback_reasons.join(" | "),
            DEFAULT_AGENT_ERROR_MAX_CHARS,
        );
        anyhow::anyhow!(
            "🛑 [C3_RUNNER_UNAVAILABLE] All cross-model C3 providers failed ({safe_reasons}). Maker is strictly forbidden from authoring substitute attestation JSON."
        )
    })?;

    // Save raw transcript, enforce zero compaction markers, & emit deterministic raw observation provenance (`SPEC_WT75B` R4)
    if contains_compacted_summary_marker(&raw_stdout) {
        anyhow::bail!(
            "[C3_COMPACTED_SELF_CITATION_FORBIDDEN] Reviewer raw stdout for `{wt_id}` contains compacted summary markers."
        );
    }
    let transcript_path = harness_dir.join(format!("c3_transcript_{wt_slug}.log"));
    fs::write(&transcript_path, raw_stdout.as_bytes())?;
    let transcript_sha256 = compute_sha256_hex(raw_stdout.as_bytes());

    let epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let obs_prov = C3ObservationProvenance {
        schema_version: "c3-observation-v1".to_string(),
        observation_id: build_c3_raw_observation_id(wt_id, &transcript_sha256),
        wt_id: wt_id.to_string(),
        transcript_rel_path: format!(".harness/c3_transcript_{wt_slug}.log"),
        transcript_sha256: transcript_sha256.clone(),
        uncompacted_bytes: raw_stdout.len(),
        compaction_markers_found: false,
        issued_at_utc: format!("epoch:{epoch_secs}"),
    };
    let obs_path = harness_dir.join(format!("c3_observation_{wt_slug}.json"));
    fs::write(&obs_path, serde_json::to_string_pretty(&obs_prov)?)?;
    let reviewer_session_id = resolve_fresh_reviewer_session_id(
        &raw_stdout,
        provider,
        &options.maker_conversation_id,
        epoch_secs,
        &transcript_sha256,
    )?;
    let resolved_model_label = resolve_provider_model_label(provider, model_label);

    let mut receipt = ReviewerAttestationReceiptV2 {
        schema_version: REVIEWER_ATTESTATION_V2_SCHEMA_VERSION.to_string(),
        receipt_type: REVIEWER_ATTESTATION_V2_RECEIPT_TYPE.to_string(),
        wt_id: wt_id.to_string(),
        reviewed_head_sha: head_sha,
        reviewed_tree_sha: tree_sha,
        maker_model: options.maker_model.clone(),
        maker_conversation_id: options.maker_conversation_id.clone(),
        reviewer_role: "C3_ARBITER".to_string(),
        reviewer_model: resolved_model_label,
        reviewer_provider: provider.as_str().to_string(),
        reviewer_session_id,
        reviewer_transcript_sha256: transcript_sha256,
        cross_model_family: is_cross_model_family(&options.maker_model, provider),
        same_family_fallback_approved: options.allow_same_family_fallback,
        rubric_checks: parsed.rubric_checks,
        paths_checked: parsed.paths_checked,
        p0_p1_findings: parsed.p0_p1_findings,
        p2_deferred_backlog: parsed.p2_deferred_backlog,
        known_debt_candidates: parsed.known_debt_candidates,
        verdict: parsed.verdict,
        issued_at_utc: format!("epoch:{epoch_secs}"),
        harness_hmac_sha256: String::new(),
    };

    sign_reviewer_attestation_v2(&mut receipt, vault_root)?;

    let receipt_path = match &options.output_override {
        Some(p) if p.is_absolute() => p.clone(),
        Some(rel) => wt_dir.join(rel),
        None => wt_dir
            .join("docs")
            .join("reports")
            .join(format!("reviewer_attestation_{wt_slug}.json")),
    };
    if let Some(parent) = receipt_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt)?)?;

    let (rounds_path, round) = append_c3_round_record(wt_dir, wt_id, &receipt)?;

    Ok(C3ReviewExecutionResult {
        receipt,
        receipt_path,
        transcript_path,
        rounds_path,
        round,
        fallback_reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static C3_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_tmp(label: &str) -> PathBuf {
        let seq = C3_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "harness_wt55_c3_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        if dir.exists()
            && let Err(err) = fs::remove_dir_all(&dir)
        {
            eprintln!("cleanup warning: {err}");
        }
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn git_ok(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn passing_rubric() -> AdversarialRubricChecks {
        let ok_axis = |cite: &str| RubricAxisCheck {
            status: "PASS".to_string(),
            citations: vec![cite.to_string()],
        };
        AdversarialRubricChecks {
            ssot_cross_layer_parity: ok_axis("src/lib.rs:1"),
            zero_synthetic_and_fallback_audit: ok_axis("src/lib.rs:1"),
            fail_closed_and_auth_boundary: ok_axis("src/lib.rs:1"),
            wiring_and_reachability: ok_axis("src/lib.rs:1"),
            test_non_tautology_and_edge_cases: ok_axis("src/lib.rs:1"),
            spec_and_scope_fidelity: ok_axis("src/lib.rs:1"),
        }
    }

    fn make_signed_v2_receipt(
        wt_id: &str,
        head_sha: &str,
        tree_sha: &str,
        paths: Vec<String>,
        vault_dir: &Path,
    ) -> ReviewerAttestationReceiptV2 {
        let mut r = ReviewerAttestationReceiptV2 {
            schema_version: REVIEWER_ATTESTATION_V2_SCHEMA_VERSION.to_string(),
            receipt_type: REVIEWER_ATTESTATION_V2_RECEIPT_TYPE.to_string(),
            wt_id: wt_id.to_string(),
            reviewed_head_sha: head_sha.to_string(),
            reviewed_tree_sha: tree_sha.to_string(),
            maker_model: "gemini-3-pro".to_string(),
            maker_conversation_id: "maker-conv-001".to_string(),
            reviewer_role: "C3_ARBITER".to_string(),
            reviewer_model: "claude-code-c3".to_string(),
            reviewer_provider: "claude".to_string(),
            reviewer_session_id: "c3-claude-session-999".to_string(),
            reviewer_transcript_sha256: compute_sha256_hex(b"raw adversarial transcript"),
            cross_model_family: true,
            same_family_fallback_approved: false,
            rubric_checks: passing_rubric(),
            paths_checked: paths,
            p0_p1_findings: Vec::new(),
            p2_deferred_backlog: Vec::new(),
            known_debt_candidates: Vec::new(),
            verdict: ReviewerVerdict::Approved,
            issued_at_utc: "2026-12-15T14:00:00Z".to_string(),
            harness_hmac_sha256: String::new(),
        };
        sign_reviewer_attestation_v2(&mut r, vault_dir).expect("sign V2 receipt");
        r
    }

    #[test]
    fn test_wt55_c3_evaluator_v2_gate_and_clean_bundle_invariants() -> Result<()> {
        let root = unique_tmp("v2_gate");
        let repo = root.join("repo");
        let vault = root.join("vault");
        fs::create_dir_all(repo.join("src"))?;
        fs::create_dir_all(repo.join("docs/reports"))?;
        fs::create_dir_all(repo.join("docs/specs"))?;
        fs::create_dir_all(&vault)?;
        fs::write(
            vault.join(".vault.key"),
            "wt55-unit-test-master-key-material-32bytes!",
        )?;

        git_ok(&repo, &["init", "-b", "main"]);
        git_ok(&repo, &["config", "user.email", "wt55@local.test"]);
        git_ok(&repo, &["config", "user.name", "WT55 Tester"]);
        fs::write(repo.join("README.md"), "# base\n")?;
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "base"]);

        git_ok(&repo, &["checkout", "-b", "feat/wt99-test"]);
        fs::write(repo.join("src/lib.rs"), "pub fn core() -> u32 { 42 }\n")?;
        fs::write(
            repo.join("docs/specs/SPEC_WT99_TEST.md"),
            "# SPEC_WT99\nWHEN called THEN return 42.\n",
        )?;
        // Decoy Maker transcript that MUST NOT leak into Clean Context Bundle
        fs::write(
            repo.join("transcript.jsonl"),
            "{\"secret_maker_excuse\":\"UNIQUE_MAKER_TRANSCRIPT_CANARY_999\"}\n",
        )?;
        let contract = serde_json::json!({
            "task_id": "WT-99",
            "risk_lane": "high_risk",
            "allowed_paths": ["src/**", "docs/**"]
        });
        fs::write(
            repo.join("task_contract.json"),
            serde_json::to_string_pretty(&contract)?,
        )?;
        git_ok(
            &repo,
            &[
                "add",
                "src/lib.rs",
                "docs/specs/SPEC_WT99_TEST.md",
                "task_contract.json",
            ],
        );
        git_ok(&repo, &["commit", "-m", "feat: implement wt99"]);

        let head_sha = git_ok(&repo, &["rev-parse", "HEAD"]);
        let tree_sha = git_ok(&repo, &["rev-parse", "HEAD^{tree}"]);
        let receipt_path = repo.join("docs/reports/reviewer_attestation_wt99.json");

        // AC-WT55-01: Forged / wrong HMAC -> BLOCKED [C3_HMAC_INVALID_OR_FORGED]
        let mut forged = make_signed_v2_receipt(
            "WT-99",
            &head_sha,
            &tree_sha,
            vec!["src/lib.rs".to_string(), "task_contract.json".to_string()],
            &vault,
        );
        forged.harness_hmac_sha256 = "a".repeat(64);
        fs::write(&receipt_path, serde_json::to_string_pretty(&forged)?)?;
        let mut errs = Vec::new();
        let st =
            audit_reviewer_attestation_gate_with_vault_root(&repo, "WT-99", "", &vault, &mut errs)?;
        assert_eq!(st, "INVALID");
        assert!(errs.iter().any(|e| e.contains("C3_HMAC_INVALID_OR_FORGED")));
        assert!(!is_reviewer_gate_status_verified(&st, &errs));

        // AC-WT55-02a: Missing `.rs` in paths_checked -> BLOCKED [C3_INCOMPLETE_DIFF_COVERAGE]
        let missing_cov = make_signed_v2_receipt(
            "WT-99",
            &head_sha,
            &tree_sha,
            vec!["task_contract.json".to_string()],
            &vault,
        );
        fs::write(&receipt_path, serde_json::to_string_pretty(&missing_cov)?)?;
        let mut errs_cov = Vec::new();
        let st_cov = audit_reviewer_attestation_gate_with_vault_root(
            &repo,
            "WT-99",
            "",
            &vault,
            &mut errs_cov,
        )?;
        assert_eq!(st_cov, "INVALID");
        assert!(
            errs_cov
                .iter()
                .any(|e| e.contains("C3_INCOMPLETE_DIFF_COVERAGE"))
        );

        // AC-WT55-02b: reviewer_session_id == maker_conversation_id -> BLOCKED [C3_NOT_FRESH_CONTEXT]
        let mut same_sess = make_signed_v2_receipt(
            "WT-99",
            &head_sha,
            &tree_sha,
            vec!["src/lib.rs".to_string(), "task_contract.json".to_string()],
            &vault,
        );
        same_sess.reviewer_session_id = same_sess.maker_conversation_id.clone();
        sign_reviewer_attestation_v2(&mut same_sess, &vault)?;
        fs::write(&receipt_path, serde_json::to_string_pretty(&same_sess)?)?;
        let mut errs_sess = Vec::new();
        let st_sess = audit_reviewer_attestation_gate_with_vault_root(
            &repo,
            "WT-99",
            "",
            &vault,
            &mut errs_sess,
        )?;
        assert_eq!(st_sess, "INVALID");
        assert!(errs_sess.iter().any(|e| e.contains("C3_NOT_FRESH_CONTEXT")));

        // AC-WT55-02c: Wrong reviewed_tree_sha -> BLOCKED [REVIEWER_ATTESTATION_STALE_HEAD] & c3_verified == false (G3/G4)
        let mut bad_tree = make_signed_v2_receipt(
            "WT-99",
            &head_sha,
            &"0".repeat(40),
            vec!["src/lib.rs".to_string(), "task_contract.json".to_string()],
            &vault,
        );
        sign_reviewer_attestation_v2(&mut bad_tree, &vault)?;
        fs::write(&receipt_path, serde_json::to_string_pretty(&bad_tree)?)?;
        let mut errs_tree = Vec::new();
        let st_tree = audit_reviewer_attestation_gate_with_vault_root(
            &repo,
            "WT-99",
            "",
            &vault,
            &mut errs_tree,
        )?;
        assert_eq!(st_tree, "STALE_HEAD");
        assert!(
            errs_tree
                .iter()
                .any(|e| e.contains("REVIEWER_ATTESTATION_STALE_HEAD"))
        );
        assert!(!is_reviewer_gate_status_verified(&st_tree, &[]));

        // AC-WT55-03: Valid HMAC + 0 P0/P1 + 3 P2 + 2 known_debt_candidates + commit_delta == 1 -> APPROVED
        let mut good = make_signed_v2_receipt(
            "WT-99",
            &head_sha,
            &tree_sha,
            vec!["src/lib.rs".to_string(), "task_contract.json".to_string()],
            &vault,
        );
        for i in 1..=3 {
            good.p2_deferred_backlog.push(AdversarialFinding {
                severity: "P2".to_string(),
                file_line: format!("src/lib.rs:{i}"),
                axis: "spec_and_scope_fidelity".to_string(),
                summary: format!("Minor style polish #{i}"),
                remediation: "Optional cleanup".to_string(),
            });
        }
        for i in 1..=2 {
            good.known_debt_candidates.push(AdversarialFinding {
                severity: "KNOWN_DEBT".to_string(),
                file_line: format!("src/legacy.rs:{i}"),
                axis: "ssot_cross_layer_parity".to_string(),
                summary: format!("Pre-existing outside-diff debt #{i}"),
                remediation: "Track in WT-57 known_tech_debt".to_string(),
            });
        }
        sign_reviewer_attestation_v2(&mut good, &vault)?;
        fs::write(&receipt_path, serde_json::to_string_pretty(&good)?)?;
        git_ok(
            &repo,
            &["add", "docs/reports/reviewer_attestation_wt99.json"],
        );
        git_ok(
            &repo,
            &["commit", "-m", "chore: commit signed V2 C3 receipt"],
        );

        let mut errs_ok = Vec::new();
        let st_ok = audit_reviewer_attestation_gate_with_vault_root(
            &repo,
            "WT-99",
            "",
            &vault,
            &mut errs_ok,
        )?;
        assert!(
            st_ok.starts_with("VERIFIED (C3_ARBITER"),
            "got {st_ok} errs={errs_ok:?}"
        );
        assert!(errs_ok.is_empty());
        assert!(is_reviewer_gate_status_verified(&st_ok, &errs_ok));

        // AC-WT55-04: Cross-model provider ordering, Clean Context Bundle 0 bytes transcript, append-only rounds, non-forged stop receipt
        let chain_gemini = select_cross_model_provider_chain("gemini-3-pro", "auto")?;
        assert_eq!(
            chain_gemini,
            vec![C3Provider::Claude, C3Provider::Codex, C3Provider::AgyPro]
        );
        assert!(is_cross_model_family("gemini-3-pro", C3Provider::Claude));
        assert!(!is_cross_model_family("gemini-3-pro", C3Provider::AgyPro));
        assert_eq!(
            select_cross_model_provider_chain("claude-sonnet-4", "auto")?,
            vec![C3Provider::Codex, C3Provider::AgyPro]
        );
        assert_eq!(
            select_cross_model_provider_chain("gpt-5-codex", "auto")?,
            vec![C3Provider::Claude, C3Provider::AgyPro]
        );

        let bundle = build_clean_c3_context_bundle(&repo, "WT-99", Some("main"))?;
        assert_eq!(bundle.maker_transcript_bytes_included, 0);
        assert!(bundle.payload.len() <= C3_CLEAN_BUNDLE_MAX_BYTES);
        assert!(
            !bundle
                .payload
                .contains("UNIQUE_MAKER_TRANSCRIPT_CANARY_999")
        );
        assert!(bundle.payload.contains("SPEC_WT99"));

        let (rounds_path, r1) = append_c3_round_record(&repo, "WT-99", &good)?;
        let (_, r2) = append_c3_round_record(&repo, "WT-99", &good)?;
        assert_eq!(r1, 1);
        assert_eq!(r2, 2);
        assert_eq!(fs::read_to_string(&rounds_path)?.lines().count(), 2);

        // Stop receipt update must NEVER forge ACCEPTED when no prior matching audit exists
        let rec_path = update_last_verify_receipt_c3_status(&repo, "WT-99", &tree_sha, true)?;
        let rec_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&rec_path)?)?;
        assert_eq!(rec_val["c3_verified"], true);
        assert_eq!(rec_val["overall_verdict"], "C3_VERIFIED_PENDING_AUDIT");

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt55_extract_c3_json_from_cli_envelopes_and_fenced_blocks() -> Result<()> {
        let raw_eval = C3RawEvaluationOutput {
            rubric_checks: passing_rubric(),
            paths_checked: vec!["src/lib.rs".to_string()],
            p0_p1_findings: Vec::new(),
            p2_deferred_backlog: Vec::new(),
            known_debt_candidates: Vec::new(),
            verdict: ReviewerVerdict::Approved,
        };
        let raw_json = serde_json::to_string(&raw_eval)?;
        let claude_envelope = serde_json::json!({
            "type": "result",
            "result": format!("```json\n{raw_json}\n```")
        })
        .to_string();
        let parsed = extract_c3_json_from_provider_output(&claude_envelope)?;
        assert_eq!(parsed.verdict, ReviewerVerdict::Approved);
        assert_eq!(parsed.paths_checked, vec!["src/lib.rs".to_string()]);
        assert!(extract_c3_json_from_provider_output("not json at all").is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn test_wt55_pre_tool_guard_root_contract_and_c3_harness_tamper_locks() -> Result<()> {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let guard_script = workspace_root.join(".agents/hooks/pre_tool_guard.ps1");
        assert!(guard_script.is_file(), "pre_tool_guard.ps1 must exist");

        let root = unique_tmp("pre_tool_guard_wt55");
        let wt_root = root.join(".worktrees").join("wt55-hook-test");
        fs::create_dir_all(wt_root.join("harness/templates"))?;
        fs::create_dir_all(wt_root.join("docs/reports"))?;
        fs::create_dir_all(wt_root.join(".harness"))?;
        git_ok(&wt_root, &["init", "-b", "feat/wt55-hook-test"]);
        // Decoy template task_contract.json inside harness/templates/ (root cause bug fixed in WT-55)
        fs::write(
            wt_root.join("harness/templates/task_contract.json"),
            r#"{"task_id":"TEMPLATE","allowed_paths":["harness/config/**"]}"#,
        )?;
        // Real worktree root task_contract.json allowing harness/templates/**
        fs::write(
            wt_root.join("task_contract.json"),
            r#"{"task_id":"WT-55","allowed_paths":["harness/templates/**","crates/**"]}"#,
        )?;
        fs::write(
            wt_root.join("docs/reports/preflight_receipt_wt55.json"),
            r#"{"wt_id":"WT-55","status":"PASS"}"#,
        )?;

        let run_guard = |stdin_json: &str| -> Result<serde_json::Value> {
            let mut child = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    &guard_script.to_string_lossy(),
                    "-RepoRoot",
                    &wt_root.to_string_lossy(),
                    "-AntigravityJson",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut si) = child.stdin.take() {
                si.write_all(stdin_json.as_bytes())?;
            }
            let out = child.wait_with_output()?;
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            serde_json::from_str(&stdout)
                .with_context(|| format!("Non-JSON output from pre_tool_guard.ps1: {stdout}"))
        };

        // 1. Writing into harness/templates/sample.md MUST resolve to real worktree root (NOT decoy template task_contract.json)
        let target_template = wt_root.join("harness/templates/sample.md");
        let payload_template = serde_json::json!({
            "cwd": wt_root.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": target_template.to_string_lossy(),
                    "Content": "# Clean prompt\n"
                }
            }
        })
        .to_string();
        let res_template = run_guard(&payload_template)?;
        assert_eq!(
            res_template["decision"], "allow",
            "Expected Resolve-RootAndContract to ignore decoy template task_contract.json, got: {res_template}"
        );

        // 1b. Non-tautology control: writing outside allowed_paths MUST be denied
        let outside_target = wt_root.join("outside_scope.txt");
        let payload_outside = serde_json::json!({
            "cwd": wt_root.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": outside_target.to_string_lossy(),
                    "Content": "blocked\n"
                }
            }
        })
        .to_string();
        let res_outside = run_guard(&payload_outside)?;
        assert_eq!(res_outside["decision"], "deny");

        // 2. run_command overwrite of .harness/c3_transcript_wt55.log -> DENY
        let payload_cmd_transcript = serde_json::json!({
            "cwd": wt_root.to_string_lossy(),
            "toolCall": {
                "name": "run_command",
                "args": {
                    "CommandLine": "Set-Content .harness/c3_transcript_wt55.log 'forged'"
                }
            }
        })
        .to_string();
        let res_cmd_tr = run_guard(&payload_cmd_transcript)?;
        assert_eq!(res_cmd_tr["decision"], "deny");

        // 3. run_command overwrite of .harness/last_verify_receipt.json -> DENY
        let payload_cmd_verify = serde_json::json!({
            "cwd": wt_root.to_string_lossy(),
            "toolCall": {
                "name": "run_command",
                "args": {
                    "CommandLine": "Set-Content .harness/last_verify_receipt.json '{\"overall_verdict\":\"ACCEPTED\"}'"
                }
            }
        })
        .to_string();
        let res_cmd_vr = run_guard(&payload_cmd_verify)?;
        assert_eq!(res_cmd_vr["decision"], "deny");

        // 4. write_file into .harness/c3_rounds_wt55.jsonl -> DENY
        let rounds_target = wt_root.join(".harness/c3_rounds_wt55.jsonl");
        let payload_rounds = serde_json::json!({
            "cwd": wt_root.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": rounds_target.to_string_lossy(),
                    "Content": "{\"round\":1}\n"
                }
            }
        })
        .to_string();
        let res_rounds = run_guard(&payload_rounds)?;
        assert_eq!(res_rounds["decision"], "deny");

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt55_legacy_v1_readonly_closed_vs_active_wt_fail_closed() -> Result<()> {
        let root = unique_tmp("legacy_v1");
        let repo = root.join("repo");
        let vault = root.join("vault");
        fs::create_dir_all(repo.join("docs/reports"))?;
        fs::create_dir_all(&vault)?;
        fs::write(
            vault.join(".vault.key"),
            "wt55-legacy-v1-test-key-material-32bytes!",
        )?;
        git_ok(&repo, &["init", "-b", "main"]);
        git_ok(&repo, &["config", "user.email", "wt55@local.test"]);
        git_ok(&repo, &["config", "user.name", "WT55 Tester"]);
        fs::write(repo.join("README.md"), "# base\n")?;
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "base"]);
        let head_sha = git_ok(&repo, &["rev-parse", "HEAD"]);

        let v1_json = serde_json::json!({
            "receipt_type": "REVIEWER_ATTESTATION_RECEIPT",
            "wt_id": "WT-54",
            "reviewer_role": "C3_ARBITER",
            "maker_role": "ANTIGRAVITY_MAKER",
            "reviewer_model": "pro",
            "reviewed_head_sha": head_sha,
            "verdict": "APPROVED",
            "findings_summary": "Historical WT-54 review.",
            "attested_at": "2026-12-15T10:00:00Z"
        });
        fs::write(
            repo.join("docs/reports/reviewer_attestation_wt54.json"),
            serde_json::to_string_pretty(&v1_json)?,
        )?;

        // 1. Active/unknown WT without CLOSED_WITH_EVIDENCE -> REJECTED & must NOT create worktree_harness_state.json
        let state_file = repo.join("docs/reports/worktree_harness_state.json");
        assert!(!state_file.exists());
        let mut errs_active = Vec::new();
        let st_active = audit_reviewer_attestation_gate_with_vault_root(
            &repo,
            "WT-54",
            "",
            &vault,
            &mut errs_active,
        )?;
        assert_eq!(st_active, "INVALID");
        assert!(
            errs_active
                .iter()
                .any(|e| e.contains("C3_LEGACY_V1_FORBIDDEN_FOR_ACTIVE_WT"))
        );
        assert!(
            !state_file.exists(),
            "Read-only legacy V1 lookup must never create worktree_harness_state.json on disk"
        );

        // 2. Historical WT-54 recorded as CLOSED_WITH_EVIDENCE -> accepted read-only as LEGACY_V1_CLOSED
        let closed_card = WorktreeHarnessCardState {
            wt_id: "WT-54".to_string(),
            lifecycle_state: "CLOSED_WITH_EVIDENCE".to_string(),
            ..Default::default()
        };
        fs::write(
            &state_file,
            serde_json::to_string_pretty(&vec![closed_card])?,
        )?;
        let mut errs_closed = Vec::new();
        let st_closed = audit_reviewer_attestation_gate_with_vault_root(
            &repo,
            "WT-54",
            "",
            &vault,
            &mut errs_closed,
        )?;
        assert!(st_closed.contains("LEGACY_V1_CLOSED"), "got {st_closed}");
        assert!(errs_closed.is_empty());

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt55_negative_main_root_fallback_rubric_verdict_session_and_bundle_budget() -> Result<()>
    {
        let root = unique_tmp("neg_invariants");
        let main_repo = root.join("main_repo");
        let wt_repo = main_repo.join(".worktrees").join("wt99-neg");
        let vault = root.join("vault");
        fs::create_dir_all(main_repo.join("docs/reports"))?;
        fs::create_dir_all(&vault)?;
        fs::write(
            vault.join(".vault.key"),
            "wt55-negative-invariants-test-key-32bytes!",
        )?;
        git_ok(&main_repo, &["init", "-b", "main"]);
        git_ok(&main_repo, &["config", "user.email", "wt55@local.test"]);
        git_ok(&main_repo, &["config", "user.name", "WT55 Tester"]);
        fs::write(main_repo.join("README.md"), "# base\n")?;
        git_ok(&main_repo, &["add", "."]);
        git_ok(&main_repo, &["commit", "-m", "base"]);

        git_ok(
            &main_repo,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt99-neg",
                ".worktrees/wt99-neg",
                "main",
            ],
        );
        fs::create_dir_all(wt_repo.join("src"))?;
        fs::create_dir_all(wt_repo.join(".agents/hooks"))?;
        fs::create_dir_all(wt_repo.join("docs/reports"))?;
        fs::create_dir_all(wt_repo.join("configs/gates"))?;
        // Large first .rs file (>130KB) + small second .rs file + .ps1 hook + SSOT file to verify fair per-file budgeting
        let big_rs = format!("pub fn big() -> usize {{ {} }}\n", "1 + ".repeat(35_000));
        fs::write(wt_repo.join("src/a_big.rs"), big_rs)?;
        fs::write(
            wt_repo.join("src/z_small.rs"),
            "pub fn small_marker_wt55() -> u32 { 7 }\n",
        )?;
        fs::write(
            wt_repo.join(".agents/hooks/pre_tool_guard.ps1"),
            "# PS1_HOOK_DIFF_CANARY_WT55\nWrite-Host 'guard'\n",
        )?;
        fs::write(
            wt_repo.join("configs/gates/harness_invariants.json"),
            r#"{"ssot_canary":"SSOT_BUDGET_CANARY_WT55"}"#,
        )?;
        let contract = serde_json::json!({
            "task_id": "WT-99",
            "risk_lane": "high_risk",
            "allowed_paths": ["src/**", ".agents/**", "configs/**", "docs/**"]
        });
        fs::write(
            wt_repo.join("task_contract.json"),
            serde_json::to_string_pretty(&contract)?,
        )?;
        git_ok(&wt_repo, &["add", "."]);
        git_ok(
            &wt_repo,
            &[
                "commit",
                "-m",
                "feat: multi-file diff with ps1 and large rs",
            ],
        );
        let head_sha = git_ok(&wt_repo, &["rev-parse", "HEAD"]);
        let tree_sha = git_ok(&wt_repo, &["rev-parse", "HEAD^{tree}"]);

        // 1. main_root fallback removed: receipt planted ONLY in main_repo/docs/reports MUST NOT satisfy wt_repo!
        // Owner-approved RC-0A (`WT-58` R1.4): include `.agents/hooks/pre_tool_guard.ps1` in fixture `paths_checked`.
        let valid_for_main = make_signed_v2_receipt(
            "WT-99",
            &head_sha,
            &tree_sha,
            vec![
                ".agents/hooks/pre_tool_guard.ps1".to_string(),
                "configs/gates/harness_invariants.json".to_string(),
                "src/a_big.rs".to_string(),
                "src/z_small.rs".to_string(),
                "task_contract.json".to_string(),
            ],
            &vault,
        );
        fs::write(
            main_repo.join("docs/reports/reviewer_attestation_wt99.json"),
            serde_json::to_string_pretty(&valid_for_main)?,
        )?;
        let mut errs_main_only = Vec::new();
        let st_main_only = audit_reviewer_attestation_gate_with_vault_root(
            &wt_repo,
            "WT-99",
            "wt99-neg",
            &vault,
            &mut errs_main_only,
        )?;
        assert_eq!(st_main_only, "MISSING_HIGH_RISK");
        assert!(
            errs_main_only
                .iter()
                .any(|e| e.contains("MISSING_REVIEWER_ATTESTATION"))
        );

        // 2. C3_RUBRIC_AXIS_FAILED: malformed citation lacking `:line` -> INVALID
        let mut bad_cite = valid_for_main.clone();
        bad_cite.rubric_checks.wiring_and_reachability.citations =
            vec!["src/z_small.rs".to_string()];
        sign_reviewer_attestation_v2(&mut bad_cite, &vault)?;
        let wt_receipt_path = wt_repo.join("docs/reports/reviewer_attestation_wt99.json");
        fs::write(&wt_receipt_path, serde_json::to_string_pretty(&bad_cite)?)?;
        let mut errs_cite = Vec::new();
        let st_cite = audit_reviewer_attestation_gate_with_vault_root(
            &wt_repo,
            "WT-99",
            "wt99-neg",
            &vault,
            &mut errs_cite,
        )?;
        assert_eq!(st_cite, "INVALID");
        assert!(
            errs_cite
                .iter()
                .any(|e| e.contains("C3_RUBRIC_AXIS_FAILED"))
        );

        // 3. C3_VERDICT_REJECTED: Approved verdict with non-empty p0_p1_findings -> INVALID
        let mut bad_verdict = valid_for_main.clone();
        bad_verdict.p0_p1_findings.push(AdversarialFinding {
            severity: "P1".to_string(),
            file_line: "src/z_small.rs:1".to_string(),
            axis: "wiring_and_reachability".to_string(),
            summary: "Blocking defect".to_string(),
            remediation: "Fix".to_string(),
        });
        sign_reviewer_attestation_v2(&mut bad_verdict, &vault)?;
        fs::write(
            &wt_receipt_path,
            serde_json::to_string_pretty(&bad_verdict)?,
        )?;
        let mut errs_verd = Vec::new();
        let st_verd = audit_reviewer_attestation_gate_with_vault_root(
            &wt_repo,
            "WT-99",
            "wt99-neg",
            &vault,
            &mut errs_verd,
        )?;
        assert_eq!(st_verd, "INVALID");
        assert!(errs_verd.iter().any(|e| e.contains("C3_VERDICT_REJECTED")));

        // 4. Session-ID collision fails closed with [C3_NOT_FRESH_CONTEXT] (no silent synthesis)
        let collided_stdout = r#"{"conversation_id":"maker-same-42","response":"{}"}"#;
        let sess_err = resolve_fresh_reviewer_session_id(
            collided_stdout,
            C3Provider::AgyPro,
            "maker-same-42",
            1000,
            &"a".repeat(64),
        )
        .unwrap_err()
        .to_string();
        assert!(sess_err.contains("C3_NOT_FRESH_CONTEXT"));

        // 5. Per-file fair budgeting keeps z_small.rs, pre_tool_guard.ps1, and SSOT_CONTEXT visible despite 130KB a_big.rs
        let bundle = build_clean_c3_context_bundle(&wt_repo, "WT-99", Some("main"))?;
        assert!(bundle.payload.len() <= C3_CLEAN_BUNDLE_MAX_BYTES);
        assert!(bundle.payload.contains("small_marker_wt55"));
        assert!(bundle.payload.contains("PS1_HOOK_DIFF_CANARY_WT55"));
        assert!(bundle.payload.contains("SSOT_BUDGET_CANARY_WT55"));

        // 6. c3_verified=false MUST downgrade a prior ACCEPTED stop receipt to BLOCKED
        let harness_dir = wt_repo.join(".harness");
        fs::create_dir_all(&harness_dir)?;
        fs::write(
            harness_dir.join("last_verify_receipt.json"),
            serde_json::json!({
                "wt_id": "WT-99",
                "tree_digest": tree_sha,
                "overall_verdict": "ACCEPTED",
                "c3_verified": true,
                "issued_at_utc": "epoch:1"
            })
            .to_string(),
        )?;
        let updated_path =
            update_last_verify_receipt_c3_status(&wt_repo, "WT-99", &tree_sha, false)?;
        let updated_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&updated_path)?)?;
        assert_eq!(updated_val["c3_verified"], false);
        assert_eq!(updated_val["overall_verdict"], "BLOCKED");

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt58_codex_jsonl_priority_waterfill_and_cross_model_enforcement() -> Result<()> {
        // 1. Codex isolated command_spec flags (plus Claude/AgyPro parity)
        let (bin, args, label) = C3Provider::Codex.command_spec();
        assert_eq!(bin, "codex");
        assert_eq!(label, "codex-c3");
        assert_eq!(
            args,
            &[
                "exec",
                "--ignore-user-config",
                "--ephemeral",
                "--json",
                "-s",
                "read-only",
                "-c",
                "model_reasoning_effort=high",
                "-"
            ]
        );
        assert_eq!(C3Provider::Claude.command_spec().0, "claude");
        assert_eq!(C3Provider::AgyPro.command_spec().0, "agy");

        // 2. Codex JSONL event stream parsing + thread_id / nested thread.id extraction
        let raw_eval = serde_json::json!({
            "rubric_checks": passing_rubric(),
            "paths_checked": ["crates/a/src/lib.rs", ".agents/hooks/post_tool_lint.ps1"],
            "p0_p1_findings": [],
            "p2_deferred_backlog": [],
            "known_debt_candidates": [],
            "verdict": "APPROVED"
        });
        let inner_text = format!("```json\n{}\n```", serde_json::to_string(&raw_eval)?);
        let jsonl = format!(
            "{}\n{}\n{}\n",
            serde_json::json!({"type": "thread.started", "thread_id": "codex-thread-abc123"}),
            serde_json::json!({"type": "item.completed", "item": {"type": "agent_message", "text": inner_text}}),
            serde_json::json!({"type": "turn.completed", "usage": {"output_tokens": 90}})
        );
        let parsed = extract_c3_json_from_provider_output(&jsonl)?;
        assert_eq!(parsed.verdict, ReviewerVerdict::Approved);
        assert_eq!(parsed.paths_checked.len(), 2);
        assert_eq!(
            extract_provider_session_id(&jsonl).as_deref(),
            Some("codex-thread-abc123")
        );
        let nested_jsonl = format!(
            "{}\n{}\n",
            serde_json::json!({"thread": {"id": "nested-thread-7"}}),
            serde_json::json!({"message": {"content": [{"text": serde_json::to_string(&raw_eval)?}]}})
        );
        assert_eq!(
            extract_provider_session_id(&nested_jsonl).as_deref(),
            Some("nested-thread-7")
        );
        assert_eq!(
            extract_c3_json_from_provider_output(&nested_jsonl)?.verdict,
            ReviewerVerdict::Approved
        );
        assert!(
            resolve_fresh_reviewer_session_id(
                &jsonl,
                C3Provider::Codex,
                "codex-thread-abc123",
                100,
                &"a".repeat(64)
            )
            .is_err()
        );
        let bad_jsonl = "{\"type\":\"thread.started\"}\n{\"type\":\"turn.completed\"}\n";
        assert!(extract_c3_json_from_provider_output(bad_jsonl).is_err());

        // 3. `.ps1`, `.yml`, `.yaml` required C3 diff coverage + prompt extension SSOT parity
        assert!(is_required_c3_diff_path(".agents/hooks/post_tool_lint.ps1"));
        assert!(is_required_c3_diff_path(".github/workflows/ci.yml"));
        assert!(is_required_c3_diff_path("configs/deploy.yaml"));
        assert!(!is_required_c3_diff_path("docs/specs/SPEC_WT58.md"));
        assert!(!is_required_c3_diff_path(
            ".harness/last_verify_receipt.json"
        ));
        for ext in [".rs", ".sql", ".json", ".toml", ".ps1", ".yml", ".yaml"] {
            assert!(
                EMBEDDED_C3_ADVERSARIAL_PROMPT.contains(ext),
                "C3 prompt template missing required extension `{ext}`"
            );
        }

        // 4. Priority-weighted water-fill protects `.rs` (tier 0) before `.md` (tier 5) & enforces sum <= budget
        assert_eq!(classify_c3_diff_priority_tier("crates/x/src/lib.rs"), 0);
        assert_eq!(classify_c3_diff_priority_tier("tests/integration.rs"), 1);
        assert_eq!(classify_c3_diff_priority_tier("crates/x/tests/e2e.rs"), 1);
        assert_eq!(classify_c3_diff_priority_tier("sql/06.sql"), 2);
        assert_eq!(classify_c3_diff_priority_tier("Cargo.toml"), 3);
        assert_eq!(
            classify_c3_diff_priority_tier(".agents/hooks/post_tool_lint.ps1"),
            4
        );
        assert_eq!(classify_c3_diff_priority_tier("AGENTS.md"), 5);
        assert_eq!(classify_c3_diff_priority_tier(".agents/rules/a.md"), 5);
        let allocs = allocate_priority_tiered_diff_budgets(&[(0, 800), (5, 100)], 850);
        assert_eq!(allocs, vec![800, 50]);
        let tight = allocate_priority_tiered_diff_budgets(&[(0, 1), (0, 1), (0, 1)], 2);
        assert!(tight.iter().sum::<usize>() <= 2);

        // 4b. Reasoning items skipped in Codex JSONL; untruncated SSOT deduplicated while >4KB SSOT keeps GIT_DIFF
        let reasoning_only = format!(
            "{}\n",
            serde_json::json!({"type": "item.completed", "item": {"type": "reasoning", "text": serde_json::to_string(&raw_eval)?}})
        );
        assert!(extract_c3_json_from_provider_output(&reasoning_only).is_err());

        let ssot_root = unique_tmp("wt58_ssot_dedupe");
        fs::create_dir_all(ssot_root.join("configs/gates"))?;
        git_ok(&ssot_root, &["init", "-b", "main"]);
        git_ok(&ssot_root, &["config", "user.email", "wt58@local.test"]);
        git_ok(&ssot_root, &["config", "user.name", "WT58 Tester"]);
        fs::write(ssot_root.join("README.md"), "# init\n")?;
        git_ok(&ssot_root, &["add", "."]);
        git_ok(&ssot_root, &["commit", "-m", "base"]);
        git_ok(&ssot_root, &["checkout", "-b", "feat/wt58-ssot"]);
        fs::write(
            ssot_root.join("configs/gates/harness_invariants.json"),
            r#"{"small":"SMALL_SSOT_WT58"}"#,
        )?;
        let big_ssot = format!(
            "{{\"pad\":\"{}\",\"tail\":\"BIG_SSOT_TAIL_WT58\"}}",
            "x".repeat(4500)
        );
        fs::write(ssot_root.join("configs/big_ssot.json"), &big_ssot)?;
        git_ok(&ssot_root, &["add", "."]);
        git_ok(&ssot_root, &["commit", "-m", "feat: ssot small and big"]);
        let b_ssot = build_clean_c3_context_bundle(&ssot_root, "WT-58", Some("main"))?;
        assert!(b_ssot.payload.contains("SMALL_SSOT_WT58"));
        assert!(
            !b_ssot
                .payload
                .contains("diff --git a/configs/gates/harness_invariants.json")
        );
        assert!(
            b_ssot
                .payload
                .contains("diff --git a/configs/big_ssot.json")
        );
        assert!(b_ssot.payload.contains("BIG_SSOT_TAIL_WT58"));
        if let Err(err) = fs::remove_dir_all(&ssot_root) {
            eprintln!("cleanup warning: {err}");
        }

        // 5. Cross-model enforcement on high_risk + backward-compatible V2 HMAC canonical bytes
        let err_blk = check_high_risk_cross_model_policy(true, false, false).unwrap_err();
        assert_eq!(err_blk.0, "INVALID");
        assert!(err_blk.1.contains("C3_SAME_FAMILY_FORBIDDEN_ON_HIGH_RISK"));
        assert!(check_high_risk_cross_model_policy(true, false, true).is_ok());
        assert!(check_high_risk_cross_model_policy(true, true, false).is_ok());
        assert!(check_high_risk_cross_model_policy(false, false, false).is_ok());

        let root = unique_tmp("wt58_hmac_compat");
        let vault = root.join("vault");
        fs::create_dir_all(&vault)?;
        fs::write(vault.join(".vault.key"), "wt58-test-master-key-32bytes!!")?;
        let mut r_default = make_signed_v2_receipt(
            "WT-58",
            &"1".repeat(40),
            &"2".repeat(40),
            vec!["src/lib.rs".to_string()],
            &vault,
        );
        let bytes_default = String::from_utf8(canonical_c3_receipt_signing_bytes(&r_default)?)?;
        assert!(!bytes_default.contains("same_family_fallback_approved"));
        r_default.same_family_fallback_approved = true;
        let bytes_approved = String::from_utf8(canonical_c3_receipt_signing_bytes(&r_default)?)?;
        assert!(bytes_approved.contains("\"same_family_fallback_approved\":true"));
        assert!(!verify_c3_attestation_payload(
            bytes_approved.as_bytes(),
            &r_default.harness_hmac_sha256,
            &vault
        )?);
        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt59_required_paths_checked_manifest_and_contract_inlining() -> Result<()> {
        assert!(
            EMBEDDED_C3_ADVERSARIAL_PROMPT.contains("REQUIRED_PATHS_CHECKED"),
            "Prompt template must instruct C3 Arbiter to cover REQUIRED_PATHS_CHECKED"
        );
        assert!(
            EMBEDDED_C3_ADVERSARIAL_PROMPT.contains("[INLINED_ABOVE]"),
            "Prompt template must explicitly mention [INLINED_ABOVE] files"
        );

        let root = unique_tmp("wt59_req_manifest");
        fs::create_dir_all(root.join("configs/gates"))?;
        fs::create_dir_all(root.join("crates/demo/src"))?;
        fs::create_dir_all(root.join("docs/specs"))?;
        git_ok(&root, &["init", "-b", "main"]);
        git_ok(&root, &["config", "user.email", "wt59@local.test"]);
        git_ok(&root, &["config", "user.name", "WT59 Tester"]);
        fs::write(root.join("README.md"), "# base\n")?;
        git_ok(&root, &["add", "."]);
        git_ok(&root, &["commit", "-m", "base"]);

        // 1. Docs-only branch emits REQUIRED_PATHS_CHECKED (0) with `(none)`
        git_ok(&root, &["checkout", "-b", "feat/wt59-docs-only"]);
        fs::write(root.join("docs/specs/SPEC_WT59_DEMO.md"), "# Spec\n")?;
        git_ok(&root, &["add", "."]);
        git_ok(&root, &["commit", "-m", "docs: only"]);
        let empty_bundle = build_clean_c3_context_bundle(&root, "WT-59", Some("main"))?;
        assert!(empty_bundle.required_diff_paths.is_empty());
        assert!(empty_bundle.payload.contains(
            "=== REQUIRED_PATHS_CHECKED (0) ===\n0 required non-docs code/config files in diff"
        ));
        assert!(
            empty_bundle
                .payload
                .contains("--- DOCS_PATHS_OMITTED_FROM_DIFF (1): docs/specs/SPEC_WT59_DEMO.md ---")
        );

        // 2. Small (<6KB, >1030B to kill 6*1024 -> 6+1024 mutation) task_contract.json + small SSOT + prod .rs
        let small_contract = format!(
            "{{\"task_id\":\"WT-59\",\"allowed_paths\":[\"crates/**\"],\"pad\":\"{}\"}}",
            "a".repeat(1500)
        );
        fs::write(root.join("task_contract.json"), &small_contract)?;
        fs::write(
            root.join("configs/gates/harness_invariants.json"),
            r#"{"inv":"SMALL_WT59"}"#,
        )?;
        fs::write(
            root.join("crates/demo/src/lib.rs"),
            "pub fn wt59_ok() -> bool { true }\n",
        )?;
        git_ok(&root, &["add", "."]);
        git_ok(&root, &["commit", "-m", "feat: small contract and code"]);

        let small_bundle = build_clean_c3_context_bundle(&root, "WT-59", Some("main"))?;
        let adv_pos = small_bundle
            .payload
            .find("\n\n=== ADVERSARIAL_PROMPT ===\n")
            .expect("ADVERSARIAL_PROMPT header");
        let manifest_pos = small_bundle
            .payload
            .find("\n\n=== REQUIRED_PATHS_CHECKED (3) ===\n")
            .expect("REQUIRED_PATHS_CHECKED header");
        let contract_pos = small_bundle
            .payload
            .find("\n\n=== TASK_CONTRACT (task_contract.json) ===\n")
            .expect("TASK_CONTRACT header");
        let diff_pos = small_bundle
            .payload
            .find("\n\n=== GIT_DIFF")
            .expect("GIT_DIFF header");
        assert!(
            adv_pos < manifest_pos && manifest_pos < contract_pos && contract_pos < diff_pos,
            "REQUIRED_PATHS_CHECKED must appear immediately after ADVERSARIAL_PROMPT and before TASK_CONTRACT/GIT_DIFF"
        );
        assert!(
            small_bundle
                .payload
                .contains("- task_contract.json [INLINED_ABOVE]")
        );
        assert!(
            small_bundle
                .payload
                .contains("- configs/gates/harness_invariants.json [INLINED_ABOVE]")
        );
        assert!(
            small_bundle
                .payload
                .contains("- crates/demo/src/lib.rs [IN_GIT_DIFF]")
        );
        assert!(
            !small_bundle
                .payload
                .contains("diff --git a/task_contract.json")
        );
        assert!(
            !small_bundle
                .payload
                .contains("INLINED_OR_DOCS_PATHS_OMITTED_FROM_DIFF")
        );
        let docs_note_start = small_bundle
            .payload
            .find("--- DOCS_PATHS_OMITTED_FROM_DIFF")
            .expect("DOCS_PATHS_OMITTED_FROM_DIFF note");
        let docs_note = &small_bundle.payload[docs_note_start..];
        assert!(docs_note.contains("docs/specs/SPEC_WT59_DEMO.md"));
        assert!(!docs_note.contains("task_contract.json"));
        assert!(!docs_note.contains("harness_invariants.json"));

        // 3. Large (>6KB) truncated task_contract.json must stay [IN_GIT_DIFF] and emit git diff
        let large_contract = format!(
            "{{\"task_id\":\"WT-59\",\"jit\":\"{}\",\"tail\":\"CONTRACT_TAIL_WT59\"}}",
            "z".repeat(6500)
        );
        fs::write(root.join("task_contract.json"), &large_contract)?;
        git_ok(&root, &["add", "task_contract.json"]);
        git_ok(&root, &["commit", "-m", "feat: large contract"]);
        let large_bundle = build_clean_c3_context_bundle(&root, "WT-59", Some("main"))?;
        assert!(
            large_bundle
                .payload
                .contains("- task_contract.json [IN_GIT_DIFF]")
        );
        assert!(
            large_bundle
                .payload
                .contains("diff --git a/task_contract.json")
        );
        assert!(large_bundle.payload.contains("CONTRACT_TAIL_WT59"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt61a_r2_r3_inline_test_diff_split_and_atomic_receipt() -> Result<()> {
        // 1. find_inline_cfg_test_line
        assert_eq!(find_inline_cfg_test_line("pub fn a() {}\n"), None);
        assert_eq!(
            find_inline_cfg_test_line("pub fn a() {}\n\n#[cfg(test)]\nmod tests {}\n"),
            Some(3)
        );
        assert_eq!(
            find_inline_cfg_test_line("pub fn a() {}\n#[cfg(test)] mod tests {}\n"),
            Some(2)
        );

        // 2. split_rust_diff_prod_and_inline_tests
        let sample_diff = "diff --git a/crates/demo/src/a.rs b/crates/demo/src/a.rs\n\
--- a/crates/demo/src/a.rs\n\
+++ b/crates/demo/src/a.rs\n\
@@ -1,3 +1,4 @@\n\
 fn prod() {}\n\
+fn prod_new() {}\n\
@@ -20,2 +21,5 @@\n\
 #[cfg(test)]\n\
 mod tests {\n\
+    fn test_alpha() {}\n\
+    async fn test_beta() {}\n\
 }\n";
        let (no_split, none_t) = split_rust_diff_prod_and_inline_tests(sample_diff, None);
        assert_eq!(no_split, sample_diff);
        assert!(none_t.is_none());

        let (prod_only, none_t2) = split_rust_diff_prod_and_inline_tests(sample_diff, Some(99));
        assert_eq!(prod_only, sample_diff);
        assert!(none_t2.is_none());

        let (prod_part, test_part) = split_rust_diff_prod_and_inline_tests(sample_diff, Some(20));
        assert!(prod_part.contains("prod_new"));
        assert!(!prod_part.contains("test_alpha"));
        let test_diff = test_part.expect("inline test hunks split");
        assert!(test_diff.contains("diff --git a/crates/demo/src/a.rs"));
        assert!(test_diff.contains("test_alpha"));
        assert!(!test_diff.contains("prod_new"));

        let (empty_prod, all_test) = split_rust_diff_prod_and_inline_tests(sample_diff, Some(1));
        assert!(empty_prod.is_empty());
        assert!(all_test.expect("all hunks test").contains("prod_new"));

        // 3. summarize_inline_test_diff (dedups repeated fn names & ignores header lines)
        let dup_diff = format!("{test_diff}+    fn test_alpha() {{}}\n");
        let summary = summarize_inline_test_diff("crates/demo/src/a.rs", &dup_diff);
        assert!(summary.contains("[INLINE_TEST_DIFF_SUMMARIZED: `crates/demo/src/a.rs`"));
        assert!(summary.contains("touched tests: test_alpha, test_beta)]"));
        let fallback_sum = summarize_inline_test_diff("crates/demo/src/a.rs", "+let x = 1;\n");
        assert!(fallback_sum.contains("inline test edits"));

        // 4. End-to-end build_clean_c3_context_bundle preserves 100% prod diff when inline #[cfg(test)] exceeds 120KB
        let root = std::env::temp_dir().join(format!(
            "wt61a_c3_split_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(root.join("crates/demo/src"))?;
        fs::create_dir_all(root.join("docs/specs"))?;
        git_ok(&root, &["init", "-b", "main"]);
        git_ok(&root, &["config", "user.email", "t@t"]);
        git_ok(&root, &["config", "user.name", "T"]);
        fs::write(
            root.join("crates/demo/src/engine.rs"),
            "pub fn base() -> i32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn test_base() {}\n}\n",
        )?;
        git_ok(&root, &["add", "."]);
        git_ok(&root, &["commit", "-m", "init"]);
        git_ok(&root, &["checkout", "-b", "feat/wt61a-split"]);

        let mut huge_tests = String::from(
            "pub fn base() -> i32 { 2 }\npub fn prod_marker_wt61a() -> i32 { 42 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn test_huge_inline_wt61a() {\n",
        );
        for idx in 0..1800 {
            huge_tests.push_str(&format!(
                "        let line_{idx} = \"{}\";\n",
                "x".repeat(48)
            ));
        }
        huge_tests.push_str("    }\n}\n");
        fs::write(root.join("crates/demo/src/engine.rs"), &huge_tests)?;
        git_ok(&root, &["add", "crates/demo/src/engine.rs"]);
        git_ok(
            &root,
            &["commit", "-m", "feat: prod plus huge inline tests"],
        );

        let bundle = build_clean_c3_context_bundle(&root, "WT-61A", Some("main"))?;
        assert!(bundle.payload.len() <= C3_CLEAN_BUNDLE_MAX_BYTES);
        assert!(bundle.truncated);
        assert!(
            bundle.payload.contains("prod_marker_wt61a"),
            "Tier 0 production diff must never be evicted by inline #[cfg(test)] volume"
        );
        assert!(
            bundle.payload.contains("[INLINE_TEST_DIFF_SUMMARIZED:")
                && bundle.payload.contains("test_huge_inline_wt61a"),
            "Overflowing inline tests must emit deterministic test summary"
        );

        // 5. update_last_verify_receipt_c3_status atomic write with zero .tmp residue
        let rp = update_last_verify_receipt_c3_status(&root, "WT-61A", "deadbeef", true)?;
        let val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&rp)?)?;
        assert_eq!(val["c3_verified"], true);
        let issued = val["issued_at_utc"].as_str().unwrap_or("");
        assert!(issued.starts_with("epoch:") && issued != "epoch:0");
        let tmps = fs::read_dir(root.join(".harness"))?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(tmps, 0);

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt71_c3_preconditions_fail_closed_on_dirty_missing_blocked_and_stale() -> Result<()> {
        let root = std::env::temp_dir().join(format!("wt71_c3_precheck_{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(root.join("docs/reports"))?;
        git_ok(&root, &["init", "-b", "main"]);
        git_ok(&root, &["config", "user.email", "wt71@test.local"]);
        git_ok(&root, &["config", "user.name", "WT71"]);
        fs::write(root.join("README.md"), "# init\n")?;
        git_ok(&root, &["add", "."]);
        git_ok(&root, &["commit", "-m", "init"]);
        let head_tree = run_git_text(&root, &["rev-parse", "HEAD^{tree}"])?
            .trim()
            .to_string();

        // 1. Missing audit_findings -> C3_PRECHECK_AUDIT_MISSING
        let e1 = verify_c3_preconditions_before_invocation(&root, "WT-71", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(e1.contains("C3_PRECHECK_AUDIT_MISSING"), "got: {e1}");

        // 2. Corrupt JSON -> C3_PRECHECK_AUDIT_CORRUPT
        let af_path = root.join("docs/reports/audit_findings_wt71.json");
        fs::write(&af_path, "{bad-json")?;
        let e2 = verify_c3_preconditions_before_invocation(&root, "WT-71", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(e2.contains("C3_PRECHECK_AUDIT_CORRUPT"), "got: {e2}");

        // 2b. Missing/invalid required schema fields or unrecognized terminal_verdict -> C3_PRECHECK_AUDIT_CORRUPT
        let corrupt_payloads = [
            serde_json::json!({"wt_id": "WT-71", "head_tree_oid": head_tree, "terminal_verdict": "ACCEPTED", "unverified_count": 0, "verified_count": 5}),
            serde_json::json!({"wt_id": "WT-71", "head_tree_oid": head_tree, "terminal_verdict": "ACCEPTED", "blocked_count": 0, "verified_count": 5}),
            serde_json::json!({"wt_id": "WT-71", "head_tree_oid": head_tree, "terminal_verdict": "ACCEPTED", "blocked_count": 0, "unverified_count": 0}),
            serde_json::json!({"wt_id": "WT-71", "head_tree_oid": head_tree, "blocked_count": 0, "unverified_count": 0, "verified_count": 5}),
            serde_json::json!({"wt_id": "WT-71", "head_tree_oid": head_tree, "terminal_verdict": 123, "blocked_count": 0, "unverified_count": 0, "verified_count": 5}),
            serde_json::json!({"wt_id": "WT-71", "head_tree_oid": head_tree, "terminal_verdict": "  ", "blocked_count": 0, "unverified_count": 0, "verified_count": 5}),
            serde_json::json!({"wt_id": "WT-71", "head_tree_oid": head_tree, "terminal_verdict": "UNKNOWN", "blocked_count": 0, "unverified_count": 0, "verified_count": 5}),
            serde_json::json!({"wt_id": "WT-71", "head_tree_oid": head_tree, "terminal_verdict": "PASS", "blocked_count": 0, "unverified_count": 0, "verified_count": 5}),
            serde_json::json!({"wt_id": "WT-71", "head_tree_oid": "", "terminal_verdict": "ACCEPTED", "blocked_count": 0, "unverified_count": 0, "verified_count": 5}),
            serde_json::json!({"wt_id": "WT-71", "terminal_verdict": "ACCEPTED", "blocked_count": 0, "unverified_count": 0, "verified_count": 5}),
        ];
        for (idx, payload) in corrupt_payloads.iter().enumerate() {
            fs::write(&af_path, payload.to_string())?;
            let err = verify_c3_preconditions_before_invocation(&root, "WT-71", &head_tree)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("C3_PRECHECK_AUDIT_CORRUPT"),
                "case {idx} got: {err}"
            );
        }

        // 3. Blocked audit -> C3_PRECHECK_AUDIT_BLOCKED
        fs::write(
            &af_path,
            serde_json::json!({
                "wt_id": "WT-71",
                "head_tree_oid": head_tree,
                "terminal_verdict": "BLOCKED",
                "blocked_count": 2,
                "unverified_count": 0,
                "verified_count": 5
            })
            .to_string(),
        )?;
        let e3 = verify_c3_preconditions_before_invocation(&root, "WT-71", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(e3.contains("C3_PRECHECK_AUDIT_BLOCKED"), "got: {e3}");

        // 3b..3e. Independently verify blocked_count > 0, unverified_count > 0, verified_count == 0, and BLOCKED verdict
        for (verdict, blocked_count, unverified_count, verified_count) in [
            ("ACCEPTED", 1u64, 0u64, 5u64),
            ("ACCEPTED", 0u64, 1u64, 5u64),
            ("ACCEPTED", 0u64, 0u64, 0u64),
            ("BLOCKED", 0u64, 0u64, 5u64),
        ] {
            fs::write(
                &af_path,
                serde_json::json!({
                    "wt_id": "WT-71",
                    "head_tree_oid": head_tree,
                    "terminal_verdict": verdict,
                    "blocked_count": blocked_count,
                    "unverified_count": unverified_count,
                    "verified_count": verified_count
                })
                .to_string(),
            )?;
            let e3_ind = verify_c3_preconditions_before_invocation(&root, "WT-71", &head_tree)
                .unwrap_err()
                .to_string();
            assert!(
                e3_ind.contains("C3_PRECHECK_AUDIT_BLOCKED"),
                "verdict={verdict} blocked={blocked_count} unverified={unverified_count} verified={verified_count} got: {e3_ind}"
            );
        }

        // 4. Stale tree -> C3_PRECHECK_AUDIT_STALE
        fs::write(
            &af_path,
            serde_json::json!({
                "wt_id": "WT-71",
                "head_tree_oid": "0000000000000000000000000000000000000000",
                "terminal_verdict": "ACCEPTED",
                "blocked_count": 0,
                "unverified_count": 0,
                "verified_count": 5
            })
            .to_string(),
        )?;
        let e4 = verify_c3_preconditions_before_invocation(&root, "WT-71", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(e4.contains("C3_PRECHECK_AUDIT_STALE"), "got: {e4}");

        // 5. Fresh passing audits (ACCEPTED, ACCEPTED_WITH_DEFERRED_FINDINGS, and NO_GIT_TREE sentinel) -> PASS
        for (verdict, tree_val) in [
            ("ACCEPTED", head_tree.as_str()),
            ("ACCEPTED_WITH_DEFERRED_FINDINGS", head_tree.as_str()),
            ("ACCEPTED", "NO_GIT_TREE"),
        ] {
            fs::write(
                &af_path,
                serde_json::json!({
                    "wt_id": "WT-71",
                    "head_tree_oid": tree_val,
                    "terminal_verdict": verdict,
                    "blocked_count": 0,
                    "unverified_count": 0,
                    "verified_count": 5
                })
                .to_string(),
            )?;
            verify_c3_preconditions_before_invocation(&root, "WT-71", &head_tree)?;
        }

        // 6. Dirty Living Doct or tracked file -> C3_PRECHECK_DIRTY_WORKTREE
        fs::write(root.join("README.md"), "# dirty\n")?;
        let e6 = verify_c3_preconditions_before_invocation(&root, "WT-71", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(e6.contains("C3_PRECHECK_DIRTY_WORKTREE"), "got: {e6}");

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_c3_raw_observation_provenance_and_anti_compaction_guard() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt75b_c3_obs_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let vault = tmp.join("vault");
        let repo = tmp.join("repo");
        fs::create_dir_all(&vault)?;
        fs::write(
            vault.join(".vault.key"),
            "wt75b_test_vault_master_key_32_bytes_ok",
        )?;
        fs::create_dir_all(repo.join(".harness"))?;
        fs::create_dir_all(repo.join("src"))?;
        git_ok(&repo, &["init", "-b", "main"]);
        git_ok(&repo, &["config", "user.email", "test@harness.local"]);
        git_ok(&repo, &["config", "user.name", "Harness Test"]);
        fs::write(repo.join("src/a.rs"), "pub fn ok() -> i32 { 1 }\n")?;
        git_ok(&repo, &["add", "."]);
        git_ok(&repo, &["commit", "-m", "init"]);
        let head_sha = git_ok(&repo, &["rev-parse", "HEAD"]);
        let tree_sha = git_ok(&repo, &["rev-parse", "HEAD^{tree}"]);

        // 1. Deterministic observation_id and compaction marker scanner
        let raw_transcript = "Raw uncompacted C3 review transcript verified at src/a.rs:1\n";
        let transcript_sha = compute_sha256_hex(raw_transcript.as_bytes());
        let obs_id = build_c3_raw_observation_id("WT-75B", &transcript_sha);
        assert!(obs_id.starts_with("obs-wt75b-"));
        assert_eq!(obs_id.len(), "obs-wt75b-".len() + 16);
        assert!(contains_compacted_summary_marker(
            "See <CONTEXT_SUMMARY> for details"
        ));
        assert!(contains_compacted_summary_marker("[COMPACTED_SUMMARY]"));
        assert!(!contains_compacted_summary_marker(
            "Verified raw transcript without compaction markers"
        ));

        // 2. Receipt validator rejects compacted-summary self-citations in rubric citations & finding summaries
        let mut base = make_signed_v2_receipt(
            "WT-75B",
            &head_sha,
            &tree_sha,
            vec!["src/a.rs".to_string()],
            &vault,
        );
        base.reviewer_transcript_sha256 = transcript_sha.clone();
        sign_reviewer_attestation_v2(&mut base, &vault)?;

        let mut bad_citation = base.clone();
        bad_citation.rubric_checks.spec_and_scope_fidelity.citations =
            vec!["<CONTEXT_SUMMARY>:5".to_string()];
        sign_reviewer_attestation_v2(&mut bad_citation, &vault)?;
        let err_cit = validate_reviewer_attestation_receipt_v2(
            &bad_citation,
            "WT-75B",
            &repo,
            "docs/reports/reviewer_attestation_wt75b.json",
            &vault,
        )
        .unwrap_err()
        .1;
        assert!(
            err_cit.contains("C3_COMPACTED_SELF_CITATION_FORBIDDEN"),
            "{err_cit}"
        );

        let mut bad_finding = base.clone();
        bad_finding.p2_deferred_backlog.push(AdversarialFinding {
            severity: "P2".to_string(),
            file_line: "src/a.rs:1".to_string(),
            axis: "spec_and_scope_fidelity".to_string(),
            summary: "Copied from [COMPACTED_SUMMARY]".to_string(),
            remediation: "Re-read raw source".to_string(),
        });
        sign_reviewer_attestation_v2(&mut bad_finding, &vault)?;
        let err_find = validate_reviewer_attestation_receipt_v2(
            &bad_finding,
            "WT-75B",
            &repo,
            "docs/reports/reviewer_attestation_wt75b.json",
            &vault,
        )
        .unwrap_err()
        .1;
        assert!(
            err_find.contains("C3_COMPACTED_SELF_CITATION_FORBIDDEN"),
            "{err_find}"
        );

        // 3. Raw observation binding: absent -> Ok(None); valid -> Ok(Some(obs_id))
        assert_eq!(
            verify_c3_raw_observation_binding(&repo, &base).map_err(|(_, m)| anyhow::anyhow!(m))?,
            None
        );
        let t_path = repo.join(".harness/c3_transcript_wt75b.log");
        let o_path = repo.join(".harness/c3_observation_wt75b.json");
        fs::write(&t_path, raw_transcript)?;
        let prov = C3ObservationProvenance {
            schema_version: "c3-observation-v1".to_string(),
            observation_id: obs_id.clone(),
            wt_id: "WT-75B".to_string(),
            transcript_rel_path: ".harness/c3_transcript_wt75b.log".to_string(),
            transcript_sha256: transcript_sha.clone(),
            uncompacted_bytes: raw_transcript.len(),
            compaction_markers_found: false,
            issued_at_utc: "epoch:1766750000".to_string(),
        };
        fs::write(&o_path, serde_json::to_string_pretty(&prov)?)?;
        let bound =
            verify_c3_raw_observation_binding(&repo, &base).map_err(|(_, m)| anyhow::anyhow!(m))?;
        assert_eq!(bound.as_deref(), Some(obs_id.as_str()));

        // 4. Forged observation_id -> Err(C3_OBSERVATION_ID_MISMATCH)
        let mut forged = prov.clone();
        forged.observation_id = "obs-wt75b-0000000000000000".to_string();
        fs::write(&o_path, serde_json::to_string_pretty(&forged)?)?;
        let forged_err = verify_c3_raw_observation_binding(&repo, &base)
            .unwrap_err()
            .1;
        assert!(
            forged_err.contains("C3_OBSERVATION_ID_MISMATCH"),
            "{forged_err}"
        );
        fs::write(&o_path, serde_json::to_string_pretty(&prov)?)?;

        // 5. Tampered raw transcript -> Err(C3_RAW_TRANSCRIPT_TAMPERED)
        fs::write(&t_path, "TAMPERED transcript bytes\n")?;
        let tamper_err = verify_c3_raw_observation_binding(&repo, &base)
            .unwrap_err()
            .1;
        assert!(
            tamper_err.contains("C3_RAW_TRANSCRIPT_TAMPERED"),
            "{tamper_err}"
        );

        // 6. Transcript containing <CONTEXT_SUMMARY> with matching sha -> Err(C3_COMPACTED_SELF_CITATION_FORBIDDEN)
        let compacted_raw = "<CONTEXT_SUMMARY>\nshortened\n</CONTEXT_SUMMARY>\n";
        fs::write(&t_path, compacted_raw)?;
        let mut compacted_receipt = base;
        compacted_receipt.reviewer_transcript_sha256 = compute_sha256_hex(compacted_raw.as_bytes());
        let comp_err = verify_c3_raw_observation_binding(&repo, &compacted_receipt)
            .unwrap_err()
            .1;
        assert!(
            comp_err.contains("C3_COMPACTED_SELF_CITATION_FORBIDDEN"),
            "{comp_err}"
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_c3_observation_provenance_all_clauses_fail_closed() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt75b_c3_prov_clauses_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let repo = tmp.join("repo");
        let vault = tmp.join("vault");
        fs::create_dir_all(repo.join(".harness"))?;
        fs::create_dir_all(repo.join("src"))?;
        fs::create_dir_all(&vault)?;
        fs::write(
            vault.join(".vault.key"),
            "test-vault-hmac-key-wt75b-clauses",
        )?;
        fs::write(repo.join("src/a.rs"), "pub fn alpha() -> u32 { 7 }\n")?;

        let raw_transcript = "RAW C3 TRANSCRIPT LINE 1\nCLEAN UNCOMPACTED OUTPUT\n";
        let transcript_sha = compute_sha256_hex(raw_transcript.as_bytes());
        let obs_id = build_c3_raw_observation_id("WT-75B", &transcript_sha);

        let mut receipt = make_signed_v2_receipt(
            "WT-75B",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "cafebabecafebabecafebabecafebabecafebabe",
            vec!["src/a.rs".to_string()],
            &vault,
        );
        receipt.reviewer_transcript_sha256 = transcript_sha.clone();
        sign_reviewer_attestation_v2(&mut receipt, &vault)?;

        let t_path = repo.join(".harness/c3_transcript_wt75b.log");
        let o_path = repo.join(".harness/c3_observation_wt75b.json");
        fs::write(&t_path, raw_transcript)?;
        let valid_prov = C3ObservationProvenance {
            schema_version: "c3-observation-v1".to_string(),
            observation_id: obs_id,
            wt_id: "WT-75B".to_string(),
            transcript_rel_path: ".harness/c3_transcript_wt75b.log".to_string(),
            transcript_sha256: transcript_sha,
            uncompacted_bytes: raw_transcript.len(),
            compaction_markers_found: false,
            issued_at_utc: "epoch:1766750000".to_string(),
        };

        // Test each || clause of verify_c3_raw_observation_binding independently
        let mut bad_compacted = valid_prov.clone();
        bad_compacted.compaction_markers_found = true;
        fs::write(&o_path, serde_json::to_string_pretty(&bad_compacted)?)?;
        let e1 = verify_c3_raw_observation_binding(&repo, &receipt)
            .unwrap_err()
            .1;
        assert!(e1.contains("C3_OBSERVATION_ID_MISMATCH"), "{e1}");

        let mut bad_zero_bytes = valid_prov.clone();
        bad_zero_bytes.uncompacted_bytes = 0;
        fs::write(&o_path, serde_json::to_string_pretty(&bad_zero_bytes)?)?;
        let e2 = verify_c3_raw_observation_binding(&repo, &receipt)
            .unwrap_err()
            .1;
        assert!(e2.contains("C3_OBSERVATION_ID_MISMATCH"), "{e2}");

        let mut bad_sha = valid_prov.clone();
        bad_sha.transcript_sha256 = "0".repeat(64);
        fs::write(&o_path, serde_json::to_string_pretty(&bad_sha)?)?;
        let e3 = verify_c3_raw_observation_binding(&repo, &receipt)
            .unwrap_err()
            .1;
        assert!(e3.contains("C3_OBSERVATION_ID_MISMATCH"), "{e3}");

        let mut bad_wt = valid_prov;
        bad_wt.wt_id = "WT-999".to_string();
        fs::write(&o_path, serde_json::to_string_pretty(&bad_wt)?)?;
        let e4 = verify_c3_raw_observation_binding(&repo, &receipt)
            .unwrap_err()
            .1;
        assert!(e4.contains("C3_OBSERVATION_ID_MISMATCH"), "{e4}");

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_c3_observation_requires_both_provenance_artifacts() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt75b_c3_pair_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let repo = tmp.join("repo");
        let vault = tmp.join("vault");
        fs::create_dir_all(repo.join(".harness"))?;
        fs::create_dir_all(repo.join("src"))?;
        fs::create_dir_all(&vault)?;
        fs::write(vault.join(".vault.key"), "test-vault-hmac-key-wt75b-pair")?;
        fs::write(repo.join("src/a.rs"), "pub fn beta() -> u32 { 9 }\n")?;

        let raw_transcript = "RAW C3 TRANSCRIPT VERIFIED BYTES\n";
        let transcript_sha = compute_sha256_hex(raw_transcript.as_bytes());
        let obs_id = build_c3_raw_observation_id("WT-75B", &transcript_sha);

        let mut receipt = make_signed_v2_receipt(
            "WT-75B",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "cafebabecafebabecafebabecafebabecafebabe",
            vec!["src/a.rs".to_string()],
            &vault,
        );
        receipt.reviewer_transcript_sha256 = transcript_sha.clone();
        sign_reviewer_attestation_v2(&mut receipt, &vault)?;

        let t_path = repo.join(".harness/c3_transcript_wt75b.log");
        let o_path = repo.join(".harness/c3_observation_wt75b.json");
        let valid_prov = C3ObservationProvenance {
            schema_version: "c3-observation-v1".to_string(),
            observation_id: obs_id,
            wt_id: "WT-75B".to_string(),
            transcript_rel_path: ".harness/c3_transcript_wt75b.log".to_string(),
            transcript_sha256: transcript_sha,
            uncompacted_bytes: raw_transcript.len(),
            compaction_markers_found: false,
            issued_at_utc: "epoch:1766750000".to_string(),
        };

        // 1. Observation receipt present without raw transcript -> INVALID (C3_RAW_TRANSCRIPT_MISSING)
        fs::write(&o_path, serde_json::to_string_pretty(&valid_prov)?)?;
        let (st1, msg1) = verify_c3_raw_observation_binding(&repo, &receipt).unwrap_err();
        assert_eq!(st1, "INVALID");
        assert!(msg1.contains("C3_RAW_TRANSCRIPT_MISSING"), "{msg1}");

        // 2. Raw transcript present without observation receipt -> INVALID (C3_OBSERVATION_MISSING)
        fs::remove_file(&o_path)?;
        fs::write(&t_path, raw_transcript)?;
        let (st2, msg2) = verify_c3_raw_observation_binding(&repo, &receipt).unwrap_err();
        assert_eq!(st2, "INVALID");
        assert!(msg2.contains("C3_OBSERVATION_MISSING"), "{msg2}");

        // 3. Mismatched uncompacted_bytes vs actual raw transcript length -> INVALID
        let mut wrong_len = valid_prov.clone();
        wrong_len.uncompacted_bytes = raw_transcript.len() + 1;
        fs::write(&o_path, serde_json::to_string_pretty(&wrong_len)?)?;
        let (st3, msg3) = verify_c3_raw_observation_binding(&repo, &receipt).unwrap_err();
        assert_eq!(st3, "INVALID");
        assert!(msg3.contains("C3_OBSERVATION_ID_MISMATCH"), "{msg3}");

        // 4. Empty raw transcript even with matching SHA -> INVALID (C3_RAW_TRANSCRIPT_TAMPERED)
        fs::write(&t_path, "")?;
        let mut empty_receipt = receipt.clone();
        empty_receipt.reviewer_transcript_sha256 = compute_sha256_hex(b"");
        let (st4, msg4) = verify_c3_raw_observation_binding(&repo, &empty_receipt).unwrap_err();
        assert_eq!(st4, "INVALID");
        assert!(msg4.contains("C3_RAW_TRANSCRIPT_TAMPERED"), "{msg4}");

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_c3_observation_blocks_non_file_provenance_directory() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt75b_c3_nonfile_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let repo = tmp.join("repo");
        let vault = tmp.join("vault");
        fs::create_dir_all(repo.join(".harness"))?;
        fs::create_dir_all(&vault)?;
        fs::write(
            vault.join(".vault.key"),
            "test-vault-hmac-key-wt75b-nonfile",
        )?;
        let receipt = make_signed_v2_receipt(
            "WT-75B",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "cafebabecafebabecafebabecafebabecafebabe",
            vec!["src/a.rs".to_string()],
            &vault,
        );
        fs::create_dir_all(repo.join(".harness/c3_transcript_wt75b.log"))?;
        let (st, msg) = verify_c3_raw_observation_binding(&repo, &receipt).unwrap_err();
        assert_eq!(st, "INVALID");
        assert!(msg.contains("C3_RAW_TRANSCRIPT_STAT_FAILED"), "{msg}");
        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt76a_truncated_prod_files_tracks_only_prod_not_inline_tests() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "harness_wt76a_bundle_trunc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir_all(tmp.join("crates/demo/src"))?;
        let run_git = |args: &[&str]| -> Result<()> {
            let st = Command::new("git")
                .current_dir(&tmp)
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            anyhow::ensure!(st.success(), "git {args:?} failed");
            Ok(())
        };
        run_git(&["init", "-b", "main"])?;
        run_git(&["config", "user.email", "test@harness.local"])?;
        run_git(&["config", "user.name", "Harness Test"])?;
        fs::write(
            tmp.join("crates/demo/src/lib.rs"),
            "pub fn base() -> i32 { 1 }\n",
        )?;
        run_git(&["add", "-A"])?;
        run_git(&["commit", "-m", "base"])?;
        run_git(&["checkout", "-b", "feat/wt76A-test"])?;

        // 1. Small prod change + huge inline #[cfg(test)] (> 130 KB) -> truncated_prod_files MUST be empty
        let mut test_heavy =
            String::from("pub fn base() -> i32 { 2 }\n#[cfg(test)]\nmod tests {\n");
        for i in 0..2200 {
            test_heavy.push_str(&format!(
                "    #[test] fn t_{i}() {{ assert_eq!(2 + {i}, {} ); }}\n",
                i + 2
            ));
        }
        test_heavy.push_str("}\n");
        fs::write(tmp.join("crates/demo/src/lib.rs"), &test_heavy)?;
        run_git(&["add", "-A"])?;
        run_git(&["commit", "-m", "inline test bloat only"])?;

        let b_inline = build_clean_c3_context_bundle(&tmp, "WT-76A", Some("main"))?;
        assert!(b_inline.truncated, "Expected 120KB cap hit on inline tests");
        assert!(
            b_inline.truncated_prod_files.is_empty(),
            "Inline test summarization must NOT flag truncated_prod_files: {:?}",
            b_inline.truncated_prod_files
        );
        assert!(
            crate::telemetry_soak_gate::verify_c3_bundle_not_prod_truncated(&b_inline, "WT-76A")
                .is_ok()
        );

        let mut ok_findings = Vec::new();
        crate::telemetry_soak_gate::audit_c3_bundle_budget_precheck(
            &tmp,
            "WT-76A",
            &mut ok_findings,
        )?;
        assert!(
            ok_findings
                .iter()
                .any(|f| f.rule_id == "C3_BUNDLE_BUDGET_OK"),
            "Expected C3_BUNDLE_BUDGET_OK, got {ok_findings:?}"
        );

        // 2. Oversized production code (> 130 KB) -> truncated_prod_files MUST flag it & audit blocks
        let mut prod_heavy = String::new();
        for i in 0..2200 {
            prod_heavy.push_str(&format!(
                "pub fn prod_fn_{i}(x: i32) -> i32 {{ x.wrapping_add({i}) }}\n"
            ));
        }
        fs::write(tmp.join("crates/demo/src/lib.rs"), &prod_heavy)?;
        run_git(&["add", "-A"])?;
        run_git(&["commit", "-m", "oversized prod diff"])?;

        let b_prod = build_clean_c3_context_bundle(&tmp, "WT-76A", Some("main"))?;
        assert!(
            b_prod
                .truncated_prod_files
                .iter()
                .any(|s| s.contains("crates/demo/src/lib.rs")),
            "Expected clipped prod file, got {:?}",
            b_prod.truncated_prod_files
        );
        assert!(
            crate::telemetry_soak_gate::verify_c3_bundle_not_prod_truncated(&b_prod, "WT-76A")
                .is_err()
        );

        let mut blocked_findings = Vec::new();
        crate::telemetry_soak_gate::audit_c3_bundle_budget_precheck(
            &tmp,
            "WT-76A",
            &mut blocked_findings,
        )?;
        assert!(
            blocked_findings
                .iter()
                .any(|f| f.rule_id == "C3_BUNDLE_PROD_TRUNCATED"
                    && f.severity == crate::universal_gates::FindingSeverity::Blocked),
            "Expected Blocked C3_BUNDLE_PROD_TRUNCATED, got {blocked_findings:?}"
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt77b_c3_preconditions_accept_pre_c3_fast_and_reject_blocked_or_stale() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt77b_c3_precheck_{ns}"));
        fs::create_dir_all(tmp.join("docs/reports"))?;
        let run_git = |args: &[&str]| -> Result<()> {
            let out = Command::new("git").current_dir(&tmp).args(args).output()?;
            anyhow::ensure!(out.status.success(), "git {args:?} failed");
            Ok(())
        };
        for a in [
            &["init", "-q"][..],
            &["config", "user.email", "wt77b@test"],
            &["config", "user.name", "WT77B"],
        ] {
            run_git(a)?;
        }
        fs::write(tmp.join("README.md"), "wt77b\n")?;
        run_git(&["add", "README.md"])?;
        run_git(&["commit", "-q", "-m", "init"])?;
        let head_tree = run_git_text(&tmp, &["rev-parse", "HEAD^{tree}"])?
            .trim()
            .to_string();
        let audit_path = tmp.join("docs/reports/audit_findings_wt77b.json");
        let wr_audit = |tree: &str, verdict: &str, blk: usize, ver: usize| -> Result<()> {
            let body = serde_json::json!({"wt_id":"WT-77B","head_tree_oid":tree,"terminal_verdict":verdict,"blocked_count":blk,"unverified_count":0,"degraded_count":0,"verified_count":ver,"findings":[]}).to_string();
            Ok(fs::write(&audit_path, body)?)
        };

        wr_audit(&head_tree, "PRE_C3_FAST_PASSED", 0, 5)?;
        assert!(verify_c3_preconditions_before_invocation(&tmp, "WT-77B", &head_tree).is_ok());

        wr_audit(&head_tree, "PRE_C3_FAST_PASSED", 0, 0)?;
        let zero_err = verify_c3_preconditions_before_invocation(&tmp, "WT-77B", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(zero_err.contains("C3_PRECHECK_AUDIT_BLOCKED"), "{zero_err}");

        wr_audit(&head_tree, "PRE_C3_FAST_PASSED", 1, 5)?;
        let blk_err = verify_c3_preconditions_before_invocation(&tmp, "WT-77B", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(blk_err.contains("C3_PRECHECK_AUDIT_BLOCKED"), "{blk_err}");

        wr_audit(
            "0000000000000000000000000000000000000000",
            "PRE_C3_FAST_PASSED",
            0,
            5,
        )?;
        let stale_err = verify_c3_preconditions_before_invocation(&tmp, "WT-77B", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(stale_err.contains("C3_PRECHECK_AUDIT_STALE"), "{stale_err}");

        wr_audit(&head_tree, "FAST_BYPASS", 0, 5)?;
        let bad_err = verify_c3_preconditions_before_invocation(&tmp, "WT-77B", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(bad_err.contains("C3_PRECHECK_AUDIT_CORRUPT"), "{bad_err}");

        if let Err(e) = fs::remove_dir_all(&tmp) {
            eprintln!("{e}");
        }
        Ok(())
    }

    #[test]
    fn test_wt78a_c3_waterfill_governance_priority_and_rerun_attestation_precheck() -> Result<()> {
        // REQ-WT78A-05: 3-phase waterfill gives Tier 0 (prod) + Tier 5 (.agents/rules/*.md) priority ahead of massive Tier 1 (tests/*.rs)
        let allocs = allocate_priority_tiered_diff_budgets(&[(0, 200), (1, 1000), (5, 150)], 500);
        assert_eq!(allocs, vec![200, 150, 150]);

        // REQ-WT78A-03: verify_c3_preconditions_before_invocation permits ONLY active WT untracked/non-APPROVED attestation
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt78a_c3_pre_{nanos}"));
        fs::create_dir_all(tmp.join("docs/reports"))?;
        fs::write(tmp.join("README.md"), "base\n")?;
        for args in [
            &["init", "-b", "main"][..],
            &["config", "user.email", "t@e.com"],
            &["config", "user.name", "T"],
            &["add", "."],
            &["commit", "-m", "init"],
            &["checkout", "-b", "feat/wt78a-test"],
        ] {
            let _ = run_git_text(&tmp, args)?;
        }
        let head_sha = run_git_text(&tmp, &["rev-parse", "HEAD"])?
            .trim()
            .to_string();
        let head_tree = run_git_text(&tmp, &["rev-parse", "HEAD^{tree}"])?
            .trim()
            .to_string();
        let mk_receipt_json = |wt: &str, h_sha: &str, t_sha: &str, v: ReviewerVerdict| -> String {
            let pass_axis = RubricAxisCheck {
                status: "PASS".to_string(),
                citations: vec!["README.md:1".to_string()],
            };
            let r = ReviewerAttestationReceiptV2 {
                schema_version: REVIEWER_ATTESTATION_V2_SCHEMA_VERSION.to_string(),
                receipt_type: REVIEWER_ATTESTATION_V2_RECEIPT_TYPE.to_string(),
                wt_id: wt.to_string(),
                reviewed_head_sha: h_sha.to_string(),
                reviewed_tree_sha: t_sha.to_string(),
                maker_model: "gemini".to_string(),
                maker_conversation_id: "maker-1".to_string(),
                reviewer_role: "C3_ARBITER".to_string(),
                reviewer_model: "codex-c3".to_string(),
                reviewer_provider: "codex".to_string(),
                reviewer_session_id: "rev-session-1".to_string(),
                reviewer_transcript_sha256: "a".repeat(64),
                cross_model_family: true,
                same_family_fallback_approved: false,
                rubric_checks: AdversarialRubricChecks {
                    ssot_cross_layer_parity: pass_axis.clone(),
                    zero_synthetic_and_fallback_audit: pass_axis.clone(),
                    fail_closed_and_auth_boundary: pass_axis.clone(),
                    wiring_and_reachability: pass_axis.clone(),
                    test_non_tautology_and_edge_cases: pass_axis.clone(),
                    spec_and_scope_fidelity: pass_axis,
                },
                paths_checked: vec!["README.md".to_string()],
                p0_p1_findings: vec![],
                p2_deferred_backlog: vec![],
                known_debt_candidates: vec![],
                verdict: v,
                issued_at_utc: "epoch:1798600000".to_string(),
                harness_hmac_sha256: "b".repeat(64),
            };
            serde_json::to_string(&r).expect("serialize test receipt")
        };
        let audit_body = serde_json::json!({
            "wt_id": "WT-78A",
            "head_tree_oid": head_tree,
            "terminal_verdict": "PRE_C3_FAST_PASSED",
            "blocked_count": 0,
            "unverified_count": 0,
            "degraded_count": 0,
            "verified_count": 5,
            "findings": []
        })
        .to_string();
        fs::write(
            tmp.join("docs/reports/audit_findings_wt78a.json"),
            audit_body,
        )?;

        // 1. Untracked malformed / incomplete / wrong-WT / unknown / APPROVED attestation -> fail-closed blocked; full valid REJECTED_P0_P1 -> allowed
        let own_att = tmp.join("docs/reports/reviewer_attestation_wt78a.json");
        let wrong_wt_receipt = mk_receipt_json(
            "WT-99",
            &head_sha,
            &head_tree,
            ReviewerVerdict::RejectedP0P1,
        );
        for bad_untracked in [
            "{not-valid-json",
            "{\"round\":1}\n",
            "{\"verdict\":\"BOGUS\"}\n",
            "{\"verdict\":\"REJECTED_P0_P1\"}\n",
            wrong_wt_receipt.as_str(),
        ] {
            fs::write(&own_att, bad_untracked)?;
            let bad_err = verify_c3_preconditions_before_invocation(&tmp, "WT-78A", &head_tree)
                .unwrap_err()
                .to_string();
            assert!(
                bad_err.contains("C3_PRECHECK_DIRTY_WORKTREE"),
                "untracked invalid attestation `{bad_untracked}` must fail-closed: {bad_err}"
            );
        }
        fs::write(
            &own_att,
            mk_receipt_json("WT-78A", &head_sha, &head_tree, ReviewerVerdict::Approved),
        )?;
        let un_appr_err = verify_c3_preconditions_before_invocation(&tmp, "WT-78A", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(
            un_appr_err.contains("C3_PRECHECK_DIRTY_WORKTREE"),
            "untracked APPROVED receipt must not be silently overwritten: {un_appr_err}"
        );
        fs::write(
            &own_att,
            mk_receipt_json(
                "WT-78A",
                &head_sha,
                &head_tree,
                ReviewerVerdict::RejectedP0P1,
            ),
        )?;
        assert!(verify_c3_preconditions_before_invocation(&tmp, "WT-78A", &head_tree).is_ok());

        // 2. Untracked attestation for a DIFFERENT WT -> fail-closed blocked
        let other_att = tmp.join("docs/reports/reviewer_attestation_wt99.json");
        fs::write(&other_att, &wrong_wt_receipt)?;
        let other_err = verify_c3_preconditions_before_invocation(&tmp, "WT-78A", &head_tree)
            .unwrap_err()
            .to_string();
        assert!(
            other_err.contains("C3_PRECHECK_DIRTY_WORKTREE"),
            "{other_err}"
        );
        fs::remove_file(&other_att)?;

        // 3. Tracked modified attestation for THIS WT: full valid REJECTED_P0_P1 -> allowed; APPROVED -> fail-closed blocked
        let _ = run_git_text(
            &tmp,
            &["add", "docs/reports/reviewer_attestation_wt78a.json"],
        )?;
        let _ = run_git_text(&tmp, &["commit", "-m", "track att"])?;
        let head_sha2 = run_git_text(&tmp, &["rev-parse", "HEAD"])?
            .trim()
            .to_string();
        let head_tree2 = run_git_text(&tmp, &["rev-parse", "HEAD^{tree}"])?
            .trim()
            .to_string();
        let audit_body2 = serde_json::json!({
            "wt_id": "WT-78A",
            "head_tree_oid": head_tree2,
            "terminal_verdict": "PRE_C3_FAST_PASSED",
            "blocked_count": 0,
            "unverified_count": 0,
            "degraded_count": 0,
            "verified_count": 5,
            "findings": []
        })
        .to_string();
        fs::write(
            tmp.join("docs/reports/audit_findings_wt78a.json"),
            audit_body2,
        )?;
        fs::write(
            &own_att,
            mk_receipt_json(
                "WT-78A",
                &head_sha2,
                &head_tree2,
                ReviewerVerdict::RejectedP0P1,
            ),
        )?;
        assert!(verify_c3_preconditions_before_invocation(&tmp, "WT-78A", &head_tree2).is_ok());
        // Direct porcelain 2-char status parser coverage (unstaged ` M`, staged `M `, both `MM`, deleted ` D`)
        for raw_ok in [
            " M docs/reports/reviewer_attestation_wt78a.json",
            "M  docs/reports/reviewer_attestation_wt78a.json",
            "MM docs/reports/reviewer_attestation_wt78a.json",
        ] {
            assert!(
                crate::git_worktree::is_rerunnable_active_wt_attestation_dirty_entry(
                    &tmp, "wt78a", raw_ok
                ),
                "porcelain line `{raw_ok}` with REJECTED_P0_P1 must be rerunnable"
            );
        }
        assert!(
            !crate::git_worktree::is_rerunnable_active_wt_attestation_dirty_entry(
                &tmp,
                "wt78a",
                " D docs/reports/reviewer_attestation_wt78a.json"
            ),
            "deleted attestation must not be treated as rerunnable"
        );
        // Staged tracked modification (`M  `) end-to-end through verify_c3_preconditions_before_invocation
        let _ = run_git_text(
            &tmp,
            &["add", "docs/reports/reviewer_attestation_wt78a.json"],
        )?;
        assert!(verify_c3_preconditions_before_invocation(&tmp, "WT-78A", &head_tree2).is_ok());

        fs::write(
            &own_att,
            mk_receipt_json("WT-78A", &head_sha2, &head_tree2, ReviewerVerdict::Approved),
        )?;
        let appr_err = verify_c3_preconditions_before_invocation(&tmp, "WT-78A", &head_tree2)
            .unwrap_err()
            .to_string();
        assert!(
            appr_err.contains("C3_PRECHECK_DIRTY_WORKTREE"),
            "{appr_err}"
        );

        if let Err(e) = fs::remove_dir_all(&tmp) {
            eprintln!("{e}");
        }
        // Fail-closed: collect_staged_paths_vs_head must propagate git failure on a non-git directory
        let non_git = std::env::temp_dir().join(format!("wt78a_non_git_{nanos}"));
        fs::create_dir_all(&non_git)?;
        let staged_err = crate::git_worktree::collect_staged_paths_vs_head(&non_git);
        assert!(
            staged_err.is_err(),
            "collect_staged_paths_vs_head must fail-closed outside a git repo: {staged_err:?}"
        );
        if let Err(e) = fs::remove_dir_all(&non_git) {
            eprintln!("{e}");
        }
        Ok(())
    }
}
