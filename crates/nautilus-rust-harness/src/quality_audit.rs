//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Five-layer quality audit engine, C3 reviewer commit-binding gate, cognitive watchdog, code hygiene scanner, execution contract verifier, and defect registry sync
//! @q2_coupling: Upstream(lifecycle.rs, doct_scanner.rs, main.rs) -> Downstream(c3_evaluator.rs, config.rs, domain.rs, git_worktree.rs, pg_store.rs, semantic_gates.rs, learning_release.rs, universal_gates.rs, vault_crypto.rs)
//! @q3_bounds: Zero unwrap/expect/panic/let_underscore; C3 V2 HKDF/HMAC-SHA256 & head/tree binding allows at most 1 attestation-only commit (zero main_root fallback); C_h in [0.0, 1.0]; SettledStateCard <= 2048 bytes; AC command timeout 120s with 2-thread pipe drain & shell metachar/path-traversal fail-closed; empty allowed_paths -> BLOCKED
//! @q4_test: crates/nautilus-rust-harness/src/quality_audit.rs::test_quality_audit_five_layers_execution

use crate::c3_evaluator::audit_reviewer_attestation_gate_with_vault_root;
use crate::config::{
    HarnessRuntimeConfig, StateBackend, detect_project_id, resolve_vault_root_dir,
};
use crate::domain::DefectRegistryEntry;
use crate::git_worktree::{current_tree_digest, resolve_main_root};
use crate::pg_store::{
    PgExecutor, StateStore, contract_matches_wt_id, find_spec_and_plan_paths, load_defect_registry,
    normalize_wt_id_parts,
};
use crate::universal_gates;
use crate::vault_crypto::compute_fnv1a64_hex;
use anyhow::{Context, Result};
pub use harness_core_pure::halt_gate_rules::find_disallowed_test_assertion_mutations;
use harness_core_pure::halt_gate_rules::{
    ApprovedSsotVersionBump, extract_release_dir_from_modified_files,
    is_authorized_main_release_commit_files, verify_release_manifest_parity_contents,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const EXIT_AWAITING_OWNER_INPUT: i32 = 2;
const WATCHDOG_TRANSCRIPT_TAIL_BYTES: usize = 262_144;
const WATCHDOG_SAFE_TOKEN_CEILING: f64 = 200_000.0;

/// Independent Reviewer / C3 Arbiter Attestation Receipt required before Owner signoff on high-risk lanes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewerAttestationReceipt {
    /// Receipt type (`REVIEWER_ATTESTATION_RECEIPT`).
    pub receipt_type: String,
    /// Worktree ID (`WT-X`).
    pub wt_id: String,
    /// Independent reviewer role (e.g., `C3_ARBITER`; must differ from `maker_role`).
    pub reviewer_role: String,
    /// Maker role who authored the implementation (optional; must differ from `reviewer_role`).
    #[serde(default)]
    pub maker_role: String,
    /// Reviewer model identifier (e.g., `pro`).
    pub reviewer_model: String,
    /// Git HEAD SHA audited by the independent reviewer.
    pub reviewed_head_sha: String,
    /// Verdict (`APPROVED` or `APPROVED_WITH_DEFERRED_FINDINGS`; any other value fails closed).
    pub verdict: String,
    /// Concise summary of independent review findings.
    #[serde(default)]
    pub findings_summary: String,
    /// ISO-8601 attestation timestamp.
    #[serde(default)]
    pub attested_at: String,
}

/// Validates structural, Maker-Checker separation, and verdict invariants of a `ReviewerAttestationReceipt`.
pub fn validate_reviewer_attestation_receipt(
    receipt: &ReviewerAttestationReceipt,
    expected_wt_id: &str,
) -> Result<(), String> {
    if receipt.receipt_type.trim() != "REVIEWER_ATTESTATION_RECEIPT" {
        return Err(format!(
            "Invalid receipt_type `{}` (expected `REVIEWER_ATTESTATION_RECEIPT`).",
            receipt.receipt_type
        ));
    }
    if !receipt
        .wt_id
        .trim()
        .eq_ignore_ascii_case(expected_wt_id.trim())
    {
        return Err(format!(
            "Receipt wt_id `{}` does not match target `{expected_wt_id}`.",
            receipt.wt_id
        ));
    }
    let reviewer = receipt.reviewer_role.trim();
    if reviewer.is_empty() {
        return Err("reviewer_role must be non-empty (e.g., `C3_ARBITER`).".to_string());
    }
    let maker = receipt.maker_role.trim();
    if maker.is_empty() {
        return Err("maker_role must be non-empty (e.g., `ANTIGRAVITY_MAKER`).".to_string());
    }
    if reviewer.eq_ignore_ascii_case(maker) {
        return Err(format!(
            "Maker-Checker violation: reviewer_role `{reviewer}` cannot equal maker_role `{maker}`."
        ));
    }
    if receipt.reviewer_model.trim().is_empty() {
        return Err("reviewer_model must be non-empty.".to_string());
    }
    if receipt.reviewed_head_sha.trim().is_empty() {
        return Err("reviewed_head_sha must be non-empty.".to_string());
    }
    if receipt.findings_summary.trim().is_empty() {
        return Err("findings_summary must be non-empty.".to_string());
    }
    let verdict = receipt.verdict.trim();
    if verdict != "APPROVED" && verdict != "APPROVED_WITH_DEFERRED_FINDINGS" {
        return Err(format!(
            "Reviewer verdict `{verdict}` is not approved (must be `APPROVED` or `APPROVED_WITH_DEFERRED_FINDINGS`)."
        ));
    }
    Ok(())
}

/// Enforces tamper-proof `ReviewerAttestationReceiptV2` HMAC-SHA256 and Git HEAD/tree binding before Owner signoff (`SPEC_WT55` R3).
/// Permanently removes the legacy `main_root` fallback; delegates validation to `c3_evaluator.rs`.
/// Returns a concise status label (`VERIFIED (...)`, `NOT_REQUIRED`, `MISSING_HIGH_RISK`, `INVALID`, or `STALE_HEAD`).
pub fn audit_reviewer_attestation_gate(
    repo_root: &Path,
    wt_id: &str,
    worktree_dir_name: &str,
    audit_errors: &mut Vec<String>,
) -> Result<String> {
    let vault_root = resolve_vault_root_dir();
    audit_reviewer_attestation_gate_with_vault_root(
        repo_root,
        wt_id,
        worktree_dir_name,
        &vault_root,
        audit_errors,
    )
}

/// Cognitive contamination report emitted by `--watchdog-check <WT-X>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogCognitiveReport {
    /// Target Worktree ID (`WT-X`).
    pub wt_id: String,
    /// Path to scanned `transcript.jsonl` (or `NONE_DETECTED`).
    pub transcript_path: String,
    /// Total parsed session steps in the tail window.
    pub session_steps: usize,
    /// Composite cognitive contamination score `C_h` in `[0.0, 1.0]`.
    pub c_h_score: f64,
    /// Health classification (`GREEN: CLEAN_FOCUS`, `YELLOW: COMPACT_RECOMMENDED`, or `RED: CIRCUIT_BREAKER_TRIPPED`).
    pub verdict: String,
    /// Tool-call repetition loop component `[0.0, 1.0]`.
    pub s_loop: f64,
    /// Consecutive error component `[0.0, 1.0]`.
    pub s_err: f64,
    /// File-edit churn component `[0.0, 1.0]`.
    pub s_churn: f64,
    /// Consecutive stagnation component `[0.0, 1.0]`.
    pub s_stag: f64,
    /// Count of `DONE` steps wrapping a non-zero command exit code.
    pub silent_command_failures_count: usize,
    /// Count of narrow `read_file` slices under 120 lines.
    pub small_slice_reads_count: usize,
    /// Count of tool steps exceeding 60 seconds wall time.
    pub latency_bottlenecks_count: usize,
    /// Files edited at least 3 times in the scanned window.
    pub high_churn_files: Vec<String>,
    /// Whether `/compact` is recommended based on `C_h`, step count, or token ceiling.
    pub compact_recommended: bool,
    /// Peak input tokens observed since last `/compact`.
    #[serde(default)]
    pub peak_input_tokens: usize,
    /// Latest prompt cache-read token count.
    #[serde(default)]
    pub latest_cache_read_tokens: usize,
    /// Ratio of cached tokens to latest input tokens in `[0.0, 1.0]`.
    #[serde(default)]
    pub cache_hit_ratio: f64,
    /// Percentage of the 150k safe token ceiling utilized at peak.
    #[serde(default)]
    pub ceiling_utilization_pct: f64,
}

/// Compact settled state card emitted before/after `/compact` (`<= 2048` bytes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettledStateCard {
    /// Target Worktree ID (`WT-X`).
    pub wt_id: String,
    /// Current lifecycle state string.
    pub lifecycle_state: String,
    /// Count of verified Tier-3 production files within scope.
    pub verified_tier3_files: usize,
    /// Derived DBTest verification flag.
    pub dbtest_verified: bool,
    /// Derived CI/CD verification flag.
    pub cicd_verified: bool,
    /// Latest cognitive contamination score `C_h`.
    pub c_h_score: f64,
    /// Digest summary of active JIT lessons.
    pub active_lessons_digest: String,
    /// Exact next Harness CLI command to execute.
    pub next_exact_command: String,
}

/// Circuit-breaker AERR checkpoint emitted when `C_h >= 0.75` (`<= 2048` bytes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AerrCheckpoint {
    /// Checkpoint JSON schema version.
    pub schema_version: String,
    /// Target Worktree / Task ID.
    pub task_id: String,
    /// Deterministic run identifier.
    pub run_id: String,
    /// Pipeline stage where the circuit breaker tripped.
    pub stage_id: String,
    /// Active agent identifier.
    pub subagent_id: String,
    /// Candidate commit SHA or `UNCOMMITTED_IN_FLIGHT`.
    pub candidate_commit_sha: String,
    /// Git tree digest (`HEAD^{tree}`) captured at checkpoint time.
    pub candidate_tree_hash: String,
    /// Contract digest bound to this checkpoint.
    pub contract_hash: String,
    /// Lifecycle units already completed.
    pub completed_units: Vec<String>,
    /// Lifecycle unit currently in flight.
    pub in_flight_unit: String,
    /// Retry counters keyed by failure class.
    pub retry_counts: BTreeMap<String, usize>,
    /// UNIX epoch timestamp string when checkpoint was written.
    pub created_at: String,
}

/// OpenTelemetry GenAI Semantic Conventions Span emitted by Watchdog telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtelGenAiSpan {
    /// Distributed trace identifier.
    pub trace_id: String,
    /// Span identifier within the trace.
    pub span_id: String,
    /// GenAI operation name (`watchdog_session_audit`, `chat`, etc.).
    pub operation_name: String,
    /// Active model identifier.
    pub model_name: String,
    /// Input token count.
    pub input_tokens: usize,
    /// Output token count.
    pub output_tokens: usize,
    /// Estimated USD cost.
    pub cost_usd: f64,
    /// Observed latency in milliseconds.
    pub latency_ms: u64,
}

/// Lightweight per-file maturity projection consumed by `audit_worktree_maturity_and_trace`.
#[derive(Debug, Clone)]
pub struct FileMaturityProjection {
    /// Repository-relative path using forward slashes.
    pub rel_path: String,
    /// Machine-calculated DO-178C maturity tier (`TIER_3_PRODUCTION_VERIFIED`, etc.).
    pub maturity_tier: String,
    /// Executable Rust code lines count.
    pub executable_code_lines: usize,
    /// Explicit safety/fail-closed guard count.
    pub safety_guard_count: usize,
    /// Protecting test assertion count.
    pub test_assertion_count: usize,
}

/// Individual acceptance criterion linked to an exact evidence path and expected SHA-256 hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptanceCriterion {
    /// Acceptance criterion identifier (`AC-01`, `AC-BEHAVIOR-WT39`, etc.).
    pub ac_id: String,
    /// Human-readable criterion description.
    pub description: String,
    /// Target repository-relative file or scope.
    pub target_file: String,
    /// Command executed to verify this criterion.
    #[serde(default)]
    pub verification_command: String,
    /// Expected process exit code when executing `verification_command` (default `0`).
    #[serde(default)]
    pub expected_exit_code: i32,
    /// Optional verification status (`VERIFIED`, `PENDING`, etc.).
    #[serde(default)]
    pub status: Option<String>,
    /// Repository-relative path to physical evidence artifact.
    pub evidence_path: String,
    /// Optional expected lowercase SHA-256 hex digest of `evidence_path`.
    pub evidence_sha256: Option<String>,
}

pub use crate::pg_store::{
    CommandTimeoutResult, WorktreeBinding, run_command_with_timeout,
    validate_safe_relative_evidence_path, validate_worktree_binding,
};

/// Structured verdict returned by `execute_quality_audit_detailed` for Stop Gate receipt emission.
#[derive(Debug, Clone)]
pub struct QualityAuditOutcome {
    /// Whether the 5-layer quality audit passed (`terminal_verdict != "BLOCKED"`).
    pub passed: bool,
    /// Terminal audit verdict (`ACCEPTED`, `DEGRADED`, or `BLOCKED`).
    pub terminal_verdict: String,
    /// Git tree OID (`HEAD^{tree}`) audited.
    pub head_tree_oid: String,
    /// Count of `VERIFIED` checks recorded in the findings ledger.
    pub verified_count: usize,
    /// Count of `DEGRADED` findings recorded in the findings ledger.
    pub degraded_count: usize,
    /// Count of `UNVERIFIED` findings recorded in the findings ledger.
    pub unverified_count: usize,
    /// Count of `BLOCKED` findings recorded in the findings ledger.
    pub blocked_count: usize,
}

/// Hardened execution contract binding a work package to allowed files, ACs, and terminal state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionContract {
    /// Worktree or Work Package identifier (`WT-X` or `WP-X`).
    pub work_package_id: String,
    /// Current contract lifecycle status.
    pub status: String,
    /// Allowed Rust/config source file globs.
    #[serde(default)]
    pub allowed_source_files: Vec<String>,
    /// Explicitly permitted new dependencies.
    #[serde(default)]
    pub permitted_dependencies: Vec<String>,
    /// Required acceptance criteria.
    #[serde(default)]
    pub acceptance_criteria: Vec<AcceptanceCriterion>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ExtendedContractMetadata {
    #[serde(default)]
    wt_kind: Option<String>,
    #[serde(default)]
    regression_or_parity_test: Option<String>,
    #[serde(default)]
    behavioral_acs: Vec<AcceptanceCriterion>,
}

/// The 4 standard, immutable terminal states for Execution Contracts (NRH-1.3.1).
pub const VALID_EXECUTION_CONTRACT_TERMINAL_STATES: [&str; 4] = [
    "ACCEPTED",
    "ACCEPTED_WITH_DEFERRED_FINDINGS",
    "BLOCKED",
    "REJECTED",
];

/// Validates that a contract terminal state strictly belongs to the 4 standardized outcomes.
#[cfg(test)]
fn validate_execution_contract_terminal_state(state: &str) -> Result<()> {
    if !VALID_EXECUTION_CONTRACT_TERMINAL_STATES.contains(&state) {
        anyhow::bail!(
            "[INVALID_TERMINAL_STATE: {state}] Invalid contract terminal state; must be one of: {VALID_EXECUTION_CONTRACT_TERMINAL_STATES:?}"
        );
    }
    Ok(())
}

/// Scope discriminator separating Quality Audit findings from Lifecycle Gate findings in the defect registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefectAuditScope {
    /// Findings produced by the 5-layer quality audit (`--audit-quality`).
    QualityAudit,
    /// Findings produced by lifecycle closure gates (`--close-prepare`).
    GateAudit,
}

impl DefectAuditScope {
    fn root_cause_prefix(self) -> &'static str {
        match self {
            Self::QualityAudit => "Quality gate ",
            Self::GateAudit => "Lifecycle gate ",
        }
    }
}

fn check_halt_and_exit(title: &str, lines: &[String]) -> ! {
    println!("================================================================================");
    println!("🛑 [INTERACTIVE_HALT_GATE: {title}]");
    for line in lines {
        println!("   {line}");
    }
    println!("   Exit Code: 2 (AWAITING_OWNER_INPUT)");
    println!("================================================================================");
    std::process::exit(EXIT_AWAITING_OWNER_INPUT);
}

/// Verifies whether `modified_files` on `repo_root` represent an Owner-authorized `NRH-*` release commit on `main`/`master`
/// with valid on-disk `runtime_manifest.json` + `runtime_manifest.fnv1a64` checksum parity (`SPEC_WT62A` R3.1, `L5_FAIL_CLOSED`).
pub fn is_verified_main_release_commit(repo_root: &Path, modified_files: &[String]) -> bool {
    let Ok(branch_out) = Command::new("git")
        .current_dir(repo_root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
    else {
        return false;
    };
    if !branch_out.status.success() {
        return false;
    }
    let branch = String::from_utf8_lossy(&branch_out.stdout)
        .trim()
        .to_string();
    let Some(release_dir) = extract_release_dir_from_modified_files(modified_files) else {
        return false;
    };
    let Some(release_id) = release_dir.strip_prefix("bin/releases/") else {
        return false;
    };
    let abs_release_dir = repo_root.join(&release_dir);
    let exe_path = abs_release_dir.join("nautilus-rust-harness.exe");
    let manifest_path = abs_release_dir.join("runtime_manifest.json");
    let fnv_path = abs_release_dir.join("runtime_manifest.fnv1a64");
    if !exe_path.is_file() {
        return false;
    }
    let (Ok(exe_bytes), Ok(manifest_raw), Ok(fnv_raw)) = (
        fs::read(&exe_path),
        fs::read_to_string(&manifest_path),
        fs::read_to_string(&fnv_path),
    ) else {
        return false;
    };
    let actual_exe_hash = compute_fnv1a64_hex(&exe_bytes);
    let manifest_exe_parity = serde_json::from_str::<serde_json::Value>(&manifest_raw)
        .ok()
        .is_some_and(|v| {
            v.get("binary_fnv1a64")
                .and_then(|h| h.as_str())
                .is_some_and(|h| h == actual_exe_hash)
                && v.get("binary_size_bytes")
                    .and_then(serde_json::Value::as_u64)
                    .is_some_and(|sz| sz == exe_bytes.len() as u64)
        });
    let parity_ok = manifest_exe_parity
        && verify_release_manifest_parity_contents(release_id, &manifest_raw, &fnv_raw);
    is_authorized_main_release_commit_files(&branch, modified_files, parity_ok)
}

/// Interactive Halt Gate: verifies that working tree modifications do NOT violate Red Line 1 (scope) or Red Line 2 (test mutation).
/// Returns `Ok(())` when clean, or exits with `EXIT_AWAITING_OWNER_INPUT` (`2`) on violations.
pub fn verify_candidate_diff_and_halt_gates(repo_root: &Path) -> Result<()> {
    let status_out = Command::new("git")
        .current_dir(repo_root)
        .args(["status", "--porcelain", "-uall"])
        .output()
        .context("Failed to run `git status --porcelain -uall`")?;
    if !status_out.status.success() {
        anyhow::bail!(
            "[GIT_STATUS_FAILED] `git status --porcelain -uall` exited non-zero in `{}`: {}",
            repo_root.display(),
            String::from_utf8_lossy(&status_out.stderr).trim()
        );
    }

    let modified_files: Vec<String> = crate::semantic_gates::collect_live_diff_paths(repo_root);

    if modified_files.is_empty() {
        return Ok(());
    }

    if is_verified_main_release_commit(repo_root, &modified_files) {
        return Ok(());
    }

    let contract_path = repo_root.join("task_contract.json");
    let mut allowed_paths: Vec<String> = Vec::new();
    let mut forbidden_paths: Vec<String> = vec!["bin/releases/**".to_string()];
    let mut approved_ssot_version_bumps: Vec<ApprovedSsotVersionBump> = Vec::new();
    if contract_path.exists() {
        let raw = fs::read_to_string(&contract_path)
            .context("[CONTRACT_READ_ERROR] Failed to read task_contract.json")?;
        let val: serde_json::Value = serde_json::from_str(&raw)
            .context("[CONTRACT_SCHEMA_INVALID] task_contract.json is not valid JSON")?;
        if let Some(bumps_val) = val.get("approved_ssot_version_bumps")
            && !bumps_val.is_null()
        {
            approved_ssot_version_bumps =
                serde_json::from_value::<Vec<ApprovedSsotVersionBump>>(bumps_val.clone()).context(
                    "[CONTRACT_SCHEMA_INVALID] task_contract.json `approved_ssot_version_bumps` must be an array of {from, to} objects",
                )?;
        }
        if let Some(dir_name) = repo_root.file_name().and_then(|n| n.to_str())
            && dir_name.starts_with("wt")
            && !dir_name.starts_with("wt-")
        {
            if let Some(contract_wt) = val.get("worktree").and_then(|v| v.as_str())
                && contract_wt != dir_name
            {
                check_halt_and_exit(
                    "RED LINE 1 - CONTRACT WORKTREE MISMATCH",
                    &[format!(
                        "task_contract.json worktree (`{contract_wt}`) != active worktree directory (`{dir_name}`)!"
                    )],
                );
            }
            if let Some(contract_id) = val.get("task_id").and_then(|v| v.as_str()) {
                let wt_slug = contract_id
                    .trim_start_matches("WT-")
                    .trim_start_matches("wt-")
                    .to_ascii_lowercase();
                if !dir_name
                    .to_ascii_lowercase()
                    .starts_with(&format!("wt{wt_slug}-"))
                {
                    check_halt_and_exit(
                        "RED LINE 1 - CONTRACT TASK_ID MISMATCH",
                        &[format!(
                            "task_contract.json task_id (`{contract_id}`) does not match worktree (`{dir_name}`)!"
                        )],
                    );
                }
            }
        }
        for (key, dst) in [
            ("allowed_paths", &mut allowed_paths),
            ("forbidden_paths", &mut forbidden_paths),
        ] {
            if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
                dst.extend(
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.replace('\\', "/"))),
                );
            }
        }
    }

    if let Err(err) =
        validate_candidate_allowed_paths(contract_path.exists(), &allowed_paths, &modified_files)
    {
        check_halt_and_exit("RED LINE 1 - SCOPE EXPANSION DETECTED", &[err]);
    }

    for file in &modified_files {
        if file.starts_with("bin/releases/")
            || file.starts_with("bin/")
            || (file.ends_with(".exe") && !file.starts_with("target/"))
        {
            check_halt_and_exit(
                "RED LINE 1 - SCOPE EXPANSION DETECTED",
                &[
                    format!("Unapproved modification to release packaging: `{file}`"),
                    "Harness Invariant: Release binary packaging requires explicit Owner authorization.".to_string(),
                ],
            );
        }
        for forbidden in &forbidden_paths {
            if matches_allowed_path_boundary(file, forbidden) {
                check_halt_and_exit(
                    "RED LINE 1 - SCOPE EXPANSION DETECTED",
                    &[format!(
                        "File `{file}` matches forbidden_paths pattern `{forbidden}`!"
                    )],
                );
            }
        }
    }

    let base_ref =
        universal_gates::resolve_git_branch_base(repo_root).unwrap_or_else(|| "main".to_string());
    for file in &modified_files {
        if !file.ends_with(".rs") {
            continue;
        }
        let is_test_path = harness_core_pure::halt_gate_rules::is_rust_test_file_path(file);
        let base_prod_lines: BTreeSet<usize> = if is_test_path {
            BTreeSet::new()
        } else {
            Command::new("git")
                .current_dir(repo_root)
                .args(["show", &format!("{base_ref}:{file}")])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|src| {
                    crate::semantic_gates::extract_production_code_lines(&src)
                        .into_iter()
                        .map(|(ln, _, _)| ln)
                        .collect()
                })
                .unwrap_or_default()
        };
        if let Some(content) =
            crate::git_worktree::find_red_line2_disallowed_mutations_against_base(
                repo_root,
                &base_ref,
                file,
                is_test_path,
                &base_prod_lines,
                &approved_ssot_version_bumps,
            )?
        {
            check_halt_and_exit(
                "RED LINE 2 - TEST MUTATION DETECTED",
                &[
                    format!("File `{file}` mutated existing test assertion: `{content}`"),
                    "Pre-existing tests are ground truth invariants. Never weaken assertions."
                        .to_string(),
                ],
            );
        }
    }
    if let Some((title, details)) =
        crate::ast_policy_gate::verify_ast_rules_stage1_halt_details(repo_root, &modified_files)
    {
        check_halt_and_exit(title, &details);
    }
    if let Some((t, d)) = crate::git_worktree::evaluate_stage1_shift_left_from_repo(repo_root)? {
        check_halt_and_exit(t, &d);
    }
    Ok(())
}

fn parse_iso_seconds(s: &str) -> Option<i64> {
    let (_, after_t) = s.split_once('T')?;
    let time_clean = after_t.split('+').next()?.split('-').next()?;
    let mut hms = time_clean.split(':');
    let h: i64 = hms.next()?.parse().ok()?;
    let m: i64 = hms.next()?.parse().ok()?;
    let sec: i64 = hms.next()?.parse().ok()?;
    Some(h * 3600 + m * 60 + sec)
}

pub use crate::learning_release::find_session_transcript;

/// Reads up to `max_bytes` from the tail of `path`, advancing past any truncated leading line.
pub fn read_transcript_tail(path: &Path, max_bytes: usize) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let max_u64 = max_bytes as u64;
    if len <= max_u64 {
        let mut buf = String::new();
        file.read_to_string(&mut buf)?;
        return Ok(buf);
    }
    let offset = len.saturating_sub(max_u64);
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::with_capacity(max_bytes);
    file.read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    if let Some(nl) = text.find('\n') {
        Ok(text[nl + 1..].to_string())
    } else {
        Ok(text.into_owned())
    }
}

/// Extracts `(peak_input_tokens, latest_input_tokens, latest_cache_read_tokens, total_output_tokens, latest_model)` from transcript JSONL lines, resetting window counters after `/compact`.
pub fn parse_watchdog_token_metrics(raw: &str) -> (usize, usize, usize, usize, String) {
    let mut peak_input = 0usize;
    let mut latest_input = 0usize;
    let mut latest_cache = 0usize;
    let mut total_output = 0usize;
    let mut latest_model = "unknown".to_string();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("\"/compact\"") && trimmed.contains("\"USER_INPUT\"") {
            peak_input = 0;
            latest_input = 0;
            latest_cache = 0;
            total_output = 0;
            continue;
        }
        if !trimmed.contains("input_tokens") && !trimmed.contains("output_tokens") {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let usage = val.get("model_usage");
        let inp = val
            .get("input_tokens")
            .or_else(|| usage.and_then(|u| u.get("input_tokens")))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let cache = val
            .get("cache_read_tokens")
            .or_else(|| usage.and_then(|u| u.get("cache_read_tokens")))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let out = val
            .get("output_tokens")
            .or_else(|| usage.and_then(|u| u.get("output_tokens")))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        if let Some(model) = val
            .get("model")
            .or_else(|| usage.and_then(|u| u.get("model")))
            .and_then(|v| v.as_str())
            && !model.trim().is_empty()
        {
            latest_model = model.trim().chars().take(64).collect();
        }
        let effective_inp = if inp >= cache { inp } else { inp + cache };
        if effective_inp > 0 {
            latest_input = effective_inp;
            latest_cache = cache;
            if effective_inp > peak_input {
                peak_input = effective_inp;
            }
        }
        total_output = total_output.saturating_add(out);
    }

    (
        peak_input,
        latest_input,
        latest_cache,
        total_output,
        latest_model,
    )
}

fn persist_watchdog_otel_summary(config: &HarnessRuntimeConfig, wt_id: &str, span: &OtelGenAiSpan) {
    if config.state_backend == StateBackend::FileOnly || span.input_tokens == 0 {
        return;
    }
    let esc = |s: &str| s.replace('\'', "''");
    let wt_safe: String = wt_id.chars().take(32).collect();
    let trace_safe: String = span.trace_id.chars().take(64).collect();
    let model_safe: String = span.model_name.chars().take(64).collect();
    let sql = format!(
        "INSERT INTO harness.otel_trace_summaries (trace_id, project_id, wt_id, agent_role, model_name, input_tokens, output_tokens, cost_usd, latency_ms) \
         SELECT '{}', wc.project_id, wc.wt_id, '{}', '{}', {}, {}, {:.6}, {} \
         FROM harness.worktree_cards wc WHERE wc.project_id = '{}' AND wc.wt_id = '{}' \
         ON CONFLICT (trace_id) DO UPDATE SET input_tokens = GREATEST(harness.otel_trace_summaries.input_tokens, EXCLUDED.input_tokens), output_tokens = EXCLUDED.output_tokens, latency_ms = EXCLUDED.latency_ms;",
        esc(&trace_safe),
        esc(&span.operation_name),
        esc(&model_safe),
        span.input_tokens,
        span.output_tokens,
        span.cost_usd.max(0.0),
        span.latency_ms,
        esc(&config.repo.project_id),
        esc(&wt_safe),
    );
    let pg = PgExecutor::new(config.pg.clone());
    if let Err(err) = pg.exec_sql(&sql) {
        eprintln!("[WARN] Non-fatal OTel watchdog summary persistence skipped: {err}");
    }
}

/// Executes `--watchdog-check <WT-X>`: scans bounded tail of `transcript.jsonl`, assesses cognitive contamination `C_h`, and emits `SettledStateCard` / `AerrCheckpoint`.
pub fn execute_watchdog_check(
    repo_root: &Path,
    wt_id: &str,
    verified_tier3_files: usize,
) -> Result<WatchdogCognitiveReport> {
    let config = HarnessRuntimeConfig::for_repo_root(repo_root.to_path_buf());
    let conv_id_opt = crate::telemetry_soak_gate::resolve_active_conversation_id(
        repo_root,
        &config.repo.main_root,
    );
    let transcript_opt = conv_id_opt.as_deref().and_then(find_session_transcript);
    let transcript_path_str = transcript_opt
        .as_ref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "NONE_DETECTED".to_string());

    let mut session_steps = 0usize;
    let mut tool_calls_history: Vec<(String, String)> = Vec::new();
    let mut consecutive_errors = 0usize;
    let mut consecutive_stagnant = 0usize;
    let mut file_edit_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut silent_command_failures = 0usize;
    let mut small_slice_reads = 0usize;
    let mut latency_bottlenecks = 0usize;
    let mut peak_input_tokens = 0usize;
    let mut latest_input_tokens = 0usize;
    let mut latest_cache_read_tokens = 0usize;
    let mut total_output_tokens = 0usize;
    let mut latest_model = "unknown".to_string();

    if let Some(ref t_path) = transcript_opt
        && let Ok(raw) = read_transcript_tail(t_path, WATCHDOG_TRANSCRIPT_TAIL_BYTES)
    {
        (
            peak_input_tokens,
            latest_input_tokens,
            latest_cache_read_tokens,
            total_output_tokens,
            latest_model,
        ) = parse_watchdog_token_metrics(&raw);

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            session_steps += 1;
            let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                continue;
            };

            let status = val.get("status").and_then(|v| v.as_str()).unwrap_or("DONE");
            let content = val.get("content").and_then(|v| v.as_str()).unwrap_or("");
            let mut is_error = status == "ERROR";
            if status == "DONE"
                && let Some(pos) = content.find("Command exited with code ")
            {
                let sub = &content[pos + "Command exited with code ".len()..];
                let num_str: String = sub
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '-')
                    .collect();
                if let Ok(code) = num_str.parse::<i32>()
                    && code != 0
                    && !content.contains("[AWAITING_OWNER_APPROVAL]")
                {
                    silent_command_failures += 1;
                    is_error = true;
                }
            }

            if let (Some(c_idx), Some(comp_idx)) =
                (content.find("Created At: "), content.find("Completed At: "))
            {
                let created_str = content[c_idx + 12..].lines().next().unwrap_or("").trim();
                let comp_str = content[comp_idx + 14..].lines().next().unwrap_or("").trim();
                if let (Some(t_start), Some(t_end)) =
                    (parse_iso_seconds(created_str), parse_iso_seconds(comp_str))
                {
                    let diff = if t_end >= t_start {
                        t_end - t_start
                    } else {
                        t_end + 86_400 - t_start
                    };
                    if diff >= 60 {
                        latency_bottlenecks += 1;
                    }
                }
            }

            if is_error {
                consecutive_errors += 1;
                consecutive_stagnant += 1;
            } else {
                consecutive_errors = 0;
                consecutive_stagnant = 0;
            }

            if let Some(calls) = val.get("tool_calls").and_then(|v| v.as_array()) {
                for call in calls {
                    let name = call
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let args = call.get("args").cloned().unwrap_or(serde_json::Value::Null);
                    tool_calls_history.push((
                        name.clone(),
                        compute_fnv1a64_hex(args.to_string().as_bytes()),
                    ));

                    if name == "read_file" {
                        let parse_u64 = |val: Option<&serde_json::Value>| -> Option<u64> {
                            val.and_then(|v| {
                                v.as_u64().or_else(|| {
                                    v.as_str()
                                        .and_then(|s| s.trim().trim_matches('"').parse().ok())
                                })
                            })
                        };
                        if let (Some(s_line), Some(e_line)) = (
                            parse_u64(args.get("StartLine")),
                            parse_u64(args.get("EndLine")),
                        ) && e_line > s_line
                            && (e_line - s_line) < 120
                        {
                            small_slice_reads += 1;
                        }
                    } else if (name == "edit_file" || name == "write_file")
                        && let Some(path_str) = args.get("Path").and_then(|v| v.as_str())
                    {
                        let clean_path = path_str
                            .trim()
                            .trim_matches('\\')
                            .trim_matches('"')
                            .replace('\\', "/");
                        *file_edit_counts.entry(clean_path).or_insert(0) += 1;
                    }
                }
            }
        }
    }

    let s_loop = if tool_calls_history.len() >= 2 {
        let window = if tool_calls_history.len() > 6 {
            &tool_calls_history[tool_calls_history.len() - 6..]
        } else {
            &tool_calls_history[..]
        };
        let mut counts: BTreeMap<&(String, String), usize> = BTreeMap::new();
        for item in window {
            *counts.entry(item).or_insert(0) += 1;
        }
        match counts.values().copied().max().unwrap_or(1) {
            4.. => 1.0,
            3 => 0.75,
            2 => 0.40,
            _ => 0.0,
        }
    } else {
        0.0
    };

    let s_err = match consecutive_errors {
        3.. => 1.0,
        2 => 0.65,
        1 => 0.30,
        _ => 0.0,
    };

    let max_churn = file_edit_counts.values().copied().max().unwrap_or(0);
    let s_churn = match max_churn {
        5.. => 1.0,
        3..=4 => 0.60,
        2 => 0.25,
        _ => 0.0,
    };

    let s_stag = (consecutive_stagnant as f64 / 15.0).min(1.0);
    let c_h = (0.35 * s_loop + 0.30 * s_err + 0.20 * s_churn + 0.15 * s_stag).min(1.0);

    let high_churn_files: Vec<String> = file_edit_counts
        .iter()
        .filter(|(_, count)| **count >= 3)
        .map(|(f, count)| format!("{f} ({count}x)"))
        .collect();

    let verdict = if transcript_opt.is_none() {
        "DEGRADED: TRANSCRIPT_UNBOUND"
    } else if c_h >= 0.75 {
        "RED: CIRCUIT_BREAKER_TRIPPED"
    } else if c_h >= 0.45 || session_steps >= 120 {
        "YELLOW: COMPACT_RECOMMENDED"
    } else {
        "GREEN: CLEAN_FOCUS"
    };

    let compact_recommended = c_h >= 0.45 || session_steps >= 120 || latest_input_tokens >= 140_000;
    let cache_hit_ratio = if latest_input_tokens > 0 {
        ((latest_cache_read_tokens as f64 / latest_input_tokens as f64).clamp(0.0, 1.0) * 10000.0)
            .round()
            / 10000.0
    } else {
        0.0
    };
    let ceiling_utilization_pct =
        ((peak_input_tokens as f64 / WATCHDOG_SAFE_TOKEN_CEILING) * 1000.0).round() / 10.0;

    let report = WatchdogCognitiveReport {
        wt_id: wt_id.to_string(),
        transcript_path: transcript_path_str.clone(),
        session_steps,
        c_h_score: (c_h * 10000.0).round() / 10000.0,
        verdict: verdict.to_string(),
        s_loop,
        s_err,
        s_churn,
        s_stag,
        silent_command_failures_count: silent_command_failures,
        small_slice_reads_count: small_slice_reads,
        latency_bottlenecks_count: latency_bottlenecks,
        high_churn_files,
        compact_recommended,
        peak_input_tokens,
        latest_cache_read_tokens,
        cache_hit_ratio,
        ceiling_utilization_pct,
    };

    let otel_span = OtelGenAiSpan {
        trace_id: format!(
            "wt-{}-{}",
            wt_id.to_ascii_lowercase(),
            compute_fnv1a64_hex(transcript_path_str.as_bytes())
        ),
        span_id: compute_fnv1a64_hex(format!("{wt_id}:{session_steps}").as_bytes()),
        operation_name: "watchdog_session_audit".to_string(),
        model_name: latest_model,
        input_tokens: peak_input_tokens,
        output_tokens: total_output_tokens,
        cost_usd: 0.0,
        latency_ms: (latency_bottlenecks as u64) * 60_000,
    };
    persist_watchdog_otel_summary(&config, wt_id, &otel_span);

    let reports_dir = repo_root.join("docs").join("reports");
    fs::create_dir_all(&reports_dir)?;
    let wt_slug = wt_id.to_lowercase().replace('-', "");

    let rep_json = serde_json::to_string_pretty(&report)?;
    fs::write(
        reports_dir.join(format!("watchdog_cognitive_report_{wt_slug}.json")),
        &rep_json,
    )?;

    let states = StateStore::new(&config).load_cards().unwrap_or_default();
    let current_card = states.iter().find(|c| c.wt_id == wt_id);
    let lifecycle_state = current_card
        .map(|c| c.lifecycle_state.clone())
        .unwrap_or_else(|| "UNINITIALIZED".to_string());
    let dbtest_verified = current_card.map(|c| c.dbtest_verified).unwrap_or(false);
    let cicd_verified = current_card.map(|c| c.cicd_verified).unwrap_or(false);

    let card = SettledStateCard {
        wt_id: wt_id.to_string(),
        lifecycle_state,
        verified_tier3_files,
        dbtest_verified,
        cicd_verified,
        c_h_score: report.c_h_score,
        active_lessons_digest: "ENGINEERING_LESSONS_LEDGER.md indexed; token batching active"
            .to_string(),
        next_exact_command: format!("harness-rust.cmd --pipeline {wt_id}"),
    };
    let card_json = serde_json::to_string_pretty(&card)?;
    fs::write(
        reports_dir.join(format!("settled_state_card_{wt_slug}.json")),
        &card_json,
    )?;

    if c_h >= 0.75 {
        let mut retry_counts = BTreeMap::new();
        retry_counts.insert("cognitive_loop".to_string(), 1);
        let git_tree_hash = current_tree_digest(repo_root)
            .map(|t| t.as_str().to_string())
            .unwrap_or_else(|_| "0000000000000000".to_string());

        let aerr = AerrCheckpoint {
            schema_version: "1.0.0".to_string(),
            task_id: wt_id.to_string(),
            run_id: format!("RUN_{wt_slug}"),
            stage_id: "AUDIT_WATCHDOG".to_string(),
            subagent_id: "antigravity".to_string(),
            candidate_commit_sha: "UNCOMMITTED_IN_FLIGHT".to_string(),
            candidate_tree_hash: git_tree_hash,
            contract_hash: "0000000000000000".to_string(),
            completed_units: vec!["PREPARE".to_string()],
            in_flight_unit: "AUDIT_PASS_1".to_string(),
            retry_counts,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs().to_string())
                .unwrap_or_else(|_| "0".to_string()),
        };
        fs::write(
            reports_dir.join(format!("aerr_checkpoint_{wt_slug}.json")),
            serde_json::to_string_pretty(&aerr)?,
        )?;
    }

    println!("================================================================================");
    println!("🧠 [CONTAMINATION WATCHDOG & COGNITIVE HEALTH] -> {wt_id}");
    println!("================================================================================");
    println!(
        "• Cognitive Score C_h  : {:.4} (Threshold Yellow: 0.45, Red: 0.75)",
        report.c_h_score
    );
    println!("• Health Verdict       : {}", report.verdict);
    println!(
        "• Session Steps        : {session_steps} (Small reads < 120: {small_slice_reads}, Silent exits: {silent_command_failures})"
    );
    println!(
        "• Component Scores     : S_loop={s_loop:.2}, S_err={s_err:.2}, S_churn={s_churn:.2}, S_stag={s_stag:.2}"
    );
    if !report.high_churn_files.is_empty() {
        println!("• High Churn Files     : {:?}", report.high_churn_files);
    }
    if report.compact_recommended {
        println!(
            "--------------------------------------------------------------------------------"
        );
        println!("💡 [COMPACT RECOMMENDED]");
        println!(
            "   C_h or step count ({session_steps}) exceeded threshold. Run `/compact` to start a clean context window."
        );
        println!(
            "--------------------------------------------------------------------------------"
        );
    }
    if c_h >= 0.75 {
        eprintln!(
            "🛑 [CIRCUIT_BREAKER_TRIPPED] C_h >= 0.75! Halting execution to prevent cognitive drift."
        );
        std::process::exit(EXIT_AWAITING_OWNER_INPUT);
    }
    println!("================================================================================");

    Ok(report)
}

/// Audits code hygiene: Anti-Cheat (vacuous tests), Unslop (naked unwrap), GAP-08, destructive commands, and secrets.
pub fn audit_code_hygiene_and_safety_boundaries(
    repo_root: &Path,
    directives: &mut Vec<String>,
) -> Result<()> {
    let crates_dir = repo_root.join("crates");
    let mut rs_files = Vec::new();
    collect_files_with_ext(&crates_dir, "rs", &mut rs_files)?;

    let vacuous_patterns = [
        concat!("assert!", "(true)"),
        concat!("assert!", "(1 == 1)"),
        concat!("assert_eq!", "(1, 1)"),
        concat!("assert_eq!", "(0, 0)"),
    ];
    let naked_unwrap_tok = concat!(".", "unwrap", "()");
    let drop_table_tok = concat!("DROP ", "TABLE");
    let drop_db_tok = concat!("DROP ", "DATABASE");
    let truncate_tok = concat!("TRUNCATE ", "TABLE");
    let flush_all_tok = concat!("FLUSH", "ALL");
    let flush_db_tok = concat!("FLUSH", "DB");
    let priv_key_tok = concat!("BEGIN ", "PRIVATE KEY");

    for f in rs_files {
        let rel = f
            .strip_prefix(repo_root)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");

        if rel.ends_with("arch_doc_sync.rs") {
            continue;
        }
        let is_test_file = rel.contains("/tests/");
        let content = fs::read_to_string(&f)?;
        let prod_lines = crate::semantic_gates::extract_production_code_lines(&content);
        let prod_line_map: BTreeMap<usize, String> = prod_lines
            .into_iter()
            .map(|(ln, _, code)| (ln, code))
            .collect();

        let mut in_ml_all = false;
        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            let code_all = strip_rust_string_literals_line(trimmed, &mut in_ml_all);

            if trimmed.starts_with("//") {
                continue;
            }

            if vacuous_patterns.iter().any(|p| code_all.contains(p)) {
                directives.push(format!(
                    "[ANTI_CHEAT_VACUOUS_ASSERT] File `{rel}` Line {line_no} contains vacuous assertion (`{trimmed}`).\n  \
                     👉 AGENT ACTION: Replace with genuine state or boundary assertion."
                ));
            }

            if trimmed.starts_with("#[ignore]")
                && !trimmed.contains('=')
                && !trimmed.contains("issue")
            {
                directives.push(format!(
                    "[ANTI_CHEAT_UNEXPLAINED_IGNORE] File `{rel}` Line {line_no} uses `#[ignore]` without an issue tracking annotation.\n  \
                     👉 AGENT ACTION: Annotate `#[ignore = \"ISSUE-XXXX: reason\"]` or remove ignore."
                ));
            }

            if !is_test_file
                && let Some(prod_code) = prod_line_map.get(&line_no)
                && prod_code.contains(naked_unwrap_tok)
            {
                directives.push(format!(
                    "[UNSLOP_NAKED_UNWRAP] File `{rel}` Line {line_no} calls `{naked_unwrap_tok}` in production code.\n  \
                     👉 AGENT ACTION: Use `?`, `ok_or_else()`, or explicit match handling."
                ));
            }

            if (rel.contains("module-b-strategy-core") || rel.contains("module-e-risk-recon"))
                && (trimmed.contains("TASK-")
                    || trimmed.contains("story-auto-")
                    || trimmed.contains("NHR-"))
            {
                directives.push(format!(
                    "[GAP_08_HARDCODED_TASK_ID] File `{rel}` Line {line_no} contains hardcoded governance identifier.\n  \
                     👉 AGENT ACTION: Remove task/story/NHR references from strategy logic (GAP-08)."
                ));
            }

            if !is_test_file && prod_line_map.contains_key(&line_no) {
                let upper = trimmed.to_uppercase();
                if upper.contains(drop_table_tok)
                    || upper.contains(drop_db_tok)
                    || upper.contains(truncate_tok)
                    || upper.contains(flush_all_tok)
                    || upper.contains(flush_db_tok)
                {
                    directives.push(format!(
                        "[DESTRUCTIVE_COMMAND_VIOLATION] File `{rel}` Line {line_no} contains forbidden destructive command.\n  \
                         👉 AGENT ACTION: Remove destructive statements; preserve durability invariants."
                    ));
                }
            }

            if trimmed.contains(priv_key_tok)
                || (trimmed.contains("bot_token")
                    && !trimmed.contains("${")
                    && trimmed.contains("\": \"1"))
            {
                directives.push(format!(
                    "[ZERO_SECRETS_VIOLATION] File `{rel}` Line {line_no} appears to leak credentials/tokens.\n  \
                     👉 AGENT ACTION: Mask secrets as `***` or use environment variables (`${{VAR}}`)."
                ));
            }
        }
    }

    Ok(())
}

/// Verifies `configs/telemetry/telegram_routing.json` existence and JSON schema parity.
pub fn audit_observability_telemetry(repo_root: &Path, directives: &mut Vec<String>) -> Result<()> {
    let tele_path = repo_root
        .join("configs")
        .join("telemetry")
        .join("telegram_routing.json");
    if !tele_path.exists() {
        directives.push(
            "[MISSING_TELEMETRY_CONFIG] `configs/telemetry/telegram_routing.json` does not exist.\n  \
             👉 AGENT ACTION: Create the canonical Telegram routing configuration."
                .to_string(),
        );
        return Ok(());
    }

    let raw = fs::read_to_string(&tele_path)?;
    let val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            directives.push(format!(
                "[INVALID_TELEMETRY_JSON] `configs/telemetry/telegram_routing.json` syntax error: {e}.\n  \
                 👉 AGENT ACTION: Fix JSON formatting."
            ));
            return Ok(());
        }
    };

    if val.get("routing_rules").is_none() || val.get("default_rule").is_none() {
        directives.push(
            "[INCOMPLETE_TELEMETRY_ROUTING] `telegram_routing.json` must contain `routing_rules` and `default_rule`.\n  \
             👉 AGENT ACTION: Add mandatory telemetry routing rules."
                .to_string(),
        );
    }

    Ok(())
}

/// Audits `docs/traces/TRACE_WT<X>.md` for all 6 mandatory DO-178C sections and accountability footer keywords.
pub fn audit_trace_file(
    repo_root: &Path,
    wt_id: &str,
    audit_errors: &mut Vec<String>,
) -> Result<()> {
    let wt_slug = wt_id.replace('-', "");
    let trace_file_name = format!("TRACE_{wt_slug}.md");
    let trace_path = repo_root.join("docs").join("traces").join(&trace_file_name);
    if !trace_path.exists() {
        audit_errors.push(format!(
            "[AUDIT_FAIL: MISSING_TRACE_FILE] `docs/traces/{trace_file_name}` does not exist! Required 6/6 sections."
        ));
        return Ok(());
    }

    let trace_text = fs::read_to_string(&trace_path).with_context(|| {
        format!(
            "Failed reading trace file `docs/traces/{trace_file_name}` at {}",
            trace_path.display()
        )
    })?;
    for req_sec in [
        "## [DECISIONS]",
        "## [DEFECTS_AND_BUGS_FIXED]",
        "## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]",
        "## [FRICTION_TAGS]",
        "## [LESSON_CANDIDATES]",
        "## [ACCOUNTABILITY_FOOTER]",
    ] {
        if !trace_text.contains(req_sec) {
            audit_errors.push(format!(
                "[AUDIT_FAIL: SCORE_TRACE_INCOMPLETE] `{trace_file_name}` is missing mandatory section `{req_sec}`."
            ));
        }
    }
    if let Some(footer_idx) = trace_text.find("## [ACCOUNTABILITY_FOOTER]") {
        let footer_section = &trace_text[footer_idx..];
        for kw in ["SKIPPED", "UNCHECKED", "RISKS"] {
            if !footer_section.contains(kw) {
                audit_errors.push(format!(
                    "[AUDIT_FAIL: ACCOUNTABILITY_FOOTER_INCOMPLETE] `{trace_file_name}` `## [ACCOUNTABILITY_FOOTER]` section must declare `{kw}`."
                ));
            }
        }
    }
    Ok(())
}

/// Unified validator for Worktree Maturity Tier (DO-178C Tier-3) and Score-Trace 6/6 mandatory sections.
pub fn audit_worktree_maturity_and_trace(
    repo_root: &Path,
    wt_id: &str,
    wt_records: &[FileMaturityProjection],
    audit_errors: &mut Vec<String>,
) -> Result<()> {
    for r in wt_records {
        if r.maturity_tier != "TIER_3_PRODUCTION_VERIFIED" {
            audit_errors.push(format!(
                "[AUDIT_FAIL: BELOW_TIER_3_MATURITY] File `{}` is `{}` (exec_lines={}, guards={}, asserts={}).",
                r.rel_path,
                r.maturity_tier,
                r.executable_code_lines,
                r.safety_guard_count,
                r.test_assertion_count
            ));
        }
    }
    audit_trace_file(repo_root, wt_id, audit_errors)
}

fn extract_bracket_rule_tag(err: &str) -> String {
    if let Some(start) = err.find('[')
        && let Some(end) = err[start + 1..].find(']')
    {
        return err[start + 1..start + 1 + end].trim().to_string();
    }
    "AUDIT_FAIL".to_string()
}

/// Auto-records failing quality/lifecycle gates into `defect_and_bug_registry.json` (`PENDING_FIX`)
/// and transitions cleared gates within the same scope to `RESOLVED_ON_REVERIFY` when re-verified.
pub fn sync_audit_defects_to_registry(
    repo_root: &Path,
    wt_id: &str,
    scope: DefectAuditScope,
    findings: &[universal_gates::AuditFinding],
    extra_errors: &[String],
) -> Result<Vec<DefectRegistryEntry>> {
    let mut defects = load_defect_registry(repo_root);
    let prefix = scope.root_cause_prefix();
    let mut candidates: Vec<(String, String, String, String)> = Vec::new();

    if scope == DefectAuditScope::QualityAudit {
        for f in findings {
            let is_actionable = f.severity == universal_gates::FindingSeverity::Blocked
                || (f.severity == universal_gates::FindingSeverity::Unverified
                    && f.waiver_ticket.is_none());
            if is_actionable {
                let sig = compute_fnv1a64_hex(
                    format!("{wt_id}:AUTO:{}:{}", f.rule_id, f.location).as_bytes(),
                );
                candidates.push((
                    sig,
                    f.rule_id.clone(),
                    f.location.clone(),
                    format!("[{}] {}", f.rule_id, f.message),
                ));
            }
        }
    } else {
        for err in extra_errors {
            if err.starts_with("[AUDIT_FAIL: QUALITY_AUDIT]") {
                continue;
            }
            let tag = extract_bracket_rule_tag(err);
            let sig = compute_fnv1a64_hex(format!("{wt_id}:GATE:{tag}").as_bytes());
            candidates.push((sig, tag, "close-prepare".to_string(), err.clone()));
        }
    }

    let mut active_sigs = BTreeSet::new();
    let mut changed = false;

    for (sig, rule_id, location, symptom) in candidates {
        active_sigs.insert(sig.clone());
        let is_gate = scope == DefectAuditScope::GateAudit;
        if let Some(existing) = defects
            .iter_mut()
            .find(|d| d.wt_id == wt_id && d.failure_signature_hash == sig)
        {
            if existing.fix_applied != "PENDING_FIX" {
                existing.attempt_count += 1;
                existing.fix_applied = "PENDING_FIX".to_string();
                existing.symptom = symptom;
                changed = true;
            } else if existing.symptom != symptom {
                existing.symptom = symptom;
                changed = true;
            }
            if crate::telemetry_soak_gate::stamp_audit_defect_stage_and_bucket(
                existing, is_gate, &rule_id,
            ) {
                changed = true;
            }
        } else {
            let mut entry = DefectRegistryEntry {
                wt_id: wt_id.to_string(),
                failure_signature_hash: sig,
                attempt_count: 1,
                symptom,
                root_cause: format!("{prefix}`{rule_id}` failed at `{location}`."),
                fix_applied: "PENDING_FIX".to_string(),
                lesson_candidate: format!(
                    "Resolve `{rule_id}` (`{location}`) and document in `TRACE` before `--close-prepare`."
                ),
                detected_stage: None,
                root_cause_bucket: None,
            };
            crate::telemetry_soak_gate::stamp_audit_defect_stage_and_bucket(
                &mut entry, is_gate, &rule_id,
            );
            defects.push(entry);
            changed = true;
        }
    }

    for d in &mut defects {
        if d.wt_id == wt_id
            && d.root_cause.starts_with(prefix)
            && d.fix_applied == "PENDING_FIX"
            && !active_sigs.contains(&d.failure_signature_hash)
        {
            d.fix_applied = format!(
                "RESOLVED_ON_REVERIFY (Cleared after fix; subsequent audit PASSED for `{wt_id}`)"
            );
            changed = true;
        }
    }

    if crate::ast_policy_gate::backfill_wt_defect_stages_and_buckets_scoped(
        &mut defects,
        wt_id,
        DefectAuditScope::GateAudit.root_cause_prefix(),
        DefectAuditScope::QualityAudit.root_cause_prefix(),
    ) {
        changed = true;
    }

    let wt_defects: Vec<DefectRegistryEntry> = defects
        .iter()
        .filter(|d| d.wt_id == wt_id)
        .cloned()
        .collect();

    if changed {
        crate::ast_policy_gate::persist_and_sync_wt_defects(
            repo_root,
            wt_id,
            &defects,
            &wt_defects,
        )?;
    }

    Ok(wt_defects)
}

/// Prints formatted per-Worktree defect summary lines to stdout.
pub fn print_wt_defect_lines(
    wt_defects: &[DefectRegistryEntry],
    header_label: &str,
    count_suffix: &str,
) {
    println!("{header_label}: {} {count_suffix}", wt_defects.len());
    for d in wt_defects {
        println!(
            "   - [{}] Symptom: {} | Cause: {} | Fix: {}",
            d.failure_signature_hash, d.symptom, d.root_cause, d.fix_applied
        );
    }
}

/// Audits physical existence, non-zero byte size, and SHA-256 hash parity of all AC evidence files (zero WT fallback).
#[cfg(test)]
fn audit_execution_contract_and_evidence(
    repo_root: &Path,
    wt_id: &str,
    errors: &mut Vec<String>,
) -> Result<bool> {
    audit_execution_contract_and_evidence_executing(repo_root, wt_id, errors, false, false)
}

/// Validates candidate modified files against `task_contract.json.allowed_paths` (fail-closed on empty `allowed_paths`, symmetric with `universal_gates.rs:990`).
pub fn validate_candidate_allowed_paths(
    contract_exists: bool,
    allowed_paths: &[String],
    modified_files: &[String],
) -> std::result::Result<(), String> {
    if !contract_exists {
        return Ok(());
    }
    if allowed_paths.is_empty() {
        return Err(
            "[EMPTY_ALLOWED_PATHS_FORBIDDEN] task_contract.json declares empty allowed_paths (fail-closed)."
                .to_string(),
        );
    }
    for file in modified_files {
        let is_allowed = allowed_paths
            .iter()
            .any(|allowed| matches_allowed_path_boundary(file, allowed));
        let is_ephemeral_report = ["docs/reports/", "docs/traces/", ".git/"]
            .iter()
            .any(|p| file.starts_with(p))
            || crate::ast_policy_gate::is_runtime_auto_synced_governance_path(file);
        if !is_allowed && !is_ephemeral_report {
            return Err(format!(
                "File `{file}` is outside task_contract.json allowed_paths: {allowed_paths:?}"
            ));
        }
    }
    Ok(())
}

/// Audits execution contract and physical AC evidence, optionally executing behavioral AC commands (`WT-54` R3).
pub fn audit_execution_contract_and_evidence_executing(
    repo_root: &Path,
    wt_id: &str,
    errors: &mut Vec<String>,
    defer_self_audit_finding_ac: bool,
    execute_behavioral_commands: bool,
) -> Result<bool> {
    let wt_num = wt_id
        .trim_start_matches("WT-")
        .trim_start_matches("wt-")
        .trim_start_matches("WT")
        .trim_start_matches("wt");

    let explicit_candidates = [
        repo_root.join(format!("reports/{wt_id}/execution_contract.json")),
        repo_root.join(format!("reports/WP-{wt_num}/execution_contract.json")),
    ];

    let mut contract_file = explicit_candidates.iter().find(|p| p.exists()).cloned();
    if contract_file.is_none() {
        let root_contract = repo_root.join("task_contract.json");
        if root_contract.exists()
            && let Ok(raw_root) = fs::read_to_string(&root_contract)
            && let Ok(val_root) = serde_json::from_str::<serde_json::Value>(&raw_root)
            && contract_matches_wt_id(&val_root, wt_id)
        {
            contract_file = Some(root_contract);
        }
    }

    let Some(contract_path) = contract_file else {
        errors.push(format!(
            "[AUDIT_FAIL: MISSING_EXECUTION_CONTRACT] Missing `reports/{wt_id}/execution_contract.json` or matching `task_contract.json` for `{wt_id}` (zero WT fallback)!"
        ));
        return Ok(false);
    };

    let contract_content = fs::read_to_string(&contract_path)?;
    let ext_meta: ExtendedContractMetadata =
        serde_json::from_str(&contract_content).unwrap_or_default();
    let contract: ExecutionContract = match serde_json::from_str(&contract_content) {
        Ok(c) => c,
        Err(e) => {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&contract_content)
                && let Some(req_objs) = val.get("required_sql_objects").and_then(|v| v.as_array())
            {
                let mut acs = Vec::new();
                for obj in req_objs {
                    if let Some(s) = obj.as_str() {
                        acs.push(AcceptanceCriterion {
                            ac_id: format!("AC-SQL-{s}"),
                            description: format!("Verify SQL table {s}"),
                            target_file: "sql/".to_string(),
                            verification_command: "psql".to_string(),
                            expected_exit_code: 0,
                            status: None,
                            evidence_path: format!("reports/{wt_id}/evidence_wp01_db_schema.json"),
                            evidence_sha256: None,
                        });
                    }
                }
                ExecutionContract {
                    work_package_id: wt_id.to_string(),
                    status: "LOCKED".to_string(),
                    allowed_source_files: val
                        .get("allowed_paths")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default(),
                    permitted_dependencies: Vec::new(),
                    acceptance_criteria: acs,
                }
            } else {
                errors.push(format!(
                    "[AUDIT_FAIL: MALFORMED_CONTRACT] Failed parsing contract JSON `{}`: {e}",
                    contract_path.display()
                ));
                return Ok(false);
            }
        }
    };

    let wp_norm = normalize_wt_id_parts(&contract.work_package_id).1;
    let wt_norm = normalize_wt_id_parts(wt_id).1;
    if wp_norm != wt_norm && contract.work_package_id != format!("WP-{wt_num}") {
        errors.push(format!(
            "[AUDIT_FAIL: CONTRACT_WT_MISMATCH] Contract `work_package_id` (`{}`) does not match `{wt_id}`!",
            contract.work_package_id
        ));
        return Ok(false);
    }

    if contract.acceptance_criteria.is_empty() && ext_meta.behavioral_acs.is_empty() {
        errors.push(format!(
            "[AUDIT_FAIL: EMPTY_ACCEPTANCE_CRITERIA] Contract `{}` declares zero acceptance criteria!",
            contract.work_package_id
        ));
        return Ok(false);
    }

    let is_real_rust_git = repo_root.join(".git").exists() && repo_root.join("Cargo.toml").exists();
    if is_real_rust_git {
        let touches_code = contract
            .allowed_source_files
            .iter()
            .any(|p| p.starts_with("crates/") || p.starts_with("configs/"));
        let has_behavioral = !ext_meta.behavioral_acs.is_empty()
            || contract.acceptance_criteria.iter().any(|ac| {
                let cmd = ac.verification_command.trim();
                !cmd.is_empty()
                    && !cmd.contains("--audit-quality")
                    && !cmd.contains("--dbtest-verify")
                    && !cmd.contains("arch_doc_sync")
            });
        if touches_code && !has_behavioral {
            errors.push(format!(
                "[AUDIT_FAIL: BOILERPLATE_CONTRACT_ONLY] `{wt_id}` touches code/config without a Behavioral AC (`behavioral_acs` or executable test command)!"
            ));
        }
        if let Some(ref kind) = ext_meta.wt_kind
            && (kind.eq_ignore_ascii_case("bugfix") || kind.eq_ignore_ascii_case("parity"))
            && ext_meta
                .regression_or_parity_test
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            errors.push(format!(
                "[AUDIT_FAIL: BUGFIX_MISSING_REGRESSION_TEST] `{wt_id}` has wt_kind `{kind}` without `regression_or_parity_test`!"
            ));
        }
    }

    let behavioral_ids: BTreeSet<&str> = ext_meta
        .behavioral_acs
        .iter()
        .map(|ac| ac.ac_id.as_str())
        .collect();
    let all_acs: Vec<&AcceptanceCriterion> = contract
        .acceptance_criteria
        .iter()
        .chain(ext_meta.behavioral_acs.iter())
        .collect();
    let wt_lower = wt_id.to_lowercase().replace('-', "");
    let expected_self_audit_path = format!("docs/reports/audit_findings_{wt_lower}.json");
    let mut ac_passed = 0usize;
    for ac in &all_acs {
        let is_behavioral =
            ac.ac_id.starts_with("AC-BEHAVIOR-") || behavioral_ids.contains(ac.ac_id.as_str());
        if let Err(path_err) = validate_safe_relative_evidence_path(&ac.evidence_path) {
            errors.push(format!(
                "[AUDIT_FAIL: INVALID_EVIDENCE_PATH] AC `{}` invalid evidence_path: {path_err}",
                ac.ac_id
            ));
            continue;
        }
        if is_behavioral {
            let cmd = ac.verification_command.trim();
            let valid_verifier = [
                "cargo test",
                "cargo check",
                "cargo --version",
                "git ",
                "pytest",
                "psql",
                "curl",
                "harness-rust",
                "arch_doc_sync",
                "powershell",
            ]
            .iter()
            .any(|tok| cmd.contains(tok));
            if !valid_verifier {
                errors.push(format!(
                    "[AUDIT_FAIL: WEAK_BEHAVIORAL_AC_COMMAND] Behavioral AC `{}` uses non-verifier command `{cmd}` (must invoke cargo test / pytest / psql / curl / harness-rust / arch_doc_sync).",
                    ac.ac_id
                ));
                continue;
            }
        }
        let evidence_file = repo_root.join(&ac.evidence_path);
        let norm_evidence_path = ac.evidence_path.replace('\\', "/");
        if defer_self_audit_finding_ac
            && is_behavioral
            && norm_evidence_path == expected_self_audit_path
            && ac
                .evidence_sha256
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            println!(
                "    • AC `{}` -> Deferred to live Layer 3+5 verification (`{}`)",
                ac.ac_id, ac.evidence_path
            );
            ac_passed += 1;
            continue;
        }

        if execute_behavioral_commands
            && is_behavioral
            && let Err(exec_err) = crate::pg_store::execute_behavioral_ac_to_evidence(
                repo_root,
                &ac.ac_id,
                &ac.verification_command,
                ac.expected_exit_code,
                &evidence_file,
            )
        {
            errors.push(exec_err);
            continue;
        }

        if !evidence_file.exists() {
            errors.push(format!(
                "[AUDIT_FAIL: MISSING_EVIDENCE] AC `{}` missing evidence file at `{}`!",
                ac.ac_id, ac.evidence_path
            ));
            continue;
        }

        let metadata = match fs::metadata(&evidence_file) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!(
                    "[AUDIT_FAIL: CANNOT_READ_EVIDENCE] AC `{}` cannot read metadata `{}`: {e}",
                    ac.ac_id, ac.evidence_path
                ));
                continue;
            }
        };

        if metadata.len() == 0 {
            errors.push(format!(
                "[AUDIT_FAIL: EMPTY_EVIDENCE] AC `{}` evidence file is empty (0 bytes) at `{}`!",
                ac.ac_id, ac.evidence_path
            ));
            continue;
        }

        let bytes = match fs::read(&evidence_file) {
            Ok(b) => b,
            Err(e) => {
                errors.push(format!(
                    "[AUDIT_FAIL: EVIDENCE_READ_ERROR] AC `{}` failed reading bytes from `{}`: {e}",
                    ac.ac_id, ac.evidence_path
                ));
                continue;
            }
        };

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let calculated_hash = format!("{:x}", hasher.finalize());

        let is_claimed_verified = ac
            .status
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("VERIFIED"));
        let expected_hash_trimmed = ac.evidence_sha256.as_deref().map(str::trim).unwrap_or("");
        if is_claimed_verified && expected_hash_trimmed.is_empty() {
            errors.push(format!(
                "[AUDIT_FAIL: AC_EVIDENCE_HASH_MISSING] AC `{}` has status=VERIFIED but `evidence_sha256` is missing/empty (actual sha256={calculated_hash})!",
                ac.ac_id
            ));
            continue;
        }

        if !expected_hash_trimmed.is_empty()
            && calculated_hash.to_lowercase() != expected_hash_trimmed.to_lowercase()
        {
            errors.push(format!(
                "[AUDIT_FAIL: EVIDENCE_HASH_MISMATCH] AC `{}` actual SHA-256 ({calculated_hash}) != expected ({expected_hash_trimmed})!",
                ac.ac_id
            ));
            continue;
        }

        let hash_preview = if calculated_hash.len() >= 16 {
            format!(
                "{}..{}",
                &calculated_hash[..8],
                &calculated_hash[calculated_hash.len() - 8..]
            )
        } else {
            calculated_hash.clone()
        };
        println!(
            "    • AC `{}` ({}) -> Evidence `{}` ({} bytes, sha256: {})",
            ac.ac_id,
            ac.description,
            ac.evidence_path,
            metadata.len(),
            hash_preview
        );
        ac_passed += 1;
    }

    Ok(errors.is_empty() && ac_passed == all_acs.len())
}

pub use crate::semantic_gates::audit_silent_error_and_unbounded_queries;

/// Executes the 5-Layer Post-Execution Quality, Universal Invariant & Fail-Closed Audit Gate (`--audit-quality <WT-X>`).
pub fn execute_quality_audit(repo_root: &Path, wt_id: &str) -> Result<bool> {
    execute_quality_audit_with_options(repo_root, wt_id, &[])
}

/// Executes the 5-Layer Post-Execution Quality Audit including real `cargo fmt`, `cargo clippy`, and `cargo test` verification.
pub fn execute_quality_audit_with_options(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
) -> Result<bool> {
    execute_quality_audit_with_scope(repo_root, wt_id, required_test_names, None)
}

/// Executes the 5-Layer Post-Execution Quality Audit with an optional bounded live runtime probe finding injected by the caller.
pub fn execute_quality_audit_with_scope(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
    runtime_probe_finding: Option<universal_gates::AuditFinding>,
) -> Result<bool> {
    let outcome = execute_quality_audit_detailed(
        repo_root,
        wt_id,
        required_test_names,
        runtime_probe_finding,
    )?;
    Ok(outcome.passed)
}

/// Executes the 5-Layer Quality Audit and returns the full `QualityAuditOutcome` (terminal verdict + `HEAD^{tree}` OID) for Stop Gate receipt emission (`WT-54` R3).
pub fn execute_quality_audit_detailed(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
    runtime_probe_finding: Option<universal_gates::AuditFinding>,
) -> Result<QualityAuditOutcome> {
    execute_quality_audit_with_mode(
        repo_root,
        wt_id,
        required_test_names,
        runtime_probe_finding,
        false,
    )
}

pub(crate) fn execute_quality_audit_with_mode(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
    runtime_probe_finding: Option<universal_gates::AuditFinding>,
    pre_c3_fast: bool,
) -> Result<QualityAuditOutcome> {
    println!("================================================================================");
    println!("🛡️ [5-LAYER FAIL-CLOSED RUST QUALITY AUDIT] (Universal Quality Audit)");
    println!("• Worktree ID : {wt_id}");
    println!("• Repo Root   : {}", repo_root.display());
    println!("================================================================================");

    let mut findings: Vec<universal_gates::AuditFinding> = Vec::new();
    let is_git_workspace = repo_root.join(".git").exists();
    let crates_dir = repo_root.join("crates");
    let main_root = resolve_main_root(repo_root);
    let _project_id = detect_project_id(&main_root);

    let added_lines = if is_git_workspace {
        universal_gates::parse_git_diff_added_lines(repo_root)
    } else {
        BTreeMap::new()
    };
    let dirty_paths = if is_git_workspace {
        universal_gates::collect_git_changed_paths_since_base(repo_root).unwrap_or_default()
    } else {
        Vec::new()
    };
    let untracked_rs: BTreeSet<String> = dirty_paths
        .iter()
        .filter(|(p, unt)| *unt && p.ends_with(".rs"))
        .map(|(p, _)| p.clone())
        .collect();
    let ratchet_to_wt_diff =
        is_git_workspace && (!added_lines.is_empty() || !untracked_rs.is_empty());
    let repo_root_norm = repo_root.to_string_lossy().replace('\\', "/");
    let is_loc_in_wt_diff = |loc: &str| -> bool {
        let normalized = loc.replace('\\', "/");
        let trimmed = normalized
            .strip_prefix(&repo_root_norm)
            .map(|s| s.trim_start_matches('/'))
            .unwrap_or(normalized.as_str());
        if let Some((path_part, line_part)) = trimmed.rsplit_once(':')
            && let Ok(line_no) = line_part.trim().parse::<usize>()
        {
            if untracked_rs.contains(path_part) {
                return true;
            }
            return added_lines
                .get(path_part)
                .is_some_and(|lines| lines.contains(&line_no));
        }
        false
    };

    // Layer 1: Defect & Latent Bug Audit (L5 Fail-Closed Boundaries)
    println!("\n[Layer 1/5] Defect & Latent Bug Audit (Fail-Closed Production Boundaries)...");
    let forbidden_patterns = [concat!(".", "unwrap", "()"), concat!(".", "expect", "(")];
    if crates_dir.exists() {
        let mut rs_files = Vec::new();
        collect_files_with_ext(&crates_dir, "rs", &mut rs_files)?;
        for entry in rs_files {
            let rel = entry
                .strip_prefix(repo_root)
                .unwrap_or(&entry)
                .to_string_lossy()
                .replace('\\', "/");
            if rel.contains("/tests/") {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&entry) {
                for (line_no, raw_line, code_only) in
                    crate::semantic_gates::extract_production_code_lines(&content)
                {
                    if code_only.trim().is_empty() {
                        continue;
                    }
                    let trimmed = raw_line.trim();
                    for pat in &forbidden_patterns {
                        if code_only.contains(pat) {
                            findings.push(make_finding(
                                universal_gates::FindingSeverity::Blocked,
                                "UNSLOP_NAKED_UNWRAP_OR_EXPECT",
                                format!("{rel}:{line_no}"),
                                format!("Forbidden `{pat}` in production code: {trimmed}"),
                            ));
                        }
                    }
                }
            }
        }
    }

    let mut unwrap_findings = Vec::new();
    crate::semantic_gates::audit_fail_open_unwrap_or(repo_root, &mut unwrap_findings);
    for mut uf in unwrap_findings {
        if ratchet_to_wt_diff && !is_loc_in_wt_diff(&uf.location) {
            uf.severity = universal_gates::FindingSeverity::Degraded;
            uf.waiver_ticket = Some("LEGACY_PREEXISTING_OUTSIDE_WT_DIFF".to_string());
        }
        findings.push(uf);
    }

    let (unbounded_queries, silent_error_risks) =
        audit_silent_error_and_unbounded_queries(&crates_dir);
    for uq in &unbounded_queries {
        let uq_loc = uq
            .split(": ")
            .next()
            .unwrap_or("crates/")
            .replace('\\', "/");
        let rel_loc = uq_loc
            .strip_prefix(&repo_root_norm)
            .map(|s| s.trim_start_matches('/').to_string())
            .unwrap_or(uq_loc);
        let (sev, waiver) = if ratchet_to_wt_diff && !is_loc_in_wt_diff(&rel_loc) {
            (
                universal_gates::FindingSeverity::Degraded,
                Some("LEGACY_PREEXISTING_OUTSIDE_WT_DIFF".to_string()),
            )
        } else {
            (universal_gates::FindingSeverity::Blocked, None)
        };
        let mut finding = make_finding(sev, "UNBOUNDED_QUERY_RISK", rel_loc, uq);
        finding.waiver_ticket = waiver;
        findings.push(finding);
    }
    for se in &silent_error_risks {
        findings.push(make_finding(
            universal_gates::FindingSeverity::Blocked,
            "SILENT_ERROR_OR_COMMAND_SWALLOW",
            "crates/",
            se,
        ));
    }
    if findings
        .iter()
        .all(|f| f.severity != universal_gates::FindingSeverity::Blocked)
    {
        findings.push(make_finding(
            universal_gates::FindingSeverity::Verified,
            "LAYER1_PRODUCTION_SAFETY_CLEAN",
            "crates/",
            "0 forbidden panic-paths, 0 unbounded queries, 0 swallowed Command/DB errors.",
        ));
    }

    if let Some(probe_finding) = runtime_probe_finding {
        findings.push(probe_finding);
    }

    // Layer 2: Execution Contract & Physical AC Evidence Hash Audit (No WT Fallback)
    println!("\n[Layer 2/5] Execution Contract & Physical AC Evidence Hash Audit (No Fallback)...");
    let has_git_rust_workspace = is_git_workspace && repo_root.join("Cargo.toml").exists();
    let audit_reuse = if has_git_rust_workspace {
        crate::git_worktree::try_load_verified_audit_reuse(repo_root, wt_id, required_test_names)
    } else {
        None
    };
    let mut contract_errors = Vec::new();
    let execute_real_behavioral = has_git_rust_workspace && audit_reuse.is_none();
    let mut layer2_contract_ok = false;
    match audit_execution_contract_and_evidence_executing(
        repo_root,
        wt_id,
        &mut contract_errors,
        true,
        execute_real_behavioral,
    ) {
        Ok(true) => {
            layer2_contract_ok = true;
            println!("  ✅ PASS: 100% Acceptance Criteria physical evidence & SHA-256 verified.");
            findings.push(make_finding(
                universal_gates::FindingSeverity::Verified,
                "EXECUTION_CONTRACT_EVIDENCE_VERIFIED",
                format!("reports/{wt_id}/"),
                "Execution contract & physical AC evidence hashes verified.",
            ));
        }
        Ok(false) => {
            for err in &contract_errors {
                println!("  ❌ {err}");
                findings.push(make_finding(
                    universal_gates::FindingSeverity::Blocked,
                    "CONTRACT_EVIDENCE_FAILED",
                    format!("reports/{wt_id}/execution_contract.json"),
                    err,
                ));
            }
        }
        Err(e) => {
            findings.push(make_finding(
                universal_gates::FindingSeverity::Unverified,
                "CONTRACT_EVIDENCE_ERROR",
                format!("reports/{wt_id}/execution_contract.json"),
                format!("Contract audit error: {e}"),
            ));
        }
    }

    crate::mutation_freeze_gate::audit_frozen_acceptance_tests(
        repo_root,
        wt_id,
        execute_real_behavioral,
        &mut findings,
    )?;

    let effective_pre_c3_fast =
        crate::git_worktree::resolve_effective_pre_c3_fast(repo_root, pre_c3_fast);

    // Layer 3: Pure-Rust Dead Code Clippy JSON AST, Unwired Artifacts & Universal Repo Invariant Manifest
    println!(
        "\n[Layer 3/5] Pure-Rust Clippy JSON AST, Unwired Symbols & Universal Invariant Manifest..."
    );

    let mut verified_test_stdout_opt: Option<String> = None;
    if crates_dir.exists() {
        if has_git_rust_workspace {
            verified_test_stdout_opt = crate::git_worktree::run_layer3_rust_checks_dedup(
                repo_root,
                wt_id,
                required_test_names,
                &added_lines,
                &untracked_rs,
                layer2_contract_ok,
                audit_reuse.as_ref(),
                effective_pre_c3_fast,
                &mut findings,
            )?;
        } else {
            findings.push(make_finding(
                universal_gates::FindingSeverity::Unverified,
                "CLIPPY_AST_UNVERIFIED",
                "Cargo.toml",
                "`crates/` exists without `.git` or `Cargo.toml`; Clippy JSON AST unverified.",
            ));
        }
    }

    if let Some((manifest_path, manifest)) =
        universal_gates::load_repo_invariant_manifest(repo_root)?
    {
        let rel_manifest = manifest_path
            .strip_prefix(repo_root)
            .unwrap_or(&manifest_path)
            .to_string_lossy()
            .replace('\\', "/");
        universal_gates::evaluate_invariant_manifest(
            repo_root,
            &rel_manifest,
            &manifest,
            &mut findings,
        )?;
    }

    crate::ast_policy_gate::evaluate_ast_policy_rules(repo_root, &mut findings)?;
    crate::telemetry_soak_gate::audit_c3_bundle_budget_precheck(repo_root, wt_id, &mut findings)?;

    let (graph_fresh, graph_msg) = universal_gates::inspect_graph_index_freshness(repo_root);
    if graph_fresh {
        println!("  ✅ [GRAPH_INDEX_FRESH] {graph_msg}");
    } else {
        println!("  ❌ [GRAPH_INDEX_STALE] {graph_msg}");
        findings.push(make_finding(
            universal_gates::FindingSeverity::Blocked,
            "GRAPH_INDEX_STALE",
            "graphify-out/GRAPH_REPORT.md",
            graph_msg,
        ));
    }

    let entropy_rep_opt = match crate::learning_release::audit_always_on_rules_entropy(repo_root) {
        Ok(rep) => Some(rep),
        Err(err) => {
            findings.push(make_finding(
                universal_gates::FindingSeverity::Blocked,
                "RULES_ENTROPY_READ_FAILED",
                ".agents/rules/",
                format!("[RULES_ENTROPY_READ_FAILED] {err}"),
            ));
            None
        }
    };
    if let Some(entropy_rep) = entropy_rep_opt {
        let hard_ceiling = crate::telemetry_soak_gate::ALWAYS_ON_HARD_TOKEN_CEILING;
        if entropy_rep.blocked {
            findings.push(make_finding(
                universal_gates::FindingSeverity::Blocked,
                "RULES_ENTROPY_CEILING_EXCEEDED",
                ".agents/rules/",
                format!(
                    "Always-On rules estimated tokens ({}) exceeded hard ceiling ({hard_ceiling}).",
                    entropy_rep.estimated_tokens
                ),
            ));
        } else if !entropy_rep.legacy_python_refs.is_empty()
            || !entropy_rep.duplicate_blocks.is_empty()
        {
            findings.push(make_finding(
                universal_gates::FindingSeverity::Blocked,
                "RULES_ENTROPY_DRIFT",
                ".agents/rules/",
                format!(
                    "Always-On rules ({} est. tokens): {} legacy Python ref(s), {} duplicate block(s) — auto-waiver removed in WT-57.",
                    entropy_rep.estimated_tokens,
                    entropy_rep.legacy_python_refs.len(),
                    entropy_rep.duplicate_blocks.len()
                ),
            ));
        }
    }

    // Layer 4: Pure-Rust Scope Containment, 7-File Blast Radius & Multi-Binary Impact Matrix
    println!("\n[Layer 4/5] Pure-Rust Scope, 7-File Blast Radius & Multi-Binary Impact Matrix...");
    if is_git_workspace {
        let tc_path = repo_root.join("task_contract.json");
        let tc_val_opt = if tc_path.exists() {
            fs::read_to_string(&tc_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        } else {
            None
        };
        let contract_plan_opt = tc_val_opt
            .as_ref()
            .and_then(|tc| tc.get("plan_path"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|rel| {
                let in_wt = repo_root.join(rel);
                if in_wt.is_file() {
                    Some(in_wt)
                } else {
                    let in_main = main_root.join(rel);
                    in_main.is_file().then_some(in_main)
                }
            });
        let plan_opt = contract_plan_opt.or_else(|| find_spec_and_plan_paths(repo_root, wt_id).1);
        let plan_text_opt = plan_opt.as_ref().and_then(|p| fs::read_to_string(p).ok());
        universal_gates::run_pure_rust_scope_and_blast_guard(
            repo_root,
            wt_id,
            plan_text_opt.as_deref(),
            &mut findings,
        )?;
        if let Some(ref tc_val) = tc_val_opt {
            universal_gates::audit_multi_binary_impact_matrix_with_cargo_check(
                repo_root,
                &dirty_paths,
                tc_val,
                &mut findings,
            );
            if let Some(wb_val) = tc_val.get("worktree_binding") {
                match validate_worktree_binding(repo_root, wb_val) {
                    Ok(()) => {
                        findings.push(make_finding(
                            universal_gates::FindingSeverity::Verified,
                            "WORKTREE_BINDING_VERIFIED",
                            "task_contract.json::worktree_binding",
                            "Worktree binding (root, branch, base_commit_sha) verified.",
                        ));
                    }
                    Err(err) => {
                        findings.push(make_finding(
                            universal_gates::FindingSeverity::Blocked,
                            "WORKTREE_BINDING_INVALID",
                            "task_contract.json::worktree_binding",
                            err,
                        ));
                    }
                }
            }
            if let Some(eb_val) = tc_val.get("execution_binding") {
                match serde_json::from_value::<universal_gates::ExecutionBinding>(eb_val.clone()) {
                    Ok(binding) => {
                        if let Err(err) = universal_gates::validate_execution_binding(&binding) {
                            findings.push(make_finding(
                                universal_gates::FindingSeverity::Blocked,
                                "EXECUTION_BINDING_INVALID",
                                "task_contract.json::execution_binding",
                                err,
                            ));
                        }
                    }
                    Err(err) => {
                        findings.push(make_finding(
                            universal_gates::FindingSeverity::Blocked,
                            "EXECUTION_BINDING_MALFORMED",
                            "task_contract.json::execution_binding",
                            format!("Malformed execution_binding payload: {err}"),
                        ));
                    }
                }
            }
        }
        let inv_manifest = universal_gates::load_repo_invariant_manifest(repo_root)
            .ok()
            .flatten()
            .map(|(_, m)| m);
        crate::semantic_gates::audit_surviving_sibling_literals(
            repo_root,
            tc_val_opt.as_ref(),
            inv_manifest.as_ref(),
            &mut findings,
        );
    }

    // Shift-Left Stage 2 TRACE accountability footer & honesty check (`REQ-WT72-05`).
    crate::ast_policy_gate::append_stage2_trace_shift_left_findings(
        repo_root,
        wt_id,
        &mut findings,
    )?;

    // Layer 5: Structured Diagnostic Summary & Fail-Closed `audit_findings.json`
    println!("\n[Layer 5/5] Audit Findings Ledger & Terminal Verdict Synthesis...");
    if let Err(err) =
        crate::telemetry_soak_gate::record_layer2_4_blocked_if_any(repo_root, wt_id, &findings)
    {
        findings.push(make_finding(
            universal_gates::FindingSeverity::Blocked,
            "GATE_HISTORY_PERSIST_FAILED",
            ".git/harness_state/",
            format!("Failed persisting layer2_4 history: {err}"),
        ));
    }
    let mut report =
        universal_gates::finalize_and_write_findings_report(repo_root, wt_id, findings)?;
    let audit_pass = crate::git_worktree::finalize_quality_audit_and_reuse(
        repo_root,
        wt_id,
        effective_pre_c3_fast,
        is_git_workspace,
        required_test_names,
        verified_test_stdout_opt.as_deref(),
        &mut report,
    )?;
    let _synced_defects = sync_audit_defects_to_registry(
        repo_root,
        wt_id,
        DefectAuditScope::QualityAudit,
        &report.findings,
        &[],
    )?;

    Ok(QualityAuditOutcome {
        passed: audit_pass,
        terminal_verdict: report.terminal_verdict,
        head_tree_oid: report.head_tree_oid,
        verified_count: report.verified_count,
        degraded_count: report.degraded_count,
        unverified_count: report.unverified_count,
        blocked_count: report.blocked_count,
    })
}

fn make_finding(
    severity: universal_gates::FindingSeverity,
    rule_id: &str,
    location: impl Into<String>,
    message: impl Into<String>,
) -> universal_gates::AuditFinding {
    universal_gates::AuditFinding {
        severity,
        rule_id: rule_id.to_string(),
        location: location.into(),
        message: message.into(),
        waiver_ticket: None,
    }
}

fn collect_files_with_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_files_with_ext(&path, ext, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(path);
        }
    }
    Ok(())
}

fn strip_rust_string_literals_line(line: &str, in_multiline_str: &mut bool) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;

    if *in_multiline_str {
        while i < chars.len() {
            if chars[i] == '\\' {
                if i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                return out;
            }
            if chars[i] == '"' {
                *in_multiline_str = false;
                out.push('"');
                i += 1;
                break;
            }
            i += 1;
        }
        if *in_multiline_str {
            return out;
        }
    }

    while i < chars.len() {
        let c = chars[i];
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            break;
        }
        if c == '\'' {
            out.push('\'');
            i += 1;
            if i < chars.len() && chars[i] == '\\' && i + 1 < chars.len() {
                i += 2;
                if i < chars.len() && chars[i] == '\'' {
                    out.push('\'');
                    i += 1;
                }
                continue;
            }
            if i + 1 < chars.len() && chars[i + 1] == '\'' {
                i += 2;
                out.push('\'');
                continue;
            }
            continue;
        }
        if c == '"' {
            out.push('"');
            i += 1;
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == '\\' {
                    if i + 1 < chars.len() {
                        i += 2;
                        continue;
                    }
                    *in_multiline_str = true;
                    return out;
                }
                if chars[i] == '"' {
                    out.push('"');
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                *in_multiline_str = true;
                return out;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Matches a normalized relative path against an `allowed_paths` / `forbidden_paths` glob pattern
/// enforcing strict directory boundary `/` separation so `crates/foo/**` never matches `crates/foobar/x.rs`.
pub fn matches_allowed_path_boundary(file: &str, pattern: &str) -> bool {
    let f = file.replace('\\', "/");
    let f = f.trim_start_matches("./");
    let p = pattern.trim().replace('\\', "/");
    let p = p.trim_start_matches("./");
    if p.is_empty() {
        return false;
    }
    if let Some(dir) = p.strip_suffix("/**") {
        let dir = dir.trim_end_matches('/');
        f == dir || f.starts_with(&format!("{dir}/"))
    } else if let Some(dir) = p.strip_suffix("/*") {
        let dir = dir.trim_end_matches('/');
        if let Some(rest) = f.strip_prefix(&format!("{dir}/")) {
            !rest.contains('/')
        } else {
            false
        }
    } else {
        f == p || f.starts_with(&format!("{}/", p.trim_end_matches('/')))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pg_store::save_defect_registry;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos))
    }

    fn cleanup_temp_dir(dir: &Path) {
        if let Err(err) = fs::remove_dir_all(dir) {
            eprintln!("cleanup warning ({}): {err}", dir.display());
        }
    }

    fn run_git_checked(dir: &Path, args: &[&str]) -> Result<String> {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .with_context(|| format!("failed spawning git {args:?}"))?;
        if !out.status.success() {
            anyhow::bail!(
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    #[test]
    fn test_settled_state_card_byte_limit() -> Result<()> {
        let card = SettledStateCard {
            wt_id: "WT-1".to_string(),
            lifecycle_state: "PREPARED_LESSONS_INJECTED".to_string(),
            verified_tier3_files: 4,
            dbtest_verified: true,
            cicd_verified: false,
            c_h_score: 0.1234,
            active_lessons_digest: "Sample digest within limits".to_string(),
            next_exact_command: "harness-rust.cmd --pipeline WT-1".to_string(),
        };
        let json_str = serde_json::to_string_pretty(&card)?;
        assert!(
            json_str.len() <= 2048,
            "Settled state card exceeds 2048 bytes limit!"
        );
        Ok(())
    }

    #[test]
    fn test_opentelemetry_genai_span_attributes() -> Result<()> {
        let span = OtelGenAiSpan {
            trace_id: "trace-wt28-001".to_string(),
            span_id: "span-001".to_string(),
            operation_name: "chat".to_string(),
            model_name: "gemini-3.8-flash".to_string(),
            input_tokens: 1200,
            output_tokens: 350,
            cost_usd: 0.00045,
            latency_ms: 180,
        };
        assert_eq!(span.operation_name, "chat");
        assert_eq!(span.input_tokens, 1200);
        let serialized = serde_json::to_string(&span)?;
        let decoded: OtelGenAiSpan = serde_json::from_str(&serialized)?;
        assert_eq!(decoded.trace_id, "trace-wt28-001");
        assert_eq!(decoded.output_tokens, 350);
        Ok(())
    }

    #[test]
    fn test_execution_contract_terminal_states() {
        for state in VALID_EXECUTION_CONTRACT_TERMINAL_STATES {
            assert!(validate_execution_contract_terminal_state(state).is_ok());
        }
        assert!(validate_execution_contract_terminal_state("Almost complete").is_err());
        assert!(validate_execution_contract_terminal_state("DONE_EXCEPT_TESTS").is_err());
        assert!(validate_execution_contract_terminal_state("FAKE_PASS").is_err());
    }

    #[test]
    fn test_audit_execution_contract_ac_verification() -> Result<()> {
        let tmp_dir = unique_temp_dir("qa_test_contract");
        fs::create_dir_all(tmp_dir.join("reports/WT-99"))?;
        let evidence_file = tmp_dir.join("reports/WT-99/evidence_test.json");
        let content = b"{\"status\": \"OK\", \"test\": true}";
        fs::write(&evidence_file, content)?;

        let mut hasher = Sha256::new();
        hasher.update(content);
        let valid_hash = format!("{:x}", hasher.finalize());

        let contract = ExecutionContract {
            work_package_id: "WT-99".to_string(),
            status: "LOCKED".to_string(),
            allowed_source_files: vec!["crates/test.rs".to_string()],
            permitted_dependencies: vec![],
            acceptance_criteria: vec![AcceptanceCriterion {
                ac_id: "AC-01".to_string(),
                description: "Test criterion".to_string(),
                target_file: "crates/test.rs".to_string(),
                verification_command: "cargo test".to_string(),
                expected_exit_code: 0,
                status: None,
                evidence_path: "reports/WT-99/evidence_test.json".to_string(),
                evidence_sha256: Some(valid_hash),
            }],
        };

        let contract_path = tmp_dir.join("reports/WT-99/execution_contract.json");
        fs::write(&contract_path, serde_json::to_string_pretty(&contract)?)?;

        let mut errors = Vec::new();
        let pass = audit_execution_contract_and_evidence(&tmp_dir, "WT-99", &mut errors)?;
        assert!(pass);
        assert!(errors.is_empty());

        let mut bad_contract = contract;
        bad_contract.acceptance_criteria[0].evidence_sha256 =
            Some("0000000000000000000000000000000000000000000000000000000000000000".to_string());
        fs::write(&contract_path, serde_json::to_string_pretty(&bad_contract)?)?;
        let mut mismatch_errors = Vec::new();
        let fail = audit_execution_contract_and_evidence(&tmp_dir, "WT-99", &mut mismatch_errors)?;
        assert!(!fail);
        assert!(
            mismatch_errors
                .iter()
                .any(|e| e.contains("EVIDENCE_HASH_MISMATCH"))
        );

        cleanup_temp_dir(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_quality_audit_five_layers_execution() -> Result<()> {
        let temp_dir = unique_temp_dir("qa_five_layers");
        fs::create_dir_all(temp_dir.join("reports/WT-TEST"))?;
        let evidence_file = temp_dir.join("reports/WT-TEST/evidence.json");
        let evidence_content = b"{\"status\": \"PASSED\"}";
        fs::write(&evidence_file, evidence_content)?;

        let mut hasher = Sha256::new();
        hasher.update(evidence_content);
        let hash = format!("{:x}", hasher.finalize());

        let contract = ExecutionContract {
            work_package_id: "WT-TEST".to_string(),
            status: "LOCKED".to_string(),
            allowed_source_files: vec![],
            permitted_dependencies: vec![],
            acceptance_criteria: vec![AcceptanceCriterion {
                ac_id: "AC-01".to_string(),
                description: "Test AC".to_string(),
                target_file: "test.rs".to_string(),
                verification_command: "cargo test".to_string(),
                expected_exit_code: 0,
                status: None,
                evidence_path: "reports/WT-TEST/evidence.json".to_string(),
                evidence_sha256: Some(hash),
            }],
        };
        fs::write(
            temp_dir.join("reports/WT-TEST/execution_contract.json"),
            serde_json::to_string_pretty(&contract)?,
        )?;

        let pass = execute_quality_audit(&temp_dir, "WT-TEST")?;
        assert!(pass);
        cleanup_temp_dir(&temp_dir);
        Ok(())
    }

    #[test]
    fn test_no_contract_fallback_and_boilerplate_or_bugfix_blocks() -> Result<()> {
        let tmp = unique_temp_dir("qa_no_fallback");
        fs::create_dir_all(tmp.join("reports/WP-19"))?;
        fs::create_dir_all(tmp.join("reports/WT-29"))?;
        fs::write(
            tmp.join("reports/WP-19/execution_contract.json"),
            r#"{"work_package_id":"WT-19","status":"LOCKED","acceptance_criteria":[]}"#,
        )?;
        fs::write(
            tmp.join("reports/WT-29/execution_contract.json"),
            r#"{"work_package_id":"WT-29","status":"LOCKED","acceptance_criteria":[]}"#,
        )?;

        let mut errs = Vec::new();
        let ok = audit_execution_contract_and_evidence(&tmp, "WT-88", &mut errs)?;
        assert!(!ok);
        assert!(
            errs.iter()
                .any(|e| e.contains("MISSING_EXECUTION_CONTRACT"))
        );

        fs::create_dir_all(tmp.join(".git"))?;
        fs::create_dir_all(tmp.join("reports/WT-88"))?;
        fs::write(tmp.join("Cargo.toml"), "[workspace]\nmembers = []\n")?;
        fs::write(tmp.join("reports/WT-88/trace.md"), "non-empty")?;
        let boilerplate_contract = serde_json::json!({
            "work_package_id": "WT-88",
            "status": "LOCKED",
            "wt_kind": "bugfix",
            "allowed_source_files": ["crates/mod/src/lib.rs"],
            "acceptance_criteria": [{
                "ac_id": "AC-TRACE-WT88",
                "description": "Trace only",
                "target_file": "docs/",
                "verification_command": "harness-rust.cmd --audit-quality WT-88",
                "evidence_path": "reports/WT-88/trace.md",
                "evidence_sha256": serde_json::Value::Null
            }]
        });
        fs::write(
            tmp.join("reports/WT-88/execution_contract.json"),
            serde_json::to_string_pretty(&boilerplate_contract)?,
        )?;
        let mut strict_errs = Vec::new();
        let strict_ok = audit_execution_contract_and_evidence(&tmp, "WT-88", &mut strict_errs)?;
        assert!(!strict_ok);
        assert!(
            strict_errs
                .iter()
                .any(|e| e.contains("BOILERPLATE_CONTRACT_ONLY"))
        );
        assert!(
            strict_errs
                .iter()
                .any(|e| e.contains("BUGFIX_MISSING_REGRESSION_TEST"))
        );

        fs::create_dir_all(tmp.join("crates/x/src"))?;
        let sample_cmd = concat!(
            "fn f() { let ",
            "_ = std::process::",
            "Command",
            "::new(\"ls\").output(); }\n"
        );
        fs::write(tmp.join("crates/x/src/main.rs"), sample_cmd)?;
        let (_unbounded, silent) = audit_silent_error_and_unbounded_queries(&tmp.join("crates"));
        assert!(silent.iter().any(|s| s.contains(concat!("Command", "::"))));

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_strip_rust_string_literals_line_ignores_string_contents_preserves_calls() {
        let mut in_str = false;
        let sample_arr = concat!(
            "let forbidden = [\".",
            "unwrap",
            "()\", \".",
            "expect",
            "(\"];"
        );
        assert_eq!(
            strip_rust_string_literals_line(sample_arr, &mut in_str),
            r#"let forbidden = ["", ""];"#
        );
        assert!(!in_str);

        let mut ml = false;
        let line1_src = concat!("\"calls .", "unwrap", "() here \\");
        let line1 = strip_rust_string_literals_line(line1_src, &mut ml);
        assert!(ml);
        assert!(!line1.contains(concat!(".", "unwrap", "()")));
        let line2_src = concat!("still in string .", "expect", "(\\\"x\\\")\"");
        let line2 = strip_rust_string_literals_line(line2_src, &mut ml);
        assert!(!ml);
        assert!(!line2.contains(concat!(".", "expect", "(")));

        let mut real = false;
        let real_src = concat!(
            "let x = foo().",
            "unwrap",
            "(); let ",
            "_ = ",
            "Command",
            "::new(\"ls\");"
        );
        let real_code = strip_rust_string_literals_line(real_src, &mut real);
        assert!(real_code.contains(concat!(".", "unwrap", "()")));
        assert!(real_code.contains(concat!("Command", "::")));
    }

    #[test]
    fn test_quality_audit_blocks_committed_failing_test_and_stale_self_evidence() -> Result<()> {
        let tmp = unique_temp_dir("qa_blocks_fail");
        fs::create_dir_all(tmp.join("crates/demo/src"))?;
        fs::create_dir_all(tmp.join("docs/reports"))?;
        run_git_checked(&tmp, &["init", "-b", "main"])?;
        run_git_checked(&tmp, &["config", "user.email", "test@example.com"])?;
        run_git_checked(&tmp, &["config", "user.name", "Test"])?;
        fs::write(
            tmp.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/demo\"]\n",
        )?;
        fs::write(
            tmp.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(
            tmp.join("crates/demo/src/lib.rs"),
            "#[test]\nfn fails_real() { assert_eq!(1, 2); }\n",
        )?;
        fs::write(
            tmp.join("docs/reports/audit_findings_wt91.json"),
            r#"{"wt_id":"WT-91","terminal_verdict":"ACCEPTED"}"#,
        )?;
        fs::write(
            tmp.join("task_contract.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "work_package_id": "WT-91",
                "task_id": "WT-91",
                "status": "PREPARED_AUTO_CONTRACT",
                "allowed_paths": ["crates/demo/**", "docs/**", "task_contract.json"],
                "allowed_source_files": ["crates/demo/**"],
                "acceptance_criteria": [],
                "behavioral_acs": [{
                    "ac_id": "AC-BEHAVIOR-WT91",
                    "description": "Run tests",
                    "target_file": "crates/demo/**",
                    "verification_command": "cargo test --workspace",
                    "evidence_path": "docs/reports/audit_findings_wt91.json",
                    "evidence_sha256": null
                }]
            }))?,
        )?;
        run_git_checked(&tmp, &["add", "."])?;
        run_git_checked(&tmp, &["commit", "-m", "init with failing test"])?;

        let passed = execute_quality_audit(&tmp, "WT-91")?;
        assert!(
            !passed,
            "failing workspace test must block --audit-quality even with stale report"
        );

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_auto_defect_registry_records_pending_and_resolves_on_reverify() -> Result<()> {
        let tmp = unique_temp_dir("qa_auto_defect");
        fs::create_dir_all(tmp.join("docs/reports"))?;

        let blocked = vec![universal_gates::AuditFinding {
            severity: universal_gates::FindingSeverity::Blocked,
            rule_id: "LOCAL_CLIPPY_STRICT_FAILED".to_string(),
            location: "Cargo.toml".to_string(),
            message: "unused variable `x`".to_string(),
            waiver_ticket: None,
        }];
        let logged = sync_audit_defects_to_registry(
            &tmp,
            "WT-88",
            DefectAuditScope::QualityAudit,
            &blocked,
            &[],
        )?;
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].fix_applied, "PENDING_FIX");
        assert!(logged[0].symptom.contains("LOCAL_CLIPPY_STRICT_FAILED"));

        let still_pending =
            sync_audit_defects_to_registry(&tmp, "WT-88", DefectAuditScope::GateAudit, &[], &[])?;
        assert_eq!(still_pending[0].fix_applied, "PENDING_FIX");

        let resolved = sync_audit_defects_to_registry(
            &tmp,
            "WT-88",
            DefectAuditScope::QualityAudit,
            &[],
            &[],
        )?;
        assert_eq!(resolved.len(), 1);
        assert!(resolved[0].fix_applied.starts_with("RESOLVED_ON_REVERIFY"));

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_reviewer_attestation_gate_maker_checker_and_head_binding() -> Result<()> {
        let tmp = unique_tmp_dir_for_v2_gate("qa_reviewer_gate");
        let vault_dir = tmp.join(".test_vault");
        fs::create_dir_all(&vault_dir)?;
        fs::write(
            vault_dir.join(".vault.key"),
            "qa-reviewer-gate-test-vault-key-32bytes!",
        )?;
        fs::create_dir_all(tmp.join("src"))?;
        fs::create_dir_all(tmp.join("docs/reports"))?;
        run_git_checked(&tmp, &["init", "-b", "main"])?;
        run_git_checked(&tmp, &["config", "user.email", "test@example.com"])?;
        run_git_checked(&tmp, &["config", "user.name", "Test"])?;
        fs::write(tmp.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n")?;
        let contract = serde_json::json!({
            "task_id": "WT-35",
            "work_package_id": "WT-35",
            "risk_lane": "high_risk",
            "allowed_paths": ["src/**", "docs/**"]
        });
        fs::write(
            tmp.join("task_contract.json"),
            serde_json::to_string_pretty(&contract)?,
        )?;
        run_git_checked(&tmp, &["add", "src/lib.rs", "task_contract.json"])?;
        run_git_checked(&tmp, &["commit", "-m", "initial impl"])?;
        let reviewed_sha = run_git_checked(&tmp, &["rev-parse", "HEAD"])?;
        let reviewed_tree = run_git_checked(&tmp, &["rev-parse", "HEAD^{tree}"])?;

        // Missing receipt on high_risk -> fail closed
        let mut errs = Vec::new();
        let st = crate::c3_evaluator::audit_reviewer_attestation_gate_with_vault_root(
            &tmp, "WT-35", "", &vault_dir, &mut errs,
        )?;
        assert_eq!(st, "MISSING_HIGH_RISK");
        assert!(
            errs.iter()
                .any(|e| e.contains("[AUDIT_FAIL: MISSING_REVIEWER_ATTESTATION]"))
        );

        let ok_axis = |cite: &str| crate::c3_evaluator::RubricAxisCheck {
            status: "PASS".to_string(),
            citations: vec![cite.to_string()],
        };
        let passing_rubric = crate::c3_evaluator::AdversarialRubricChecks {
            ssot_cross_layer_parity: ok_axis("src/lib.rs:1"),
            zero_synthetic_and_fallback_audit: ok_axis("src/lib.rs:1"),
            fail_closed_and_auth_boundary: ok_axis("src/lib.rs:1"),
            wiring_and_reachability: ok_axis("src/lib.rs:1"),
            test_non_tautology_and_edge_cases: ok_axis("src/lib.rs:1"),
            spec_and_scope_fidelity: ok_axis("src/lib.rs:1"),
        };

        // Self-review receipt (reviewer_role != C3_ARBITER / same session) -> fail closed
        let receipt_path = tmp.join("docs/reports/reviewer_attestation_wt35.json");
        let mut bad_receipt = crate::c3_evaluator::ReviewerAttestationReceiptV2 {
            schema_version: crate::c3_evaluator::REVIEWER_ATTESTATION_V2_SCHEMA_VERSION.to_string(),
            receipt_type: crate::c3_evaluator::REVIEWER_ATTESTATION_V2_RECEIPT_TYPE.to_string(),
            wt_id: "WT-35".to_string(),
            reviewed_head_sha: reviewed_sha.clone(),
            reviewed_tree_sha: reviewed_tree.clone(),
            maker_model: "gemini-3-pro".to_string(),
            maker_conversation_id: "conv-self-1".to_string(),
            reviewer_role: "MAKER".to_string(),
            reviewer_model: "pro".to_string(),
            reviewer_provider: "claude".to_string(),
            reviewer_session_id: "conv-self-1".to_string(),
            reviewer_transcript_sha256: crate::vault_crypto::compute_sha256_hex(b"self review"),
            cross_model_family: false,
            same_family_fallback_approved: false,
            rubric_checks: passing_rubric.clone(),
            paths_checked: vec!["src/lib.rs".to_string(), "task_contract.json".to_string()],
            p0_p1_findings: Vec::new(),
            p2_deferred_backlog: Vec::new(),
            known_debt_candidates: Vec::new(),
            verdict: crate::c3_evaluator::ReviewerVerdict::Approved,
            issued_at_utc: "2026-12-09T10:00:00Z".to_string(),
            harness_hmac_sha256: String::new(),
        };
        crate::c3_evaluator::sign_reviewer_attestation_v2(&mut bad_receipt, &vault_dir)?;
        fs::write(&receipt_path, serde_json::to_string_pretty(&bad_receipt)?)?;
        let mut errs_self = Vec::new();
        let st_self = crate::c3_evaluator::audit_reviewer_attestation_gate_with_vault_root(
            &tmp,
            "WT-35",
            "",
            &vault_dir,
            &mut errs_self,
        )?;
        assert_eq!(st_self, "INVALID");
        assert!(
            errs_self
                .iter()
                .any(|e| e.contains("[AUDIT_FAIL: REVIEWER_ATTESTATION_INVALID]"))
        );

        // Valid signed independent C3 Arbiter V2 receipt committed as single attestation commit -> PASS
        let mut good_receipt = crate::c3_evaluator::ReviewerAttestationReceiptV2 {
            schema_version: crate::c3_evaluator::REVIEWER_ATTESTATION_V2_SCHEMA_VERSION.to_string(),
            receipt_type: crate::c3_evaluator::REVIEWER_ATTESTATION_V2_RECEIPT_TYPE.to_string(),
            wt_id: "WT-35".to_string(),
            reviewed_head_sha: reviewed_sha,
            reviewed_tree_sha: reviewed_tree,
            maker_model: "gemini-3-pro".to_string(),
            maker_conversation_id: "conv-maker-1".to_string(),
            reviewer_role: "C3_ARBITER".to_string(),
            reviewer_model: "claude-code-c3".to_string(),
            reviewer_provider: "claude".to_string(),
            reviewer_session_id: "c3-claude-fresh-2".to_string(),
            reviewer_transcript_sha256: crate::vault_crypto::compute_sha256_hex(
                b"independent c3 review transcript",
            ),
            cross_model_family: true,
            same_family_fallback_approved: false,
            rubric_checks: passing_rubric,
            paths_checked: vec!["src/lib.rs".to_string(), "task_contract.json".to_string()],
            p0_p1_findings: Vec::new(),
            p2_deferred_backlog: Vec::new(),
            known_debt_candidates: Vec::new(),
            verdict: crate::c3_evaluator::ReviewerVerdict::Approved,
            issued_at_utc: "2026-12-09T10:05:00Z".to_string(),
            harness_hmac_sha256: String::new(),
        };
        crate::c3_evaluator::sign_reviewer_attestation_v2(&mut good_receipt, &vault_dir)?;
        fs::write(&receipt_path, serde_json::to_string_pretty(&good_receipt)?)?;
        run_git_checked(
            &tmp,
            &["add", "docs/reports/reviewer_attestation_wt35.json"],
        )?;
        run_git_checked(&tmp, &["commit", "-m", "chore: c3 attestation"])?;

        let mut errs_ok = Vec::new();
        let st_ok = crate::c3_evaluator::audit_reviewer_attestation_gate_with_vault_root(
            &tmp,
            "WT-35",
            "",
            &vault_dir,
            &mut errs_ok,
        )?;
        assert!(st_ok.starts_with("VERIFIED (C3_ARBITER"));
        assert!(errs_ok.is_empty());

        // Post-review code mutation -> hard-block with [REVIEWER_ATTESTATION_STALE_HEAD]
        fs::write(tmp.join("src/lib.rs"), "pub fn v() -> u32 { 2 }\n")?;
        run_git_checked(&tmp, &["add", "src/lib.rs"])?;
        run_git_checked(&tmp, &["commit", "-m", "feat: post-review mutation"])?;

        let mut errs_stale = Vec::new();
        let st_stale = crate::c3_evaluator::audit_reviewer_attestation_gate_with_vault_root(
            &tmp,
            "WT-35",
            "",
            &vault_dir,
            &mut errs_stale,
        )?;
        assert_eq!(st_stale, "STALE_HEAD");
        assert!(
            errs_stale
                .iter()
                .any(|e| e.contains("[REVIEWER_ATTESTATION_STALE_HEAD]"))
        );

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    fn unique_tmp_dir_for_v2_gate(label: &str) -> PathBuf {
        unique_temp_dir(label)
    }

    #[test]
    fn test_watchdog_token_metrics_and_tail_reader() -> Result<()> {
        let jsonl = concat!(
            "{\"step_index\":1,\"model_usage\":{\"input_tokens\":50000,\"cache_read_tokens\":25000,\"output_tokens\":400,\"model\":\"gemini-4\"}}\n",
            "{\"type\":\"USER_INPUT\",\"content\":\"/compact\"}\n",
            "{\"step_index\":2,\"model_usage\":{\"input_tokens\":12000,\"cache_read_tokens\":6000,\"output_tokens\":150,\"model\":\"gemini-4\"}}\n"
        );
        let (peak, latest, cache, out, model) = parse_watchdog_token_metrics(jsonl);
        assert_eq!(peak, 12_000);
        assert_eq!(latest, 12_000);
        assert_eq!(cache, 6_000);
        assert_eq!(out, 150);
        assert_eq!(model, "gemini-4");

        let tmp = unique_temp_dir("qa_tail_reader");
        fs::create_dir_all(&tmp)?;
        let sample_log = tmp.join("transcript.jsonl");
        fs::write(
            &sample_log,
            "first_very_long_line_that_gets_truncated\nsecond_line\nthird_line\n",
        )?;
        let tail = read_transcript_tail(&sample_log, 28)?;
        assert!(!tail.contains("first_very_long_line"));
        assert!(tail.contains("second_line"));

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_trace_audit_and_candidate_diff_halt_gates() -> Result<()> {
        let tmp = unique_temp_dir("qa_trace_halt");
        fs::create_dir_all(tmp.join("docs/traces"))?;
        run_git_checked(&tmp, &["init", "-b", "main"])?;
        run_git_checked(&tmp, &["config", "user.email", "test@example.com"])?;
        run_git_checked(&tmp, &["config", "user.name", "Test"])?;

        let mut missing_errs = Vec::new();
        audit_trace_file(&tmp, "WT-77", &mut missing_errs)?;
        assert!(
            missing_errs
                .iter()
                .any(|e| e.contains("MISSING_TRACE_FILE"))
        );

        let valid_trace = concat!(
            "# TRACE_WT77\n\n",
            "## [DECISIONS]\n- D-01\n\n",
            "## [DEFECTS_AND_BUGS_FIXED]\n- None\n\n",
            "## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]\n- Clean\n\n",
            "## [FRICTION_TAGS]\n- None\n\n",
            "## [LESSON_CANDIDATES]\n- None\n\n",
            "## [ACCOUNTABILITY_FOOTER]\n- SKIPPED: None\n- UNCHECKED: None\n- RISKS: None\n"
        );
        fs::write(tmp.join("docs/traces/TRACE_WT77.md"), valid_trace)?;
        let mut ok_errs = Vec::new();
        audit_trace_file(&tmp, "WT-77", &mut ok_errs)?;
        assert!(ok_errs.is_empty());

        run_git_checked(&tmp, &["add", "."])?;
        run_git_checked(&tmp, &["commit", "-m", "init trace"])?;
        verify_candidate_diff_and_halt_gates(&tmp)?;

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_ratcheted_legacy_degraded_waiver_prevents_unverified_escalation() -> Result<()> {
        let tmp = unique_temp_dir("qa_ratchet_waiver");
        fs::create_dir_all(tmp.join("docs/reports"))?;

        let waived_findings = vec![
            make_finding(
                universal_gates::FindingSeverity::Verified,
                "LAYER1_PRODUCTION_SAFETY_CLEAN",
                "crates/",
                "Clean on WT diff",
            ),
            universal_gates::AuditFinding {
                severity: universal_gates::FindingSeverity::Degraded,
                rule_id: "FAIL_OPEN_UNWRAP_OR".to_string(),
                location: "crates/legacy/src/lib.rs:42".to_string(),
                message: "Pre-existing legacy unwrap_or outside WT diff".to_string(),
                waiver_ticket: Some("LEGACY_PREEXISTING_OUTSIDE_WT_DIFF".to_string()),
            },
        ];
        let rep =
            universal_gates::finalize_and_write_findings_report(&tmp, "WT-94", waived_findings)?;
        assert_eq!(rep.terminal_verdict, "ACCEPTED_WITH_DEFERRED_FINDINGS");
        assert_eq!(rep.blocked_count, 0);
        assert_eq!(rep.unverified_count, 0);
        assert_eq!(rep.degraded_count, 1);

        let unwaived_findings = vec![
            make_finding(
                universal_gates::FindingSeverity::Verified,
                "LAYER1_PRODUCTION_SAFETY_CLEAN",
                "crates/",
                "Clean",
            ),
            make_finding(
                universal_gates::FindingSeverity::Degraded,
                "FAIL_OPEN_UNWRAP_OR",
                "crates/legacy/src/lib.rs:42",
                "Missing waiver must still escalate to UNVERIFIED",
            ),
        ];
        let rep_fail =
            universal_gates::finalize_and_write_findings_report(&tmp, "WT-95", unwaived_findings)?;
        assert_eq!(rep_fail.terminal_verdict, "BLOCKED");
        assert_eq!(rep_fail.unverified_count, 1);

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_wt48_allowed_path_boundary_rejects_sibling_prefix_collision() {
        assert!(matches_allowed_path_boundary(
            "crates/foo/src/lib.rs",
            "crates/foo/**"
        ));
        assert!(
            !matches_allowed_path_boundary("crates/foobar/src/lib.rs", "crates/foo/**"),
            "crates/foo/** must NOT match sibling directory crates/foobar/"
        );
        assert!(matches_allowed_path_boundary(
            "docs/specs/SPEC_WT48.md",
            "docs/**"
        ));
        assert!(matches_allowed_path_boundary(
            "harness-rust.cmd",
            "harness-rust.cmd"
        ));
        assert!(!matches_allowed_path_boundary(
            "harness-rust.cmd.bak",
            "harness-rust.cmd"
        ));
    }

    #[test]
    fn test_wt54_ac04_real_behavioral_ac_runner_and_worktree_binding_and_empty_allowed()
    -> Result<()> {
        let tmp = unique_temp_dir("wt54_real_ac");
        fs::create_dir_all(tmp.join("docs/reports"))?;

        // 1. Real behavioral command execution PASS (`git --version`)
        let pass_contract = serde_json::json!({
            "work_package_id": "WT-54",
            "status": "LOCKED",
            "allowed_paths": ["crates/**"],
            "acceptance_criteria": [],
            "behavioral_acs": [{
                "ac_id": "AC-BEHAVIOR-WT54-GIT",
                "description": "Execute real git --version command",
                "target_file": "crates/",
                "verification_command": "git --version",
                "expected_exit_code": 0,
                "evidence_path": "docs/reports/ac_git_version.log",
                "evidence_sha256": null
            }]
        });
        fs::write(
            tmp.join("task_contract.json"),
            serde_json::to_string_pretty(&pass_contract)?,
        )?;
        let mut errs = Vec::new();
        let ok =
            audit_execution_contract_and_evidence_executing(&tmp, "WT-54", &mut errs, false, true)?;
        assert!(ok, "Expected real git --version AC to pass, errs={errs:?}");
        let log_content = fs::read_to_string(tmp.join("docs/reports/ac_git_version.log"))?;
        assert!(log_content.contains("EXIT_CODE: 0"));

        // 2. Failing command (exit != expected_exit_code) -> BLOCKED AC_COMMAND_FAILED
        let fail_contract = serde_json::json!({
            "work_package_id": "WT-54",
            "status": "LOCKED",
            "allowed_paths": ["crates/**"],
            "acceptance_criteria": [],
            "behavioral_acs": [{
                "ac_id": "AC-BEHAVIOR-WT54-FAIL",
                "description": "Invalid git subcommand must fail",
                "target_file": "crates/",
                "verification_command": "git definitely-not-a-valid-subcommand-wt54",
                "expected_exit_code": 0,
                "evidence_path": "docs/reports/ac_fail.log",
                "evidence_sha256": null
            }]
        });
        fs::write(
            tmp.join("task_contract.json"),
            serde_json::to_string_pretty(&fail_contract)?,
        )?;
        let mut fail_errs = Vec::new();
        let fail_ok = audit_execution_contract_and_evidence_executing(
            &tmp,
            "WT-54",
            &mut fail_errs,
            false,
            true,
        )?;
        assert!(!fail_ok);
        assert!(fail_errs.iter().any(|e| e.contains("AC_COMMAND_FAILED")));

        // 3. Shell metacharacter injection & path traversal rejected fail-closed
        let inject_res = run_command_with_timeout(&tmp, "git --version; echo injected", 10);
        assert!(inject_res.is_err());
        assert!(validate_safe_relative_evidence_path("../outside.log").is_err());
        assert!(validate_safe_relative_evidence_path("C:\\temp\\escape.log").is_err());

        // 4. status=VERIFIED with missing evidence_sha256 -> BLOCKED AC_EVIDENCE_HASH_MISSING
        let missing_hash_contract = serde_json::json!({
            "work_package_id": "WT-54",
            "status": "LOCKED",
            "allowed_paths": ["crates/**"],
            "acceptance_criteria": [],
            "behavioral_acs": [{
                "ac_id": "AC-BEHAVIOR-WT54-NOHASH",
                "description": "VERIFIED without hash must block",
                "target_file": "crates/",
                "verification_command": "git --version",
                "expected_exit_code": 0,
                "status": "VERIFIED",
                "evidence_path": "docs/reports/ac_git_version.log",
                "evidence_sha256": null
            }]
        });
        fs::write(
            tmp.join("task_contract.json"),
            serde_json::to_string_pretty(&missing_hash_contract)?,
        )?;
        let mut hash_errs = Vec::new();
        let hash_ok = audit_execution_contract_and_evidence_executing(
            &tmp,
            "WT-54",
            &mut hash_errs,
            false,
            true,
        )?;
        assert!(!hash_ok);
        assert!(
            hash_errs
                .iter()
                .any(|e| e.contains("AC_EVIDENCE_HASH_MISSING"))
        );

        // 5. Symmetric empty allowed_paths check & worktree_binding validation
        let empty_scope_err =
            validate_candidate_allowed_paths(true, &[], &["crates/foo/src/lib.rs".to_string()]);
        assert!(empty_scope_err.is_err());
        assert!(
            empty_scope_err
                .err()
                .unwrap_or_default()
                .contains("EMPTY_ALLOWED_PATHS_FORBIDDEN")
        );

        // WT-74B R2: Exempt runtime auto-synced lockfile and flat .agents/ast_rules/*.yml|.yaml while blocking traversal/nested/non-YAML
        let narrow_allowed = vec!["crates/foo/**".to_string()];
        assert!(
            validate_candidate_allowed_paths(
                true,
                &narrow_allowed,
                &[
                    ".agents/harness_runtime_lock.json".to_string(),
                    ".agents/ast_rules/no_silent_ok_unwrap_or_default.yml".to_string(),
                    r".agents\ast_rules\custom_rule.YAML".to_string(),
                ]
            )
            .is_ok()
        );
        for forbidden_rel in [
            ".agents/ast_rules/nested/evil.yml",
            ".agents/ast_rules/../rules/escape.yml",
            ".agents/ast_rules/evil.rs",
            ".agents/ast_rules/.yml",
            ".agents/rules/maker_checker_policy.md",
            "configs/gates/ast_rules/legacy.yml",
        ] {
            assert!(
                validate_candidate_allowed_paths(true, &narrow_allowed, &[forbidden_rel.into()])
                    .is_err(),
                "must reject `{forbidden_rel}` outside allowed_paths"
            );
        }

        let valid_wb = serde_json::json!({
            "worktree_root": "D:/harness-flow/.worktrees/wt54-test",
            "branch_name": "feat/wt54-test",
            "base_commit_sha": "770b618"
        });
        assert!(validate_worktree_binding(&tmp, &valid_wb).is_ok());

        let bad_wb = serde_json::json!({
            "worktree_root": "../escape",
            "branch_name": "feat/wt54-test",
            "base_commit_sha": "not-hex"
        });
        assert!(validate_worktree_binding(&tmp, &bad_wb).is_err());

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_wt62a_main_release_commit_and_ssot_bump_halt_gates() -> Result<()> {
        let diff_bump = concat!(
            "@@ -20,1 +20,1 @@ fn test_nextest_pin()\n",
            "-        assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.150\");\n",
            "+        assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.152\");\n",
        );
        let bumps = vec![ApprovedSsotVersionBump {
            from: "\"0.9.150\"".to_string(),
            to: "\"0.9.152\"".to_string(),
        }];
        let base_prod = std::collections::BTreeSet::from([1usize, 2, 3]);
        assert!(
            find_disallowed_test_assertion_mutations(diff_bump, false, &base_prod, &bumps)
                .is_empty()
        );
        assert_eq!(
            find_disallowed_test_assertion_mutations(diff_bump, false, &base_prod, &[]).len(),
            1
        );
        let diff_weakened = concat!(
            "@@ -20,1 +20,1 @@ fn test_nextest_pin()\n",
            "-        assert_eq!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.150\");\n",
            "+        assert_ne!(NAUTILUS_PINNED_NEXTEST_VERSION, \"0.9.152\");\n",
        );
        assert_eq!(
            find_disallowed_test_assertion_mutations(diff_weakened, false, &base_prod, &bumps)
                .len(),
            1
        );

        let tmp = std::env::temp_dir().join(format!("wt62a_main_release_{}", std::process::id()));
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        fs::create_dir_all(&tmp)?;
        assert!(
            Command::new("git")
                .current_dir(&tmp)
                .args(["init", "-q", "-b", "main"])
                .status()?
                .success()
        );
        assert!(
            Command::new("git")
                .current_dir(&tmp)
                .args(["config", "user.email", "wt62a@local.test"])
                .status()?
                .success()
        );
        assert!(
            Command::new("git")
                .current_dir(&tmp)
                .args(["config", "user.name", "WT62A"])
                .status()?
                .success()
        );
        fs::write(tmp.join("README.md"), "# base\n")?;
        assert!(
            Command::new("git")
                .current_dir(&tmp)
                .args(["add", "README.md"])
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
        let rel_dir = tmp.join("bin/releases/NRH-1.5.16");
        fs::create_dir_all(&rel_dir)?;
        let exe_bytes = b"MZ-test-bin";
        let exe_hash = crate::vault_crypto::compute_fnv1a64_hex(exe_bytes);
        fs::write(rel_dir.join("nautilus-rust-harness.exe"), exe_bytes)?;
        fs::write(
            rel_dir.join("runtime_manifest.json"),
            format!(
                r#"{{"release_id":"NRH-1.5.16","binary_name":"nautilus-rust-harness.exe","binary_size_bytes":{},"binary_fnv1a64":"{exe_hash}","verification_status":"SLSA_LEVEL_3_VERIFIED"}}"#,
                exe_bytes.len()
            ),
        )?;
        fs::write(
            rel_dir.join("runtime_manifest.fnv1a64"),
            format!("{exe_hash}  nautilus-rust-harness.exe"),
        )?;
        let rel_files = vec![
            ".agents/harness_runtime_lock.json".to_string(),
            "bin/releases/NRH-1.5.16/nautilus-rust-harness.exe".to_string(),
            "bin/releases/NRH-1.5.16/runtime_manifest.json".to_string(),
            "bin/releases/NRH-1.5.16/runtime_manifest.fnv1a64".to_string(),
            "docs/reports/rust_binary_release_manifest.json".to_string(),
            "harness/config/rust_runtime_registry.json".to_string(),
        ];
        assert!(is_verified_main_release_commit(&tmp, &rel_files));
        // End-to-end: staged authorized main release commit passes verify_candidate_diff_and_halt_gates
        assert!(
            Command::new("git")
                .current_dir(&tmp)
                .args(["add", "bin/releases/NRH-1.5.16"])
                .status()?
                .success()
        );
        assert!(verify_candidate_diff_and_halt_gates(&tmp).is_ok());

        // Non-git directory MUST fail closed with Err in verify_candidate_diff_and_halt_gates
        let non_git =
            std::env::temp_dir().join(format!("wt62a_non_git_halt_gate_{}", std::process::id()));
        if non_git.exists() {
            fs::remove_dir_all(&non_git)?;
        }
        fs::create_dir_all(&non_git)?;
        assert!(verify_candidate_diff_and_halt_gates(&non_git).is_err());
        cleanup_temp_dir(&non_git);

        fs::write(
            rel_dir.join("runtime_manifest.fnv1a64"),
            "ffffffffffffffff  nautilus-rust-harness.exe",
        )?;
        assert!(!is_verified_main_release_commit(&tmp, &rel_files));

        fs::write(
            rel_dir.join("runtime_manifest.fnv1a64"),
            format!("{exe_hash}  nautilus-rust-harness.exe"),
        )?;
        // Tampered on-disk exe bytes MUST fail closed even when JSON/fnv sidecars agree
        fs::write(rel_dir.join("nautilus-rust-harness.exe"), b"MZ-tampered")?;
        assert!(!is_verified_main_release_commit(&tmp, &rel_files));
        fs::write(rel_dir.join("nautilus-rust-harness.exe"), exe_bytes)?;
        assert!(is_verified_main_release_commit(&tmp, &rel_files));

        // Malformed approved_ssot_version_bumps in task_contract.json MUST fail closed with CONTRACT_SCHEMA_INVALID
        let bad_contract_repo =
            std::env::temp_dir().join(format!("wt62b_bad_bumps_contract_{}", std::process::id()));
        if bad_contract_repo.exists() {
            fs::remove_dir_all(&bad_contract_repo)?;
        }
        fs::create_dir_all(&bad_contract_repo)?;
        assert!(
            Command::new("git")
                .current_dir(&bad_contract_repo)
                .args(["init", "-q", "-b", "feat/test"])
                .status()?
                .success()
        );
        fs::write(
            bad_contract_repo.join("task_contract.json"),
            r#"{"allowed_paths":["README.md"],"approved_ssot_version_bumps":"not-an-array"}"#,
        )?;
        fs::write(bad_contract_repo.join("README.md"), "# dirty\n")?;
        let bad_err = verify_candidate_diff_and_halt_gates(&bad_contract_repo)
            .unwrap_err()
            .to_string();
        assert!(bad_err.contains("CONTRACT_SCHEMA_INVALID"));
        cleanup_temp_dir(&bad_contract_repo);
        assert!(
            Command::new("git")
                .current_dir(&tmp)
                .args(["checkout", "-q", "-b", "feat/wt62a-test"])
                .status()?
                .success()
        );
        assert!(!is_verified_main_release_commit(&tmp, &rel_files));

        assert!(
            Command::new("git")
                .current_dir(&tmp)
                .args(["checkout", "-q", "main"])
                .status()?
                .success()
        );
        fs::remove_file(rel_dir.join("nautilus-rust-harness.exe"))?;
        assert!(!is_verified_main_release_commit(&tmp, &rel_files));

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_wt76a_sync_audit_defects_stamps_stage_and_bucket_for_shift_left() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "harness_wt76a_qa_stage_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir_all(tmp.join("docs/reports"))?;

        let findings = vec![
            make_finding(
                universal_gates::FindingSeverity::Blocked,
                "AST_FAIL_OPEN_SAFETY",
                "crates/a/src/lib.rs:10",
                "fail open unwrap".to_string(),
            ),
            make_finding(
                universal_gates::FindingSeverity::Blocked,
                "MUTATION_KILL_RATE_BELOW_THRESHOLD",
                "crates/",
                "kill rate 70%".to_string(),
            ),
            make_finding(
                universal_gates::FindingSeverity::Blocked,
                "CONTRACT_EVIDENCE_FAILED",
                "reports/ac.json",
                "ac failed".to_string(),
            ),
        ];
        let qa_entries = sync_audit_defects_to_registry(
            &tmp,
            "WT-76A",
            DefectAuditScope::QualityAudit,
            &findings,
            &[],
        )?;
        assert_eq!(qa_entries.len(), 3);
        assert_eq!(qa_entries[0].detected_stage.as_deref(), Some("PRE_COMMIT"));
        assert!(qa_entries[0].root_cause_bucket.is_some());
        assert_eq!(
            qa_entries[0].root_cause_bucket.as_deref(),
            Some("FAIL_OPEN")
        );
        assert_eq!(
            qa_entries[1].detected_stage.as_deref(),
            Some("MUTATION_GATE")
        );
        assert_eq!(
            qa_entries[1].root_cause_bucket.as_deref(),
            Some("GOVERNANCE")
        );
        assert_eq!(qa_entries[2].detected_stage.as_deref(), Some("LOCAL_AUDIT"));
        assert_eq!(
            qa_entries[2].root_cause_bucket.as_deref(),
            Some("GOVERNANCE")
        );

        let cp_entries = sync_audit_defects_to_registry(
            &tmp,
            "WT-76A",
            DefectAuditScope::GateAudit,
            &[],
            &["[PREFLIGHT_SPEC_HASH_DRIFT] spec changed".to_string()],
        )?;
        let pre_seal = cp_entries
            .iter()
            .find(|d| d.symptom.contains("PREFLIGHT_SPEC_HASH_DRIFT"))
            .expect("pre_seal entry");
        assert_eq!(pre_seal.detected_stage.as_deref(), Some("PRE_SEAL"));
        assert!(pre_seal.root_cause_bucket.is_some());
        assert_eq!(pre_seal.root_cause_bucket.as_deref(), Some("SSOT_DRIFT"));

        // Shift-Left metrics must credit PRE_COMMIT + LOCAL_AUDIT + PRE_SEAL (3/4 = 0.75)
        let metrics = crate::telemetry_soak_gate::compute_shift_left_metrics(&cp_entries);
        assert_eq!(metrics.unclassified_defects, 0);
        assert_eq!(metrics.left_caught_defects, 3);
        assert!((metrics.left_catch_ratio - 0.75).abs() < 1e-9);

        // Legacy entry with None stage/bucket gets backfilled when re-observed
        let mut legacy = load_defect_registry(&tmp);
        legacy[0].detected_stage = None;
        legacy[0].root_cause_bucket = None;
        save_defect_registry(&tmp, &legacy)?;
        let refreshed = sync_audit_defects_to_registry(
            &tmp,
            "WT-76A",
            DefectAuditScope::QualityAudit,
            &findings[..1],
            &[],
        )?;
        assert_eq!(refreshed[0].detected_stage.as_deref(), Some("PRE_COMMIT"));
        assert!(refreshed[0].root_cause_bucket.is_some());
        assert_eq!(refreshed[0].root_cause_bucket.as_deref(), Some("FAIL_OPEN"));

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_wt77a_attestation_only_audit_reuse_and_no_cache_invalidation() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt77a_audit_reuse_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(77)
        ));
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        fs::create_dir_all(tmp.join("crates/demo/src"))?;
        fs::create_dir_all(tmp.join("docs/reports"))?;
        fs::create_dir_all(tmp.join("docs/traces"))?;
        fs::write(
            tmp.join("crates/demo/src/lib.rs"),
            "pub fn v() -> i32 { 1 }\n",
        )?;
        fs::write(tmp.join("docs/traces/TRACE_WT77A.md"), "# TRACE\n")?;
        let ac_log = "running 1 test\ntest t_v ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        fs::write(tmp.join("docs/reports/ac_behavior_wt77a.log"), ac_log)?;

        let run_git = |args: &[&str]| -> Result<()> {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&tmp)
                .args(args)
                .output()?;
            if !out.status.success() {
                anyhow::bail!("git {args:?} failed");
            }
            Ok(())
        };
        run_git(&["init", "-b", "main"])?;
        run_git(&["config", "user.email", "wt77a@test"])?;
        run_git(&["config", "user.name", "WT77A"])?;
        run_git(&[
            "add",
            "crates/demo/src/lib.rs",
            "docs/traces/TRACE_WT77A.md",
        ])?;
        run_git(&["commit", "-m", "init code and trace"])?;

        // Persist cold audit receipt at current HEAD
        crate::git_worktree::save_verified_audit_reuse(
            &tmp,
            "WT-77A",
            &["t_v".to_string()],
            ac_log,
            true,
        )?;

        // 1. Commit ONLY reviewer_attestation_wt77a.json -> reuse HIT
        fs::write(
            tmp.join("docs/reports/reviewer_attestation_wt77a.json"),
            "{\"verdict\":\"APPROVED\"}\n",
        )?;
        run_git(&["add", "docs/reports/reviewer_attestation_wt77a.json"])?;
        run_git(&["commit", "-m", "chore: reviewer attestation only"])?;
        assert!(
            crate::git_worktree::try_load_verified_audit_reuse_with_no_cache(
                &tmp,
                "WT-77A",
                &["t_v".to_string()],
                false,
            )
            .is_some(),
            "attestation-only commit must hit audit reuse"
        );

        // 2. HARNESS_AUDIT_NO_CACHE override -> cache MISS
        assert!(
            crate::git_worktree::try_load_verified_audit_reuse_with_no_cache(
                &tmp,
                "WT-77A",
                &["t_v".to_string()],
                true,
            )
            .is_none(),
            "no_cache_override must force cold audit"
        );

        // 3. Single-byte tamper in docs/reports/ac_behavior_wt77a.log -> cache MISS, restore -> HIT
        fs::write(tmp.join("docs/reports/ac_behavior_wt77a.log"), "tampered\n")?;
        assert!(
            crate::git_worktree::try_load_verified_audit_reuse_with_no_cache(
                &tmp,
                "WT-77A",
                &["t_v".to_string()],
                false,
            )
            .is_none(),
            "ac_behavior log tamper must invalidate reuse"
        );
        fs::write(tmp.join("docs/reports/ac_behavior_wt77a.log"), ac_log)?;

        // 4. Single-byte edit to TRACE_WT77A.md -> cache MISS, restore -> HIT
        fs::write(tmp.join("docs/traces/TRACE_WT77A.md"), "# TRACE!\n")?;
        assert!(
            crate::git_worktree::try_load_verified_audit_reuse_with_no_cache(
                &tmp,
                "WT-77A",
                &["t_v".to_string()],
                false,
            )
            .is_none(),
            "1-byte TRACE edit must invalidate reuse"
        );
        fs::write(tmp.join("docs/traces/TRACE_WT77A.md"), "# TRACE\n")?;

        // 5. Single-byte edit to Rust source -> cache MISS
        fs::write(
            tmp.join("crates/demo/src/lib.rs"),
            "pub fn v() -> i32 { 2 }\n",
        )?;
        assert!(
            crate::git_worktree::try_load_verified_audit_reuse_with_no_cache(
                &tmp,
                "WT-77A",
                &["t_v".to_string()],
                false,
            )
            .is_none(),
            "1-byte Rust source edit must invalidate reuse"
        );

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_wt77b_stage1_shift_left_and_pre_c3_fast_verdict() -> Result<()> {
        use crate::git_worktree::{
            STAGE1_TASK_CONTRACT_MAX_BYTES, evaluate_stage1_shift_left_halt_details,
            finalize_quality_audit_verdict,
        };
        let tmp = unique_temp_dir("qa_wt77b_stage1");
        for d in [
            ".agents/rules",
            "configs/gates",
            "crates/demo/src",
            "docs/reports",
        ] {
            fs::create_dir_all(tmp.join(d))?;
        }
        let wr = |p: &str, b: &str| fs::write(tmp.join(p), b);
        let eval = |sz, wt| evaluate_stage1_shift_left_halt_details(&tmp, sz, wt);

        assert!(
            evaluate_stage1_shift_left_halt_details(
                &tmp,
                Some(STAGE1_TASK_CONTRACT_MAX_BYTES),
                None
            )?
            .is_none()
        );
        let (title_sz, msgs_sz) =
            eval(Some(STAGE1_TASK_CONTRACT_MAX_BYTES + 1), None)?.expect("sz");
        assert_eq!(title_sz, "STAGE 1 - CONTRACT SIZE EXCEEDED");
        assert!(msgs_sz[0].contains("STAGE1_CONTRACT_SIZE_EXCEEDED"));

        wr(".agents/rules/bad.md", "# Missing frontmatter\n")?;
        let (title_fm, msgs_fm) = eval(Some(128), None)?.expect("fm");
        assert_eq!(title_fm, "STAGE 1 - RULE SILENT-DROP FRONTMATTER INVALID");
        assert!(msgs_fm[0].contains("RULE_SILENT_DROP_FRONTMATTER_INVALID"));
        wr(
            ".agents/rules/bad.md",
            "---\ntrigger: always_on\n---\n# Valid\n",
        )?;
        assert!(evaluate_stage1_shift_left_halt_details(&tmp, Some(128), None)?.is_none());

        wr(
            "configs/gates/harness_invariants.json",
            r#"{"schema_version":"1.0.0","forbidden_patterns":[{"rule_id":"STAGE1-TEST-BAN","scope":"production_only","file_path_contains":[],"exclude_path_contains":[],"contains_all_tokens":["FORBIDDEN_TOKEN_77B"],"severity":"BLOCKED","waiver_ticket":null,"message":"No forbidden token"}]}"#,
        )?;
        wr(
            "crates/demo/src/lib.rs",
            "pub fn bad() { let _ = \"FORBIDDEN_TOKEN_77B\"; }\n",
        )?;
        let (title_inv, msgs_inv) = eval(Some(128), None)?.expect("inv");
        assert_eq!(title_inv, "STAGE 1 - HARNESS INVARIANT VIOLATION");
        assert!(msgs_inv[0].contains("STAGE1-TEST-BAN"));
        wr("crates/demo/src/lib.rs", "pub fn clean() -> i32 { 42 }\n")?;
        assert!(evaluate_stage1_shift_left_halt_details(&tmp, Some(128), None)?.is_none());

        let mut ok_rep = universal_gates::finalize_and_write_findings_report(
            &tmp,
            "WT-77B",
            vec![make_finding(
                universal_gates::FindingSeverity::Verified,
                "MUTATION_DEFERRED_FOR_PRE_C3_FAST",
                "WT:WT-77B",
                "deferred",
            )],
        )?;
        assert!(finalize_quality_audit_verdict(
            &tmp,
            "WT-77B",
            true,
            &mut ok_rep
        )?);
        assert_eq!(ok_rep.terminal_verdict, "PRE_C3_FAST_PASSED");
        assert!(!crate::git_worktree::should_persist_audit_reuse_receipt(
            true,
            &ok_rep.terminal_verdict,
            ok_rep.blocked_count,
            ok_rep.unverified_count,
        ));
        let persisted = fs::read_to_string(tmp.join("docs/reports/audit_findings_wt77b.json"))?;
        assert!(persisted.contains("\"PRE_C3_FAST_PASSED\""));

        let mut blk_rep = universal_gates::finalize_and_write_findings_report(
            &tmp,
            "WT-77B",
            vec![make_finding(
                universal_gates::FindingSeverity::Blocked,
                "SOME_ERR",
                "crates/demo/src/lib.rs",
                "blocked",
            )],
        )?;
        assert!(!finalize_quality_audit_verdict(
            &tmp,
            "WT-77B",
            true,
            &mut blk_rep
        )?);
        assert_eq!(blk_rep.terminal_verdict, "BLOCKED");

        assert!(
            evaluate_stage1_shift_left_halt_details(&tmp, Some(128), Some("WT-77B"))?.is_some()
        );
        assert!(evaluate_stage1_shift_left_halt_details(&tmp, Some(128), Some("WT-"))?.is_some());
        assert!(
            evaluate_stage1_shift_left_halt_details(&tmp, Some(128), Some("../evil"))?.is_some()
        );
        let (title_id, msgs_id) = eval(Some(128), Some("../evil"))?.expect("id");
        assert_eq!(title_id, "STAGE 1 - INVALID WORKTREE CONTRACT ID");
        assert!(msgs_id[0].contains("STAGE1_INVALID_WT_ID"));

        for a in [
            &["init", "-b", "main"][..],
            &["config", "user.email", "t@e.com"],
            &["config", "user.name", "T"],
            &["add", "."],
            &["commit", "-m", "init"],
            &["checkout", "-b", "feat/wt77b-oversized"],
        ] {
            run_git_checked(&tmp, a)?;
        }
        wr(
            "crates/demo/src/lib.rs",
            &format!("// {}\n", "a".repeat(130_000)),
        )?;
        run_git_checked(&tmp, &["add", "crates/demo/src/lib.rs"])?;
        let (title_c3, msgs_c3) = eval(Some(128), Some("WT-77B"))?.expect("c3");
        assert_eq!(title_c3, "STAGE 1 - C3 BUNDLE PROD TRUNCATED");
        assert!(msgs_c3[0].contains("C3_BUNDLE_PROD_TRUNCATED"));

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_wt78a_red_line2_base_only_diff_allows_intra_wt_refactor_blocks_base_mutation()
    -> Result<()> {
        let tmp = unique_temp_dir("wt78a_rl2_base");
        let test_rel = "tests/sample_test.rs";
        fs::create_dir_all(tmp.join("tests"))?;
        fs::write(
            tmp.join(test_rel),
            "#[test]\nfn base_t() {\n    assert_eq!(1, 1);\n}\n",
        )?;
        for a in [
            &["init", "-b", "main"][..],
            &["config", "user.email", "t@e.com"],
            &["config", "user.name", "T"],
            &["add", "."],
            &["commit", "-m", "base"],
            &["checkout", "-b", "feat/wt78a-rl2"],
        ] {
            run_git_checked(&tmp, a)?;
        }
        // Commit 1 in WT adds a new test assertion
        fs::write(
            tmp.join(test_rel),
            "#[test]\nfn base_t() {\n    assert_eq!(1, 1);\n}\n#[test]\nfn new_wt_t() {\n    assert_eq!(2, 2);\n}\n",
        )?;
        run_git_checked(&tmp, &["add", "."])?;
        run_git_checked(&tmp, &["commit", "-m", "wt commit 1"])?;
        let base_ref =
            universal_gates::resolve_git_branch_base(&tmp).expect("resolve base merge-base");

        // Refactoring the NEW WT assertion (while keeping base_t untouched) must NOT false-block
        fs::write(
            tmp.join(test_rel),
            "#[test]\nfn base_t() {\n    assert_eq!(1, 1);\n}\n#[test]\nfn new_wt_t() {\n    assert_eq!(1 + 1, 2);\n}\n",
        )?;
        assert!(
            crate::git_worktree::find_red_line2_disallowed_mutations_against_base(
                &tmp,
                &base_ref,
                test_rel,
                true,
                &BTreeSet::new(),
                &[],
            )?
            .is_none(),
            "refactoring a new test added in the same WT must not false-block Red Line #2"
        );

        // Mutating a PRE-EXISTING base assertion in working tree MUST be blocked
        fs::write(
            tmp.join(test_rel),
            "#[test]\nfn base_t() {\n    assert_eq!(1, 999);\n}\n#[test]\nfn new_wt_t() {\n    assert_eq!(1 + 1, 2);\n}\n",
        )?;
        let hit_wt = crate::git_worktree::find_red_line2_disallowed_mutations_against_base(
            &tmp,
            &base_ref,
            test_rel,
            true,
            &BTreeSet::new(),
            &[],
        )?;
        assert!(
            hit_wt
                .as_deref()
                .is_some_and(|s| s.contains("assert_eq!(1, 1)")),
            "mutating pre-existing base assertion must block: {hit_wt:?}"
        );

        // Staging the bad mutation and reverting only working tree MUST still be blocked by --cached
        run_git_checked(&tmp, &["add", test_rel])?;
        fs::write(
            tmp.join(test_rel),
            "#[test]\nfn base_t() {\n    assert_eq!(1, 1);\n}\n#[test]\nfn new_wt_t() {\n    assert_eq!(1 + 1, 2);\n}\n",
        )?;
        let hit_staged = crate::git_worktree::find_red_line2_disallowed_mutations_against_base(
            &tmp,
            &base_ref,
            test_rel,
            true,
            &BTreeSet::new(),
            &[],
        )?;
        assert!(
            hit_staged
                .as_deref()
                .is_some_and(|s| s.contains("assert_eq!(1, 1)")),
            "staged-only mutation of base assertion must block: {hit_staged:?}"
        );

        // Fail-closed: invalid base_ref causing git diff failure must return Err
        let bad_base_err = crate::git_worktree::find_red_line2_disallowed_mutations_against_base(
            &tmp,
            "nonexistent-base-ref-wt78a",
            test_rel,
            true,
            &BTreeSet::new(),
            &[],
        );
        assert!(
            bad_base_err.is_err(),
            "git diff failure on invalid base_ref must fail-closed: {bad_base_err:?}"
        );

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_wt78a_hooks_fail_closed_stop_catch_and_bypass_blocks() -> Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let stop_hook = repo_root.join(".agents/hooks/stop_verify_gate.ps1");
        let pre_hook = repo_root.join(".agents/hooks/pre_tool_guard.ps1");
        let stop_src = fs::read_to_string(&stop_hook)?;
        let pre_src = fs::read_to_string(&pre_hook)?;
        assert!(stop_src.contains("STOP_GATE_INTERNAL_ERROR"));
        assert!(pre_src.contains("SHELL_ENCODED_BYPASS_FORBIDDEN"));
        assert!(pre_src.contains("core\\.hooksPath"));

        #[cfg(windows)]
        {
            let run_ps = |script: &Path,
                          extra_args: &[&str],
                          stdin_body: &str|
             -> Result<serde_json::Value> {
                let mut cmd = Command::new("powershell");
                cmd.args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    script.to_str().unwrap_or(""),
                ]);
                cmd.args(extra_args);
                let mut child = cmd
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()?;
                if let Some(mut stdin) = child.stdin.take() {
                    std::io::Write::write_all(&mut stdin, stdin_body.as_bytes())?;
                }
                let out = child.wait_with_output()?;
                anyhow::ensure!(
                    out.status.success(),
                    "hook exited non-zero: stderr={}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let raw = String::from_utf8_lossy(&out.stdout);
                Ok(serde_json::from_str(raw.trim())?)
            };

            // 1. Malformed JSON into stop_verify_gate.ps1 must fail-closed (`continue` + STOP_GATE_INTERNAL_ERROR)
            let stop_bad = run_ps(&stop_hook, &[], "{not-valid-json")?;
            assert_eq!(stop_bad["decision"], "continue");
            assert!(
                stop_bad["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("STOP_GATE_INTERNAL_ERROR")),
                "stop_bad={stop_bad}"
            );

            // 2. pre_tool_guard.ps1 must deny core.hooksPath & PowerShell -Enc bypasses, and allow -ExecutionPolicy
            let mk_cmd = |cmd_str: &str| -> String {
                serde_json::json!({
                    "tool_name": "run_command",
                    "tool_input": { "CommandLine": cmd_str }
                })
                .to_string()
            };
            for (bad_cmd, expected_code) in [
                (
                    "git -c core.hooksPath=/dev/null commit -m bypass",
                    "GIT_HOOK_BYPASS_FORBIDDEN",
                ),
                (
                    "git -ccore.hooksPath=/dev/null commit -m bypass",
                    "GIT_HOOK_BYPASS_FORBIDDEN",
                ),
                (
                    "git config core.hooksPath /tmp/empty",
                    "GIT_HOOK_BYPASS_FORBIDDEN",
                ),
                (
                    "powershell -NoProfile -Enc SQBuAHYAbwBrAGUALQBFAA==",
                    "SHELL_ENCODED_BYPASS_FORBIDDEN",
                ),
                (
                    "powershell -ec ZQBjAGgAbwAgADEA",
                    "SHELL_ENCODED_BYPASS_FORBIDDEN",
                ),
                (
                    "pwsh -e SQBuAHYAbwBrAGUALQBFAA==",
                    "SHELL_ENCODED_BYPASS_FORBIDDEN",
                ),
            ] {
                let res = run_ps(&pre_hook, &["-AntigravityJson"], &mk_cmd(bad_cmd))?;
                assert_eq!(res["decision"], "deny", "must deny `{bad_cmd}`: {res}");
                assert!(
                    res["reason"]
                        .as_str()
                        .is_some_and(|r| r.contains(expected_code)),
                    "wrong code for `{bad_cmd}`: {res}"
                );
            }
            for ok_cmd in [
                "powershell -NoProfile -ExecutionPolicy Bypass -Command \"Write-Host ok\"",
                "git config --get core.hooksPath",
            ] {
                let ok_res = run_ps(&pre_hook, &["-AntigravityJson"], &mk_cmd(ok_cmd))?;
                assert_eq!(
                    ok_res["decision"], "allow",
                    "safe command `{ok_cmd}` must remain allowed: {ok_res}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn test_wt78b_defect_stage_backfill_on_all_entries_and_no_mock_prod_bypass() -> Result<()> {
        let tmp = unique_temp_dir("wt78b_qa_backfill_mock");
        fs::create_dir_all(tmp.join("docs/reports"))?;

        // 1. REQ-WT78B-01: Legacy entries for wt_id without detected_stage/root_cause_bucket are backfilled even when findings=[]
        let seeded = vec![
            DefectRegistryEntry {
                wt_id: "WT-78B".to_string(),
                failure_signature_hash: "sig_qa_1".to_string(),
                attempt_count: 1,
                symptom: "[AST_FAIL_OPEN_SAFETY] fail open in prod".to_string(),
                root_cause: "Quality gate `AST_FAIL_OPEN_SAFETY` failed at `crates/a.rs:1`."
                    .to_string(),
                fix_applied: "RESOLVED_ON_REVERIFY".to_string(),
                lesson_candidate: "fix".to_string(),
                detected_stage: None,
                root_cause_bucket: None,
            },
            DefectRegistryEntry {
                wt_id: "WT-78B".to_string(),
                failure_signature_hash: "sig_gate_2".to_string(),
                attempt_count: 1,
                symptom: "[PREFLIGHT_SPEC_HASH_DRIFT] drift".to_string(),
                root_cause: "Lifecycle gate `PREFLIGHT_SPEC_HASH_DRIFT` failed at `close-prepare`."
                    .to_string(),
                fix_applied: "RESOLVED_ON_REVERIFY".to_string(),
                lesson_candidate: "fix".to_string(),
                detected_stage: None,
                root_cause_bucket: None,
            },
        ];
        save_defect_registry(&tmp, &seeded)?;

        let backfilled = sync_audit_defects_to_registry(
            &tmp,
            "WT-78B",
            DefectAuditScope::QualityAudit,
            &[],
            &[],
        )?;
        assert_eq!(backfilled.len(), 2);
        assert_eq!(backfilled[0].detected_stage.as_deref(), Some("PRE_COMMIT"));
        assert_eq!(
            backfilled[0].root_cause_bucket.as_deref(),
            Some("FAIL_OPEN")
        );
        assert_eq!(backfilled[1].detected_stage.as_deref(), Some("PRE_SEAL"));
        assert_eq!(
            backfilled[1].root_cause_bucket.as_deref(),
            Some("SSOT_DRIFT")
        );
        let reloaded = load_defect_registry(&tmp);
        assert!(
            reloaded
                .iter()
                .all(|d| d.detected_stage.is_some() && d.root_cause_bucket.is_some())
        );

        // 2. REQ-WT78B-04: A production file with `mock` in its name must NOT bypass Layer 1 naked unwrap scanner
        fs::create_dir_all(tmp.join("crates/demo/src"))?;
        fs::write(
            tmp.join("crates/demo/src/mock_gateway.rs"),
            "pub fn bad(x: Option<i32>) -> i32 { x.unwrap() }\n",
        )?;
        let out = execute_quality_audit_with_mode(&tmp, "WT-78B", &[], None, true)?;
        assert!(!out.passed);
        let findings_raw = fs::read_to_string(tmp.join("docs/reports/audit_findings_wt78b.json"))?;
        assert!(
            findings_raw.contains("UNSLOP_NAKED_UNWRAP_OR_EXPECT")
                && findings_raw.contains("mock_gateway.rs"),
            "Production mock_gateway.rs must be scanned for naked unwrap(): {findings_raw}"
        );

        cleanup_temp_dir(&tmp);
        Ok(())
    }

    #[test]
    fn test_wt80c_lint2_destructive_command_prod_only_scope() -> Result<()> {
        let tmp = unique_temp_dir("wt80c_lint2");
        let tokens = [
            concat!("DROP ", "TABLE"),
            concat!("DROP ", "DATABASE"),
            concat!("TRUNCATE ", "TABLE"),
            concat!("FLUSH", "ALL"),
            concat!("FLUSH", "DB"),
        ];

        // 1. Inline #[cfg(test)] module + /tests/ integration file with all 5 destructive tokens MUST pass (0 violations)
        let safe_root = tmp.join("safe_repo");
        fs::create_dir_all(safe_root.join("crates/demo/src"))?;
        fs::create_dir_all(safe_root.join("crates/demo/tests"))?;
        let mut inline_body = String::from(
            "pub fn ok_prod() -> usize { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn fixture() {\n",
        );
        let mut integ_body = String::from("#[test]\nfn integ_fixture() {\n");
        for (i, tok) in tokens.iter().enumerate() {
            inline_body.push_str(&format!("        let _s{i} = \"{tok} sample_{i}\";\n"));
            integ_body.push_str(&format!("    let _t{i} = \"{tok} integ_{i}\";\n"));
        }
        inline_body.push_str("    }\n}\n");
        integ_body.push_str("}\n");
        fs::write(
            safe_root.join("crates/demo/src/fixture_mod.rs"),
            inline_body,
        )?;
        fs::write(
            safe_root.join("crates/demo/tests/ddl_fixture_test.rs"),
            integ_body,
        )?;
        let mut directives = Vec::new();
        audit_code_hygiene_and_safety_boundaries(&safe_root, &mut directives)?;
        assert!(
            !directives
                .iter()
                .any(|d| d.contains("DESTRUCTIVE_COMMAND_VIOLATION")),
            "Inline #[cfg(test)] and /tests/ fixtures must be exempt from DESTRUCTIVE_COMMAND_VIOLATION: {directives:?}"
        );

        // 2. Each of the 5 destructive tokens in production code (both UPPER and lower case) MUST fail-closed
        let prod_root = tmp.join("prod_repo");
        fs::create_dir_all(prod_root.join("crates/demo/src"))?;
        for tok in tokens {
            for sample in [tok.to_string(), tok.to_lowercase()] {
                directives.clear();
                fs::write(
                    prod_root.join("crates/demo/src/prod_ddl.rs"),
                    format!("pub fn dangerous() -> &'static str {{ \"{sample} prod_tbl\" }}\n"),
                )?;
                audit_code_hygiene_and_safety_boundaries(&prod_root, &mut directives)?;
                assert!(
                    directives
                        .iter()
                        .any(|d| d.contains("DESTRUCTIVE_COMMAND_VIOLATION")),
                    "Production destructive token `{sample}` must trigger DESTRUCTIVE_COMMAND_VIOLATION: {directives:?}"
                );
            }
        }

        cleanup_temp_dir(&tmp);
        Ok(())
    }
}
