//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Frozen acceptance tests hash-lock and RED->GREEN verifier (--freeze-tests), incremental cargo-mutants + nautilus_engineering nextest gate, and atomic scope cap evaluator
//! @q2_coupling: Upstream(lifecycle.rs, quality_audit.rs, universal_gates.rs) -> Downstream(universal_gates::{AuditFinding, FindingSeverity, is_permitted_system_artifact, resolve_git_branch_base}, sha2, cargo-nextest, cargo-mutants, task_contract.json)
//! @q3_bounds: Timeout 60s/mutant; core kill_rate >= 0.85; normal >= 0.75; safety missed == 0; atomic cap advisory > 10, blocked > 15; fail-closed on missing tools or tampered hashes
//! @q4_test: crates/nautilus-rust-harness/src/mutation_freeze_gate.rs::test_mutation_and_freeze_gate_core_invariants

use crate::process_io::{
    FileCaptureOptions, StreamCapture, TempDirCleanupGuard, run_command_file_captured,
};
use crate::universal_gates::{
    AuditFinding, FindingSeverity, is_permitted_system_artifact, resolve_git_branch_base,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use harness_core_pure::mutation_planner::{
    DEFAULT_TARGETED_MUTANT_REGEX_MAX_CHARS, TargetedMergeSummary,
    build_targeted_missed_mutants_regex, merge_targeted_fallback_counts,
};
pub(crate) use harness_core_pure::mutation_policy::should_emit_mutation_progress;
use harness_core_pure::mutation_policy::{
    DEFAULT_DAL_A_CORE_CRATES, MutationPolicySsot, Pass2Decision, decide_pass2_fallback,
    effective_pass2_baseline_ok, resolve_dal_arid_exclusions, resolve_sccache_wrapper_mode,
};
pub use harness_core_pure::mutation_policy::{
    MutationCargoTargetFilter, MutationProgressSnapshot, compute_mutation_progress_snapshot,
    format_mutation_progress_tty, parse_opt_in_copy_target_env,
};

/// Official `nautilus_engineering` pinned `cargo-nextest` version (`harness/tools.toml` SSOT).
pub const NAUTILUS_PINNED_NEXTEST_VERSION: &str = "0.9.152";
/// Schema version for fail-closed mutation gate SHA-256 digest cache receipts (`SPEC_WT60B` R5.4).
pub const MUTATION_CACHE_SCHEMA_VERSION: &str = "1.1.0";
/// Maximum permissible timeout fraction of viable mutants before fail-closed saturation triggers (`SPEC_WT60B` R5.4).
pub const MAX_MUTATION_TIMEOUT_RATIO: f64 = 0.20;
/// Minimum timeout sample count required before timeout saturation triggers (allows isolated infinite-loop timeouts).
pub const MIN_TIMEOUT_SATURATION_SAMPLES: usize = 3;
/// Relative timeout multiplier passed to `cargo mutants --timeout-multiplier` (`SPEC_WT60B` R5.3).
pub const DEFAULT_MUTATION_TIMEOUT_MULTIPLIER: &str = "3.0";
/// Minimum per-mutant test timeout floor in seconds (`cargo mutants --minimum-test-timeout`).
pub const DEFAULT_MUTATION_MIN_TEST_TIMEOUT_SECS: &str = "60";
/// Minimum mutation kill rate required for core trading / risk / harness crates (`Q2 = A`).
pub const CORE_CRATE_MUTATION_THRESHOLD: f64 = 0.85;
/// Minimum mutation kill rate required for standard crates (`Q2 = A`).
pub const STANDARD_CRATE_MUTATION_THRESHOLD: f64 = 0.75;
/// Advisory threshold for changed code/config/SQL files in a single atomic worktree (`GAP-H8`).
pub const ATOMIC_SCOPE_ADVISORY_LIMIT: usize = 10;
/// Hard blocking ceiling for changed code/config/SQL files without an Owner mega-WT waiver (`GAP-H8`).
pub const ATOMIC_SCOPE_BLOCK_LIMIT: usize = 15;
/// Re-exported hard cap for machine-verified `ZERO_PROD_DIFF` mechanical test-only diffs (`SPEC_WT77A` R3).
pub use harness_core_pure::mutation_policy::MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT;

/// Single frozen acceptance test entry persisted under `task_contract.json.frozen_acceptance_tests`.
/// Uses the exact `"path"` wire field consumed by `.agents/hooks/pre_tool_guard.ps1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FrozenAcceptanceTestEntry {
    /// Repository-relative POSIX path to the frozen acceptance test file.
    pub path: String,
    /// Lowercase hex SHA-256 digest of the file contents at freeze time.
    pub sha256: String,
    /// Whether the test had to fail (`RED`) before G-4 implementation began.
    pub must_fail_before_impl: bool,
    /// Whether the pre-implementation `RED` run was verified non-zero prior to freezing.
    pub red_proof_verified: bool,
    /// UTC timestamp when the file hash was frozen.
    pub frozen_at: String,
}

/// Deterministic evaluation summary of a `cargo-mutants` `outcomes.json` report.
#[derive(Debug, Clone, PartialEq)]
pub struct MutationOutcomeEvaluation {
    /// Total viable mutants evaluated (`caught + timeout + missed`).
    pub total_viable: usize,
    /// Mutants killed directly by failing tests (`CaughtMutant`).
    pub caught: usize,
    /// Mutants that survived the test suite (`MissedMutant`).
    pub missed: usize,
    /// Mutants that triggered a test timeout (`Timeout`, counted as caught).
    pub timeout: usize,
    /// Mutants that failed to compile (`Unviable`, excluded from denominator).
    pub unviable: usize,
    /// Finite kill rate in `[0.0, 1.0]`.
    pub kill_rate: f64,
    /// Required kill-rate threshold (`0.85` core / `0.75` standard).
    pub required_threshold: f64,
    /// Whether any touched crate or mutant belongs to a core safety crate.
    pub is_core_crate: bool,
    /// Human-readable `file:line:mutation` descriptions for all missed mutants.
    pub missed_details: Vec<String>,
    /// Subset of missed mutants located on safety/fail-closed branches (`L5_FAIL_CLOSED`).
    pub safety_branch_missed: Vec<String>,
    /// True ONLY when `outcomes.json` explicitly recorded a passing `Baseline` scenario (`Summary::Success`).
    pub baseline_ok: bool,
    /// True when Pass #2 intentionally skipped duplicate baseline execution (`--baseline skip`, `SPEC_WT65` R3).
    pub baseline_skipped: bool,
    /// True when timeout saturation triggered (`timeout >= 3` and either `caught == 0` or `timeout / total_viable > 0.20`).
    pub timeout_saturated: bool,
}

/// Evaluates whether mutation testing suffered CPU/runtime timeout saturation (`L5_FAIL_CLOSED`, `SPEC_WT60B` R5.4).
///
/// Prevents false-green passes when systemic CPU contention causes timeouts to masquerade as caught mutants,
/// while still permitting isolated infinite-loop timeouts (`timeout < MIN_TIMEOUT_SATURATION_SAMPLES`).
pub fn is_timeout_saturated(caught: usize, timeout: usize, total_viable: usize) -> bool {
    harness_core_pure::mutation_offload::is_timeout_saturated_pure(caught, timeout, total_viable)
}

/// Fail-closed SHA-256 digest cache receipt persisted inside `<git-dir>/harness_state/` (`SPEC_WT59` R4.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MutationGateCacheReceipt {
    /// Receipt schema version; must match [`MUTATION_CACHE_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Worktree identifier (e.g. `WT-59`).
    pub wt_id: String,
    /// Deterministic SHA-256 digest over workspace crates, Cargo/toolchain/nextest configs, and diff patch.
    pub cache_key_sha256: String,
    /// Sorted repository-relative `.rs` paths evaluated in this mutation gate run.
    pub touched_rs: Vec<String>,
    /// True only when baseline test execution succeeded cleanly.
    pub baseline_ok: bool,
    /// True only when all mutation thresholds and safety-branch invariants passed.
    pub passed: bool,
    /// Total viable mutants evaluated (`caught + timeout + missed`).
    pub total_viable: usize,
    /// Mutants caught directly by failing tests.
    pub caught: usize,
    /// Mutants that timed out (counted as caught).
    pub timeout: usize,
    /// Mutants that survived the test suite.
    pub missed: usize,
    /// Mutants that failed to compile.
    pub unviable: usize,
    /// Finite kill rate in `[0.0, 1.0]`.
    pub kill_rate: f64,
    /// Required kill-rate threshold (`0.85` core / `0.75` standard).
    pub required_threshold: f64,
    /// Missed safety-branch mutants (MUST be empty for any cache hit).
    pub safety_branch_missed: Vec<String>,
    /// UTC timestamp when the passing receipt was recorded.
    pub recorded_at: String,
}

/// Computes the lowercase hexadecimal SHA-256 digest of an on-disk file.
pub fn compute_file_sha256_hex(path: &Path) -> Result<String> {
    let bytes = fs::read(path)
        .with_context(|| format!("Failed to read file for SHA-256: {}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn current_utc_rfc3339_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("epoch-{secs}Z")
}

fn normalize_repo_rel_path(repo_root: &Path, raw: &str) -> Result<String> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() {
        anyhow::bail!("[FREEZE_TEST_INVALID_PATH] Empty test file path.");
    }
    let rel = if Path::new(&trimmed).is_absolute() {
        let abs = PathBuf::from(&trimmed);
        abs.strip_prefix(repo_root)
            .with_context(|| {
                format!(
                    "[FREEZE_TEST_PATH_ESCAPE] Path `{trimmed}` is outside repo root `{}`.",
                    repo_root.display()
                )
            })?
            .to_string_lossy()
            .replace('\\', "/")
    } else {
        trimmed.trim_start_matches("./").to_string()
    };
    if rel.split('/').any(|seg| seg == "..") {
        anyhow::bail!("[FREEZE_TEST_PATH_ESCAPE] Parent traversal forbidden in `{rel}`.");
    }
    Ok(rel)
}

fn build_cargo_test_command_for_file(repo_root: &Path, rel_path: &str) -> Command {
    let manifest_path = repo_root.join("Cargo.toml");
    let mut cmd = Command::new("cargo");
    cmd.arg("test")
        .arg("--manifest-path")
        .arg(&manifest_path)
        .current_dir(repo_root);

    if std::env::var_os("CARGO_TARGET_DIR").is_none() {
        let fallback_target = std::env::temp_dir().join("harness-freeze-target");
        cmd.env("CARGO_TARGET_DIR", fallback_target);
    }

    let path_obj = Path::new(rel_path);
    let stem = path_obj
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();

    // Derive crate package name if path is `crates/<pkg>/...`
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() >= 3 && parts[0] == "crates" {
        cmd.arg("-p").arg(parts[1]);
    }
    if (rel_path.starts_with("tests/") || rel_path.contains("/tests/")) && !stem.is_empty() {
        cmd.arg("--test").arg(stem);
    } else if (rel_path.starts_with("src/bin/") || rel_path.contains("/src/bin/"))
        && !stem.is_empty()
    {
        cmd.arg("--bin").arg(stem);
    } else if !stem.is_empty() {
        cmd.arg("--lib").arg(stem);
    }
    cmd
}

fn run_single_acceptance_test_file(repo_root: &Path, rel_path: &str) -> Result<(bool, String)> {
    if !repo_root.join("Cargo.toml").exists() {
        anyhow::bail!(
            "[FREEZE_TEST_NO_CARGO_MANIFEST] Cannot execute Rust test `{rel_path}` without `{}`.",
            repo_root.join("Cargo.toml").display()
        );
    }
    let mut cmd = build_cargo_test_command_for_file(repo_root, rel_path);
    let out = run_command_file_captured(
        &mut cmd,
        FileCaptureOptions::simple(StreamCapture::File, StreamCapture::File),
        |_| {},
    )
    .with_context(|| format!("Failed to invoke cargo test for `{rel_path}`"))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.success(), combined))
}

/// Freezes one or more acceptance test files into `task_contract.json.frozen_acceptance_tests`
/// with SHA-256 digests and optional pre-implementation `RED` failure verification (`WT-56` R1).
pub fn run_freeze_tests_command(
    repo_root: &Path,
    wt_id: &str,
    files: &[String],
    must_fail_override: Option<bool>,
) -> Result<Vec<FrozenAcceptanceTestEntry>> {
    if files.is_empty() {
        anyhow::bail!(
            "[FREEZE_TESTS_EMPTY] `--freeze-tests {wt_id}` requires `--files <path1,path2,...>`."
        );
    }
    let contract_path = repo_root.join("task_contract.json");
    if !contract_path.exists() {
        anyhow::bail!(
            "[FREEZE_TESTS_NO_CONTRACT] Missing `task_contract.json` in `{}`.",
            repo_root.display()
        );
    }
    let raw_contract = fs::read_to_string(&contract_path)?;
    let mut contract_val: serde_json::Value =
        serde_json::from_str(&raw_contract).context("Invalid JSON in task_contract.json")?;

    let wt_kind = contract_val
        .get("wt_kind")
        .and_then(|v| v.as_str())
        .unwrap_or("feature")
        .to_ascii_lowercase();
    let must_fail_default = matches!(wt_kind.as_str(), "bugfix" | "parity");
    let must_fail = must_fail_override.unwrap_or(must_fail_default);

    let mut existing_entries: Vec<FrozenAcceptanceTestEntry> =
        match contract_val.get("frozen_acceptance_tests") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(v) => serde_json::from_value(v.clone()).context(
                "[FREEZE_TEST_SCHEMA_INVALID] Existing `frozen_acceptance_tests` in task_contract.json is malformed.",
            )?,
        };

    let mut frozen_now = Vec::new();
    let stamp = current_utc_rfc3339_stamp();
    for raw_file in files {
        let rel = normalize_repo_rel_path(repo_root, raw_file)?;
        let abs = repo_root.join(&rel);
        if !abs.is_file() {
            anyhow::bail!(
                "[FREEZE_TEST_MISSING_FILE] Acceptance test file `{rel}` does not exist."
            );
        }

        let red_proof_verified = if must_fail {
            let (passed, _output) = run_single_acceptance_test_file(repo_root, &rel)?;
            if passed {
                anyhow::bail!(
                    "[FREEZE_TEST_RED_PROOF_FAILED] Acceptance test `{rel}` passed BEFORE implementation (`must_fail_before_impl=true`). A bugfix/parity acceptance test must fail (RED) before freezing."
                );
            }
            true
        } else {
            false
        };

        let sha256 = compute_file_sha256_hex(&abs)?;
        let entry = FrozenAcceptanceTestEntry {
            path: rel.clone(),
            sha256,
            must_fail_before_impl: must_fail,
            red_proof_verified,
            frozen_at: stamp.clone(),
        };
        existing_entries.retain(|e| e.path != rel);
        existing_entries.push(entry.clone());
        frozen_now.push(entry);
    }

    if let Some(obj) = contract_val.as_object_mut() {
        obj.insert(
            "frozen_acceptance_tests".to_string(),
            serde_json::to_value(&existing_entries)?,
        );
    } else {
        anyhow::bail!("[FREEZE_TESTS_INVALID_CONTRACT] task_contract.json root is not an object.");
    }
    fs::write(&contract_path, serde_json::to_string_pretty(&contract_val)?)?;
    Ok(frozen_now)
}

/// Audits `task_contract.json.frozen_acceptance_tests` during G-5 `--audit-quality`:
/// verifies exact SHA-256 integrity (`FROZEN_TEST_TAMPERED`), `RED` proof flag, and optional `GREEN` execution.
pub fn audit_frozen_acceptance_tests(
    repo_root: &Path,
    wt_id: &str,
    execute_green_check: bool,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    let contract_path = repo_root.join("task_contract.json");
    if !contract_path.exists() {
        return Ok(());
    }
    let raw = fs::read_to_string(&contract_path)?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).context("Invalid JSON in task_contract.json")?;
    let Some(frozen_val) = val.get("frozen_acceptance_tests") else {
        return Ok(());
    };
    let Some(arr) = frozen_val.as_array() else {
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "FROZEN_TEST_SCHEMA_INVALID".to_string(),
            location: "task_contract.json::frozen_acceptance_tests".to_string(),
            message: format!(
                "[FROZEN_TEST_SCHEMA_INVALID] `frozen_acceptance_tests` for `{wt_id}` must be a JSON array."
            ),
            waiver_ticket: None,
        });
        return Ok(());
    };
    if arr.is_empty() {
        return Ok(());
    }

    let mut verified_count = 0usize;
    let mut blocked_count = 0usize;
    for item in arr {
        let entry: FrozenAcceptanceTestEntry = match serde_json::from_value(item.clone()) {
            Ok(parsed) => parsed,
            Err(err) => {
                blocked_count += 1;
                findings.push(AuditFinding {
                    severity: FindingSeverity::Blocked,
                    rule_id: "FROZEN_TEST_SCHEMA_INVALID".to_string(),
                    location: "task_contract.json::frozen_acceptance_tests".to_string(),
                    message: format!(
                        "[FROZEN_TEST_SCHEMA_INVALID] Invalid frozen acceptance test entry: {err}"
                    ),
                    waiver_ticket: None,
                });
                continue;
            }
        };

        let rel = match normalize_repo_rel_path(repo_root, &entry.path) {
            Ok(r) => r,
            Err(err) => {
                blocked_count += 1;
                findings.push(AuditFinding {
                    severity: FindingSeverity::Blocked,
                    rule_id: "FROZEN_TEST_TAMPERED".to_string(),
                    location: entry.path.clone(),
                    message: format!("[FROZEN_TEST_TAMPERED] {err}"),
                    waiver_ticket: None,
                });
                continue;
            }
        };

        if entry.must_fail_before_impl && !entry.red_proof_verified {
            blocked_count += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "FROZEN_TEST_RED_PROOF_MISSING".to_string(),
                location: rel.clone(),
                message: format!(
                    "[FROZEN_TEST_RED_PROOF_MISSING] `{rel}` requires pre-implementation RED proof (`must_fail_before_impl=true`), but `red_proof_verified` is false."
                ),
                waiver_ticket: None,
            });
            continue;
        }

        let abs = repo_root.join(&rel);
        if !abs.is_file() {
            blocked_count += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "FROZEN_TEST_TAMPERED".to_string(),
                location: rel.clone(),
                message: format!(
                    "[FROZEN_TEST_TAMPERED] Frozen acceptance test `{rel}` was deleted or moved."
                ),
                waiver_ticket: None,
            });
            continue;
        }

        let actual_sha = compute_file_sha256_hex(&abs)?;
        if actual_sha != entry.sha256.to_ascii_lowercase() {
            blocked_count += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "FROZEN_TEST_TAMPERED".to_string(),
                location: rel.clone(),
                message: format!(
                    "[FROZEN_TEST_TAMPERED] SHA-256 mismatch for frozen test `{rel}` (expected `{}`, actual `{actual_sha}`). Restoring original test is mandatory (Red Line #2).",
                    entry.sha256
                ),
                waiver_ticket: None,
            });
            continue;
        }

        if execute_green_check && repo_root.join("Cargo.toml").exists() {
            let (passed, out) = run_single_acceptance_test_file(repo_root, &rel)?;
            if !passed {
                blocked_count += 1;
                let tail: String = out
                    .lines()
                    .rev()
                    .take(6)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" | ");
                findings.push(AuditFinding {
                    severity: FindingSeverity::Blocked,
                    rule_id: "FROZEN_TEST_STILL_RED".to_string(),
                    location: rel.clone(),
                    message: format!(
                        "[FROZEN_TEST_STILL_RED] Frozen acceptance test `{rel}` did not transition RED -> GREEN: {tail}"
                    ),
                    waiver_ticket: None,
                });
                continue;
            }
        }
        verified_count += 1;
    }

    if blocked_count == 0 && verified_count > 0 {
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "FROZEN_ACCEPTANCE_TESTS_VERIFIED".to_string(),
            location: "task_contract.json::frozen_acceptance_tests".to_string(),
            message: format!(
                "Verified {verified_count} frozen acceptance test(s) with 100% SHA-256 integrity."
            ),
            waiver_ticket: None,
        });
    }
    Ok(())
}

/// Checks whether a missed mutant touches a safety / fail-closed boundary (`L5_FAIL_CLOSED`).
fn is_safety_branch_mutant(
    repo_root: &Path,
    rel_file: &str,
    line_no: usize,
    function_name: &str,
    replacement: &str,
) -> bool {
    let safety_keywords = [
        "l5_fail_closed",
        "fail_closed",
        "err(",
        "is_finite",
        "kill_switch",
        "unlock",
        "auth",
        "verify",
        "validate",
        "reconcil",
        "blocked",
        "rejected",
        "deny",
        "tamper",
    ];
    let fn_rep_lower = format!("{function_name} {replacement}").to_ascii_lowercase();
    if safety_keywords.iter().any(|kw| fn_rep_lower.contains(kw)) {
        return true;
    }
    let abs = repo_root.join(rel_file.replace('\\', "/"));
    let Ok(content) = fs::read_to_string(&abs) else {
        return false;
    };
    let lines: Vec<&str> = content.lines().collect();
    if line_no == 0 || lines.is_empty() {
        return false;
    }
    let idx = line_no.saturating_sub(1).min(lines.len().saturating_sub(1));
    let start = idx.saturating_sub(2);
    let end = (idx + 3).min(lines.len());
    let snippet = lines[start..end].join(" ").to_ascii_lowercase();
    safety_keywords.iter().any(|kw| snippet.contains(kw))
}

/// Parses `cargo-mutants` `outcomes.json` and computes deterministic kill-rate & safety-branch metrics.
pub fn parse_and_evaluate_mutants_outcomes(
    outcomes_json: &str,
    repo_root: &Path,
    touched_rs_paths: &[String],
) -> Result<MutationOutcomeEvaluation> {
    let root: serde_json::Value = serde_json::from_str(outcomes_json)
        .context("Invalid JSON in cargo-mutants outcomes.json")?;
    let outcomes_arr: &[serde_json::Value] = if let Some(arr) =
        root.get("outcomes").and_then(|v| v.as_array())
    {
        arr.as_slice()
    } else if let Some(arr) = root.as_array() {
        arr.as_slice()
    } else {
        anyhow::bail!("Unexpected cargo-mutants outcomes.json shape: missing `outcomes` array.");
    };

    let mut is_core_crate = touched_rs_paths.iter().any(|p| {
        let norm = p.replace('\\', "/");
        DEFAULT_DAL_A_CORE_CRATES.iter().any(|c| norm.contains(c))
    });

    let mut caught = 0usize;
    let mut missed = 0usize;
    let mut timeout = 0usize;
    let mut unviable = 0usize;
    let mut missed_details = Vec::new();
    let mut safety_branch_missed = Vec::new();
    let mut baseline_ok = false;

    for entry in outcomes_arr {
        if entry
            .get("scenario")
            .and_then(|s| s.as_str())
            .is_some_and(|s| s == "Baseline")
        {
            let base_summary = entry
                .get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if base_summary != "Success" {
                anyhow::bail!(
                    "[MUTATION_BASELINE_FAILED] Baseline test suite failed in cargo-mutants (`summary={base_summary}`)."
                );
            }
            baseline_ok = true;
            continue;
        }
        let Some(mutant) = entry.get("scenario").and_then(|s| s.get("Mutant")) else {
            continue;
        };
        let pkg = mutant
            .get("package")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if DEFAULT_DAL_A_CORE_CRATES.contains(&pkg) {
            is_core_crate = true;
        }
        let file = mutant
            .get("file")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown.rs")
            .replace('\\', "/");
        let line = mutant
            .get("span")
            .and_then(|s| s.get("start"))
            .and_then(|st| st.get("line"))
            .and_then(|l| l.as_u64())
            .unwrap_or(0) as usize;
        let function_name = mutant
            .get("function")
            .and_then(|f| f.get("function_name"))
            .and_then(|v| v.as_str())
            .or_else(|| mutant.get("function_name").and_then(|v| v.as_str()))
            .unwrap_or("unknown_fn");
        let replacement = mutant
            .get("replacement")
            .and_then(|v| v.as_str())
            .unwrap_or("<mutation>");

        let summary = entry
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        match summary {
            "CaughtMutant" => caught += 1,
            "Timeout" => timeout += 1,
            "Unviable" => unviable += 1,
            "MissedMutant" => {
                missed += 1;
                let desc = format!("{file}:{line}: replace `{function_name}` -> `{replacement}`");
                if is_safety_branch_mutant(repo_root, &file, line, function_name, replacement) {
                    safety_branch_missed.push(desc.clone());
                }
                missed_details.push(desc);
            }
            other => {
                anyhow::bail!(
                    "[MUTATION_UNKNOWN_OUTCOME_SUMMARY] Unsupported cargo-mutants outcome summary `{other}` for `{file}:{line}`."
                );
            }
        }
    }

    let effective_caught = caught + timeout;
    let total_viable = effective_caught + missed;
    let kill_rate = if total_viable == 0 {
        1.0
    } else {
        effective_caught as f64 / total_viable as f64
    };
    if !kill_rate.is_finite() {
        anyhow::bail!("[L5_FAIL_CLOSED] Non-finite mutation kill_rate computed.");
    }
    let required_threshold = if is_core_crate {
        CORE_CRATE_MUTATION_THRESHOLD
    } else {
        STANDARD_CRATE_MUTATION_THRESHOLD
    };

    let timeout_saturated = is_timeout_saturated(caught, timeout, total_viable);

    Ok(MutationOutcomeEvaluation {
        total_viable,
        caught,
        missed,
        timeout,
        unviable,
        kill_rate,
        required_threshold,
        is_core_crate,
        missed_details,
        safety_branch_missed,
        baseline_ok,
        baseline_skipped: false,
        timeout_saturated,
    })
}

fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed
        .split(['-', '+'])
        .next()
        .unwrap_or("")
        .trim_end_matches(|c: char| !c.is_ascii_digit());
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Parses a `major.minor.patch` semver strictly from a line anchored with `tool_prefix` (`SPEC_WT60B` R5.4).
///
/// Immune to dotted version triples appearing inside warning preambles before the real tool header line.
pub fn parse_anchored_tool_semver(stdout: &str, tool_prefix: &str) -> Option<(u64, u64, u64)> {
    let prefix_lower = tool_prefix.trim().to_ascii_lowercase();
    if prefix_lower.is_empty() {
        return None;
    }
    for line in stdout.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(&prefix_lower)
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let orig_rest = trimmed[tool_prefix.trim().len()..].trim_start();
            if let Some(tok) = orig_rest.split_whitespace().next()
                && let Some(ver) = parse_semver_triple(tok)
            {
                return Some(ver);
            }
        }
    }
    None
}

/// Verifies whether `cargo-nextest` (>= pinned SSOT version) and `cargo-mutants` binaries are runnable on the host.
pub fn check_mutation_tools_available(
    nextest_program: &str,
    mutants_program: &str,
) -> std::result::Result<(String, String), Vec<String>> {
    let mut missing = Vec::new();
    let Some(pinned_nextest) = parse_semver_triple(NAUTILUS_PINNED_NEXTEST_VERSION) else {
        return Err(vec![format!(
            "[MUTATION_TOOL_VERSION_DRIFT] Invalid pinned nextest constant `{NAUTILUS_PINNED_NEXTEST_VERSION}`"
        )]);
    };
    let nextest_ver = match Command::new(nextest_program)
        .args(["nextest", "--version"])
        .output()
    {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            match parse_anchored_tool_semver(&stdout, "cargo-nextest") {
                Some(installed) if installed >= pinned_nextest => {
                    format!(
                        "cargo-nextest {}.{}.{}",
                        installed.0, installed.1, installed.2
                    )
                }
                Some(installed) => {
                    missing.push(format!(
                        "[MUTATION_TOOL_VERSION_DRIFT] cargo-nextest {}.{}.{} < pinned {NAUTILUS_PINNED_NEXTEST_VERSION}",
                        installed.0, installed.1, installed.2
                    ));
                    String::new()
                }
                None => {
                    missing.push(format!(
                        "[MUTATION_TOOL_VERSION_DRIFT] Unable to parse anchored `cargo-nextest <X.Y.Z>` version (pinned {NAUTILUS_PINNED_NEXTEST_VERSION})"
                    ));
                    String::new()
                }
            }
        }
        _ => {
            missing.push(format!(
                "cargo-nextest (pinned {NAUTILUS_PINNED_NEXTEST_VERSION})"
            ));
            String::new()
        }
    };
    let mutants_ver = match Command::new(mutants_program)
        .args(["mutants", "--version"])
        .output()
    {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            match parse_anchored_tool_semver(&stdout, "cargo-mutants") {
                Some(installed) => {
                    format!(
                        "cargo-mutants {}.{}.{}",
                        installed.0, installed.1, installed.2
                    )
                }
                None => {
                    missing.push(
                        "[MUTATION_TOOL_VERSION_DRIFT] Unable to parse anchored `cargo-mutants <X.Y.Z>` version"
                            .to_string(),
                    );
                    String::new()
                }
            }
        }
        _ => {
            missing.push("cargo-mutants".to_string());
            String::new()
        }
    };
    if !missing.is_empty() {
        return Err(missing);
    }
    Ok((nextest_ver, mutants_ver))
}

pub(crate) fn collect_crates_prod_rust_diff(repo_root: &Path) -> Result<(String, Vec<String>)> {
    let base = resolve_git_branch_base(repo_root).unwrap_or_else(|| "main".to_string());
    let mut combined_diff = String::new();
    let mut touched_files = BTreeSet::new();

    for diff_args in [
        vec![
            "diff",
            "--unified=3",
            &format!("{base}...HEAD"),
            "--",
            "crates/",
        ],
        vec!["diff", "--unified=3", "HEAD", "--", "crates/"],
    ] {
        if let Ok(out) = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(&diff_args)
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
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
        }
    }

    Ok((combined_diff, touched_files.into_iter().collect()))
}

/// Runs Layer 3B Incremental Diff Mutation Testing (`cargo mutants --in-diff --test-tool nextest`)
/// against modified production Rust files in `crates/` (`WT-56` R2, `Q2 = A`).
pub fn run_diff_mutation_gate(
    repo_root: &Path,
    wt_id: &str,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    run_diff_mutation_gate_using_programs(repo_root, wt_id, "cargo", "cargo", findings)
}

/// Optional invocation controls for tiered exclusions, Pass-2 `--baseline skip`, `--re`, and opt-in `--copy-target` (`SPEC_WT65`).
#[derive(Debug, Clone, Default)]
pub struct MutationInvocationOptions<'a> {
    /// Optional `--re` regex matching targeted Pass-2 missed locators.
    pub examine_re: Option<&'a str>,
    /// Deterministic `--exclude` globs for non-DAL-A arid UI/template files.
    pub exclude_globs: &'a [String],
    /// Deterministic `--exclude-re` regexes for arid formatting helpers.
    pub exclude_regexes: &'a [String],
    /// When `true`, appends `--baseline skip` (permitted ONLY after Pass #1 proved baseline passing).
    pub skip_baseline: bool,
    /// Opt-in `--copy-target true` (`HARNESS_MUTANTS_COPY_TARGET`, default `false`).
    pub copy_target: bool,
    /// Dynamic Cargo target flag (`--lib`, `--bins`, or unfiltered) resolved from touched crates (`SPEC_WT71` R1).
    pub target_filter: MutationCargoTargetFilter,
    /// Optional 0-indexed `cargo-mutants` matrix shard `(shard_index, shard_total)` (`SPEC_WT74A` R2).
    pub shard: Option<(usize, usize)>,
}

/// Re-exported dynamic Cargo target resolver (`SPEC_WT71` R1).
pub use crate::telemetry_soak_gate::resolve_mutation_target_filter_for_repo;

/// Builds deterministic `cargo mutants` CLI arguments (`--timeout-multiplier 3.0`, `--minimum-test-timeout 60`,
/// `--jobs <N>`, optional `--exclude`/`--exclude-re`/`--baseline skip`/`--copy-target true`/`--re <regex>`,
/// `-- --lib --fail-fast --test-threads <T>`, optional `--profile mutants`, optional `-E <filter>`)
/// and an isolated per-invocation `CARGO_TARGET_DIR` (`SPEC_WT60B` R5.3, `SPEC_WT62A` R2, `SPEC_WT65` R2..R4).
#[allow(clippy::too_many_arguments)]
pub fn build_cargo_mutants_invocation(
    patch_path: &Path,
    out_dir: &Path,
    has_nextest_profile: bool,
    has_mutants_nextest_profile: bool,
    jobs: usize,
    nextest_threads: usize,
    scoped_filter: Option<&str>,
    options: &MutationInvocationOptions<'_>,
) -> (Vec<String>, PathBuf) {
    let bounded_jobs = jobs.clamp(1, 8);
    let bounded_threads = nextest_threads.clamp(1, 16);
    let mut args = vec![
        "mutants".to_string(),
        "--in-diff".to_string(),
        patch_path
            .to_str()
            .unwrap_or(".harness/wt_diff.patch")
            .to_string(),
        "--test-tool".to_string(),
        "nextest".to_string(),
        "--timeout-multiplier".to_string(),
        DEFAULT_MUTATION_TIMEOUT_MULTIPLIER.to_string(),
        "--minimum-test-timeout".to_string(),
        DEFAULT_MUTATION_MIN_TEST_TIMEOUT_SECS.to_string(),
        "--jobs".to_string(),
        bounded_jobs.to_string(),
        "--output".to_string(),
        out_dir
            .to_str()
            .unwrap_or(".harness/mutants_out")
            .to_string(),
    ];
    if has_nextest_profile {
        args.push("--profile".to_string());
        args.push("nextest".to_string());
    }
    for glob in options.exclude_globs {
        let g = glob.trim();
        if !g.is_empty() {
            args.push("--exclude".to_string());
            args.push(g.to_string());
        }
    }
    for re in options.exclude_regexes {
        let r = re.trim();
        if !r.is_empty() {
            args.push("--exclude-re".to_string());
            args.push(r.to_string());
        }
    }
    if options.skip_baseline {
        args.push("--baseline".to_string());
        args.push("skip".to_string());
    }
    if options.copy_target {
        args.push("--copy-target".to_string());
        args.push("true".to_string());
    }
    if let Some(re) = options.examine_re.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--re".to_string());
        args.push(re.to_string());
    }
    if let Some((shard_index, shard_total)) = options.shard {
        args.push("--shard".to_string());
        args.push(format!("{shard_index}/{shard_total}"));
        args.push("--sharding".to_string());
        args.push("round-robin".to_string());
    }
    args.push("--".to_string());
    for flag in options.target_filter.nextest_target_args() {
        args.push((*flag).to_string());
    }
    args.push("--fail-fast".to_string());
    args.push("--test-threads".to_string());
    args.push(bounded_threads.to_string());
    if has_mutants_nextest_profile {
        args.push("--profile".to_string());
        args.push("mutants".to_string());
    }
    if let Some(expr) = scoped_filter.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("-E".to_string());
        args.push(expr.to_string());
    }
    // For parallel `--jobs > 1`, use relative `target` so worker builds stay isolated.
    let target_dir = if bounded_jobs > 1 {
        PathBuf::from("target")
    } else {
        out_dir.join("target")
    };
    (args, target_dir)
}

fn update_hasher_tagged_field(hasher: &mut Sha256, tag: &[u8], payload: &[u8]) {
    hasher.update((tag.len() as u64).to_le_bytes());
    hasher.update(tag);
    hasher.update((payload.len() as u64).to_le_bytes());
    hasher.update(payload);
}

/// Computes deterministic SHA-256 mutation cache digest over thresholds, diff, manifests, and `crates/` (`SPEC_WT59` R4.1, `SPEC_WT68` R4).
pub fn compute_mutation_cache_key_sha256(
    repo_root: &Path,
    control_plane_root: &Path,
    touched_rs: &[String],
    diff_patch: &str,
) -> Result<String> {
    let mut hasher = Sha256::new();
    for (tag, val) in [
        (b"MAGIC".as_slice(), b"MUTATION_CACHE_KEY_V1".as_slice()),
        (b"SCHEMA", MUTATION_CACHE_SCHEMA_VERSION.as_bytes()),
        (
            b"CORE_THRESH",
            &CORE_CRATE_MUTATION_THRESHOLD.to_bits().to_le_bytes(),
        ),
        (
            b"STD_THRESH",
            &STANDARD_CRATE_MUTATION_THRESHOLD.to_bits().to_le_bytes(),
        ),
        (
            b"MAX_TIMEOUT_RATIO",
            &MAX_MUTATION_TIMEOUT_RATIO.to_bits().to_le_bytes(),
        ),
    ] {
        update_hasher_tagged_field(&mut hasher, tag, val);
    }
    let mut sorted_touched: Vec<String> = touched_rs
        .iter()
        .map(|p| p.trim().replace('\\', "/"))
        .collect();
    sorted_touched.sort();
    sorted_touched.dedup();
    update_hasher_tagged_field(
        &mut hasher,
        b"TOUCHED_COUNT",
        &(sorted_touched.len() as u64).to_le_bytes(),
    );
    for rel in &sorted_touched {
        update_hasher_tagged_field(&mut hasher, b"TOUCHED_PATH", rel.as_bytes());
    }
    update_hasher_tagged_field(&mut hasher, b"DIFF_PATCH", diff_patch.as_bytes());
    let baseline_rel = "harness/config/lint_ssot_baseline.toml";
    let baseline_abs = crate::config::resolve_control_plane_policy_file(
        repo_root,
        control_plane_root,
        baseline_rel,
    );
    for (root_rel, abs) in [
        ("Cargo.toml", repo_root.join("Cargo.toml")),
        ("Cargo.lock", repo_root.join("Cargo.lock")),
        ("rust-toolchain.toml", repo_root.join("rust-toolchain.toml")),
        (
            ".config/nextest.toml",
            repo_root.join(".config/nextest.toml"),
        ),
        (baseline_rel, baseline_abs),
    ] {
        update_hasher_tagged_field(&mut hasher, b"ROOT_PATH", root_rel.as_bytes());
        if abs.symlink_metadata().is_ok() {
            let bytes = fs::read(&abs).with_context(|| {
                format!(
                    "Failed reading `{}` for mutation cache digest",
                    abs.display()
                )
            })?;
            update_hasher_tagged_field(&mut hasher, b"ROOT_PRESENT", &bytes);
        } else {
            update_hasher_tagged_field(&mut hasher, b"ROOT_ABSENT", b"");
        }
    }
    let mut walked_files = BTreeSet::new();
    let collect = crate::ast_policy_gate::collect_sorted_regular_files_under;
    let cargo_dir = repo_root.join(".cargo");
    if cargo_dir.is_dir() {
        collect(repo_root, &cargo_dir, false, &mut walked_files)?;
    }
    let crates_dir = repo_root.join("crates");
    if crates_dir.is_dir() {
        collect(repo_root, &crates_dir, true, &mut walked_files)?;
    }
    update_hasher_tagged_field(
        &mut hasher,
        b"WALKED_COUNT",
        &(walked_files.len() as u64).to_le_bytes(),
    );
    for rel in &walked_files {
        let bytes = fs::read(repo_root.join(rel))
            .with_context(|| format!("Failed reading `{rel}` for mutation cache digest"))?;
        update_hasher_tagged_field(&mut hasher, b"FILE_PATH", rel.as_bytes());
        update_hasher_tagged_field(&mut hasher, b"FILE_BYTES", &bytes);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn validate_mutation_cache_receipt(
    receipt: &MutationGateCacheReceipt,
    expected_wt_id: &str,
    expected_touched_rs: &[String],
    expected_key_sha256: &str,
    required_threshold: f64,
) -> bool {
    if !required_threshold.is_finite()
        || expected_key_sha256.trim().is_empty()
        || expected_wt_id.trim().is_empty()
    {
        return false;
    }
    if receipt.schema_version != MUTATION_CACHE_SCHEMA_VERSION {
        return false;
    }
    if receipt.wt_id != expected_wt_id {
        return false;
    }
    let mut norm_expected: Vec<String> = expected_touched_rs
        .iter()
        .map(|p| p.trim().replace('\\', "/"))
        .collect();
    norm_expected.sort();
    norm_expected.dedup();
    let mut norm_receipt: Vec<String> = receipt
        .touched_rs
        .iter()
        .map(|p| p.trim().replace('\\', "/"))
        .collect();
    norm_receipt.sort();
    norm_receipt.dedup();
    if norm_receipt != norm_expected {
        return false;
    }
    if receipt.cache_key_sha256 != expected_key_sha256 {
        return false;
    }
    if !receipt.baseline_ok
        || !receipt.passed
        || !receipt.safety_branch_missed.is_empty()
        || is_timeout_saturated(receipt.caught, receipt.timeout, receipt.total_viable)
    {
        return false;
    }
    if !receipt.kill_rate.is_finite() || !receipt.required_threshold.is_finite() {
        return false;
    }
    if receipt
        .caught
        .saturating_add(receipt.timeout)
        .saturating_add(receipt.missed)
        != receipt.total_viable
    {
        return false;
    }
    if receipt.required_threshold < required_threshold {
        return false;
    }
    let effective_threshold = required_threshold.max(receipt.required_threshold);
    if receipt.total_viable == 0 {
        if (receipt.kill_rate - 1.0).abs() >= 1e-9 {
            return false;
        }
    } else if receipt.kill_rate < effective_threshold {
        return false;
    }
    true
}

/// Validates and loads a persisted [`MutationGateCacheReceipt`] enforcing all `L5_FAIL_CLOSED`
/// invariants (including `wt_id` and sorted `touched_rs` binding) (`SPEC_WT59` R4.1).
/// Returns `None` on any mismatch, corruption, or override.
pub fn try_load_verified_mutation_cache(
    cache_path: &Path,
    expected_wt_id: &str,
    expected_touched_rs: &[String],
    expected_key_sha256: &str,
    required_threshold: f64,
    no_cache_override: bool,
) -> Option<MutationGateCacheReceipt> {
    if no_cache_override {
        return None;
    }
    let raw = fs::read_to_string(cache_path).ok()?;
    let receipt: MutationGateCacheReceipt = serde_json::from_str(&raw).ok()?;
    if !validate_mutation_cache_receipt(
        &receipt,
        expected_wt_id,
        expected_touched_rs,
        expected_key_sha256,
        required_threshold,
    ) {
        return None;
    }
    Some(receipt)
}

/// Resolves bounded `cargo mutants --jobs <N>` worker concurrency (`1..=8`, fail-closed `[MUTATION_INVALID_JOBS]`).
pub fn resolve_mutants_jobs(env_override: Option<&str>, cpu_count: usize) -> Result<usize> {
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = raw.parse::<usize>().map_err(|_| {
            anyhow::anyhow!(
                "[MUTATION_INVALID_JOBS] `HARNESS_MUTANTS_JOBS` must be an integer in 1..=8, got `{raw}`."
            )
        })?;
        if !(1..=8).contains(&parsed) {
            anyhow::bail!(
                "[MUTATION_INVALID_JOBS] `HARNESS_MUTANTS_JOBS` must be in 1..=8, got `{parsed}`."
            );
        }
        return Ok(parsed);
    }
    if cpu_count >= 4 {
        Ok((cpu_count / 2).clamp(2, 4))
    } else {
        Ok(1)
    }
}

/// Resolves bounded per-worker `cargo nextest --test-threads <N>` (`1..=16`, fail-closed `[MUTATION_INVALID_TEST_THREADS]`).
///
/// Defaults to `(cpu_count / jobs).clamp(1, 4)` so `jobs * nextest_threads <= cpu_count` prevents CPU thrashing.
pub fn resolve_nextest_test_threads(
    env_override: Option<&str>,
    cpu_count: usize,
    jobs: usize,
) -> Result<usize> {
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = raw.parse::<usize>().map_err(|_| {
            anyhow::anyhow!(
                "[MUTATION_INVALID_TEST_THREADS] `NEXTEST_TEST_THREADS` must be an integer in 1..=16, got `{raw}`."
            )
        })?;
        if !(1..=16).contains(&parsed) {
            anyhow::bail!(
                "[MUTATION_INVALID_TEST_THREADS] `NEXTEST_TEST_THREADS` must be in 1..=16, got `{parsed}`."
            );
        }
        return Ok(parsed);
    }
    Ok((cpu_count.max(1) / jobs.max(1)).clamp(1, 4))
}

/// Parses deduplicated repository-relative `.rs` file paths emitted by `cargo mutants --list --json` (`SPEC_WT60B` R5.3).
pub fn parse_mutant_files_from_list_json(stdout: &str) -> Result<Vec<String>> {
    let root: serde_json::Value = serde_json::from_str(stdout.trim())
        .context("Invalid JSON from cargo mutants --list --json")?;
    let arr = root
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Expected JSON array from `cargo mutants --list --json`"))?;
    let mut files = BTreeSet::new();
    for item in arr {
        if let Some(raw_file) = item.get("file").and_then(|v| v.as_str()) {
            let norm = raw_file
                .trim()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string();
            if !norm.is_empty() {
                files.insert(norm);
            }
        }
    }
    Ok(files.into_iter().collect())
}

/// Discovers exact files carrying actual mutants for `patch_path` via `< 1s` AST `cargo mutants --list --json`,
/// forwarding tiered `--exclude`/`--exclude-re` flags and falling back fail-closed to `fallback_touched_rs`.
pub(crate) fn discover_mutant_files_from_list_json(
    repo_root: &Path,
    mutants_program: &str,
    patch_path: &Path,
    exclude_globs: &[String],
    exclude_regexes: &[String],
    fallback_touched_rs: &[String],
) -> Vec<String> {
    let patch_arg = patch_path.to_str().unwrap_or(".harness/wt_diff.patch");
    let mut args = vec![
        "mutants".to_string(),
        "--list".to_string(),
        "--json".to_string(),
        "--in-diff".to_string(),
        patch_arg.to_string(),
    ];
    for g in exclude_globs
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        args.push("--exclude".to_string());
        args.push(g.to_string());
    }
    for r in exclude_regexes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        args.push("--exclude-re".to_string());
        args.push(r.to_string());
    }
    let Ok(out) = Command::new(mutants_program)
        .args(&args)
        .current_dir(repo_root)
        .env_remove("NEXTEST_PROFILE")
        .env_remove("NEXTEST_TEST_THREADS")
        .env_remove("HARNESS_MUTATION_NO_CACHE")
        .env_remove("HARNESS_MUTATION_FULL_SUITE")
        .env_remove("HARNESS_MUTANTS_JOBS")
        .output()
    else {
        return fallback_touched_rs.to_vec();
    };
    if !out.status.success() {
        return fallback_touched_rs.to_vec();
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    match parse_mutant_files_from_list_json(&stdout) {
        Ok(files) if !files.is_empty() => files,
        _ => fallback_touched_rs.to_vec(),
    }
}

/// Derives a mathematically monotonic leaf-module nextest filterset (`test(<stem>::) | ...`)
/// strictly for exact 4-segment `crates/<pkg>/src/<stem>.rs` modules (`SPEC_WT59` R4.3).
/// Returns `None` (full `-- --lib` suite) on override, empty input, nested paths, or core root files.
pub fn derive_scoped_nextest_filter(
    touched_rs: &[String],
    full_suite_override: bool,
) -> Option<String> {
    if full_suite_override || touched_rs.is_empty() {
        return None;
    }
    let mut stems = BTreeSet::new();
    for raw in touched_rs {
        let norm = raw.trim().replace('\\', "/");
        let rel = norm.trim_start_matches("./");
        let parts: Vec<&str> = rel.split('/').collect();
        if parts.len() != 4 || parts[0] != "crates" || parts[2] != "src" {
            return None;
        }
        let stem = parts[3].strip_suffix(".rs")?;
        if stem.is_empty()
            || matches!(stem, "lib" | "main" | "mod" | "domain" | "config")
            || !stem.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return None;
        }
        stems.insert(stem.to_string());
    }
    if stems.is_empty() {
        return None;
    }
    Some(
        stems
            .into_iter()
            .map(|s| format!("test({s}::)"))
            .collect::<Vec<_>>()
            .join(" | "),
    )
}

pub(crate) fn parse_env_truthy(val: Option<&str>) -> bool {
    val.map(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true")
    })
    .unwrap_or(false)
}

/// Immediately zeroes `<git-dir>/harness_state/mutation_progress_<wt>.json` before spawning a fresh `cargo-mutants` run (`SPEC_WT65` R4).
pub fn reset_mutation_progress_snapshot(progress_json_path: Option<&Path>, wt_id: &str) {
    let reset_snap = compute_mutation_progress_snapshot(wt_id, 0, 0, 0, 0, 0, 0);
    let _reset =
        emit_mutation_progress_update(&reset_snap, false, &mut std::io::sink(), progress_json_path)
            .is_ok();
}

pub(crate) fn is_program_on_path(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub(crate) fn required_threshold_for_touched_rs(touched_rs: &[String]) -> f64 {
    let is_core = touched_rs.iter().any(|p| {
        let norm = p.replace('\\', "/");
        DEFAULT_DAL_A_CORE_CRATES.iter().any(|c| norm.contains(c))
    });
    if is_core {
        CORE_CRATE_MUTATION_THRESHOLD
    } else {
        STANDARD_CRATE_MUTATION_THRESHOLD
    }
}

fn resolve_harness_state_file(repo_root: &Path, wt_id: &str, prefix: &str) -> Option<PathBuf> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--git-dir"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let git_dir_path = PathBuf::from(&raw);
    let abs_git_dir = if git_dir_path.is_absolute() {
        git_dir_path
    } else {
        repo_root.join(git_dir_path)
    };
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
    Some(
        abs_git_dir
            .join("harness_state")
            .join(format!("{prefix}_{safe_slug}.json")),
    )
}

pub(crate) fn resolve_mutation_cache_path(repo_root: &Path, wt_id: &str) -> Option<PathBuf> {
    resolve_harness_state_file(repo_root, wt_id, "mutation_cache")
}

/// Resolves the out-of-tree atomic JSON progress file `<git-dir>/harness_state/mutation_progress_<wt_slug>.json` (`SPEC_WT61A` R1.2).
pub fn resolve_mutation_progress_path(repo_root: &Path, wt_id: &str) -> Option<PathBuf> {
    resolve_harness_state_file(repo_root, wt_id, "mutation_progress")
}

fn count_non_empty_lines(path: &Path) -> usize {
    fs::read_to_string(path)
        .map(|raw| raw.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

/// Reads incremental `cargo-mutants` `mutants.out/` progress files (`mutants.json`, `caught.txt`, `missed.txt`, `timeout.txt`, `unviable.txt`) (`SPEC_WT61A` R1.1).
pub fn read_mutants_out_progress(
    out_dir: &Path,
    wt_id: &str,
    elapsed_secs: u64,
) -> Option<MutationProgressSnapshot> {
    let nested = out_dir.join("mutants.out");
    let base = if nested.join("mutants.json").is_file() {
        nested
    } else if out_dir.join("mutants.json").is_file() {
        out_dir.to_path_buf()
    } else {
        return None;
    };
    let raw = fs::read_to_string(base.join("mutants.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let total = val.as_array()?.len();
    let caught = count_non_empty_lines(&base.join("caught.txt"));
    let missed = count_non_empty_lines(&base.join("missed.txt"));
    let timeout = count_non_empty_lines(&base.join("timeout.txt"));
    let unviable = count_non_empty_lines(&base.join("unviable.txt"));
    Some(compute_mutation_progress_snapshot(
        wt_id,
        total,
        caught,
        missed,
        timeout,
        unviable,
        elapsed_secs,
    ))
}

/// Emits mutation progress in TTY (`\r` in-place) or Piped/Agent mode (0 stderr bytes + atomic JSON file) (`SPEC_WT61A` R1.2).
pub fn emit_mutation_progress_update(
    snapshot: &MutationProgressSnapshot,
    is_tty: bool,
    tty_sink: &mut dyn Write,
    json_path: Option<&Path>,
) -> Result<()> {
    if is_tty {
        let frame = format_mutation_progress_tty(snapshot);
        tty_sink.write_all(frame.as_bytes())?;
        tty_sink.flush()?;
        return Ok(());
    }
    if let Some(path) = json_path {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string(snapshot)?;
        crate::learning_loop_engine::write_file_atomic(path, json.as_bytes())?;
    }
    Ok(())
}

pub(crate) fn save_verified_mutation_cache(
    cache_path: &Path,
    receipt: &MutationGateCacheReceipt,
) -> Result<()> {
    if let Some(parent) = cache_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(receipt)?;
    fs::write(cache_path, json)?;
    Ok(())
}

pub(crate) fn clear_mutation_cache(cache_path: Option<&Path>) {
    if let Some(path) = cache_path
        && path.is_file()
        && let Err(err) = fs::remove_file(path)
    {
        eprintln!(
            "⚠️ [MUTATION_CACHE_CLEANUP_WARN] Failed removing stale cache `{}`: {err}",
            path.display()
        );
    }
}

fn nextest_list_json_has_matched_tests(stdout: &str) -> bool {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(stdout.trim()) else {
        return false;
    };
    let Some(suites) = root.get("rust-suites").and_then(|v| v.as_object()) else {
        return false;
    };
    for suite in suites.values() {
        let Some(testcases) = suite.get("testcases").and_then(|v| v.as_object()) else {
            continue;
        };
        for tc in testcases.values() {
            let ignored = tc.get("ignored").and_then(|v| v.as_bool()).unwrap_or(true);
            let matched = tc
                .get("filter-match")
                .and_then(|fm| fm.get("status"))
                .and_then(|s| s.as_str())
                .is_some_and(|s| s == "matches");
            if !ignored && matched {
                return true;
            }
        }
    }
    false
}

pub(crate) fn verify_scoped_filter_covers_all_modules(
    repo_root: &Path,
    nextest_program: &str,
    scoped_filter: &str,
    target_filter: MutationCargoTargetFilter,
) -> bool {
    let terms: Vec<&str> = scoped_filter
        .split(" | ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if terms.is_empty() {
        return false;
    }
    for term in terms {
        let mut list_args = vec!["nextest", "list", "--workspace"];
        list_args.extend_from_slice(target_filter.nextest_target_args());
        list_args.extend_from_slice(&["--message-format", "json", "-E", term]);
        let mut list_cmd = Command::new(nextest_program);
        list_cmd
            .args(&list_args)
            .current_dir(repo_root)
            .env_remove("NEXTEST_PROFILE")
            .env_remove("NEXTEST_TEST_THREADS")
            .env_remove("HARNESS_MUTATION_NO_CACHE")
            .env_remove("HARNESS_MUTATION_FULL_SUITE")
            .env_remove("HARNESS_MUTANTS_JOBS");
        let Ok(out) = run_command_file_captured(
            &mut list_cmd,
            FileCaptureOptions::simple(StreamCapture::File, StreamCapture::Null),
            |_| {},
        ) else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !nextest_list_json_has_matched_tests(&stdout) {
            return false;
        }
    }
    true
}

pub(crate) fn is_mutation_eval_passing(eval: &MutationOutcomeEvaluation) -> bool {
    if !eval.baseline_ok
        || eval.timeout_saturated
        || !eval.safety_branch_missed.is_empty()
        || !eval.kill_rate.is_finite()
        || !eval.required_threshold.is_finite()
    {
        return false;
    }
    if eval
        .caught
        .saturating_add(eval.timeout)
        .saturating_add(eval.missed)
        != eval.total_viable
    {
        return false;
    }
    if eval.total_viable == 0 {
        (eval.kill_rate - 1.0).abs() < 1e-9
    } else {
        eval.kill_rate >= eval.required_threshold
    }
}

/// Fail-closed conservation-preserving merge of Pass-1 scoped evaluation with Pass-2 targeted missed-only evaluation (`SPEC_WT62A` R2, `SPEC_WT65` R3).
pub fn merge_scoped_and_targeted_fallback_eval(
    pass1: &MutationOutcomeEvaluation,
    pass2: &MutationOutcomeEvaluation,
) -> Result<MutationOutcomeEvaluation> {
    let effective_pass2_baseline =
        effective_pass2_baseline_ok(pass1.baseline_ok, pass2.baseline_ok, pass2.baseline_skipped);
    let summary = merge_targeted_fallback_counts(
        pass1.caught,
        pass1.timeout,
        pass1.missed,
        pass1.unviable,
        effective_pass2_baseline,
        pass2.caught,
        pass2.timeout,
        pass2.missed,
        pass2.unviable,
    )
    .map_err(|msg| anyhow::anyhow!(msg))?;
    let effective_caught = summary.caught.saturating_add(summary.timeout);
    let kill_rate = if summary.total_viable == 0 {
        1.0
    } else {
        effective_caught as f64 / summary.total_viable as f64
    };
    if !kill_rate.is_finite() {
        anyhow::bail!("[L5_FAIL_CLOSED] Non-finite merged mutation kill_rate computed.");
    }
    let is_core_crate = pass1.is_core_crate || pass2.is_core_crate;
    let required_threshold = pass1.required_threshold.max(pass2.required_threshold);
    let timeout_saturated =
        is_timeout_saturated(summary.caught, summary.timeout, summary.total_viable);
    Ok(MutationOutcomeEvaluation {
        total_viable: summary.total_viable,
        caught: summary.caught,
        missed: summary.missed,
        timeout: summary.timeout,
        unviable: summary.unviable,
        kill_rate,
        required_threshold,
        is_core_crate,
        missed_details: pass2.missed_details.clone(),
        safety_branch_missed: pass2.safety_branch_missed.clone(),
        baseline_ok: pass1.baseline_ok && effective_pass2_baseline,
        baseline_skipped: pass1.baseline_skipped && pass2.baseline_skipped,
        timeout_saturated,
    })
}

/// Re-exported per-run scratch temp directory resolver (`SPEC_WT62A` R2.2).
pub use crate::mutation_offload_gate::resolve_mutants_scratch_tmp_dir;

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_cargo_mutants_once(
    repo_root: &Path,
    wt_id: &str,
    mutants_program: &str,
    patch_path: &Path,
    out_dir: &Path,
    progress_json_path: Option<&Path>,
    has_nextest_profile: bool,
    has_mutants_nextest_profile: bool,
    jobs: usize,
    nextest_threads: usize,
    scoped_filter: Option<&str>,
    options: &MutationInvocationOptions<'_>,
    use_sccache: bool,
    touched_rs: &[String],
) -> Result<std::result::Result<MutationOutcomeEvaluation, AuditFinding>> {
    reset_mutation_progress_snapshot(progress_json_path, wt_id);
    if out_dir.exists() {
        fs::remove_dir_all(out_dir)?;
    }
    fs::create_dir_all(out_dir)?;
    let scratch_tmp_dir = resolve_mutants_scratch_tmp_dir(repo_root, wt_id);
    fs::create_dir_all(&scratch_tmp_dir)?;
    let _tmp_cleanup_guard =
        TempDirCleanupGuard::new(scratch_tmp_dir.clone(), Some("MUTATION_CLEANUP_WARN"));

    let (mutants_args, isolated_target_dir) = build_cargo_mutants_invocation(
        patch_path,
        out_dir,
        has_nextest_profile,
        has_mutants_nextest_profile,
        jobs,
        nextest_threads,
        scoped_filter,
        options,
    );
    let _target_cleanup_guard = (isolated_target_dir != Path::new("target")).then(|| {
        TempDirCleanupGuard::new(isolated_target_dir.clone(), Some("MUTATION_CLEANUP_WARN"))
    });

    let mut cmd = Command::new(mutants_program);
    cmd.args(&mutants_args)
        .current_dir(repo_root)
        .env("CARGO_TARGET_DIR", &isolated_target_dir)
        .env("TMP", &scratch_tmp_dir)
        .env("TEMP", &scratch_tmp_dir)
        .env("TMPDIR", &scratch_tmp_dir)
        .env_remove("NEXTEST_PROFILE")
        .env_remove("NEXTEST_TEST_THREADS")
        .env_remove("HARNESS_MUTATION_NO_CACHE")
        .env_remove("HARNESS_MUTATION_FULL_SUITE")
        .env_remove("HARNESS_MUTANTS_JOBS")
        .env_remove("HARNESS_MUTANTS_COPY_TARGET")
        .env_remove("HARNESS_MUTANTS_SCCACHE");
    if use_sccache {
        // Pre-start the persistent sccache daemon in the parent OS environment so it inherits
        // real persistent TEMP rather than the ephemeral per-run `scratch_tmp_dir` that Drop removes.
        let _started = Command::new("sccache")
            .arg("--start-server")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok();
        cmd.env("RUSTC_WRAPPER", "sccache")
            .env("CARGO_INCREMENTAL", "0");
    } else {
        cmd.env_remove("RUSTC_WRAPPER");
    }

    let stderr_is_tty = std::io::stderr().is_terminal();
    let started = Instant::now();
    let mut last_seen: Option<(usize, usize)> = None;
    let mut emitted_tty = false;
    let captured = run_command_file_captured(
        &mut cmd,
        FileCaptureOptions {
            scratch_dir: Some(&scratch_tmp_dir),
            stdout: StreamCapture::Null,
            stderr: StreamCapture::File,
            timeout: None,
            poll_interval: Duration::from_millis(200),
        },
        |elapsed| {
            if let Some(snap) = read_mutants_out_progress(out_dir, wt_id, elapsed.as_secs()) {
                let key = (snap.done, snap.total);
                if should_emit_mutation_progress(stderr_is_tty, last_seen, key) {
                    let _emitted = emit_mutation_progress_update(
                        &snap,
                        stderr_is_tty,
                        &mut std::io::stderr(),
                        progress_json_path,
                    )
                    .is_ok();
                    last_seen = Some(key);
                    if stderr_is_tty {
                        emitted_tty = true;
                    }
                }
            }
        },
    )
    .with_context(|| {
        format!(
            "Failed executing `cargo mutants` in `{}`",
            repo_root.display()
        )
    })?;
    let exit_status = captured.status;

    if let Some(snap) = read_mutants_out_progress(out_dir, wt_id, started.elapsed().as_secs()) {
        let key = (snap.done, snap.total);
        if should_emit_mutation_progress(stderr_is_tty, last_seen, key) {
            let _emitted = emit_mutation_progress_update(
                &snap,
                stderr_is_tty,
                &mut std::io::stderr(),
                progress_json_path,
            )
            .is_ok();
            if stderr_is_tty {
                emitted_tty = true;
            }
        }
    }
    if emitted_tty {
        let _nl = std::io::stderr().write_all(b"\n").is_ok();
        let _flushed = std::io::stderr().flush().is_ok();
    }

    let nested_outcomes = out_dir.join("mutants.out").join("outcomes.json");
    let direct_outcomes = out_dir.join("outcomes.json");
    let outcomes_path = if nested_outcomes.is_file() {
        nested_outcomes
    } else {
        direct_outcomes
    };

    if !outcomes_path.is_file() {
        let stderr_raw = String::from_utf8_lossy(&captured.stderr);
        if harness_core_pure::mutation_policy::is_cargo_mutants_zero_mutatable_diff(
            exit_status.success(),
            &stderr_raw,
        ) {
            let mut eval = parse_and_evaluate_mutants_outcomes(
                r#"{"outcomes":[{"scenario":"Baseline","summary":"Success"}]}"#,
                repo_root,
                touched_rs,
            )?;
            eval.baseline_skipped = true;
            return Ok(Ok(eval));
        }
        let stderr_tail: String = stderr_raw
            .lines()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join(" | ");
        return Ok(Err(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "MUTATION_OUTCOMES_MISSING".to_string(),
            location: outcomes_path.to_string_lossy().replace('\\', "/"),
            message: format!(
                "[MUTATION_OUTCOMES_MISSING] cargo-mutants exited with `{:?}` without writing outcomes.json: {stderr_tail}",
                exit_status.code()
            ),
            waiver_ticket: None,
        }));
    }

    let outcomes_raw = fs::read_to_string(&outcomes_path)?;
    let mut eval = parse_and_evaluate_mutants_outcomes(&outcomes_raw, repo_root, touched_rs)?;
    eval.baseline_skipped = options.skip_baseline;
    Ok(Ok(eval))
}

pub(crate) fn load_mutation_policy_from_baseline(
    repo_root: &Path,
    control_plane_root: &Path,
) -> std::result::Result<MutationPolicySsot, (&'static str, String)> {
    let p = crate::config::resolve_control_plane_policy_file(
        repo_root,
        control_plane_root,
        "harness/config/lint_ssot_baseline.toml",
    );
    if p.symlink_metadata().is_err() {
        return Err((
            "LINT_SSOT_BASELINE_MISSING",
            format!(
                "[LINT_SSOT_BASELINE_MISSING] Missing `{}` in both repo root and control plane root.",
                p.display()
            ),
        ));
    }
    let raw = fs::read_to_string(&p).map_err(|err| {
        (
            "LINT_SSOT_BASELINE_READ_FAILED",
            format!(
                "[LINT_SSOT_BASELINE_READ_FAILED] Failed reading `{}`: {err}",
                p.display()
            ),
        )
    })?;
    harness_core_pure::lint_ssot::parse_lint_ssot_baseline(&raw)
        .map(|b| b.mutation_policy)
        .map_err(|msg| ("MUTATION_POLICY_INVALID", msg))
}

/// Injectable variant of [`run_diff_mutation_gate`] enabling deterministic missing-tool and cache tests.
pub fn run_diff_mutation_gate_using_programs(
    repo_root: &Path,
    wt_id: &str,
    nextest_program: &str,
    mutants_program: &str,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    let cp = crate::config::RepoContext::from_repo_root(repo_root.to_path_buf()).harness_flow_root;
    run_diff_mutation_gate_with_control_plane(
        repo_root,
        &cp,
        wt_id,
        nextest_program,
        mutants_program,
        findings,
    )
}

fn clear_all_mutation_caches(cache_path: Option<&Path>, per_file_cache_path: Option<&Path>) {
    clear_mutation_cache(cache_path);
    crate::ast_policy_gate::clear_per_file_mutation_cache(per_file_cache_path);
}

fn run_diff_mutation_gate_with_control_plane(
    repo_root: &Path,
    control_plane_root: &Path,
    wt_id: &str,
    nextest_program: &str,
    mutants_program: &str,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    let push_finding = |findings: &mut Vec<AuditFinding>,
                        severity: FindingSeverity,
                        rule_id: &str,
                        location: &str,
                        message: String| {
        findings.push(AuditFinding {
            severity,
            rule_id: rule_id.to_string(),
            location: location.to_string(),
            message,
            waiver_ticket: None,
        });
    };
    let manifest_path = repo_root.join("Cargo.toml");
    if !manifest_path.exists() {
        push_finding(
            findings,
            FindingSeverity::Verified,
            "NOT_APPLICABLE_NO_CARGO_WORKSPACE",
            wt_id,
            "Skipped diff mutation gate: no Cargo.toml workspace manifest present.".to_string(),
        );
        return Ok(());
    }
    if !repo_root.join(".git").exists() {
        push_finding(
            findings,
            FindingSeverity::Unverified,
            "MUTATION_GATE_NON_GIT_UNVERIFIED",
            wt_id,
            "Cannot compute git diff for mutation gate: missing .git metadata.".to_string(),
        );
        return Ok(());
    }
    let (diff_patch, touched_rs) = collect_crates_prod_rust_diff(repo_root)?;
    if diff_patch.trim().is_empty() || touched_rs.is_empty() {
        push_finding(
            findings,
            FindingSeverity::Verified,
            "NOT_APPLICABLE_NO_RUST_DIFF",
            wt_id,
            "Skipped diff mutation gate: no production `.rs` diff under `crates/`.".to_string(),
        );
        return Ok(());
    }
    if let Ok(zrep) = crate::git_worktree::evaluate_repo_zero_prod_diff(repo_root)
        && zrep.is_zero_prod_diff
    {
        push_finding(
            findings,
            FindingSeverity::Verified,
            "ZERO_PROD_DIFF_MUTATION_SKIPPED",
            &format!("crates/ ({} test-only .rs)", zrep.inspected_rs_files),
            format!("Skipped redundant diff mutation gate: {}", zrep.reason),
        );
        return Ok(());
    }

    let cache_path = resolve_mutation_cache_path(repo_root, wt_id);
    let per_file_cache_path =
        crate::ast_policy_gate::resolve_per_file_mutation_cache_path(repo_root, wt_id);

    // Fail-closed policy validation FIRST: before cache-key hashing or cache lookup so missing,
    // unreadable, or invalid baseline ALWAYS clears stale cache, records Blocked, and returns Err (`SPEC_WT68` R4).
    let policy = match load_mutation_policy_from_baseline(repo_root, control_plane_root) {
        Ok(p) => p,
        Err((rule_id, msg)) => {
            clear_all_mutation_caches(cache_path.as_deref(), per_file_cache_path.as_deref());
            push_finding(
                findings,
                FindingSeverity::Blocked,
                rule_id,
                "harness/config/lint_ssot_baseline.toml",
                msg.clone(),
            );
            return Err(anyhow::anyhow!(msg));
        }
    };

    let required_threshold = required_threshold_for_touched_rs(&touched_rs);
    let cache_key_sha256 =
        compute_mutation_cache_key_sha256(repo_root, control_plane_root, &touched_rs, &diff_patch)?;
    let no_cache_override =
        parse_env_truthy(std::env::var("HARNESS_MUTATION_NO_CACHE").ok().as_deref());

    if let Some(ref cp) = cache_path
        && let Some(cached) = try_load_verified_mutation_cache(
            cp,
            wt_id,
            &touched_rs,
            &cache_key_sha256,
            required_threshold,
            no_cache_override,
        )
    {
        let short_digest: String = cached.cache_key_sha256.chars().take(12).collect();
        push_finding(
            findings,
            FindingSeverity::Verified,
            "DIFF_MUTATION_GATE_CACHED_PASS",
            &format!("crates/ ({} touched .rs)", touched_rs.len()),
            format!(
                "Diff mutation gate CACHED PASS [sha256:{short_digest}]: kill_rate={:.1}% >= {:.0}% (caught={}, timeout={}, missed={}, unviable={}).",
                cached.kill_rate * 100.0,
                cached.required_threshold * 100.0,
                cached.caught,
                cached.timeout,
                cached.missed,
                cached.unviable
            ),
        );
        return Ok(());
    }
    // Fail-closed hygiene: always invalidate any stale/corrupt/mismatched full-WT cache on miss;
    // also invalidate per-file cache when HARNESS_MUTATION_NO_CACHE is set.
    clear_mutation_cache(cache_path.as_deref());
    if no_cache_override {
        crate::ast_policy_gate::clear_per_file_mutation_cache(per_file_cache_path.as_deref());
    }

    if mutants_program == "cargo"
        && crate::mutation_offload_gate::try_run_github_actions_mutation_offload(
            repo_root,
            wt_id,
            &touched_rs,
            &diff_patch,
            &policy,
            &cache_key_sha256,
            findings,
        )?
    {
        return Ok(());
    }

    if let Err(missing_tools) = check_mutation_tools_available(nextest_program, mutants_program) {
        let rule_id = if missing_tools
            .iter()
            .any(|m| m.contains("MUTATION_TOOL_VERSION_DRIFT"))
        {
            "MUTATION_TOOL_VERSION_DRIFT"
        } else {
            "MUTATION_TOOL_MISSING"
        };
        push_finding(
            findings,
            FindingSeverity::Blocked,
            rule_id,
            "Cargo.toml",
            format!(
                "[{rule_id}] Required mutation tooling check failed: {}. Install SSOT nautilus_engineering baseline via: `cargo binstall -y cargo-nextest@{NAUTILUS_PINNED_NEXTEST_VERSION} cargo-mutants` (or `cargo install --locked cargo-nextest --version {NAUTILUS_PINNED_NEXTEST_VERSION}` and `cargo install --locked cargo-mutants`).",
                missing_tools.join(", ")
            ),
        );
        return Ok(());
    }

    let mut record_blocked = |rule_id: &str, location: &str, message: String| {
        clear_all_mutation_caches(cache_path.as_deref(), per_file_cache_path.as_deref());
        push_finding(
            findings,
            FindingSeverity::Blocked,
            rule_id,
            location,
            message,
        );
    };

    macro_rules! or_block {
        ($res:expr, $rule:expr, $loc:expr) => {
            match $res {
                Ok(v) => v,
                Err(e) => {
                    record_blocked($rule, $loc, e.to_string());
                    return Ok(());
                }
            }
        };
    }

    let env_opt = |k: &str| std::env::var(k).ok();
    let cpu_count = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let jobs = or_block!(
        resolve_mutants_jobs(env_opt("HARNESS_MUTANTS_JOBS").as_deref(), cpu_count),
        "MUTATION_INVALID_JOBS",
        "HARNESS_MUTANTS_JOBS"
    );
    let nextest_threads = or_block!(
        resolve_nextest_test_threads(env_opt("NEXTEST_TEST_THREADS").as_deref(), cpu_count, jobs),
        "MUTATION_INVALID_TEST_THREADS",
        "NEXTEST_TEST_THREADS"
    );
    let copy_target = or_block!(
        parse_opt_in_copy_target_env(env_opt("HARNESS_MUTANTS_COPY_TARGET").as_deref()),
        "MUTATION_INVALID_COPY_TARGET",
        "HARNESS_MUTANTS_COPY_TARGET"
    );
    let use_sccache = match resolve_sccache_wrapper_mode(
        env_opt("HARNESS_MUTANTS_SCCACHE").as_deref(),
        is_program_on_path("sccache"),
    ) {
        Ok(b) => b,
        Err(msg) => {
            let rule_id = if msg.contains("MUTATION_SCCACHE_MISSING") {
                "MUTATION_SCCACHE_MISSING"
            } else {
                "MUTATION_INVALID_SCCACHE"
            };
            record_blocked(rule_id, "HARNESS_MUTANTS_SCCACHE", msg);
            return Ok(());
        }
    };

    let full_override = parse_env_truthy(env_opt("HARNESS_MUTATION_FULL_SUITE").as_deref());
    let exclusions = or_block!(
        resolve_dal_arid_exclusions(&touched_rs, &policy, full_override),
        "MUTATION_POLICY_DAL_A_EXCLUSION_FORBIDDEN",
        "harness/config/lint_ssot_baseline.toml"
    );

    let per_file_plan = crate::ast_policy_gate::plan_incremental_per_file_mutation(
        repo_root,
        control_plane_root,
        wt_id,
        &touched_rs,
        &diff_patch,
        no_cache_override,
    )
    .inspect_err(|err| {
        record_blocked(
            "MUTATION_PER_FILE_CACHE_PLAN_FAILED",
            ".harness/",
            err.to_string(),
        );
    })?;
    let active_touched_rs = &per_file_plan.files_to_mutate;
    let active_diff_patch = &per_file_plan.incremental_diff_patch;
    let harness_dir = repo_root.join(".harness");
    fs::create_dir_all(&harness_dir)?;
    let patch_path = harness_dir.join(if per_file_plan.reusable_entries.is_empty() {
        "wt_diff.patch"
    } else {
        "wt_diff_incremental.patch"
    });
    fs::write(&patch_path, active_diff_patch)?;
    let out_dir = harness_dir.join("mutants_out");

    let manifest_raw = fs::read_to_string(&manifest_path).with_context(|| {
        format!(
            "Failed reading Cargo manifest `{}`",
            manifest_path.display()
        )
    })?;
    let has_nextest_profile = manifest_raw.contains("[profile.nextest]");
    let has_mutants_nextest_profile = fs::read_to_string(repo_root.join(".config/nextest.toml"))
        .is_ok_and(|raw| raw.contains("[profile.mutants]"));
    let mutant_files = if full_override {
        active_touched_rs.clone()
    } else {
        discover_mutant_files_from_list_json(
            repo_root,
            mutants_program,
            &patch_path,
            &exclusions.exclude_globs,
            &exclusions.exclude_regexes,
            active_touched_rs,
        )
    };
    let target_filter = or_block!(
        resolve_mutation_target_filter_for_repo(repo_root, active_touched_rs),
        "MUTATION_TARGET_MANIFEST_UNREADABLE",
        "Cargo.toml"
    );
    let candidate_scoped = derive_scoped_nextest_filter(&mutant_files, full_override);
    let active_scoped = candidate_scoped.filter(|expr| {
        verify_scoped_filter_covers_all_modules(repo_root, nextest_program, expr, target_filter)
    });

    let progress_json_path = resolve_mutation_progress_path(repo_root, wt_id);
    let run_once = |filter: Option<&str>, examine_re: Option<&str>, skip_baseline: bool| {
        let opts = MutationInvocationOptions {
            examine_re,
            exclude_globs: &exclusions.exclude_globs,
            exclude_regexes: &exclusions.exclude_regexes,
            skip_baseline,
            copy_target,
            target_filter,
            shard: None,
        };
        execute_cargo_mutants_once(
            repo_root,
            wt_id,
            mutants_program,
            &patch_path,
            &out_dir,
            progress_json_path.as_deref(),
            has_nextest_profile,
            has_mutants_nextest_profile,
            jobs,
            nextest_threads,
            filter,
            &opts,
            use_sccache,
            active_touched_rs,
        )
    };

    let first_attempt = run_once(active_scoped.as_deref(), None, false);
    let mut fresh_per_file_counts = crate::ast_policy_gate::extract_per_file_counts_safe(&out_dir);
    let final_attempt = if active_scoped.is_some() {
        match first_attempt {
            Ok(Ok(pass1_eval)) => match decide_pass2_fallback(
                is_mutation_eval_passing(&pass1_eval),
                pass1_eval.timeout_saturated,
                pass1_eval.baseline_ok,
                pass1_eval.caught.saturating_add(pass1_eval.timeout),
                pass1_eval.missed,
                &pass1_eval.missed_details,
                active_touched_rs,
                &policy,
            ) {
                Pass2Decision::SkipAlreadyPassing | Pass2Decision::SkipTimeoutSaturated => {
                    Ok(Ok(pass1_eval))
                }
                Pass2Decision::FailFastBudgetExceeded { missed, cap } => {
                    let top_preview = pass1_eval
                        .missed_details
                        .iter()
                        .take(15)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" ; ");
                    record_blocked(
                        "MUTATION_PASS2_BUDGET_EXCEEDED",
                        ".harness/mutants_out/missed.txt",
                        format!(
                            "[MUTATION_PASS2_BUDGET_EXCEEDED] Fail-Fast: Pass #1 missed {missed} mutant(s) (> cap {cap}); skipped expensive Pass #2. Add local module unit tests (full list: `.harness/mutants_out/missed.txt`). Top missed: {top_preview}"
                        ),
                    );
                    return Ok(());
                }
                Pass2Decision::RunTargetedCrateScoped {
                    target_re,
                    crate_filter,
                    skip_baseline,
                } => match run_once(crate_filter.as_deref(), Some(&target_re), skip_baseline) {
                    Ok(Ok(pass2_eval)) => {
                        crate::ast_policy_gate::merge_pass2_per_file_counts_safe(
                            &out_dir,
                            &mut fresh_per_file_counts,
                        );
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

    let mut eval = match final_attempt {
        Ok(Ok(eval)) => eval,
        Ok(Err(missing_finding)) => {
            clear_all_mutation_caches(cache_path.as_deref(), per_file_cache_path.as_deref());
            findings.push(missing_finding);
            return Ok(());
        }
        Err(err) => {
            clear_all_mutation_caches(cache_path.as_deref(), per_file_cache_path.as_deref());
            return Err(err);
        }
    };
    crate::ast_policy_gate::apply_per_file_reusable_merge(
        &per_file_plan,
        &mut eval,
        required_threshold,
    );

    if !eval.baseline_ok {
        push_finding(
            findings,
            FindingSeverity::Blocked,
            "MUTATION_BASELINE_MISSING",
            &format!("crates/ ({} touched .rs)", touched_rs.len()),
            "[MUTATION_BASELINE_MISSING] cargo-mutants outcomes.json did not record a passing `Baseline` scenario (`L5_FAIL_CLOSED`).".to_string(),
        );
    }
    if eval.timeout_saturated {
        push_finding(
            findings,
            FindingSeverity::Blocked,
            "MUTATION_TIMEOUT_SATURATION",
            &format!(
                "crates/ (timeout={}/{}, caught={})",
                eval.timeout, eval.total_viable, eval.caught
            ),
            format!(
                "[MUTATION_TIMEOUT_SATURATION] Fail-closed: {} of {} viable mutant(s) timed out (caught={}, ratio={:.1}% > {:.0}% cap or caught=0). Lower HARNESS_MUTANTS_JOBS / NEXTEST_TEST_THREADS and re-run.",
                eval.timeout,
                eval.total_viable,
                eval.caught,
                (eval.timeout as f64 / eval.total_viable.max(1) as f64) * 100.0,
                MAX_MUTATION_TIMEOUT_RATIO * 100.0
            ),
        );
    }
    if !eval.safety_branch_missed.is_empty() {
        push_finding(
            findings,
            FindingSeverity::Blocked,
            "MUTATION_SAFETY_BRANCH_MISSED",
            &format!(
                "crates/ ({} safety missed)",
                eval.safety_branch_missed.len()
            ),
            format!(
                "[MUTATION_SAFETY_BRANCH_MISSED] {} missed mutant(s) on L5_FAIL_CLOSED / safety guard branches (0 allowed): {}",
                eval.safety_branch_missed.len(),
                eval.safety_branch_missed.join(" ; ")
            ),
        );
    }
    if eval.kill_rate < eval.required_threshold {
        push_finding(
            findings,
            FindingSeverity::Blocked,
            "MUTATION_KILL_RATE_BELOW_THRESHOLD",
            &format!("crates/ (kill_rate={:.1}%)", eval.kill_rate * 100.0),
            format!(
                "[MUTATION_KILL_RATE_BELOW_THRESHOLD] Kill rate {:.1}% < {:.0}% required (caught={}, timeout={}, missed={}, unviable={}). Missed: {}",
                eval.kill_rate * 100.0,
                eval.required_threshold * 100.0,
                eval.caught,
                eval.timeout,
                eval.missed,
                eval.unviable,
                eval.missed_details.join(" ; ")
            ),
        );
    }
    if !is_mutation_eval_passing(&eval) {
        clear_all_mutation_caches(cache_path.as_deref(), per_file_cache_path.as_deref());
    } else {
        if let Some(ref cp) = cache_path {
            let receipt = MutationGateCacheReceipt {
                schema_version: MUTATION_CACHE_SCHEMA_VERSION.to_string(),
                wt_id: wt_id.to_string(),
                cache_key_sha256,
                touched_rs: touched_rs.clone(),
                baseline_ok: eval.baseline_ok,
                passed: true,
                total_viable: eval.total_viable,
                caught: eval.caught,
                timeout: eval.timeout,
                missed: eval.missed,
                unviable: eval.unviable,
                kill_rate: eval.kill_rate,
                required_threshold: eval.required_threshold,
                safety_branch_missed: Vec::new(),
                recorded_at: current_utc_rfc3339_stamp(),
            };
            save_verified_mutation_cache(cp, &receipt)?;
        }
        crate::ast_policy_gate::persist_passing_per_file_mutation_cache(
            repo_root,
            wt_id,
            &per_file_plan,
            &fresh_per_file_counts,
        )?;
        push_finding(
            findings,
            FindingSeverity::Verified,
            "DIFF_MUTATION_GATE_PASSED",
            &format!("crates/ ({} touched .rs)", touched_rs.len()),
            format!(
                "Diff mutation gate PASSED: kill_rate={:.1}% >= {:.0}% (caught={}, timeout={}, missed={}, unviable={}).",
                eval.kill_rate * 100.0,
                eval.required_threshold * 100.0,
                eval.caught,
                eval.timeout,
                eval.missed,
                eval.unviable
            ),
        );
    }
    Ok(())
}

/// Evaluates the Atomic Worktree Scope Cap (`> 10` advisory, `> 15` blocked without Owner mega-WT waiver)
/// for changed code/config/SQL files (`.rs`, `.sql`, `.json`, `.toml`) (`WT-56` R4, `GAP-H8`).
/// Returns the number of blocking scope violations added.
pub fn evaluate_atomic_scope_cap(
    repo_root: &Path,
    wt_id: &str,
    dirty: &[(String, bool)],
    allowed: &[String],
    contract_val: &serde_json::Value,
    findings: &mut Vec<AuditFinding>,
) -> usize {
    let mut counted_files = BTreeSet::new();
    for (rel, _) in dirty {
        let norm = rel.replace('\\', "/");
        if norm == "task_contract.json"
            || norm == "Cargo.lock"
            || is_permitted_system_artifact(repo_root, &norm, allowed)
        {
            continue;
        }
        let is_governed_ext = norm.ends_with(".rs")
            || norm.ends_with(".sql")
            || norm.ends_with(".json")
            || norm.ends_with(".toml");
        if is_governed_ext {
            counted_files.insert(norm);
        }
    }

    let count = counted_files.len();
    if count > ATOMIC_SCOPE_BLOCK_LIMIT {
        if count <= MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT
            && let Ok(zrep) = crate::git_worktree::evaluate_repo_zero_prod_diff(repo_root)
            && zrep.is_zero_prod_diff
        {
            findings.push(AuditFinding {
                severity: FindingSeverity::Verified,
                rule_id: "ATOMIC_SCOPE_ZERO_PROD_TEST_ONLY_FAST_LANE".to_string(),
                location: format!("{wt_id} ({count} test-only .rs files)"),
                message: format!(
                    "Zero-prod-diff fast lane ({count} <= {MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT}): {}",
                    zrep.reason
                ),
                waiver_ticket: None,
            });
            return 0;
        }
        let has_waiver = contract_val
            .get("owner_mega_wt_waiver")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let reason = contract_val
            .get("owner_waiver_reason")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if has_waiver && !reason.is_empty() {
            findings.push(AuditFinding {
                severity: FindingSeverity::Verified,
                rule_id: "ATOMIC_SCOPE_CAP_WAIVED".to_string(),
                location: format!("{wt_id} ({count} code/config/sql files)"),
                message: format!(
                    "Atomic scope cap ({count} > {ATOMIC_SCOPE_BLOCK_LIMIT}) explicitly waived by Owner: `{reason}`."
                ),
                waiver_ticket: Some(reason.to_string()),
            });
            return 0;
        }
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "ATOMIC_SCOPE_CAP_EXCEEDED".to_string(),
            location: format!("{wt_id} ({count} code/config/sql files)"),
            message: format!(
                "[ATOMIC_SCOPE_CAP_EXCEEDED] Worktree `{wt_id}` mutates {count} code/config/sql files (> {ATOMIC_SCOPE_BLOCK_LIMIT} atomic cap) without `owner_mega_wt_waiver: true` and non-empty `owner_waiver_reason` in `task_contract.json`. Split into smaller Micro-WTs to prevent Context Rot."
            ),
            waiver_ticket: None,
        });
        return 1;
    }

    if count > ATOMIC_SCOPE_ADVISORY_LIMIT {
        findings.push(AuditFinding {
            severity: FindingSeverity::Degraded,
            rule_id: "ATOMIC_SCOPE_ADVISORY".to_string(),
            location: format!("{wt_id} ({count} code/config/sql files)"),
            message: format!(
                "[ATOMIC_SCOPE_ADVISORY] Worktree `{wt_id}` touches {count} code/config/sql files (advisory > {ATOMIC_SCOPE_ADVISORY_LIMIT}, hard cap = {ATOMIC_SCOPE_BLOCK_LIMIT})."
            ),
            waiver_ticket: Some("ATOMIC_SCOPE_ADVISORY_WITHIN_HARD_CAP".to_string()),
        });
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("nrh_wt56_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn test_mutation_and_freeze_gate_core_invariants() {
        let dir = make_temp_dir("core");
        let src_dir = dir.join("crates/module-e-risk-recon/src");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        let guarded_file = src_dir.join("guard.rs");
        fs::write(
            &guarded_file,
            "pub fn check_price(price: f64) -> Result<(), &'static str> {\n    if price <= 0.0 { return Err(\"L5_FAIL_CLOSED\"); }\n    Ok(())\n}\n",
        )
        .expect("write guard.rs");

        // 1. Missed mutant on L5_FAIL_CLOSED branch must be flagged even if kill_rate >= 85%
        let outcomes_missed_safety = r#"{
          "outcomes": [
            {
              "scenario": {
                "Mutant": {
                  "package": "module-e-risk-recon",
                  "file": "crates/module-e-risk-recon/src/guard.rs",
                  "function": { "function_name": "check_price" },
                  "span": { "start": { "line": 2 } },
                  "replacement": "Ok(())"
                }
              },
              "summary": "MissedMutant"
            }
          ]
        }"#;
        let eval_fail = parse_and_evaluate_mutants_outcomes(
            outcomes_missed_safety,
            &dir,
            &["crates/module-e-risk-recon/src/guard.rs".to_string()],
        )
        .expect("parse outcomes");
        assert!(eval_fail.is_core_crate);
        assert_eq!(eval_fail.missed, 1);
        assert_eq!(eval_fail.safety_branch_missed.len(), 1);
        assert!(eval_fail.kill_rate < eval_fail.required_threshold);

        // 2. Caught mutant passes 100%
        let outcomes_caught = outcomes_missed_safety.replace("MissedMutant", "CaughtMutant");
        let eval_pass = parse_and_evaluate_mutants_outcomes(
            &outcomes_caught,
            &dir,
            &["crates/module-e-risk-recon/src/guard.rs".to_string()],
        )
        .expect("parse caught");
        assert_eq!(eval_pass.caught, 1);
        assert_eq!(eval_pass.missed, 0);
        assert!(eval_pass.safety_branch_missed.is_empty());
        assert!((eval_pass.kill_rate - 1.0).abs() < 1e-9);

        // 3. Frozen test tamper detection (`AC-WT56-03`)
        let test_dir = dir.join("crates/demo/tests");
        fs::create_dir_all(&test_dir).expect("mkdir tests");
        let test_file = test_dir.join("accept_test.rs");
        fs::write(&test_file, "#[test] fn ok() { assert_eq!(2 + 2, 4); }\n").expect("write test");
        fs::write(
            dir.join("task_contract.json"),
            r#"{"task_id":"WT-56","wt_kind":"feature","allowed_paths":["crates/**"]}"#,
        )
        .expect("write contract");

        let frozen = run_freeze_tests_command(
            &dir,
            "WT-56",
            &["crates/demo/tests/accept_test.rs".to_string()],
            Some(false),
        )
        .expect("freeze test");
        assert_eq!(frozen.len(), 1);
        assert_eq!(frozen[0].path, "crates/demo/tests/accept_test.rs");

        // Verify unmodified passes
        let mut ok_findings = Vec::new();
        audit_frozen_acceptance_tests(&dir, "WT-56", false, &mut ok_findings).expect("audit clean");
        assert!(
            ok_findings
                .iter()
                .any(|f| f.rule_id == "FROZEN_ACCEPTANCE_TESTS_VERIFIED")
        );

        // Tamper 1 byte -> must BLOCK with FROZEN_TEST_TAMPERED
        fs::write(&test_file, "#[test] fn ok() { assert_eq!(2 + 2, 5); }\n").expect("tamper test");
        let mut tamper_findings = Vec::new();
        audit_frozen_acceptance_tests(&dir, "WT-56", false, &mut tamper_findings)
            .expect("audit tampered");
        assert!(
            tamper_findings
                .iter()
                .any(|f| f.severity == FindingSeverity::Blocked
                    && f.rule_id == "FROZEN_TEST_TAMPERED")
        );

        // 4. Atomic Scope Cap (`AC-WT56-04`): 16 .rs files without waiver -> BLOCKED; with waiver -> PASS
        let dirty_16: Vec<(String, bool)> = (1..=16)
            .map(|i| (format!("crates/demo/src/f{i}.rs"), false))
            .collect();
        let allowed = vec!["crates/**".to_string()];
        let no_waiver = serde_json::json!({"task_id": "WT-56"});
        let mut cap_findings = Vec::new();
        let viols = evaluate_atomic_scope_cap(
            &dir,
            "WT-56",
            &dirty_16,
            &allowed,
            &no_waiver,
            &mut cap_findings,
        );
        assert_eq!(viols, 1);
        assert!(
            cap_findings
                .iter()
                .any(|f| f.severity == FindingSeverity::Blocked
                    && f.rule_id == "ATOMIC_SCOPE_CAP_EXCEEDED")
        );

        let with_waiver = serde_json::json!({
            "task_id": "WT-56",
            "owner_mega_wt_waiver": true,
            "owner_waiver_reason": "Owner approved refactor"
        });
        let mut waived_findings = Vec::new();
        let viols_waived = evaluate_atomic_scope_cap(
            &dir,
            "WT-56",
            &dirty_16,
            &allowed,
            &with_waiver,
            &mut waived_findings,
        );
        assert_eq!(viols_waived, 0);
        assert!(
            waived_findings
                .iter()
                .any(|f| f.rule_id == "ATOMIC_SCOPE_CAP_WAIVED")
        );

        // 5. Missing mutation tools -> fail-closed MUTATION_TOOL_MISSING
        let missing = check_mutation_tools_available(
            "nonexistent_nextest_bin_xyz",
            "nonexistent_mutants_bin_xyz",
        );
        assert!(missing.is_err());

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
    }

    #[test]
    fn test_wt58_build_cargo_mutants_invocation_lib_and_isolated_target() {
        let patch = Path::new("/tmp/wt/.harness/wt_diff.patch");
        let out_dir = Path::new("/tmp/wt/.harness/mutants_out");
        let (args_with_profile, target_dir) = build_cargo_mutants_invocation(
            patch,
            out_dir,
            true,
            true,
            1,
            2,
            None,
            &MutationInvocationOptions::default(),
        );
        assert_eq!(target_dir, out_dir.join("target"));
        assert!(
            args_with_profile
                .windows(2)
                .any(|w| w == ["--profile", "nextest"])
        );
        assert!(args_with_profile.windows(2).any(|w| w == ["--jobs", "1"]));
        assert!(
            args_with_profile
                .windows(2)
                .any(|w| w == ["--timeout-multiplier", DEFAULT_MUTATION_TIMEOUT_MULTIPLIER])
        );
        assert!(args_with_profile.windows(2).any(|w| w
            == [
                "--minimum-test-timeout",
                DEFAULT_MUTATION_MIN_TEST_TIMEOUT_SECS
            ]));
        assert_eq!(
            &args_with_profile[args_with_profile.len() - 7..],
            &[
                "--".to_string(),
                "--lib".to_string(),
                "--fail-fast".to_string(),
                "--test-threads".to_string(),
                "2".to_string(),
                "--profile".to_string(),
                "mutants".to_string(),
            ]
        );

        let (args_no_profile, target_dir2) = build_cargo_mutants_invocation(
            patch,
            out_dir,
            false,
            false,
            1,
            2,
            None,
            &MutationInvocationOptions::default(),
        );
        assert_eq!(target_dir2, out_dir.join("target"));
        assert!(!args_no_profile.iter().any(|a| a == "--profile"));
        assert_eq!(
            &args_no_profile[args_no_profile.len() - 5..],
            &[
                "--".to_string(),
                "--lib".to_string(),
                "--fail-fast".to_string(),
                "--test-threads".to_string(),
                "2".to_string(),
            ]
        );

        // Verify RAII Drop guard cleans up isolated target directory on scope exit
        let guard_tmp = std::env::temp_dir().join(format!(
            "harness_wt58_drop_guard_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |d| d.as_nanos())
        ));
        fs::create_dir_all(guard_tmp.join("nested")).unwrap();
        assert!(guard_tmp.is_dir());
        {
            let _guard = TempDirCleanupGuard::new(guard_tmp.clone(), Some("MUTATION_CLEANUP_WARN"));
        }
        assert!(!guard_tmp.exists());
    }

    #[test]
    fn test_wt59_mutation_cache_key_and_fail_closed_loader() -> Result<()> {
        let dir = make_temp_dir("wt59_cache");
        fs::create_dir_all(dir.join("crates/demo/src"))?;
        fs::create_dir_all(dir.join("crates/demo/target/debug"))?;
        fs::create_dir_all(dir.join(".config"))?;
        fs::create_dir_all(dir.join(".cargo"))?;
        fs::write(dir.join("Cargo.toml"), "[workspace]\n")?;
        fs::write(dir.join("Cargo.lock"), "# lock v1\n")?;
        fs::write(
            dir.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.88.0\"\n",
        )?;
        fs::write(dir.join(".config/nextest.toml"), "[profile.default]\n")?;
        fs::write(dir.join(".cargo/config.toml"), "[build]\n")?;
        fs::write(
            dir.join("crates/demo/src/alpha.rs"),
            "pub fn a() -> u32 { 1 }\n",
        )?;
        fs::write(dir.join("crates/demo/target/debug/ignored.bin"), "ignored1")?;

        let touched = vec!["crates/demo/src/alpha.rs".to_string()];
        let k1 = compute_mutation_cache_key_sha256(&dir, &dir, &touched, "diff-a")?;
        let k1_repeat = compute_mutation_cache_key_sha256(&dir, &dir, &touched, "diff-a")?;
        assert_eq!(k1.len(), 64);
        assert_eq!(k1, k1_repeat);

        // Order-independent & deduplicated touched_rs hashing
        let k_order_a = compute_mutation_cache_key_sha256(
            &dir,
            &dir,
            &[
                "crates/demo/src/b.rs".to_string(),
                "crates/demo/src/a.rs".to_string(),
                "crates/demo/src/a.rs".to_string(),
            ],
            "diff-a",
        )?;
        let k_order_b = compute_mutation_cache_key_sha256(
            &dir,
            &dir,
            &[
                "crates/demo/src/a.rs".to_string(),
                "crates/demo/src/b.rs".to_string(),
            ],
            "diff-a",
        )?;
        assert_eq!(k_order_a, k_order_b);

        // Mutating ignored target/ artifact must NOT change cache digest
        fs::write(dir.join("crates/demo/target/debug/ignored.bin"), "ignored2")?;
        assert_eq!(
            compute_mutation_cache_key_sha256(&dir, &dir, &touched, "diff-a")?,
            k1
        );

        // Mutating diff_patch, crates source, Cargo.toml, Cargo.lock, rust-toolchain.toml, nextest.toml, or .cargo/config.toml MUST change key
        assert_ne!(
            compute_mutation_cache_key_sha256(&dir, &dir, &touched, "diff-b")?,
            k1
        );
        for (rel, new_content) in [
            ("crates/demo/src/alpha.rs", "pub fn a() -> u32 { 2 }\n"),
            ("Cargo.toml", "[workspace]\n# changed\n"),
            ("Cargo.lock", "# lock v2\n"),
            ("rust-toolchain.toml", "[toolchain]\nchannel = \"1.89.0\"\n"),
            (".config/nextest.toml", "[profile.ci]\n"),
            (".cargo/config.toml", "[build]\njobs = 2\n"),
        ] {
            let p = dir.join(rel);
            let orig = fs::read_to_string(&p)?;
            fs::write(&p, new_content)?;
            let mutated = compute_mutation_cache_key_sha256(&dir, &dir, &touched, "diff-a")?;
            assert_ne!(
                mutated, k1,
                "Expected 1-byte mutation in `{rel}` to invalidate cache key"
            );
            fs::write(&p, orig)?;
        }

        // Verify fail-closed receipt validation
        let cache_file = dir.join("harness_state/mutation_cache_wt59.json");
        let valid_receipt = MutationGateCacheReceipt {
            schema_version: MUTATION_CACHE_SCHEMA_VERSION.to_string(),
            wt_id: "WT-59".to_string(),
            cache_key_sha256: k1.clone(),
            touched_rs: touched.clone(),
            baseline_ok: true,
            passed: true,
            total_viable: 10,
            caught: 9,
            timeout: 0,
            missed: 1,
            unviable: 0,
            kill_rate: 0.90,
            required_threshold: CORE_CRATE_MUTATION_THRESHOLD,
            safety_branch_missed: Vec::new(),
            recorded_at: "epoch-1Z".to_string(),
        };
        save_verified_mutation_cache(&cache_file, &valid_receipt)?;
        assert_eq!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, false),
            Some(valid_receipt.clone())
        );

        // Fail-closed checks: no_cache, empty key, wrong wt_id, wrong touched_rs, non-finite threshold, key mismatch, higher threshold
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, true)
                .is_none()
        );
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-60", &touched, &k1, 0.85, false)
                .is_none(),
            "Cross-WT cache replay must fail closed"
        );
        assert!(
            try_load_verified_mutation_cache(&cache_file, "   ", &touched, &k1, 0.85, false)
                .is_none(),
            "Empty expected_wt_id must fail closed"
        );
        // Kill `|| -> &&` on empty expected_wt_id / expected_key_sha256 even when receipt mirrors empty string
        let mut r_empty_wt = valid_receipt.clone();
        r_empty_wt.wt_id = "   ".to_string();
        assert!(!validate_mutation_cache_receipt(
            &r_empty_wt,
            "   ",
            &touched,
            &k1,
            0.85
        ));
        let mut r_empty_key = valid_receipt.clone();
        r_empty_key.cache_key_sha256 = "   ".to_string();
        assert!(!validate_mutation_cache_receipt(
            &r_empty_key,
            "WT-59",
            &touched,
            "   ",
            0.85
        ));
        // Direct in-memory non-finite f64 guard verification (JSON cannot represent NaN/Inf)
        let mut r_nan_rate = valid_receipt.clone();
        r_nan_rate.kill_rate = f64::NAN;
        assert!(!validate_mutation_cache_receipt(
            &r_nan_rate,
            "WT-59",
            &touched,
            &k1,
            0.85
        ));
        let mut r_nan_thresh = valid_receipt.clone();
        r_nan_thresh.required_threshold = f64::INFINITY;
        assert!(!validate_mutation_cache_receipt(
            &r_nan_thresh,
            "WT-59",
            &touched,
            &k1,
            0.85
        ));
        assert!(
            try_load_verified_mutation_cache(
                &cache_file,
                "WT-59",
                &["crates/demo/src/other.rs".to_string()],
                &k1,
                0.85,
                false
            )
            .is_none(),
            "Mismatched touched_rs cache receipt must fail closed"
        );
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, "", 0.85, false)
                .is_none()
        );
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, f64::NAN, false)
                .is_none()
        );
        assert!(
            try_load_verified_mutation_cache(
                &cache_file,
                "WT-59",
                &touched,
                "deadbeef",
                0.85,
                false
            )
            .is_none()
        );
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.95, false)
                .is_none()
        );

        // Reject schema mismatch, passed=false, baseline_ok=false, safety_missed, low kill_rate, NaN, corrupt JSON, unknown field
        let mut bad_cases: Vec<MutationGateCacheReceipt> = Vec::new();
        let mut r_ver = valid_receipt.clone();
        r_ver.schema_version = "0.9.0".to_string();
        bad_cases.push(r_ver);
        let mut r_passed = valid_receipt.clone();
        r_passed.passed = false;
        bad_cases.push(r_passed);
        let mut r_base = valid_receipt.clone();
        r_base.baseline_ok = false;
        bad_cases.push(r_base);
        let mut r_safety = valid_receipt.clone();
        r_safety.safety_branch_missed.push("a.rs:1".to_string());
        bad_cases.push(r_safety);
        let mut r_low = valid_receipt.clone();
        r_low.kill_rate = 0.80;
        bad_cases.push(r_low);
        let mut r_low_req = valid_receipt.clone();
        r_low_req.required_threshold = 0.75;
        bad_cases.push(r_low_req);

        for bad in bad_cases {
            save_verified_mutation_cache(&cache_file, &bad)?;
            assert!(
                try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, false)
                    .is_none(),
                "Expected bad cache receipt to fail closed: {bad:?}"
            );
        }

        // Corrupt JSON & deny_unknown_fields
        fs::write(&cache_file, "{not-valid-json")?;
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, false)
                .is_none()
        );
        let mut val = serde_json::to_value(&valid_receipt)?;
        val["unexpected_extra_field"] = serde_json::json!(true);
        fs::write(&cache_file, serde_json::to_string(&val)?)?;
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, false)
                .is_none()
        );

        // Exact boundary kill_rate == required_threshold (0.85) must still PASS
        let mut r_exact = valid_receipt.clone();
        r_exact.kill_rate = CORE_CRATE_MUTATION_THRESHOLD;
        save_verified_mutation_cache(&cache_file, &r_exact)?;
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, false)
                .is_some(),
            "Exact threshold kill_rate == 0.85 must pass cache validation"
        );

        // Reject inconsistent receipt counts, internal required_threshold > kill_rate, and zero-viable with kill_rate != 1.0
        let mut r_bad_counts = valid_receipt.clone();
        r_bad_counts.total_viable = 11;
        save_verified_mutation_cache(&cache_file, &r_bad_counts)?;
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, false)
                .is_none()
        );

        let mut r_internal_high = valid_receipt.clone();
        r_internal_high.required_threshold = 0.95;
        r_internal_high.kill_rate = 0.90;
        save_verified_mutation_cache(&cache_file, &r_internal_high)?;
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, false)
                .is_none()
        );

        let mut r_zero_bad = valid_receipt.clone();
        r_zero_bad.total_viable = 0;
        r_zero_bad.caught = 0;
        r_zero_bad.missed = 0;
        r_zero_bad.kill_rate = 0.0;
        save_verified_mutation_cache(&cache_file, &r_zero_bad)?;
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, false)
                .is_none(),
            "Zero-viable cache receipt with kill_rate != 1.0 must fail closed"
        );

        // Zero-viable passing receipt (exact kill_rate == 1.0 and 0 counts) passes
        let mut r_zero = valid_receipt.clone();
        r_zero.total_viable = 0;
        r_zero.caught = 0;
        r_zero.missed = 0;
        r_zero.kill_rate = 1.0;
        save_verified_mutation_cache(&cache_file, &r_zero)?;
        assert!(
            try_load_verified_mutation_cache(&cache_file, "WT-59", &touched, &k1, 0.85, false)
                .is_some()
        );

        // clear_mutation_cache removes file cleanly
        clear_mutation_cache(Some(&cache_file));
        assert!(!cache_file.exists());

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt59_jobs_scoped_filter_invocation_and_helpers() -> Result<()> {
        // 1. resolve_mutants_jobs defaults and fail-closed bounds
        assert_eq!(resolve_mutants_jobs(None, 1)?, 1);
        assert_eq!(resolve_mutants_jobs(None, 3)?, 1);
        assert_eq!(resolve_mutants_jobs(None, 4)?, 2);
        assert_eq!(resolve_mutants_jobs(None, 6)?, 3);
        assert_eq!(resolve_mutants_jobs(None, 8)?, 4);
        assert_eq!(resolve_mutants_jobs(None, 32)?, 4);
        assert_eq!(resolve_mutants_jobs(Some(""), 8)?, 4);
        assert_eq!(resolve_mutants_jobs(Some("1"), 8)?, 1);
        assert_eq!(resolve_mutants_jobs(Some("8"), 2)?, 8);
        for bad in ["0", "9", "-1", "abc"] {
            let err = resolve_mutants_jobs(Some(bad), 8).unwrap_err().to_string();
            assert!(
                err.contains("MUTATION_INVALID_JOBS"),
                "Expected MUTATION_INVALID_JOBS for `{bad}`, got `{err}`"
            );
        }

        // 2. derive_scoped_nextest_filter strict 4-segment monotonicity
        assert_eq!(
            derive_scoped_nextest_filter(
                &[
                    "crates/nautilus-rust-harness/src/learning_release.rs".to_string(),
                    "crates/nautilus-rust-harness/src/c3_evaluator.rs".to_string(),
                    "crates/nautilus-rust-harness/src/c3_evaluator.rs".to_string(),
                ],
                false
            ),
            Some("test(c3_evaluator::) | test(learning_release::)".to_string())
        );
        // Full override, empty, nested, bin, tests, root/shared files -> None
        assert_eq!(
            derive_scoped_nextest_filter(
                &["crates/nautilus-rust-harness/src/c3_evaluator.rs".to_string()],
                true
            ),
            None
        );
        assert_eq!(derive_scoped_nextest_filter(&[], false), None);
        for fallback_path in [
            "crates/demo/src/sub/nested.rs",
            "crates/demo/src/bin/cli.rs",
            "crates/demo/tests/e2e.rs",
            "crates/demo/src/lib.rs",
            "crates/demo/src/main.rs",
            "crates/demo/src/mod.rs",
            "crates/demo/src/domain.rs",
            "crates/demo/src/config.rs",
            "crates/demo/src/bad-dash.rs",
            "crates/demo/src/not_rust.txt",
            "crates/demo/other/alpha.rs",
            "other/demo/src/alpha.rs",
            "src/c3_evaluator.rs",
        ] {
            assert_eq!(
                derive_scoped_nextest_filter(&[fallback_path.to_string()], false),
                None,
                "Path `{fallback_path}` must fall back to full --lib suite"
            );
        }

        // 3. build_cargo_mutants_invocation emits --jobs and optional unquoted -E expr
        let patch = Path::new("/tmp/wt/.harness/wt_diff.patch");
        let out_dir = Path::new("/tmp/wt/.harness/mutants_out");
        let (scoped_args, scoped_target) = build_cargo_mutants_invocation(
            patch,
            out_dir,
            true,
            true,
            4,
            2,
            Some("test(c3_evaluator::)"),
            &MutationInvocationOptions::default(),
        );
        assert_eq!(scoped_target, PathBuf::from("target"));
        assert!(scoped_args.windows(2).any(|w| w == ["--jobs", "4"]));
        assert_eq!(
            &scoped_args[scoped_args.len() - 9..],
            &[
                "--".to_string(),
                "--lib".to_string(),
                "--fail-fast".to_string(),
                "--test-threads".to_string(),
                "2".to_string(),
                "--profile".to_string(),
                "mutants".to_string(),
                "-E".to_string(),
                "test(c3_evaluator::)".to_string()
            ]
        );
        let (clamped_args, _) = build_cargo_mutants_invocation(
            patch,
            out_dir,
            false,
            false,
            99,
            99,
            Some("  "),
            &MutationInvocationOptions::default(),
        );
        assert!(clamped_args.windows(2).any(|w| w == ["--jobs", "8"]));
        assert_eq!(
            &clamped_args[clamped_args.len() - 5..],
            &[
                "--".to_string(),
                "--lib".to_string(),
                "--fail-fast".to_string(),
                "--test-threads".to_string(),
                "16".to_string(),
            ]
        );

        // 4. Pure helpers: nextest_list_json_has_matched_tests, parse_env_truthy, required_threshold, is_mutation_eval_passing
        assert!(!nextest_list_json_has_matched_tests(""));
        assert!(!nextest_list_json_has_matched_tests(
            "warning: unused variable\n"
        ));
        assert!(!nextest_list_json_has_matched_tests(
            r#"{"rust-suites":{"s":{"testcases":{"a::t1":{"ignored":false,"filter-match":{"status":"mismatch"}}}}}}"#
        ));
        assert!(!nextest_list_json_has_matched_tests(
            r#"{"rust-suites":{"s":{"testcases":{"a::t1":{"ignored":true,"filter-match":{"status":"matches"}}}}}}"#
        ));
        assert!(nextest_list_json_has_matched_tests(
            r#"{"rust-suites":{"s":{"testcases":{"a::t1":{"ignored":false,"filter-match":{"status":"matches"}}}}}}"#
        ));
        assert!(parse_env_truthy(Some("1")));
        assert!(parse_env_truthy(Some("TRUE")));
        assert!(!parse_env_truthy(Some("0")));
        assert!(!parse_env_truthy(None));
        assert!(
            (required_threshold_for_touched_rs(&[
                "crates/nautilus-rust-harness/src/c3_evaluator.rs".to_string()
            ]) - CORE_CRATE_MUTATION_THRESHOLD)
                .abs()
                < 1e-12
        );
        assert!(
            (required_threshold_for_touched_rs(&["crates/demo/src/foo.rs".to_string()])
                - STANDARD_CRATE_MUTATION_THRESHOLD)
                .abs()
                < 1e-12
        );

        let eval_ok = MutationOutcomeEvaluation {
            total_viable: 10,
            caught: 9,
            missed: 1,
            timeout: 0,
            unviable: 0,
            kill_rate: 0.9,
            required_threshold: 0.85,
            is_core_crate: true,
            missed_details: Vec::new(),
            safety_branch_missed: Vec::new(),
            baseline_ok: true,
            baseline_skipped: false,
            timeout_saturated: false,
        };
        assert!(is_mutation_eval_passing(&eval_ok));
        let mut eval_no_baseline = eval_ok.clone();
        eval_no_baseline.baseline_ok = false;
        assert!(!is_mutation_eval_passing(&eval_no_baseline));
        let mut eval_exact = eval_ok.clone();
        eval_exact.kill_rate = 0.85;
        assert!(is_mutation_eval_passing(&eval_exact));
        let mut eval_zero_valid = eval_ok.clone();
        eval_zero_valid.total_viable = 0;
        eval_zero_valid.caught = 0;
        eval_zero_valid.missed = 0;
        eval_zero_valid.kill_rate = 1.0;
        assert!(is_mutation_eval_passing(&eval_zero_valid));
        let mut eval_zero_bad_rate = eval_zero_valid.clone();
        eval_zero_bad_rate.kill_rate = 0.0;
        assert!(!is_mutation_eval_passing(&eval_zero_bad_rate));
        let mut eval_zero_nan_rate = eval_zero_valid.clone();
        eval_zero_nan_rate.kill_rate = f64::NAN;
        assert!(!is_mutation_eval_passing(&eval_zero_nan_rate));
        let mut eval_zero_nan_thresh = eval_zero_valid.clone();
        eval_zero_nan_thresh.required_threshold = f64::NAN;
        assert!(!is_mutation_eval_passing(&eval_zero_nan_thresh));
        let mut eval_bad_counts = eval_ok.clone();
        eval_bad_counts.total_viable = 99;
        assert!(!is_mutation_eval_passing(&eval_bad_counts));
        let mut eval_low = eval_ok.clone();
        eval_low.kill_rate = 0.80;
        assert!(!is_mutation_eval_passing(&eval_low));
        let mut eval_safety = eval_ok.clone();
        eval_safety.safety_branch_missed.push("x.rs:1".to_string());
        assert!(!is_mutation_eval_passing(&eval_safety));
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn test_wt59_run_diff_mutation_gate_cache_hit_and_scoped_fallback_e2e() -> Result<()> {
        let dir = make_temp_dir("wt59_e2e_gate");
        let git_ok = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        fs::create_dir_all(dir.join("crates/demo/src"))?;
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers=[\"crates/demo\"]\n",
        )?;
        fs::write(
            dir.join("crates/demo/src/alpha.rs"),
            "pub fn f(x: i32) -> i32 { x + 1 }\n",
        )?;
        git_ok(&["init", "-b", "main"]);
        git_ok(&["config", "user.email", "wt59@local.test"]);
        git_ok(&["config", "user.name", "WT59"]);
        git_ok(&["add", "."]);
        git_ok(&["commit", "-m", "base"]);
        git_ok(&["checkout", "-b", "feat/wt59-test"]);
        fs::write(
            dir.join("crates/demo/src/alpha.rs"),
            "pub fn f(x: i32) -> i32 { x + 2 }\n",
        )?;
        git_ok(&["add", "."]);
        git_ok(&["commit", "-m", "feat: change alpha"]);

        // Fake cargo script: scoped (-E) produces MissedMutant, full (--lib without -E) produces CaughtMutant
        let fake_cargo = dir.join("fake_cargo.cmd");
        let log_file = dir.join("fake_calls.log");
        let script = format!(
            "@echo off\r\n\
             >>\"{}\" echo %*\r\n\
             if \"%1\"==\"nextest\" goto :do_nextest\r\n\
             if \"%1\"==\"mutants\" goto :do_mutants\r\n\
             exit /b 1\r\n\
             :do_nextest\r\n\
             if \"%2\"==\"--version\" (echo cargo-nextest {NAUTILUS_PINNED_NEXTEST_VERSION}& exit /b 0)\r\n\
             if \"%2\"==\"list\" (echo {{\"rust-suites\":{{\"demo\":{{\"testcases\":{{\"alpha::tests::t1\":{{\"ignored\":false,\"filter-match\":{{\"status\":\"matches\"}}}}}}}}}}}}& exit /b 0)\r\n\
             exit /b 1\r\n\
             :do_mutants\r\n\
             if \"%2\"==\"--version\" (echo cargo-mutants 27.1.0& exit /b 0)\r\n\
             if \"%2\"==\"--list\" (echo [{{\"file\":\"crates/demo/src/alpha.rs\"}}]& exit /b 0)\r\n\
             :scan_e\r\n\
             if \"%~1\"==\"\" goto :no_e\r\n\
             if \"%~1\"==\"-E\" goto :has_e\r\n\
             shift\r\n\
             goto :scan_e\r\n\
             :has_e\r\n\
             >\"%CD%\\.harness\\mutants_out\\outcomes.json\" echo {{\"outcomes\":[{{\"scenario\":\"Baseline\",\"summary\":\"Success\"}},{{\"scenario\":{{\"Mutant\":{{\"package\":\"demo\",\"file\":\"crates/demo/src/alpha.rs\",\"function\":{{\"function_name\":\"f\"}},\"span\":{{\"start\":{{\"line\":1}}}},\"replacement\":\"0\"}}}},\"summary\":\"MissedMutant\"}}]}}\r\n\
             exit /b 0\r\n\
             :no_e\r\n\
             >\"%CD%\\.harness\\mutants_out\\outcomes.json\" echo {{\"outcomes\":[{{\"scenario\":\"Baseline\",\"summary\":\"Success\"}},{{\"scenario\":{{\"Mutant\":{{\"package\":\"demo\",\"file\":\"crates/demo/src/alpha.rs\",\"function\":{{\"function_name\":\"f\"}},\"span\":{{\"start\":{{\"line\":1}}}},\"replacement\":\"0\"}}}},\"summary\":\"CaughtMutant\"}},{{\"scenario\":{{\"Mutant\":{{\"package\":\"demo\",\"file\":\"crates/demo/src/alpha.rs\",\"function\":{{\"function_name\":\"f\"}},\"span\":{{\"start\":{{\"line\":1}}}},\"replacement\":\"1\"}}}},\"summary\":\"CaughtMutant\"}},{{\"scenario\":{{\"Mutant\":{{\"package\":\"demo\",\"file\":\"crates/demo/src/alpha.rs\",\"function\":{{\"function_name\":\"f\"}},\"span\":{{\"start\":{{\"line\":1}}}},\"replacement\":\"2\"}}}},\"summary\":\"CaughtMutant\"}},{{\"scenario\":{{\"Mutant\":{{\"package\":\"demo\",\"file\":\"crates/demo/src/alpha.rs\",\"function\":{{\"function_name\":\"f\"}},\"span\":{{\"start\":{{\"line\":1}}}},\"replacement\":\"3\"}}}},\"summary\":\"MissedMutant\"}}]}}\r\n\
             exit /b 0\r\n",
            log_file.display()
        );
        fs::write(&fake_cargo, script)?;
        let fake_str = fake_cargo.to_string_lossy().to_string();

        // 1. First run: scoped fails -> automatically falls back ONCE to full --lib -> PASS & writes cache
        let mut f1 = Vec::new();
        run_diff_mutation_gate_using_programs(&dir, "WT-59", &fake_str, &fake_str, &mut f1)?;
        assert!(
            f1.iter().any(|f| f.rule_id == "DIFF_MUTATION_GATE_PASSED"),
            "Expected fallback full-suite pass, got: {f1:?}"
        );
        assert!(
            !f1.iter().any(|f| f.severity == FindingSeverity::Blocked),
            "Passing run at exact threshold must emit ZERO Blocked findings, got: {f1:?}"
        );
        let calls = fs::read_to_string(&log_file)?;
        assert!(
            calls.contains("-E") && calls.contains("test(alpha::)"),
            "Expected scoped nextest filter in fake cargo log, got:\n{calls}"
        );
        let mutants_invocations: Vec<&str> = calls
            .lines()
            .filter(|l| l.starts_with("mutants --in-diff"))
            .collect();
        assert_eq!(
            mutants_invocations.len(),
            2,
            "Expected scoped run + single full-suite fallback, got: {mutants_invocations:?}\nFull log:\n{calls}"
        );
        assert!(!mutants_invocations[1].contains("-E"));

        let cache_path = resolve_mutation_cache_path(&dir, "WT-59").expect("cache path");
        assert!(
            cache_path.is_file(),
            "Passing run must persist cache receipt"
        );

        // 2. Second run (unchanged code): instant cache hit without invoking tools!
        let mut f2 = Vec::new();
        run_diff_mutation_gate_using_programs(
            &dir,
            "WT-59",
            "nonexistent_nextest_should_not_run",
            "nonexistent_mutants_should_not_run",
            &mut f2,
        )?;
        assert!(
            f2.iter()
                .any(|f| f.rule_id == "DIFF_MUTATION_GATE_CACHED_PASS"),
            "Expected instant cache hit, got: {f2:?}"
        );

        // 3. Mutate crates/demo/src/alpha.rs & use empty-stdout nextest list -> cache misses, preflight skips -E, runs full directly
        fs::write(
            dir.join("crates/demo/src/alpha.rs"),
            "pub fn f(x: i32) -> i32 { x + 3 }\n",
        )?;
        let empty_list_cargo = dir.join("empty_list_cargo.cmd");
        let empty_log = dir.join("empty_calls.log");
        let empty_script = format!(
            "@echo off\r\n\
             >>\"{}\" echo %*\r\n\
             if \"%1\"==\"nextest\" (\r\n\
               if \"%2\"==\"--version\" (echo cargo-nextest {NAUTILUS_PINNED_NEXTEST_VERSION}& exit /b 0)\r\n\
               if \"%2\"==\"list\" (exit /b 0)\r\n\
             )\r\n\
             if \"%1\"==\"mutants\" (\r\n\
               if \"%2\"==\"--version\" (echo cargo-mutants 27.1.0& exit /b 0)\r\n\
               >\"%CD%\\.harness\\mutants_out\\outcomes.json\" echo {{\"outcomes\":[{{\"scenario\":{{\"Mutant\":{{\"package\":\"demo\",\"file\":\"crates/demo/src/alpha.rs\",\"function\":{{\"function_name\":\"f\"}},\"span\":{{\"start\":{{\"line\":1}}}},\"replacement\":\"0\"}}}},\"summary\":\"MissedMutant\"}}]}}\r\n\
               exit /b 0\r\n\
             )\r\n\
             exit /b 1\r\n",
            empty_log.display()
        );
        fs::write(&empty_list_cargo, empty_script)?;
        let empty_str = empty_list_cargo.to_string_lossy().to_string();

        let mut f3 = Vec::new();
        run_diff_mutation_gate_using_programs(&dir, "WT-59", &empty_str, &empty_str, &mut f3)?;
        assert!(
            f3.iter()
                .any(|f| f.rule_id == "MUTATION_KILL_RATE_BELOW_THRESHOLD"),
            "Expected blocked finding on MissedMutant, got: {f3:?}"
        );
        assert!(
            f3.iter().any(|f| f.rule_id == "MUTATION_BASELINE_MISSING"),
            "Missing Baseline scenario in outcomes.json must block with MUTATION_BASELINE_MISSING, got: {f3:?}"
        );
        assert!(
            !f3.iter().any(|f| f.rule_id == "DIFF_MUTATION_GATE_PASSED"),
            "Missing Baseline scenario must never emit DIFF_MUTATION_GATE_PASSED"
        );
        assert!(
            !cache_path.exists(),
            "Failed mutation run MUST invalidate stale cache receipt"
        );
        let empty_calls = fs::read_to_string(&empty_log)?;
        let empty_mutants: Vec<&str> = empty_calls
            .lines()
            .filter(|l| l.starts_with("mutants --in-diff"))
            .collect();
        assert_eq!(empty_mutants.len(), 1);
        assert!(
            !empty_mutants[0].contains("-E"),
            "Empty stdout from `nextest list` (exit 0) must fall back to full --lib immediately"
        );

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt60b_fast_fail_closed_mutation_engine_invariants() -> Result<()> {
        // 1. Bounded nextest thread budgeting (resolve_nextest_test_threads)
        assert_eq!(resolve_nextest_test_threads(None, 8, 4)?, 2);
        assert_eq!(resolve_nextest_test_threads(None, 8, 2)?, 4);
        assert_eq!(resolve_nextest_test_threads(None, 32, 2)?, 4);
        assert_eq!(resolve_nextest_test_threads(None, 2, 4)?, 1);
        assert_eq!(resolve_nextest_test_threads(None, 0, 0)?, 1);
        assert_eq!(resolve_nextest_test_threads(Some(""), 8, 4)?, 2);
        assert_eq!(resolve_nextest_test_threads(Some("1"), 8, 4)?, 1);
        assert_eq!(resolve_nextest_test_threads(Some("16"), 8, 4)?, 16);
        for bad in ["0", "17", "-1", "abc"] {
            let err = resolve_nextest_test_threads(Some(bad), 8, 2)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("MUTATION_INVALID_TEST_THREADS"),
                "Expected MUTATION_INVALID_TEST_THREADS for `{bad}`, got `{err}`"
            );
        }

        // 2. Mutant-file-driven discovery (`--list --json`) scopes to leaf module even when main.rs is in touched_rs
        let list_json = r#"[
            {"file": "./crates/nautilus-rust-harness/src/learning_loop_engine.rs"},
            {"file": "crates\\nautilus-rust-harness\\src\\learning_loop_engine.rs"},
            {"file": "crates/nautilus-rust-harness/src/error_sanitizer.rs"}
        ]"#;
        let mutant_files = parse_mutant_files_from_list_json(list_json)?;
        assert_eq!(
            mutant_files,
            vec![
                "crates/nautilus-rust-harness/src/error_sanitizer.rs".to_string(),
                "crates/nautilus-rust-harness/src/learning_loop_engine.rs".to_string(),
            ]
        );
        assert_eq!(
            derive_scoped_nextest_filter(&mutant_files, false),
            Some("test(error_sanitizer::) | test(learning_loop_engine::)".to_string())
        );
        assert!(parse_mutant_files_from_list_json("{not-array}").is_err());

        // 3. Timeout saturation guard (L5_FAIL_CLOSED): allows isolated 1/10 & 2/10, blocks 3/10 (>20%) and 0 caught + 3 timeout
        assert!(!is_timeout_saturated(9, 1, 10));
        assert!(!is_timeout_saturated(8, 2, 10));
        assert!(!is_timeout_saturated(12, 3, 15)); // exact 20.0% boundary -> allowed
        assert!(is_timeout_saturated(7, 3, 10)); // 30% > 20% -> saturated
        assert!(is_timeout_saturated(0, 3, 3)); // caught == 0 & timeout >= 3 -> saturated
        assert!(is_timeout_saturated(0, 29, 29)); // WT-60A task-939 false-green scenario -> BLOCKED

        // Parse outcomes.json with 0 caught, 3 timeout -> timeout_saturated = true & is_mutation_eval_passing = false
        let dir = make_temp_dir("wt60b_timeout_sat");
        let saturated_outcomes = r#"{
            "outcomes": [
                {"scenario": "Baseline", "summary": "Success"},
                {"scenario": {"Mutant": {"package": "demo", "file": "crates/demo/src/a.rs", "function": {"function_name": "f"}, "span": {"start": {"line": 1}}, "replacement": "0"}}, "summary": "Timeout"},
                {"scenario": {"Mutant": {"package": "demo", "file": "crates/demo/src/a.rs", "function": {"function_name": "f"}, "span": {"start": {"line": 2}}, "replacement": "1"}}, "summary": "Timeout"},
                {"scenario": {"Mutant": {"package": "demo", "file": "crates/demo/src/a.rs", "function": {"function_name": "f"}, "span": {"start": {"line": 3}}, "replacement": "2"}}, "summary": "Timeout"}
            ]
        }"#;
        let eval_sat = parse_and_evaluate_mutants_outcomes(
            saturated_outcomes,
            &dir,
            &["crates/demo/src/a.rs".to_string()],
        )?;
        assert!(eval_sat.timeout_saturated);
        assert!(!is_mutation_eval_passing(&eval_sat));

        // 4. Schema bump 1.1.0 rejects legacy 1.0.0 cache receipts and saturated receipts
        assert_eq!(MUTATION_CACHE_SCHEMA_VERSION, "1.1.0");
        let touched = vec!["crates/demo/src/a.rs".to_string()];
        let legacy_receipt = MutationGateCacheReceipt {
            schema_version: "1.0.0".to_string(),
            wt_id: "WT-60B".to_string(),
            cache_key_sha256: "abc123".to_string(),
            touched_rs: touched.clone(),
            baseline_ok: true,
            passed: true,
            total_viable: 10,
            caught: 10,
            timeout: 0,
            missed: 0,
            unviable: 0,
            kill_rate: 1.0,
            required_threshold: 0.85,
            safety_branch_missed: Vec::new(),
            recorded_at: "epoch-1Z".to_string(),
        };
        assert!(!validate_mutation_cache_receipt(
            &legacy_receipt,
            "WT-60B",
            &touched,
            "abc123",
            0.85
        ));
        let mut sat_receipt = legacy_receipt.clone();
        sat_receipt.schema_version = MUTATION_CACHE_SCHEMA_VERSION.to_string();
        sat_receipt.caught = 0;
        sat_receipt.timeout = 10;
        assert!(!validate_mutation_cache_receipt(
            &sat_receipt,
            "WT-60B",
            &touched,
            "abc123",
            0.85
        ));

        // 5. Anchored leading-line semver parser immune to preamble warnings
        let noisy_out = format!(
            "warning: deprecated config 9.9.9 in env\ncargo-nextest {NAUTILUS_PINNED_NEXTEST_VERSION} (abc123)\n"
        );
        assert_eq!(
            parse_anchored_tool_semver(&noisy_out, "cargo-nextest"),
            parse_semver_triple(NAUTILUS_PINNED_NEXTEST_VERSION)
        );
        assert_eq!(
            parse_anchored_tool_semver("warning: cargo-nextest 9.9.9\n", "cargo-nextest"),
            None
        );
        assert_eq!(
            parse_anchored_tool_semver("cargo-mutants 27.1.0\n", "cargo-mutants"),
            Some((27, 1, 0))
        );

        #[cfg(windows)]
        {
            // Verify downgraded cargo-nextest triggers MUTATION_TOOL_VERSION_DRIFT
            let old_cargo = dir.join("old_nextest.cmd");
            fs::write(
                &old_cargo,
                "@echo off\r\n\
                 if \"%1\"==\"nextest\" (echo warning: fake 9.9.9& echo cargo-nextest 0.9.140& exit /b 0)\r\n\
                 if \"%1\"==\"mutants\" (echo cargo-mutants 27.1.0& exit /b 0)\r\n\
                 exit /b 1\r\n",
            )?;
            let old_str = old_cargo.to_string_lossy().to_string();
            let err_list = check_mutation_tools_available(&old_str, &old_str).unwrap_err();
            assert!(
                err_list
                    .iter()
                    .any(|m| m.contains("MUTATION_TOOL_VERSION_DRIFT")),
                "Expected MUTATION_TOOL_VERSION_DRIFT for downgraded nextest, got: {err_list:?}"
            );

            // Verify valid nextest & mutants pass check_mutation_tools_available and return parsed versions
            let ok_cargo = dir.join("ok_tools.cmd");
            fs::write(
                &ok_cargo,
                format!(
                    "@echo off\r\n\
                     if \"%1\"==\"nextest\" (echo cargo-nextest {NAUTILUS_PINNED_NEXTEST_VERSION}& exit /b 0)\r\n\
                     if \"%1\"==\"mutants\" (\r\n\
                       if \"%2\"==\"--version\" (echo cargo-mutants 27.1.0& exit /b 0)\r\n\
                       if \"%2\"==\"--list\" (echo []& exit /b 0)\r\n\
                     )\r\n\
                     exit /b 1\r\n"
                ),
            )?;
            let ok_str = ok_cargo.to_string_lossy().to_string();
            let (nv, mv) = check_mutation_tools_available(&ok_str, &ok_str).expect("tools ok");
            assert_eq!(nv, "cargo-nextest 0.9.152");
            assert_eq!(mv, "cargo-mutants 27.1.0");

            // Verify empty `--list --json` and non-zero exit both fall back cleanly to touched_rs
            let fallback = vec!["crates/demo/src/fallback.rs".to_string()];
            let dummy_patch = dir.join("dummy.patch");
            fs::write(&dummy_patch, "")?;
            assert_eq!(
                discover_mutant_files_from_list_json(
                    &dir,
                    &ok_str,
                    &dummy_patch,
                    &[],
                    &[],
                    &fallback
                ),
                fallback
            );
            assert_eq!(
                discover_mutant_files_from_list_json(
                    &dir,
                    &old_str,
                    &dummy_patch,
                    &[],
                    &[],
                    &fallback
                ),
                fallback
            );

            // Verify malformed stdout (exit 0) for both tools fails closed with MUTATION_TOOL_VERSION_DRIFT
            let bad_out = dir.join("bad_out.cmd");
            fs::write(
                &bad_out,
                "@echo off\r\necho garbage_no_version\r\nexit /b 0\r\n",
            )?;
            let bad_str = bad_out.to_string_lossy().to_string();
            let bad_errs = check_mutation_tools_available(&bad_str, &bad_str).unwrap_err();
            assert_eq!(bad_errs.len(), 2);
            assert!(
                bad_errs
                    .iter()
                    .all(|m| m.contains("MUTATION_TOOL_VERSION_DRIFT"))
            );
        }

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt61a_r1_zero_token_mutation_progress_snapshot_and_io() -> Result<()> {
        // 1. Boundary & arithmetic invariants of compute_mutation_progress_snapshot
        let zero = compute_mutation_progress_snapshot("WT-61A", 0, 0, 0, 0, 0, 10);
        assert_eq!((zero.done, zero.pct, zero.eta_secs), (0, 0, None));

        let idle = compute_mutation_progress_snapshot("WT-61A", 10, 0, 0, 0, 0, 5);
        assert_eq!((idle.done, idle.pct, idle.eta_secs), (0, 0, None));

        let zero_elapsed = compute_mutation_progress_snapshot("WT-61A", 10, 4, 0, 0, 0, 0);
        assert_eq!(
            (zero_elapsed.done, zero_elapsed.pct, zero_elapsed.eta_secs),
            (4, 40, None)
        );

        let mid = compute_mutation_progress_snapshot("WT-61A", 10, 2, 1, 1, 0, 20);
        assert_eq!((mid.done, mid.pct, mid.eta_secs), (4, 40, Some(30)));
        assert_eq!(
            format_mutation_progress_tty(&mid),
            "\r⏳ [MUTATION] 4/10 (40%) | caught=2 missed=1 timeout=1 | 20s (ETA ~30s)\x1b[K"
        );

        let done_eq = compute_mutation_progress_snapshot("WT-61A", 10, 8, 1, 0, 1, 40);
        assert_eq!(
            (done_eq.done, done_eq.pct, done_eq.eta_secs),
            (10, 100, None)
        );
        let done_fmt = format_mutation_progress_tty(&done_eq);
        assert!(done_fmt.starts_with('\r') && done_fmt.contains("10/10 (100%)"));
        assert!(done_fmt.ends_with("\x1b[K"));
        assert!(!done_fmt.contains("ETA"));

        let over = compute_mutation_progress_snapshot("WT-61A", 10, 9, 2, 1, 0, 30);
        assert_eq!((over.done, over.pct, over.eta_secs), (12, 100, None));

        // 2. read_mutants_out_progress (missing, corrupt, non-array, direct, nested)
        let dir = std::env::temp_dir().join(format!(
            "wt61a_mut_prog_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(&dir)?;
        assert!(read_mutants_out_progress(&dir, "WT-61A", 5).is_none());

        fs::write(dir.join("mutants.json"), "{bad-json")?;
        assert!(read_mutants_out_progress(&dir, "WT-61A", 5).is_none());
        fs::write(dir.join("mutants.json"), r#"{"not":"array"}"#)?;
        assert!(read_mutants_out_progress(&dir, "WT-61A", 5).is_none());

        fs::write(
            dir.join("mutants.json"),
            r#"[{"a":1},{"a":2},{"a":3},{"a":4}]"#,
        )?;
        fs::write(dir.join("caught.txt"), "m1\n\n  \nm2\n")?;
        fs::write(dir.join("missed.txt"), "m3\n")?;
        let direct = read_mutants_out_progress(&dir, "WT-61A", 15).expect("direct snap");
        assert_eq!(
            (
                direct.total,
                direct.caught,
                direct.missed,
                direct.timeout,
                direct.unviable,
                direct.pct,
                direct.eta_secs
            ),
            (4, 2, 1, 0, 0, 75, Some(5))
        );

        let nested = dir.join("mutants.out");
        fs::create_dir_all(&nested)?;
        fs::write(nested.join("mutants.json"), r#"[{"a":1},{"a":2}]"#)?;
        fs::write(nested.join("timeout.txt"), "t1\n")?;
        fs::write(nested.join("unviable.txt"), "u1\n")?;
        let nested_snap = read_mutants_out_progress(&dir, "WT-61A", 10).expect("nested snap");
        assert_eq!(
            (
                nested_snap.total,
                nested_snap.timeout,
                nested_snap.unviable,
                nested_snap.done,
                nested_snap.pct
            ),
            (2, 1, 1, 2, 100)
        );

        // 3. emit_mutation_progress_update: TTY writes \r frame & no JSON; Piped writes 0 stderr bytes + atomic JSON
        let mut tty_buf: Vec<u8> = Vec::new();
        let json_path = dir.join("state").join("mutation_progress_wt61a.json");
        emit_mutation_progress_update(&mid, true, &mut tty_buf, Some(&json_path))?;
        assert_eq!(
            String::from_utf8(tty_buf)?,
            format_mutation_progress_tty(&mid)
        );
        assert!(!json_path.exists());

        let mut piped_buf: Vec<u8> = Vec::new();
        emit_mutation_progress_update(&mid, false, &mut piped_buf, Some(&json_path))?;
        assert!(
            piped_buf.is_empty(),
            "Piped mode must emit 0 bytes to stderr"
        );
        let parsed: MutationProgressSnapshot =
            serde_json::from_str(&fs::read_to_string(&json_path)?)?;
        assert_eq!(parsed, mid);
        let leftover_tmps = fs::read_dir(dir.join("state"))?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftover_tmps, 0);

        // 3b. should_emit_mutation_progress 4-case truth table
        assert!(should_emit_mutation_progress(true, Some((2, 10)), (2, 10)));
        assert!(!should_emit_mutation_progress(
            false,
            Some((2, 10)),
            (2, 10)
        ));
        assert!(should_emit_mutation_progress(false, Some((2, 10)), (3, 10)));
        assert!(should_emit_mutation_progress(false, None, (0, 10)));

        // 4. resolve_mutation_progress_path in real git repo
        let git_repo = dir.join("repo");
        fs::create_dir_all(&git_repo)?;
        assert!(
            Command::new("git")
                .current_dir(&git_repo)
                .args(["init", "-q"])
                .status()?
                .success()
        );
        let resolved = resolve_mutation_progress_path(&git_repo, "WT-61A").expect("progress path");
        assert!(
            resolved
                .to_string_lossy()
                .replace('\\', "/")
                .ends_with("/harness_state/mutation_progress_wt61a.json")
        );
        let empty_wt = resolve_mutation_progress_path(&git_repo, "---").expect("fallback slug");
        assert!(
            empty_wt
                .to_string_lossy()
                .replace('\\', "/")
                .ends_with("/harness_state/mutation_progress_wt.json")
        );

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt62a_targeted_pass2_invocation_and_merge_invariants() -> Result<()> {
        let patch = Path::new("/tmp/wt/.harness/wt_diff.patch");
        let out_dir = Path::new("/tmp/wt/.harness/mutants_out");
        let (targeted_args, _) = build_cargo_mutants_invocation(
            patch,
            out_dir,
            true,
            true,
            4,
            2,
            None,
            &MutationInvocationOptions {
                examine_re: Some(r"crates/a/src/f\.rs:12:"),
                ..MutationInvocationOptions::default()
            },
        );
        let re_pos = targeted_args
            .iter()
            .position(|a| a == "--re")
            .unwrap_or(usize::MAX);
        let sep_pos = targeted_args.iter().position(|a| a == "--").unwrap_or(0);
        assert!(re_pos < sep_pos);
        assert_eq!(targeted_args[re_pos + 1], r"crates/a/src/f\.rs:12:");

        let (blank_re_args, _) = build_cargo_mutants_invocation(
            patch,
            out_dir,
            false,
            false,
            1,
            2,
            None,
            &MutationInvocationOptions {
                examine_re: Some("   "),
                ..MutationInvocationOptions::default()
            },
        );
        assert!(!blank_re_args.iter().any(|a| a == "--re"));

        let pass1 = MutationOutcomeEvaluation {
            total_viable: 100,
            caught: 88,
            missed: 10,
            timeout: 2,
            unviable: 3,
            kill_rate: 0.90,
            required_threshold: 0.85,
            is_core_crate: false,
            missed_details: (1..=10)
                .map(|i| format!("crates/p/src/m.rs:{i}: replace `f` -> `true`"))
                .collect(),
            safety_branch_missed: vec!["crates/p/src/m.rs:1: replace `verify_x` -> `true`".into()],
            baseline_ok: true,
            baseline_skipped: false,
            timeout_saturated: false,
        };
        let pass2_clean = MutationOutcomeEvaluation {
            total_viable: 10,
            caught: 9,
            missed: 0,
            timeout: 1,
            unviable: 1,
            kill_rate: 1.0,
            required_threshold: 0.90,
            is_core_crate: true,
            missed_details: Vec::new(),
            safety_branch_missed: Vec::new(),
            baseline_ok: true,
            baseline_skipped: false,
            timeout_saturated: false,
        };
        let merged = merge_scoped_and_targeted_fallback_eval(&pass1, &pass2_clean)?;
        assert_eq!(merged.caught, 97);
        assert_eq!(merged.timeout, 3);
        assert_eq!(merged.missed, 0);
        assert_eq!(merged.total_viable, 100);
        assert_eq!(merged.unviable, 3);
        assert!(merged.is_core_crate);
        assert!((merged.required_threshold - 0.90).abs() < 1e-9);
        assert!((merged.kill_rate - 1.0).abs() < 1e-9);
        assert!(merged.safety_branch_missed.is_empty());
        assert!(merged.baseline_ok);

        // Partial kill_rate (< 1.0) and zero-viable boundary kill `== -> !=` on `summary.total_viable == 0`
        let pass2_partial = MutationOutcomeEvaluation {
            total_viable: 10,
            caught: 8,
            missed: 1,
            timeout: 1,
            unviable: 0,
            kill_rate: 0.9,
            required_threshold: 0.85,
            is_core_crate: false,
            missed_details: vec!["crates/p/src/m.rs:2: replace `f` -> `true`".into()],
            safety_branch_missed: Vec::new(),
            baseline_ok: true,
            baseline_skipped: false,
            timeout_saturated: false,
        };
        let merged_partial = merge_scoped_and_targeted_fallback_eval(&pass1, &pass2_partial)?;
        assert_eq!(merged_partial.missed, 1);
        assert!((merged_partial.kill_rate - 0.99).abs() < 1e-9);

        let empty_eval = MutationOutcomeEvaluation {
            total_viable: 0,
            caught: 0,
            missed: 0,
            timeout: 0,
            unviable: 0,
            kill_rate: 1.0,
            required_threshold: 0.85,
            is_core_crate: false,
            missed_details: Vec::new(),
            safety_branch_missed: Vec::new(),
            baseline_ok: true,
            baseline_skipped: false,
            timeout_saturated: false,
        };
        let merged_empty = merge_scoped_and_targeted_fallback_eval(&empty_eval, &empty_eval)?;
        assert_eq!(merged_empty.total_viable, 0);
        assert!((merged_empty.kill_rate - 1.0).abs() < 1e-9);

        let mut pass1_bad_base = pass1.clone();
        pass1_bad_base.baseline_ok = false;
        let merged_bad_p1 = merge_scoped_and_targeted_fallback_eval(&pass1_bad_base, &pass2_clean)?;
        assert!(!merged_bad_p1.baseline_ok);

        let mut pass2_bad = pass2_clean;
        pass2_bad.baseline_ok = false;
        assert!(merge_scoped_and_targeted_fallback_eval(&pass1, &pass2_bad).is_err());

        let tmp_dir = resolve_mutants_scratch_tmp_dir(Path::new("."), "WT-62A");
        assert!(!tmp_dir.starts_with(Path::new(".")));
        if cfg!(windows) {
            let alt_drive_repo = Path::new(r"Z:\harness-flow");
            let alt_tmp = resolve_mutants_scratch_tmp_dir(alt_drive_repo, "WT-62A");
            assert!(
                alt_tmp
                    .to_string_lossy()
                    .starts_with(r"Z:\.harness_mutants_tmp\"),
                "Expected distinct drive scratch dir, got: {}",
                alt_tmp.display()
            );
            let drive_root_repo = Path::new(r"Z:\");
            let root_tmp = resolve_mutants_scratch_tmp_dir(drive_root_repo, "WT-62A");
            assert!(!root_tmp.starts_with(drive_root_repo));
            let same_drive_repo = std::env::temp_dir().join("wt62a_same_drive_repo");
            let same_tmp = resolve_mutants_scratch_tmp_dir(&same_drive_repo, "WT-62A");
            assert!(same_tmp.starts_with(std::env::temp_dir()));
        }
        fs::create_dir_all(&tmp_dir)?;
        {
            let _guard = TempDirCleanupGuard::new(tmp_dir.clone(), Some("MUTATION_CLEANUP_WARN"));
            assert!(tmp_dir.is_dir());
        }
        assert!(!tmp_dir.exists());
        Ok(())
    }

    #[test]
    fn test_wt65_tiered_exclusions_skip_baseline_progress_reset_and_cache() -> Result<()> {
        // 1. MutationInvocationOptions emits --exclude, --exclude-re, --baseline skip, --copy-target true
        let patch = Path::new("/tmp/wt/.harness/wt_diff.patch");
        let out_dir = Path::new("/tmp/wt/.harness/mutants_out");
        let globs = vec!["**/*_html.rs".to_string(), "  ".to_string()];
        let regexes = vec![
            "::<impl .*Display for .*>::fmt".to_string(),
            "  ".to_string(),
        ];
        let opts = MutationInvocationOptions {
            examine_re: Some(r"crates/a/src/m\.rs:5:"),
            exclude_globs: &globs,
            exclude_regexes: &regexes,
            skip_baseline: true,
            copy_target: true,
            ..MutationInvocationOptions::default()
        };
        let (args, _) = build_cargo_mutants_invocation(
            patch,
            out_dir,
            true,
            true,
            4,
            2,
            Some("package(a)"),
            &opts,
        );
        assert_eq!(args.iter().filter(|a| *a == "--exclude").count(), 1);
        assert_eq!(args.iter().filter(|a| *a == "--exclude-re").count(), 1);
        assert!(args.windows(2).any(|w| w == ["--exclude", "**/*_html.rs"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--exclude-re", "::<impl .*Display for .*>::fmt"])
        );
        assert!(args.windows(2).any(|w| w == ["--baseline", "skip"]));
        assert!(args.windows(2).any(|w| w == ["--copy-target", "true"]));
        assert!(args.windows(2).any(|w| w == ["-E", "package(a)"]));
        assert!(!args.iter().any(|a| a == "--shard"));

        let shard_opts = MutationInvocationOptions {
            shard: Some((1, 4)),
            ..MutationInvocationOptions::default()
        };
        let (shard_args, _) =
            build_cargo_mutants_invocation(patch, out_dir, true, true, 2, 2, None, &shard_opts);
        assert!(shard_args.windows(2).any(|w| w == ["--shard", "1/4"]));
        assert!(
            shard_args
                .windows(2)
                .any(|w| w == ["--sharding", "round-robin"])
        );

        // 2. parse_opt_in_copy_target_env default false + fail-closed invalid value
        assert_eq!(parse_opt_in_copy_target_env(None), Ok(false));
        assert_eq!(parse_opt_in_copy_target_env(Some("  ")), Ok(false));
        assert_eq!(parse_opt_in_copy_target_env(Some("false")), Ok(false));
        assert_eq!(parse_opt_in_copy_target_env(Some("true")), Ok(true));
        assert_eq!(parse_opt_in_copy_target_env(Some("1")), Ok(true));
        assert!(
            parse_opt_in_copy_target_env(Some("always"))
                .unwrap_err()
                .contains("MUTATION_INVALID_COPY_TARGET")
        );

        // 3. merge_scoped_and_targeted_fallback_eval preserves baseline_ok on --baseline skip when pass1 passed,
        // and fails closed when pass1 baseline failed.
        let pass1_ok = MutationOutcomeEvaluation {
            total_viable: 10,
            caught: 8,
            missed: 2,
            timeout: 0,
            unviable: 0,
            kill_rate: 0.80,
            required_threshold: 0.85,
            is_core_crate: true,
            missed_details: vec![
                "crates/a/src/m.rs:1: f -> 0".into(),
                "crates/a/src/m.rs:2: f -> 1".into(),
            ],
            safety_branch_missed: Vec::new(),
            baseline_ok: true,
            baseline_skipped: false,
            timeout_saturated: false,
        };
        let pass2_skipped = MutationOutcomeEvaluation {
            total_viable: 2,
            caught: 2,
            missed: 0,
            timeout: 0,
            unviable: 0,
            kill_rate: 1.0,
            required_threshold: 0.85,
            is_core_crate: true,
            missed_details: Vec::new(),
            safety_branch_missed: Vec::new(),
            baseline_ok: false,
            baseline_skipped: true,
            timeout_saturated: false,
        };
        let merged = merge_scoped_and_targeted_fallback_eval(&pass1_ok, &pass2_skipped)?;
        assert!(merged.baseline_ok);
        assert!(!merged.baseline_skipped);
        assert_eq!((merged.caught, merged.missed), (10, 0));
        assert!(is_program_on_path("cargo"));
        assert!(!is_program_on_path("nonexistent_wt65_binary_xyz_999"));

        let mut pass1_bad = pass1_ok.clone();
        pass1_bad.baseline_ok = false;
        assert!(merge_scoped_and_targeted_fallback_eval(&pass1_bad, &pass2_skipped).is_err());

        // 4. Unified 5-crate DAL-A threshold includes common-icd & harness-core-pure
        assert!(
            (required_threshold_for_touched_rs(&["crates/common-icd/src/x.rs".to_string()])
                - CORE_CRATE_MUTATION_THRESHOLD)
                .abs()
                < 1e-12
        );
        assert!(
            (required_threshold_for_touched_rs(&["crates/harness-core-pure/src/x.rs".to_string()])
                - CORE_CRATE_MUTATION_THRESHOLD)
                .abs()
                < 1e-12
        );

        // 5. reset_mutation_progress_snapshot zeroes stale progress & cache key binds lint_ssot_baseline.toml
        let dir = make_temp_dir("wt65_prog_cache");
        let prog_path = dir.join("mutation_progress_wt65.json");
        let stale = compute_mutation_progress_snapshot("WT-65", 208, 40, 3, 0, 0, 500);
        emit_mutation_progress_update(&stale, false, &mut std::io::sink(), Some(&prog_path))?;
        reset_mutation_progress_snapshot(Some(&prog_path), "WT-65");
        let reset_read: MutationProgressSnapshot =
            serde_json::from_str(&fs::read_to_string(&prog_path)?)?;
        assert_eq!(
            (
                reset_read.done,
                reset_read.total,
                reset_read.pct,
                reset_read.elapsed_secs,
                reset_read.eta_secs
            ),
            (0, 0, 0, 0, None)
        );

        fs::create_dir_all(dir.join("harness/config"))?;
        fs::write(
            dir.join("harness/config/lint_ssot_baseline.toml"),
            "max_pass2_fallback_mutants = 30\n",
        )?;
        let k1 =
            compute_mutation_cache_key_sha256(&dir, &dir, &["crates/a/src/x.rs".into()], "diff")?;
        fs::write(
            dir.join("harness/config/lint_ssot_baseline.toml"),
            "max_pass2_fallback_mutants = 10\n",
        )?;
        let k2 =
            compute_mutation_cache_key_sha256(&dir, &dir, &["crates/a/src/x.rs".into()], "diff")?;
        assert_ne!(k1, k2);

        #[cfg(windows)]
        {
            let log_list = dir.join("list_args.log");
            let fake_list = dir.join("fake_list.cmd");
            fs::write(
                &fake_list,
                format!(
                    "@echo off\r\n>>\"{}\" echo %*\r\necho [{{\"file\":\"crates/a/src/x.rs\"}}]\r\nexit /b 0\r\n",
                    log_list.display()
                ),
            )?;
            let dummy_patch = dir.join("p.patch");
            fs::write(&dummy_patch, "")?;
            let discovered = discover_mutant_files_from_list_json(
                &dir,
                &fake_list.to_string_lossy(),
                &dummy_patch,
                &globs,
                &regexes,
                &[],
            );
            assert_eq!(discovered, vec!["crates/a/src/x.rs".to_string()]);
            let logged = fs::read_to_string(&log_list)?;
            assert_eq!(logged.matches("--exclude ").count(), 1);
            assert_eq!(logged.matches("--exclude-re ").count(), 1);
        }

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt68_mutation_policy_fails_closed_when_baseline_missing_in_both_roots() -> Result<()> {
        let root = make_temp_dir("wt68_mut_policy_fail_closed");
        let downstream = root.join("downstream");
        let control_plane = root.join("control_plane");
        fs::create_dir_all(&downstream)?;
        fs::create_dir_all(&control_plane)?;

        // 1. Missing in BOTH roots -> fail closed with LINT_SSOT_BASELINE_MISSING (no silent default)
        let missing_err = load_mutation_policy_from_baseline(&downstream, &control_plane)
            .expect_err("missing baseline in both roots must fail closed");
        assert_eq!(missing_err.0, "LINT_SSOT_BASELINE_MISSING");
        assert!(missing_err.1.contains("LINT_SSOT_BASELINE_MISSING"));

        // 2. Present ONLY in control_plane -> downstream resolves Control Plane SSOT policy
        let real_baseline = fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .expect("workspace root")
                .join("harness/config/lint_ssot_baseline.toml"),
        )?;
        fs::create_dir_all(control_plane.join("harness/config"))?;
        let cp_baseline = real_baseline.replace(
            "max_pass2_fallback_mutants = 30",
            "max_pass2_fallback_mutants = 22",
        );
        fs::write(
            control_plane.join("harness/config/lint_ssot_baseline.toml"),
            &cp_baseline,
        )?;
        let cp_policy = load_mutation_policy_from_baseline(&downstream, &control_plane)
            .expect("downstream must load control-plane baseline");
        assert_eq!(cp_policy.max_pass2_fallback_mutants, 22);

        // 3. Rogue local baseline in downstream MUST NOT override Control Plane SSOT (`22`);
        //    Control Plane worktree (`control_plane/.worktrees/wt68`) local baseline DOES take precedence (`17`).
        fs::create_dir_all(downstream.join("harness/config"))?;
        let local_baseline = real_baseline.replace(
            "max_pass2_fallback_mutants = 30",
            "max_pass2_fallback_mutants = 17",
        );
        fs::write(
            downstream.join("harness/config/lint_ssot_baseline.toml"),
            &local_baseline,
        )?;
        let rogue_ds_policy = load_mutation_policy_from_baseline(&downstream, &control_plane)
            .expect("downstream must ignore rogue local baseline and load control plane SSOT");
        assert_eq!(rogue_ds_policy.max_pass2_fallback_mutants, 22);
        fs::remove_dir_all(downstream.join("harness"))?;

        let cp_wt = control_plane.join(".worktrees").join("wt68");
        fs::create_dir_all(cp_wt.join("harness/config"))?;
        fs::write(
            cp_wt.join("harness/config/lint_ssot_baseline.toml"),
            &local_baseline,
        )?;
        let local_policy = load_mutation_policy_from_baseline(&cp_wt, &control_plane)
            .expect("Control Plane worktree baseline must take precedence");
        assert_eq!(local_policy.max_pass2_fallback_mutants, 17);

        // 4. Malformed baseline in Control Plane worktree -> fail closed with MUTATION_POLICY_INVALID
        fs::write(
            cp_wt.join("harness/config/lint_ssot_baseline.toml"),
            "[broken_section]\nfoo = 1\n",
        )?;
        let invalid_err = load_mutation_policy_from_baseline(&cp_wt, &control_plane)
            .expect_err("malformed baseline must fail closed");
        assert_eq!(invalid_err.0, "MUTATION_POLICY_INVALID");

        // 4b. Unreadable baseline path (exists but fails fs::read_to_string, e.g. directory/IO error)
        // -> fail closed with distinct LINT_SSOT_BASELINE_READ_FAILED (not mislabeled as MISSING)
        fs::remove_file(cp_wt.join("harness/config/lint_ssot_baseline.toml"))?;
        fs::remove_file(control_plane.join("harness/config/lint_ssot_baseline.toml"))?;
        fs::create_dir_all(control_plane.join("harness/config/lint_ssot_baseline.toml"))?;
        let read_err = load_mutation_policy_from_baseline(&downstream, &control_plane)
            .expect_err("unreadable baseline path must fail closed with read error");
        assert_eq!(read_err.0, "LINT_SSOT_BASELINE_READ_FAILED");
        assert!(read_err.1.contains("LINT_SSOT_BASELINE_READ_FAILED"));

        // 4c. Corrupt local non-file entry (directory) in Control Plane worktree MUST fail closed with LINT_SSOT_BASELINE_READ_FAILED
        // even when control_plane has a valid baseline (zero silent fallback over corrupt local state)
        fs::remove_dir_all(control_plane.join("harness/config/lint_ssot_baseline.toml"))?;
        fs::write(
            control_plane.join("harness/config/lint_ssot_baseline.toml"),
            &cp_baseline,
        )?;
        fs::create_dir_all(cp_wt.join("harness/config/lint_ssot_baseline.toml"))?;
        let local_corrupt_err = load_mutation_policy_from_baseline(&cp_wt, &control_plane)
            .expect_err("corrupt local baseline dir must not silently fall back to control plane");
        assert_eq!(local_corrupt_err.0, "LINT_SSOT_BASELINE_READ_FAILED");
        assert!(
            local_corrupt_err
                .1
                .contains("LINT_SSOT_BASELINE_READ_FAILED")
        );

        // 5. End-to-end gate check: `run_diff_mutation_gate_using_programs` MUST fail closed (Err + Blocked finding)
        // when `harness/config/lint_ssot_baseline.toml` is missing from both repo root and control plane root.
        let isolated_hf = root.join("harness-flow");
        fs::create_dir_all(isolated_hf.join("crates/demo/src"))?;
        fs::write(
            isolated_hf.join("Cargo.toml"),
            "[workspace]\nmembers=[\"crates/demo\"]\n",
        )?;
        fs::write(
            isolated_hf.join("crates/demo/src/lib.rs"),
            "pub fn f(x: i32) -> i32 { x + 1 }\n",
        )?;
        let git_ok = |args: &[&str]| -> Result<()> {
            let out = Command::new("git")
                .arg("-C")
                .arg(&isolated_hf)
                .args(args)
                .output()?;
            anyhow::ensure!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(())
        };
        git_ok(&["init", "-b", "main"])?;
        git_ok(&["config", "user.email", "wt68@local.test"])?;
        git_ok(&["config", "user.name", "WT68"])?;
        git_ok(&["add", "."])?;
        git_ok(&["commit", "-m", "base"])?;
        git_ok(&["checkout", "-b", "feat/wt68-missing-baseline"])?;
        fs::write(
            isolated_hf.join("crates/demo/src/lib.rs"),
            "pub fn f(x: i32) -> i32 { x + 2 }\n",
        )?;
        git_ok(&["add", "."])?;
        git_ok(&["commit", "-m", "feat: touch prod rs"])?;

        #[cfg(windows)]
        let stub_path = {
            let p = root.join("fake_cargo_wt68.cmd");
            fs::write(
                &p,
                format!(
                    "@echo off\r\n\
                     if \"%1\"==\"nextest\" (echo cargo-nextest {NAUTILUS_PINNED_NEXTEST_VERSION}& exit /b 0)\r\n\
                     if \"%1\"==\"mutants\" (echo cargo-mutants 27.1.0& exit /b 0)\r\n\
                     exit /b 1\r\n"
                ),
            )?;
            p
        };
        #[cfg(not(windows))]
        let stub_path = {
            use std::os::unix::fs::PermissionsExt;
            let p = root.join("fake_cargo_wt68.sh");
            fs::write(
                &p,
                format!(
                    "#!/bin/sh\n\
                     if [ \"$1\" = \"nextest\" ]; then echo \"cargo-nextest {NAUTILUS_PINNED_NEXTEST_VERSION}\"; exit 0; fi\n\
                     if [ \"$1\" = \"mutants\" ]; then echo \"cargo-mutants 27.1.0\"; exit 0; fi\n\
                     exit 1\n"
                ),
            )?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755))?;
            p
        };
        let stub_str = stub_path.to_string_lossy().to_string();
        // Seed a stale cache receipt to prove policy load failure clears stale cache BEFORE hashing/lookup
        let stale_cache = resolve_mutation_cache_path(&isolated_hf, "WT-68").expect("cache path");
        if let Some(parent) = stale_cache.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&stale_cache, "{\"stale\":true}")?;
        assert!(stale_cache.is_file());

        let mut gate_findings = Vec::new();
        let gate_err = run_diff_mutation_gate_with_control_plane(
            &isolated_hf,
            &isolated_hf,
            "WT-68",
            &stub_str,
            &stub_str,
            &mut gate_findings,
        )
        .expect_err("missing baseline in both roots must propagate blocking Err");
        assert!(
            gate_err.to_string().contains("LINT_SSOT_BASELINE_MISSING"),
            "expected LINT_SSOT_BASELINE_MISSING error, got: {gate_err}"
        );
        assert!(
            gate_findings.iter().any(|f| {
                f.severity == FindingSeverity::Blocked && f.rule_id == "LINT_SSOT_BASELINE_MISSING"
            }),
            "expected Blocked LINT_SSOT_BASELINE_MISSING finding, got: {gate_findings:?}"
        );
        assert!(
            !stale_cache.exists(),
            "stale mutation cache must be cleared on missing baseline"
        );

        // 5b. Unreadable baseline directory must ALSO clear stale cache, record Blocked, and propagate Err
        fs::write(&stale_cache, "{\"stale\":true}")?;
        fs::create_dir_all(isolated_hf.join("harness/config/lint_ssot_baseline.toml"))?;
        let mut read_findings = Vec::new();
        let read_gate_err = run_diff_mutation_gate_using_programs(
            &isolated_hf,
            "WT-68",
            &stub_str,
            &stub_str,
            &mut read_findings,
        )
        .expect_err("unreadable baseline dir must propagate blocking Err");
        assert!(
            read_gate_err
                .to_string()
                .contains("LINT_SSOT_BASELINE_READ_FAILED"),
            "expected LINT_SSOT_BASELINE_READ_FAILED error, got: {read_gate_err}"
        );
        assert!(
            read_findings.iter().any(|f| {
                f.severity == FindingSeverity::Blocked
                    && f.rule_id == "LINT_SSOT_BASELINE_READ_FAILED"
            }),
            "expected Blocked LINT_SSOT_BASELINE_READ_FAILED finding, got: {read_findings:?}"
        );
        assert!(
            !stale_cache.exists(),
            "stale mutation cache must be cleared on unreadable baseline"
        );

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt71_bin_only_and_mixed_target_filter_invocation_and_repo_detection() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("wt71_bin_only_mutants_{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(root.join("crates/node-bin/src/bin"))?;
        fs::create_dir_all(root.join("crates/core-lib/src"))?;
        fs::write(
            root.join("crates/node-bin/Cargo.toml"),
            "[package]\nname = \"node-bin\"\n[[bin]]\nname = \"arch_doc_sync\"\npath = \"src/bin/arch_doc_sync.rs\"\n",
        )?;
        fs::write(
            root.join("crates/node-bin/src/bin/arch_doc_sync.rs"),
            "fn main() {}\n",
        )?;
        fs::write(
            root.join("crates/core-lib/Cargo.toml"),
            "[package]\nname = \"core-lib\"\n",
        )?;
        fs::write(root.join("crates/core-lib/src/lib.rs"), "pub fn ok() {}\n")?;

        let bin_only = resolve_mutation_target_filter_for_repo(
            &root,
            &["crates/node-bin/src/bin/arch_doc_sync.rs".to_string()],
        )?;
        assert_eq!(bin_only, MutationCargoTargetFilter::BinsOnly);
        let lib_only = resolve_mutation_target_filter_for_repo(
            &root,
            &["crates/core-lib/src/lib.rs".to_string()],
        )?;
        assert_eq!(lib_only, MutationCargoTargetFilter::LibOnly);
        let mixed = resolve_mutation_target_filter_for_repo(
            &root,
            &[
                "crates/node-bin/src/bin/arch_doc_sync.rs".to_string(),
                "crates/core-lib/src/lib.rs".to_string(),
            ],
        )?;
        assert_eq!(mixed, MutationCargoTargetFilter::DefaultTargets);

        // Absent per-crate Cargo.toml (NotFound) preserves legacy LibOnly; existing unreadable Cargo.toml fails closed
        fs::create_dir_all(root.join("crates/missing-toml/src"))?;
        fs::write(
            root.join("crates/missing-toml/src/alpha.rs"),
            "pub fn a() {}\n",
        )?;
        let missing_ok = resolve_mutation_target_filter_for_repo(
            &root,
            &["crates/missing-toml/src/alpha.rs".to_string()],
        )?;
        assert_eq!(missing_ok, MutationCargoTargetFilter::LibOnly);

        fs::create_dir_all(root.join("crates/corrupt-toml/src"))?;
        fs::write(
            root.join("crates/corrupt-toml/Cargo.toml"),
            [0xFFu8, 0xFEu8],
        )?;
        fs::write(
            root.join("crates/corrupt-toml/src/main.rs"),
            "fn main() {}\n",
        )?;
        let unreadable_err = resolve_mutation_target_filter_for_repo(
            &root,
            &["crates/corrupt-toml/src/main.rs".to_string()],
        )
        .unwrap_err()
        .to_string();
        assert!(
            unreadable_err.contains("MUTATION_TARGET_MANIFEST_UNREADABLE"),
            "got: {unreadable_err}"
        );

        // Root crate manifest path (rel == "")
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"root-pkg\"\n")?;
        fs::write(root.join("src/lib.rs"), "pub fn root_ok() {}\n")?;
        let root_lib = resolve_mutation_target_filter_for_repo(&root, &["src/lib.rs".to_string()])?;
        assert_eq!(root_lib, MutationCargoTargetFilter::LibOnly);

        let patch = Path::new(".harness/wt_diff.patch");
        let out_dir = Path::new(".harness/mutants_out");
        let (bins_args, _) = build_cargo_mutants_invocation(
            patch,
            out_dir,
            false,
            false,
            2,
            2,
            None,
            &MutationInvocationOptions {
                target_filter: MutationCargoTargetFilter::BinsOnly,
                ..MutationInvocationOptions::default()
            },
        );
        assert!(bins_args.iter().any(|a| a == "--bins"));
        assert!(!bins_args.iter().any(|a| a == "--lib"));

        let (default_args, _) = build_cargo_mutants_invocation(
            patch,
            out_dir,
            false,
            false,
            2,
            2,
            None,
            &MutationInvocationOptions {
                target_filter: MutationCargoTargetFilter::DefaultTargets,
                ..MutationInvocationOptions::default()
            },
        );
        assert!(!default_args.iter().any(|a| a == "--lib" || a == "--bins"));

        let bin_cmd =
            build_cargo_test_command_for_file(&root, "crates/node-bin/src/bin/arch_doc_sync.rs");
        let bin_cmd_args: Vec<String> = bin_cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(
            bin_cmd_args
                .windows(2)
                .any(|w| w == ["--bin", "arch_doc_sync"])
        );
        assert!(!bin_cmd_args.iter().any(|a| a == "--lib"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75c_execute_cargo_mutants_once_grandchild_and_missing_outcomes_tail() -> Result<()> {
        let root = make_temp_dir("wt75c_mutants_once");
        let patch_path = root.join("wt_diff.patch");
        let out_dir = root.join("mutants_out");
        let progress_path = root.join("progress.json");
        fs::write(
            &patch_path,
            "diff --git a/crates/demo/src/lib.rs b/crates/demo/src/lib.rs\n",
        )?;
        let touched = vec!["crates/demo/src/lib.rs".to_string()];

        let pid_file = root.join("grandchild.pid");
        // 1. Fake cargo-mutants wrapper writes valid outcomes.json, spawns a detached 7s grandchild
        //    inheriting stderr, and exits 0. execute_cargo_mutants_once must return promptly (< 4s).
        #[cfg(windows)]
        let (ok_prog, missing_prog) = {
            let ok_cmd = root.join("fake_mutants_ok.cmd");
            let ok_ps1 = root.join("fake_mutants_ok.ps1");
            fs::write(
                &ok_ps1,
                format!(
                    "$out = '{}'\r\n\
                     New-Item -ItemType Directory -Force -Path $out | Out-Null\r\n\
                     New-Item -ItemType Directory -Force -Path $env:CARGO_TARGET_DIR | Out-Null\r\n\
                     Set-Content -Path '{}' -Value $env:CARGO_TARGET_DIR\r\n\
                     Set-Content -Path (Join-Path $out 'outcomes.json') -Value '{{\"outcomes\":[{{\"scenario\":\"Baseline\",\"summary\":\"Success\"}},{{\"scenario\":{{\"Mutant\":{{\"package\":\"demo\",\"file\":\"crates/demo/src/lib.rs\",\"function\":{{\"function_name\":\"f\"}},\"replacement\":\"true\",\"span\":{{\"start\":{{\"line\":1,\"column\":1}},\"end\":{{\"line\":1,\"column\":5}}}}}}}},\"summary\":\"CaughtMutant\"}}]}}'\r\n\
                     [Console]::Error.WriteLine('FAKE_MUTANTS_STDERR_LINE')\r\n\
                     $psi = New-Object System.Diagnostics.ProcessStartInfo\r\n\
                     $psi.FileName = 'ping.exe'\r\n\
                     $psi.Arguments = '-n 16 127.0.0.1'\r\n\
                     $psi.UseShellExecute = $false\r\n\
                     $p = [System.Diagnostics.Process]::Start($psi)\r\n\
                     Set-Content -Path '{}' -Value $p.Id\r\n",
                    out_dir.display(),
                    root.join("target_dir.txt").display(),
                    pid_file.display()
                ),
            )?;
            fs::write(
                &ok_cmd,
                format!(
                    "@echo off\r\npowershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"\r\n",
                    ok_ps1.display()
                ),
            )?;

            let miss_cmd = root.join("fake_mutants_missing.cmd");
            fs::write(
                &miss_cmd,
                "@echo off\r\necho SIMULATED_MUTANTS_CRASH_LINE 1>&2\r\nexit /b 2\r\n",
            )?;
            (
                ok_cmd.to_string_lossy().into_owned(),
                miss_cmd.to_string_lossy().into_owned(),
            )
        };
        #[cfg(not(windows))]
        let (ok_prog, missing_prog) = {
            use std::os::unix::fs::PermissionsExt;
            let ok_sh = root.join("fake_mutants_ok.sh");
            fs::write(
                &ok_sh,
                format!(
                    "#!/bin/sh\nmkdir -p '{}' \"$CARGO_TARGET_DIR\"\nprintf '%s' \"$CARGO_TARGET_DIR\" > '{}'\nprintf '%s' '{{\"outcomes\":[{{\"scenario\":\"Baseline\",\"summary\":\"Success\"}},{{\"scenario\":{{\"Mutant\":{{\"package\":\"demo\",\"file\":\"crates/demo/src/lib.rs\",\"function\":{{\"function_name\":\"f\"}},\"replacement\":\"true\",\"span\":{{\"start\":{{\"line\":1,\"column\":1}},\"end\":{{\"line\":1,\"column\":5}}}}}}}},\"summary\":\"CaughtMutant\"}}]}}' > '{}/outcomes.json'\nsleep 15 & echo $! > '{}'\nexit 0\n",
                    out_dir.display(),
                    root.join("target_dir.txt").display(),
                    out_dir.display(),
                    pid_file.display()
                ),
            )?;
            fs::set_permissions(&ok_sh, fs::Permissions::from_mode(0o755))?;
            let miss_sh = root.join("fake_mutants_missing.sh");
            fs::write(
                &miss_sh,
                "#!/bin/sh\necho SIMULATED_MUTANTS_CRASH_LINE >&2\nexit 2\n",
            )?;
            fs::set_permissions(&miss_sh, fs::Permissions::from_mode(0o755))?;
            (
                ok_sh.to_string_lossy().into_owned(),
                miss_sh.to_string_lossy().into_owned(),
            )
        };

        let opts = MutationInvocationOptions::default();
        let started = Instant::now();
        let eval = execute_cargo_mutants_once(
            &root,
            "WT-75C",
            &ok_prog,
            &patch_path,
            &out_dir,
            Some(&progress_path),
            false,
            false,
            1,
            1,
            None,
            &opts,
            false,
            &touched,
        )?
        .expect("fake mutants should produce valid evaluation");
        let elapsed = started.elapsed();
        if let Ok(raw_pid) = fs::read_to_string(&pid_file)
            && !raw_pid.trim().is_empty()
        {
            if cfg!(windows) {
                let _status = Command::new("taskkill")
                    .args(["/PID", raw_pid.trim(), "/F"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            } else {
                let _status = Command::new("kill")
                    .args(["-9", raw_pid.trim()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        assert!(eval.baseline_ok);
        assert_eq!(eval.caught, 1);
        assert!(
            elapsed < Duration::from_secs(9),
            "execute_cargo_mutants_once blocked {elapsed:?} waiting on grandchild handle"
        );
        let recorded_target = fs::read_to_string(root.join("target_dir.txt"))?;
        assert!(
            !PathBuf::from(recorded_target.trim()).exists(),
            "TempDirCleanupGuard must remove isolated CARGO_TARGET_DIR `{}` on drop",
            recorded_target.trim()
        );

        // 1b. run_single_acceptance_test_file must fail closed when Cargo.toml is absent.
        let missing_manifest_err = run_single_acceptance_test_file(&root, "tests/missing.rs")
            .unwrap_err()
            .to_string();
        assert!(missing_manifest_err.contains("[FREEZE_TEST_NO_CARGO_MANIFEST]"));

        // 2. When outcomes.json is missing, stderr tail is surfaced in MUTATION_OUTCOMES_MISSING.
        let missing_finding = execute_cargo_mutants_once(
            &root,
            "WT-75C",
            &missing_prog,
            &patch_path,
            &out_dir,
            Some(&progress_path),
            false,
            false,
            1,
            1,
            None,
            &opts,
            false,
            &touched,
        )?
        .expect_err("missing outcomes.json must return Blocked finding");
        assert_eq!(missing_finding.rule_id, "MUTATION_OUTCOMES_MISSING");
        assert!(
            missing_finding
                .message
                .contains("SIMULATED_MUTANTS_CRASH_LINE"),
            "missing stderr tail: {}",
            missing_finding.message
        );

        let _cleanup = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn test_wt75c_verify_scoped_filter_covers_all_modules_cross_platform() -> Result<()> {
        let root = make_temp_dir("wt75c_verify_scoped_filter");
        #[cfg(windows)]
        let (match_prog, empty_prog, fail_prog) = {
            let match_cmd = root.join("fake_nextest_match.cmd");
            fs::write(
                &match_cmd,
                "@echo off\r\necho {\"rust-suites\":{\"demo\":{\"testcases\":{\"alpha::tests::t1\":{\"ignored\":false,\"filter-match\":{\"status\":\"matches\"}}}}}}\r\nexit /b 0\r\n",
            )?;
            let empty_cmd = root.join("fake_nextest_empty.cmd");
            fs::write(&empty_cmd, "@echo off\r\necho {}\r\nexit /b 0\r\n")?;
            let fail_cmd = root.join("fake_nextest_fail.cmd");
            fs::write(&fail_cmd, "@echo off\r\nexit /b 1\r\n")?;
            (
                match_cmd.to_string_lossy().into_owned(),
                empty_cmd.to_string_lossy().into_owned(),
                fail_cmd.to_string_lossy().into_owned(),
            )
        };
        #[cfg(not(windows))]
        let (match_prog, empty_prog, fail_prog) = {
            use std::os::unix::fs::PermissionsExt;
            let match_sh = root.join("fake_nextest_match.sh");
            fs::write(
                &match_sh,
                "#!/bin/sh\nprintf '%s\\n' '{\"rust-suites\":{\"demo\":{\"testcases\":{\"alpha::tests::t1\":{\"ignored\":false,\"filter-match\":{\"status\":\"matches\"}}}}}}'\nexit 0\n",
            )?;
            fs::set_permissions(&match_sh, fs::Permissions::from_mode(0o755))?;
            let empty_sh = root.join("fake_nextest_empty.sh");
            fs::write(&empty_sh, "#!/bin/sh\nprintf '{}\\n'\nexit 0\n")?;
            fs::set_permissions(&empty_sh, fs::Permissions::from_mode(0o755))?;
            let fail_sh = root.join("fake_nextest_fail.sh");
            fs::write(&fail_sh, "#!/bin/sh\nexit 1\n")?;
            fs::set_permissions(&fail_sh, fs::Permissions::from_mode(0o755))?;
            (
                match_sh.to_string_lossy().into_owned(),
                empty_sh.to_string_lossy().into_owned(),
                fail_sh.to_string_lossy().into_owned(),
            )
        };

        assert!(verify_scoped_filter_covers_all_modules(
            &root,
            &match_prog,
            "test(alpha::) | test(beta::)",
            MutationCargoTargetFilter::LibOnly,
        ));
        assert!(!verify_scoped_filter_covers_all_modules(
            &root,
            &match_prog,
            "   ",
            MutationCargoTargetFilter::LibOnly,
        ));
        assert!(!verify_scoped_filter_covers_all_modules(
            &root,
            &empty_prog,
            "test(alpha::)",
            MutationCargoTargetFilter::LibOnly,
        ));
        assert!(!verify_scoped_filter_covers_all_modules(
            &root,
            &fail_prog,
            "test(alpha::)",
            MutationCargoTargetFilter::LibOnly,
        ));
        assert!(!verify_scoped_filter_covers_all_modules(
            &root,
            "nonexistent_wt75c_nextest_binary_xyz",
            "test(alpha::)",
            MutationCargoTargetFilter::LibOnly,
        ));

        let _cleanup = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn test_wt77a_zero_prod_diff_mutation_skip_and_scope_fast_lane() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "harness_wt77a_mut_scope_{}_{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(root.join("crates/demo/src"))?;
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/demo\"]\n",
        )?;
        fs::write(
            root.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        for i in 0..16 {
            fs::write(
                root.join(format!("crates/demo/src/m{i}.rs")),
                format!(
                    "pub fn f{i}(x: f64) -> f64 {{\n    x + {i}.0\n}}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n    #[test]\n    fn t{i}() {{\n        assert_eq!(f{i}(1.0), {}.0);\n    }}\n}}\n",
                    i + 1
                ),
            )?;
        }

        let run_git = |args: &[&str]| -> Result<()> {
            let out = Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(args)
                .output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "git {args:?} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            Ok(())
        };
        run_git(&["init", "-b", "main"])?;
        run_git(&["config", "user.email", "wt77a@test"])?;
        run_git(&["config", "user.name", "WT77A"])?;
        run_git(&["add", "."])?;
        run_git(&["commit", "-m", "init 16 modules"])?;
        run_git(&["checkout", "-b", "feat/wt77a-test-only"])?;

        // Modify ONLY inline #[cfg(test)] lines across all 16 files
        let mut dirty = Vec::new();
        for i in 0..16 {
            let rel = format!("crates/demo/src/m{i}.rs");
            fs::write(
                root.join(&rel),
                format!(
                    "pub fn f{i}(x: f64) -> f64 {{\n    x + {i}.0\n}}\n\n#[cfg(test)]\nmod tests {{\n    use super::*;\n    #[test]\n    fn t{i}() {{\n        assert!((f{i}(1.0) - {}.0).abs() < 1e-12);\n    }}\n}}\n",
                    i + 1
                ),
            )?;
            dirty.push((rel, false));
        }

        // 1. Mutation gate skips redundant cargo-mutants with ZERO_PROD_DIFF_MUTATION_SKIPPED
        let mut mut_findings = Vec::new();
        run_diff_mutation_gate_with_control_plane(
            &root,
            &root,
            "WT-77A",
            "nonexistent-nextest",
            "nonexistent-mutants",
            &mut mut_findings,
        )?;
        assert!(
            mut_findings
                .iter()
                .any(|f| f.rule_id == "ZERO_PROD_DIFF_MUTATION_SKIPPED"
                    && f.severity == FindingSeverity::Verified),
            "expected ZERO_PROD_DIFF_MUTATION_SKIPPED: {mut_findings:?}"
        );

        // 2. Scope cap allows 16 pure test-only files (16 <= 50) under fast lane
        let empty_contract = serde_json::json!({});
        let allowed = vec!["crates/**".to_string()];
        let mut scope_ok_findings = Vec::new();
        let viol_ok = evaluate_atomic_scope_cap(
            &root,
            "WT-77A",
            &dirty,
            &allowed,
            &empty_contract,
            &mut scope_ok_findings,
        );
        assert_eq!(viol_ok, 0, "expected 0 violations: {scope_ok_findings:?}");
        assert!(
            scope_ok_findings
                .iter()
                .any(|f| f.rule_id == "ATOMIC_SCOPE_ZERO_PROD_TEST_ONLY_FAST_LANE")
        );

        // 3. Exceeding 50 files still blocks even when zero-prod-diff
        let mut dirty_51 = dirty.clone();
        for i in 16..51 {
            dirty_51.push((format!("crates/demo/src/extra{i}.rs"), false));
        }
        let mut scope_51_findings = Vec::new();
        let viol_51 = evaluate_atomic_scope_cap(
            &root,
            "WT-77A",
            &dirty_51,
            &allowed,
            &empty_contract,
            &mut scope_51_findings,
        );
        assert_eq!(viol_51, 1);
        assert!(
            scope_51_findings
                .iter()
                .any(|f| f.rule_id == "ATOMIC_SCOPE_CAP_EXCEEDED")
        );

        // 4. Touching 1 production line in m0.rs immediately revokes fast lane and blocks at 16 > 15
        fs::write(
            root.join("crates/demo/src/m0.rs"),
            "pub fn f0(x: f64) -> f64 {\n    x + 0.0 + 0.0\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t0() {\n        assert!((f0(1.0) - 1.0).abs() < 1e-12);\n    }\n}\n",
        )?;
        let mut scope_prod_findings = Vec::new();
        let viol_prod = evaluate_atomic_scope_cap(
            &root,
            "WT-77A",
            &dirty,
            &allowed,
            &empty_contract,
            &mut scope_prod_findings,
        );
        assert_eq!(viol_prod, 1);
        assert!(
            scope_prod_findings
                .iter()
                .any(|f| f.rule_id == "ATOMIC_SCOPE_CAP_EXCEEDED")
        );

        let _cleanup = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn test_wt80_zero_mutatable_diff_classifier_and_evaluation_fail_closed() -> Result<()> {
        use harness_core_pure::mutation_policy::is_cargo_mutants_zero_mutatable_diff;

        // 1. Positive sentinels require exit_success == true and zero error/panic lines.
        assert!(is_cargo_mutants_zero_mutatable_diff(
            true,
            " INFO No mutants to filter\n"
        ));
        assert!(is_cargo_mutants_zero_mutatable_diff(
            true,
            "Found 0 mutants to test\n"
        ));

        // 2. Fail-closed negative cases: non-zero exit, missing sentinel, or any error/panic marker.
        assert!(!is_cargo_mutants_zero_mutatable_diff(
            false,
            " INFO No mutants to filter\n"
        ));
        assert!(!is_cargo_mutants_zero_mutatable_diff(true, ""));
        assert!(!is_cargo_mutants_zero_mutatable_diff(
            true,
            "INFO compiling workspace\n"
        ));
        assert!(!is_cargo_mutants_zero_mutatable_diff(
            true,
            " INFO No mutants to filter\nERROR failed to parse manifest\n"
        ));
        assert!(!is_cargo_mutants_zero_mutatable_diff(
            true,
            " INFO No mutants to filter\nerror: could not compile crate\n"
        ));
        assert!(!is_cargo_mutants_zero_mutatable_diff(
            true,
            " INFO No mutants to filter\nthread 'main' panicked at src/main.rs:1\n"
        ));
        assert!(!is_cargo_mutants_zero_mutatable_diff(
            true,
            " INFO No mutants to filter\n2026-12-31T00:00:00Z ERROR failed to parse manifest\n"
        ));
        assert!(!is_cargo_mutants_zero_mutatable_diff(
            true,
            " INFO No mutants to filter\n[cargo] error: could not compile crate\n"
        ));

        // 3. End-to-end subprocess check via execute_cargo_mutants_once (core, standard, fail-closed).
        let root = make_temp_dir("wt80_zero_mutants_once");
        let patch_path = root.join("wt_diff.patch");
        fs::write(
            &patch_path,
            "diff --git a/crates/common-icd/src/lib.rs b/crates/common-icd/src/lib.rs\n",
        )?;
        let out_dir = root.join("mutants_out");
        fs::create_dir_all(&out_dir)?;

        #[cfg(windows)]
        let (zero_ok_prog, zero_fail_prog) = {
            let ok_cmd = root.join("fake_zero_ok.cmd");
            fs::write(
                &ok_cmd,
                "@echo off\r\necho  INFO No mutants to filter 1>&2\r\nexit /b 0\r\n",
            )?;
            let fail_cmd = root.join("fake_zero_fail.cmd");
            fs::write(
                &fail_cmd,
                "@echo off\r\necho  INFO No mutants to filter 1>&2\r\nexit /b 1\r\n",
            )?;
            (
                ok_cmd.to_string_lossy().into_owned(),
                fail_cmd.to_string_lossy().into_owned(),
            )
        };
        #[cfg(not(windows))]
        let (zero_ok_prog, zero_fail_prog) = {
            use std::os::unix::fs::PermissionsExt;
            let ok_sh = root.join("fake_zero_ok.sh");
            fs::write(
                &ok_sh,
                "#!/bin/sh\necho ' INFO No mutants to filter' >&2\nexit 0\n",
            )?;
            fs::set_permissions(&ok_sh, fs::Permissions::from_mode(0o755))?;
            let fail_sh = root.join("fake_zero_fail.sh");
            fs::write(
                &fail_sh,
                "#!/bin/sh\necho ' INFO No mutants to filter' >&2\nexit 1\n",
            )?;
            fs::set_permissions(&fail_sh, fs::Permissions::from_mode(0o755))?;
            (
                ok_sh.to_string_lossy().into_owned(),
                fail_sh.to_string_lossy().into_owned(),
            )
        };

        let opts = MutationInvocationOptions {
            examine_re: None,
            exclude_globs: &[],
            exclude_regexes: &[],
            skip_baseline: false,
            copy_target: false,
            target_filter: MutationCargoTargetFilter::LibOnly,
            shard: None,
        };
        let core_touched = vec!["crates/common-icd/src/lib.rs".to_string()];

        let ok_res = execute_cargo_mutants_once(
            &root,
            "WT-80",
            &zero_ok_prog,
            &patch_path,
            &out_dir,
            None,
            false,
            false,
            1,
            1,
            None,
            &opts,
            false,
            &core_touched,
        )?;
        let core_eval = match ok_res {
            Ok(ev) => ev,
            Err(finding) => anyhow::bail!("expected zero-mutatable-diff pass, got {finding:?}"),
        };
        assert_eq!(core_eval.total_viable, 0);
        assert_eq!(core_eval.caught, 0);
        assert_eq!(core_eval.missed, 0);
        assert_eq!(core_eval.timeout, 0);
        assert_eq!(core_eval.unviable, 0);
        assert!((core_eval.kill_rate - 1.0).abs() < 1e-12);
        assert!(core_eval.is_core_crate);
        assert!((core_eval.required_threshold - CORE_CRATE_MUTATION_THRESHOLD).abs() < 1e-12);
        assert!(core_eval.baseline_ok);
        assert!(core_eval.baseline_skipped);
        assert!(!core_eval.timeout_saturated);
        assert!(core_eval.missed_details.is_empty());
        assert!(core_eval.safety_branch_missed.is_empty());
        assert!(is_mutation_eval_passing(&core_eval));

        let std_touched = vec!["crates/demo/src/lib.rs".to_string()];
        let std_res = execute_cargo_mutants_once(
            &root,
            "WT-80",
            &zero_ok_prog,
            &patch_path,
            &out_dir,
            None,
            false,
            false,
            1,
            1,
            None,
            &opts,
            false,
            &std_touched,
        )?;
        let std_eval = match std_res {
            Ok(ev) => ev,
            Err(finding) => {
                anyhow::bail!("expected standard zero-mutatable-diff pass, got {finding:?}")
            }
        };
        assert_eq!(std_eval.total_viable, 0);
        assert!((std_eval.kill_rate - 1.0).abs() < 1e-12);
        assert!(!std_eval.is_core_crate);
        assert!((std_eval.required_threshold - STANDARD_CRATE_MUTATION_THRESHOLD).abs() < 1e-12);
        assert!(std_eval.baseline_ok);
        assert!(std_eval.baseline_skipped);
        assert!(!std_eval.timeout_saturated);
        assert!(is_mutation_eval_passing(&std_eval));

        let fail_res = execute_cargo_mutants_once(
            &root,
            "WT-80",
            &zero_fail_prog,
            &patch_path,
            &out_dir,
            None,
            false,
            false,
            1,
            1,
            None,
            &opts,
            false,
            &core_touched,
        )?;
        let missing = match fail_res {
            Err(finding) => finding,
            Ok(ev) => anyhow::bail!("expected fail-closed MUTATION_OUTCOMES_MISSING, got {ev:?}"),
        };
        assert_eq!(missing.rule_id, "MUTATION_OUTCOMES_MISSING");

        let _cleanup = fs::remove_dir_all(&root);
        Ok(())
    }
}
