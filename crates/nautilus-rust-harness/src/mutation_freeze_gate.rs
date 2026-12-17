//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Frozen acceptance tests hash-lock and RED->GREEN verifier (--freeze-tests), incremental cargo-mutants + nautilus_engineering nextest gate, and atomic scope cap evaluator
//! @q2_coupling: Upstream(lifecycle.rs, quality_audit.rs, universal_gates.rs) -> Downstream(universal_gates::{AuditFinding, FindingSeverity, is_permitted_system_artifact, resolve_git_branch_base}, sha2, cargo-nextest, cargo-mutants, task_contract.json)
//! @q3_bounds: Timeout 60s/mutant; core kill_rate >= 0.85; normal >= 0.75; safety missed == 0; atomic cap advisory > 10, blocked > 15; fail-closed on missing tools or tampered hashes
//! @q4_test: crates/nautilus-rust-harness/src/mutation_freeze_gate.rs::test_mutation_and_freeze_gate_core_invariants

use crate::universal_gates::{
    AuditFinding, FindingSeverity, is_permitted_system_artifact, resolve_git_branch_base,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Official `nautilus_engineering` pinned `cargo-nextest` version (`tools.toml` SSOT).
pub const NAUTILUS_PINNED_NEXTEST_VERSION: &str = "0.9.150";
/// Minimum mutation kill rate required for core trading / risk / harness crates (`Q2 = A`).
pub const CORE_CRATE_MUTATION_THRESHOLD: f64 = 0.85;
/// Minimum mutation kill rate required for standard crates (`Q2 = A`).
pub const STANDARD_CRATE_MUTATION_THRESHOLD: f64 = 0.75;
/// Advisory threshold for changed code/config/SQL files in a single atomic worktree (`GAP-H8`).
pub const ATOMIC_SCOPE_ADVISORY_LIMIT: usize = 10;
/// Hard blocking ceiling for changed code/config/SQL files without an Owner mega-WT waiver (`GAP-H8`).
pub const ATOMIC_SCOPE_BLOCK_LIMIT: usize = 15;
/// Core crate identifiers enforcing the stricter `>= 0.85` mutation kill-rate threshold.
const CORE_MUTATION_CRATES: [&str; 3] = [
    "module-b-strategy-core",
    "module-e-risk-recon",
    "nautilus-rust-harness",
];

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

fn current_utc_rfc3339_stamp() -> String {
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
    let out = build_cargo_test_command_for_file(repo_root, rel_path)
        .output()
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
        CORE_MUTATION_CRATES.iter().any(|c| norm.contains(c))
    });

    let mut caught = 0usize;
    let mut missed = 0usize;
    let mut timeout = 0usize;
    let mut unviable = 0usize;
    let mut missed_details = Vec::new();
    let mut safety_branch_missed = Vec::new();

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
            continue;
        }
        let Some(mutant) = entry.get("scenario").and_then(|s| s.get("Mutant")) else {
            continue;
        };
        let pkg = mutant
            .get("package")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if CORE_MUTATION_CRATES.contains(&pkg) {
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
    })
}

/// Verifies whether `cargo-nextest` and `cargo-mutants` binaries are runnable on the host.
pub fn check_mutation_tools_available(
    nextest_program: &str,
    mutants_program: &str,
) -> std::result::Result<(String, String), Vec<String>> {
    let mut missing = Vec::new();
    let nextest_ver = match Command::new(nextest_program)
        .args(["nextest", "--version"])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .next()
            .unwrap_or("cargo-nextest")
            .trim()
            .to_string(),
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
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .next()
            .unwrap_or("cargo-mutants")
            .trim()
            .to_string(),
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

fn collect_crates_prod_rust_diff(repo_root: &Path) -> Result<(String, Vec<String>)> {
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

/// Builds deterministic `cargo mutants` CLI arguments (`-- --lib`) and an isolated per-invocation `CARGO_TARGET_DIR` (`SPEC_WT58` R3).
pub fn build_cargo_mutants_invocation(
    patch_path: &Path,
    out_dir: &Path,
    has_nextest_profile: bool,
) -> (Vec<String>, PathBuf) {
    let mut args = vec![
        "mutants".to_string(),
        "--in-diff".to_string(),
        patch_path
            .to_str()
            .unwrap_or(".harness/wt_diff.patch")
            .to_string(),
        "--test-tool".to_string(),
        "nextest".to_string(),
        "--timeout".to_string(),
        "60".to_string(),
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
    args.push("--".to_string());
    args.push("--lib".to_string());
    (args, out_dir.join("target"))
}

struct IsolatedTargetCleanupGuard(PathBuf);

impl Drop for IsolatedTargetCleanupGuard {
    fn drop(&mut self) {
        if self.0.exists()
            && let Err(err) = fs::remove_dir_all(&self.0)
        {
            eprintln!("⚠️ [MUTATION_CLEANUP_WARN] Failed removing isolated target dir: {err}");
        }
    }
}

/// Injectable variant of [`run_diff_mutation_gate`] enabling deterministic missing-tool tests.
pub fn run_diff_mutation_gate_using_programs(
    repo_root: &Path,
    wt_id: &str,
    nextest_program: &str,
    mutants_program: &str,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    let manifest_path = repo_root.join("Cargo.toml");
    if !manifest_path.exists() {
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "NOT_APPLICABLE_NO_CARGO_WORKSPACE".to_string(),
            location: wt_id.to_string(),
            message: "Skipped diff mutation gate: no Cargo.toml workspace manifest present."
                .to_string(),
            waiver_ticket: None,
        });
        return Ok(());
    }
    if !repo_root.join(".git").exists() {
        findings.push(AuditFinding {
            severity: FindingSeverity::Unverified,
            rule_id: "MUTATION_GATE_NON_GIT_UNVERIFIED".to_string(),
            location: wt_id.to_string(),
            message: "Cannot compute git diff for mutation gate: missing .git metadata."
                .to_string(),
            waiver_ticket: None,
        });
        return Ok(());
    }

    let (diff_patch, touched_rs) = collect_crates_prod_rust_diff(repo_root)?;
    if diff_patch.trim().is_empty() || touched_rs.is_empty() {
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "NOT_APPLICABLE_NO_RUST_DIFF".to_string(),
            location: wt_id.to_string(),
            message: "Skipped diff mutation gate: no production `.rs` diff under `crates/`."
                .to_string(),
            waiver_ticket: None,
        });
        return Ok(());
    }

    if let Err(missing_tools) = check_mutation_tools_available(nextest_program, mutants_program) {
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "MUTATION_TOOL_MISSING".to_string(),
            location: "Cargo.toml".to_string(),
            message: format!(
                "[MUTATION_TOOL_MISSING] Missing required mutation tooling: {}. Install SSOT nautilus_engineering baseline via: `cargo binstall -y cargo-nextest@{NAUTILUS_PINNED_NEXTEST_VERSION} cargo-mutants` (or `cargo install --locked cargo-nextest --version {NAUTILUS_PINNED_NEXTEST_VERSION}` and `cargo install --locked cargo-mutants`).",
                missing_tools.join(", ")
            ),
            waiver_ticket: None,
        });
        return Ok(());
    }

    let harness_dir = repo_root.join(".harness");
    fs::create_dir_all(&harness_dir)?;
    let patch_path = harness_dir.join("wt_diff.patch");
    fs::write(&patch_path, &diff_patch)?;
    let out_dir = harness_dir.join("mutants_out");
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)?;
    }
    fs::create_dir_all(&out_dir)?;

    let manifest_raw = fs::read_to_string(&manifest_path).unwrap_or_default();
    let has_nextest_profile = manifest_raw.contains("[profile.nextest]");
    let (mutants_args, isolated_target_dir) =
        build_cargo_mutants_invocation(&patch_path, &out_dir, has_nextest_profile);
    let _target_cleanup_guard = IsolatedTargetCleanupGuard(isolated_target_dir.clone());

    let mut cmd = Command::new(mutants_program);
    cmd.args(&mutants_args)
        .current_dir(repo_root)
        .env("CARGO_TARGET_DIR", &isolated_target_dir);

    let output = cmd.output().with_context(|| {
        format!(
            "Failed to spawn `cargo mutants` in `{}`",
            repo_root.display()
        )
    })?;

    let nested_outcomes = out_dir.join("mutants.out").join("outcomes.json");
    let direct_outcomes = out_dir.join("outcomes.json");
    let outcomes_path = if nested_outcomes.is_file() {
        nested_outcomes
    } else {
        direct_outcomes
    };

    if !outcomes_path.is_file() {
        let stderr_tail: String = String::from_utf8_lossy(&output.stderr)
            .lines()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join(" | ");
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "MUTATION_OUTCOMES_MISSING".to_string(),
            location: outcomes_path.to_string_lossy().replace('\\', "/"),
            message: format!(
                "[MUTATION_OUTCOMES_MISSING] cargo-mutants exited with `{:?}` without writing outcomes.json: {stderr_tail}",
                output.status.code()
            ),
            waiver_ticket: None,
        });
        return Ok(());
    }

    let outcomes_raw = fs::read_to_string(&outcomes_path)?;
    let eval = parse_and_evaluate_mutants_outcomes(&outcomes_raw, repo_root, &touched_rs)?;

    let mut blocked = false;
    if !eval.safety_branch_missed.is_empty() {
        blocked = true;
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "MUTATION_SAFETY_BRANCH_MISSED".to_string(),
            location: format!("crates/ ({} safety missed)", eval.safety_branch_missed.len()),
            message: format!(
                "[MUTATION_SAFETY_BRANCH_MISSED] {} missed mutant(s) on L5_FAIL_CLOSED / safety guard branches (0 allowed): {}",
                eval.safety_branch_missed.len(),
                eval.safety_branch_missed.join(" ; ")
            ),
            waiver_ticket: None,
        });
    }
    if eval.total_viable > 0 && eval.kill_rate < eval.required_threshold {
        blocked = true;
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "MUTATION_KILL_RATE_BELOW_THRESHOLD".to_string(),
            location: format!("crates/ (kill_rate={:.1}%)", eval.kill_rate * 100.0),
            message: format!(
                "[MUTATION_KILL_RATE_BELOW_THRESHOLD] Kill rate {:.1}% < {:.0}% required (caught={}, timeout={}, missed={}, unviable={}). Missed: {}",
                eval.kill_rate * 100.0,
                eval.required_threshold * 100.0,
                eval.caught,
                eval.timeout,
                eval.missed,
                eval.unviable,
                eval.missed_details.join(" ; ")
            ),
            waiver_ticket: None,
        });
    }
    if !blocked {
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "DIFF_MUTATION_GATE_PASSED".to_string(),
            location: format!("crates/ ({} touched .rs)", touched_rs.len()),
            message: format!(
                "Diff mutation gate PASSED: kill_rate={:.1}% >= {:.0}% (caught={}, timeout={}, missed={}, unviable={}).",
                eval.kill_rate * 100.0,
                eval.required_threshold * 100.0,
                eval.caught,
                eval.timeout,
                eval.missed,
                eval.unviable
            ),
            waiver_ticket: None,
        });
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
        let (args_with_profile, target_dir) = build_cargo_mutants_invocation(patch, out_dir, true);
        assert_eq!(target_dir, out_dir.join("target"));
        assert!(
            args_with_profile
                .windows(2)
                .any(|w| w == ["--profile", "nextest"])
        );
        assert_eq!(
            &args_with_profile[args_with_profile.len() - 2..],
            &["--".to_string(), "--lib".to_string()]
        );

        let (args_no_profile, target_dir2) = build_cargo_mutants_invocation(patch, out_dir, false);
        assert_eq!(target_dir2, out_dir.join("target"));
        assert!(!args_no_profile.iter().any(|a| a == "--profile"));
        assert_eq!(
            &args_no_profile[args_no_profile.len() - 2..],
            &["--".to_string(), "--lib".to_string()]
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
            let _guard = IsolatedTargetCleanupGuard(guard_tmp.clone());
        }
        assert!(!guard_tmp.exists());
    }
}
