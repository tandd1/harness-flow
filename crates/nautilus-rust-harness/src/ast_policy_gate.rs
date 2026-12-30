//! @module: NAUTILUS_RUST_HARNESS
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Declarative ast-grep AST policy engine (`.agents/ast_rules/*.yml`), `--promote-policy` with Google Tricorder dry-run, and per-file incremental mutation cache persistence
//! @q2_coupling: Upstream(quality_audit.rs, learning_loop_engine.rs, mutation_freeze_gate.rs) -> Downstream(harness_core_pure::policy_graduation, semantic_gates.rs, config.rs, ast-grep CLI)
//! @q3_bounds: Fail-closed on missing ast-grep/sg binary, malformed YAML rules, non-zero Tricorder dry-run false positives, or corrupt/mismatched per-file mutation cache entries; skips #[cfg(test)] regions
//! @q4_test: crates/nautilus-rust-harness/src/ast_policy_gate.rs::test_wt72_ast_policy_gate_tricorder_and_per_file_cache

use crate::config::{
    HarnessRuntimeConfig, RepoContext, StateBackend, resolve_control_plane_policy_file,
};
use crate::learning_loop_engine::{JitLessonEntry, RuleGraduationCandidate, write_file_atomic};
use crate::pg_store::StateStore;
use crate::universal_gates::{AuditFinding, AuditFindingsReport, FindingSeverity};
use crate::vault_crypto::compute_sha256_hex;
use anyhow::{Context, Result};
use harness_core_pure::architecture_ssot::{
    AntiResurrectionViolation, ArchivedTombstoneRecord, scan_added_diff_lines_for_resurrection,
};
use harness_core_pure::policy_graduation::{
    AstRuleSpec, PER_FILE_MUTATION_CACHE_SCHEMA_VERSION, PerFileMutationCache,
    PerFileMutationEntry, UpgradeLane, classify_upgrade_lane, parse_ast_rule_yaml,
    select_reusable_per_file_entries, split_unified_diff_by_file,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Relative directory holding declarative `ast-grep` YAML PDI rules (`REQ-WT72-02`, relocated in `SPEC_WT74B` R1).
pub const AST_RULES_REL_DIR: &str = ".agents/ast_rules";

/// Returns `true` strictly for flat `.yml`/`.yaml` rule files directly under `.agents/ast_rules/`
/// (rejecting nested paths, `..` traversal, and non-YAML files) (`SPEC_WT74B` R2).
pub(crate) fn is_runtime_auto_synced_ast_rule_path(raw_path: &str) -> bool {
    let norm = raw_path.trim().replace('\\', "/");
    let prefix = format!("{AST_RULES_REL_DIR}/");
    let Some(file_name) = norm.strip_prefix(&prefix) else {
        return false;
    };
    if file_name.is_empty() || file_name.contains('/') || file_name.contains("..") {
        return false;
    }
    let lower = file_name.to_ascii_lowercase();
    (lower.ends_with(".yml") && lower.len() > 4) || (lower.ends_with(".yaml") && lower.len() > 5)
}

/// Returns `true` strictly for Harness runtime auto-synced governance artifacts
/// (`.agents/harness_runtime_lock.json` or flat `.agents/ast_rules/*.yml|.yaml`) (`SPEC_WT74B` R2).
pub(crate) fn is_runtime_auto_synced_governance_path(raw_path: &str) -> bool {
    let norm = raw_path.trim().replace('\\', "/");
    norm == ".agents/harness_runtime_lock.json" || is_runtime_auto_synced_ast_rule_path(&norm)
}

/// Fail-closed check verifying that a repo-relative path is a regular (non-symlink) flat `.agents/ast_rules/*.yml|.yaml`
/// file whose contents parse cleanly as a declarative `ast-grep` rule (`SPEC_WT74B` R2).
pub(crate) fn is_valid_runtime_auto_synced_ast_rule(repo_root: &Path, raw_path: &str) -> bool {
    if !is_runtime_auto_synced_ast_rule_path(raw_path) {
        return false;
    }
    let full = repo_root.join(raw_path.trim().replace('\\', "/"));
    if !full.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }
    fs::read_to_string(&full)
        .ok()
        .is_some_and(|raw| parse_ast_rule_yaml(&raw).is_ok())
}

#[derive(Debug, Clone, Deserialize)]
struct AstGrepRangePos {
    line: usize,
}

#[derive(Debug, Clone, Deserialize)]
struct AstGrepRange {
    start: AstGrepRangePos,
}

#[derive(Debug, Clone, Deserialize)]
struct AstGrepRawMatch {
    file: String,
    #[serde(rename = "ruleId", default)]
    rule_id: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    text: String,
    range: AstGrepRange,
}

/// Verified production-code violation emitted by a declarative AST rule (`REQ-WT72-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstPolicyViolation {
    /// Rule ID from YAML manifest.
    pub rule_id: String,
    /// Normalized repo-relative file path.
    pub relative_path: String,
    /// 1-indexed start line in the source file.
    pub line: usize,
    /// Rule violation message.
    pub message: String,
    /// Actionable fail-closed remediation hint.
    pub remediation_hint: String,
    /// Matched snippet preview.
    pub snippet: String,
}

/// Verifies that `--version` output belongs to `ast-grep` (rejecting Linux `/usr/bin/sg` from `shadow-utils`).
fn is_verified_ast_grep_version_output(success: bool, stdout: &[u8], stderr: &[u8]) -> bool {
    if !success {
        return false;
    }
    let stdout_str = String::from_utf8_lossy(stdout);
    let stderr_str = String::from_utf8_lossy(stderr);
    stdout_str.to_ascii_lowercase().contains("ast-grep")
        || stderr_str.to_ascii_lowercase().contains("ast-grep")
}

/// Resolves `ast-grep` (preferred) or verified `sg` (fallback) executable on `PATH` (`L5_FAIL_CLOSED`).
pub fn resolve_ast_grep_program() -> Result<&'static str> {
    for candidate in ["ast-grep", "sg"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|o| {
                is_verified_ast_grep_version_output(o.status.success(), &o.stdout, &o.stderr)
            })
        {
            return Ok(candidate);
        }
    }
    anyhow::bail!(
        "[AST_GREP_MISSING] Neither `ast-grep` nor a verified `sg` (ast-grep) executable is available on PATH; cannot evaluate declarative AST policy rules fail-closed."
    )
}

/// Discovers sorted `.yml` / `.yaml` files under `.agents/ast_rules/` (`REQ-WT72-02`, `SPEC_WT74B` R1).
pub fn discover_ast_rule_files(repo_root: &Path) -> Result<Vec<PathBuf>> {
    let dir = repo_root.join(AST_RULES_REL_DIR);
    if !dir.exists() {
        if repo_root.join("crates").is_dir() || repo_root.join("configs/gates").is_dir() {
            anyhow::bail!(
                "[AST_RULE_DIR_MISSING] Required declarative AST policy directory `{}` is missing.",
                dir.display()
            );
        }
        return Ok(Vec::new());
    }
    if !dir.is_dir() {
        anyhow::bail!(
            "[AST_RULE_DIR_INVALID] `{}` exists but is not a directory.",
            dir.display()
        );
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(&dir)
        .with_context(|| format!("[AST_RULE_DIR_UNREADABLE] `{}`", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml")
                })
            && !recover_uncommitted_rule(&path)?
        {
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        anyhow::bail!(
            "[AST_RULE_DIR_EMPTY] Declarative AST policy directory `{}` contains 0 `.yml`/`.yaml` rules.",
            dir.display()
        );
    }
    Ok(files)
}

fn run_ast_grep_rule_on_paths(
    program: &str,
    rule_path: &Path,
    scan_paths: &[PathBuf],
) -> Result<Vec<AstGrepRawMatch>> {
    if scan_paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut cmd = Command::new(program);
    cmd.args(["scan", "--rule"])
        .arg(rule_path)
        .arg("--json=compact");
    for p in scan_paths {
        cmd.arg(p);
    }
    let output = cmd.output().with_context(|| {
        format!(
            "[AST_GREP_EXEC_FAILED] Failed spawning `{program}` for rule `{}`",
            rule_path.display()
        )
    })?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    if output.status.success() {
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        return serde_json::from_str::<Vec<AstGrepRawMatch>>(trimmed).with_context(|| {
            format!(
                "[AST_GREP_JSON_INVALID] `{program}` returned non-JSON stdout for `{}`",
                rule_path.display()
            )
        });
    }
    // `ast-grep scan` exits with code 1 when `severity: error` finds matches and still emits valid JSON array on stdout.
    if !trimmed.is_empty()
        && let Ok(parsed) = serde_json::from_str::<Vec<AstGrepRawMatch>>(trimmed)
        && !parsed.is_empty()
    {
        return Ok(parsed);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    anyhow::bail!(
        "[AST_GREP_EXEC_FAILED] `{program} scan --rule {}` exited with {:?}: {}",
        rule_path.display(),
        output.status.code(),
        stderr.trim()
    );
}

fn filter_production_matches(
    repo_root: &Path,
    spec: &AstRuleSpec,
    raw_matches: Vec<AstGrepRawMatch>,
) -> Result<Vec<AstPolicyViolation>> {
    let mut prod_line_cache: BTreeMap<PathBuf, BTreeSet<usize>> = BTreeMap::new();
    let mut out = Vec::new();
    let canon_root = repo_root.canonicalize().with_context(|| {
        format!(
            "[AST_POLICY_CANONICALIZE_FAILED] Failed canonicalizing repo_root `{}`",
            repo_root.display()
        )
    })?;
    let canon_crates = repo_root.join("crates").canonicalize().with_context(|| {
        format!(
            "[AST_POLICY_CRATES_DIR_INVALID] Failed canonicalizing `{}`",
            repo_root.join("crates").display()
        )
    })?;
    canon_crates.strip_prefix(&canon_root).with_context(|| {
        format!(
            "[AST_POLICY_OUTSIDE_REPO_ROOT] Canonical crates dir `{}` resolves outside repo_root `{}`",
            canon_crates.display(),
            canon_root.display()
        )
    })?;

    for m in raw_matches {
        if m.file.trim().is_empty() {
            anyhow::bail!("[AST_GREP_JSON_INVALID] Match has empty `file` field.");
        }
        let match_path = PathBuf::from(&m.file);
        let abs_path = if match_path.is_absolute() {
            match_path.clone()
        } else {
            repo_root.join(&match_path)
        };
        let canon_file = abs_path.canonicalize().with_context(|| {
            format!(
                "[AST_POLICY_CANONICALIZE_FAILED] Failed canonicalizing matched file `{}`",
                abs_path.display()
            )
        })?;
        let rel_path = canon_file.strip_prefix(&canon_root).with_context(|| {
            format!(
                "[AST_POLICY_OUTSIDE_REPO_ROOT] Matched file `{}` resolves outside canonical repo_root `{}`",
                canon_file.display(),
                canon_root.display()
            )
        })?;
        if !canon_file.starts_with(&canon_crates) {
            anyhow::bail!(
                "[AST_POLICY_OUTSIDE_CRATES_SCOPE] Matched file `{}` resolves outside canonical crates directory `{}`",
                canon_file.display(),
                canon_crates.display()
            );
        }
        let line_1based = m.range.start.line.saturating_add(1);

        if canon_file
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
        {
            let prod_lines = match prod_line_cache.entry(canon_file.clone()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let src = fs::read_to_string(&canon_file).with_context(|| {
                        format!(
                            "[AST_POLICY_SOURCE_UNREADABLE] Failed reading `{}`",
                            canon_file.display()
                        )
                    })?;
                    let lines: BTreeSet<usize> =
                        crate::semantic_gates::extract_production_code_lines(&src)
                            .into_iter()
                            .map(|(ln, _, _)| ln)
                            .collect();
                    entry.insert(lines)
                }
            };
            if !prod_lines.contains(&line_1based) {
                continue;
            }
        }

        let rel = rel_path.to_string_lossy().replace('\\', "/");
        let snippet = m.text.lines().next().unwrap_or("").trim().to_string();
        let rule_id = m.rule_id.trim().to_string();
        if rule_id.is_empty() {
            anyhow::bail!(
                "[AST_GREP_JSON_INVALID] Match for `{rel}:{line_1based}` has empty `ruleId`."
            );
        }
        let message = m.message.trim().to_string();
        if message.is_empty() {
            anyhow::bail!(
                "[AST_GREP_JSON_INVALID] Match for `{rel}:{line_1based}` has empty `message`."
            );
        }
        out.push(AstPolicyViolation {
            rule_id,
            relative_path: rel,
            line: line_1based,
            message,
            remediation_hint: spec.remediation_hint.clone(),
            snippet,
        });
    }
    Ok(out)
}

/// Evaluates all declarative AST rules under `.agents/ast_rules/*.yml` across `crates/` for Layer 3 `--audit-quality` (`REQ-WT72-02`, `SPEC_WT74B` R1).
pub fn evaluate_ast_policy_rules(repo_root: &Path, findings: &mut Vec<AuditFinding>) -> Result<()> {
    let rule_files = match discover_ast_rule_files(repo_root) {
        Ok(files) => files,
        Err(err) => {
            let msg = err.to_string();
            let rule_id = if msg.contains("AST_RULE_DIR_EMPTY") {
                "AST_RULE_DIR_EMPTY"
            } else if msg.contains("AST_RULE_DIR_INVALID") {
                "AST_RULE_DIR_INVALID"
            } else if msg.contains("PROMOTE_POLICY_ROLLBACK_DEFERRED")
                || msg.contains("PROMOTE_POLICY_JOURNAL")
            {
                "AST_RULE_PENDING_TX_RECOVERY_FAILED"
            } else {
                "AST_RULE_DIR_MISSING"
            };
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: rule_id.to_string(),
                location: AST_RULES_REL_DIR.to_string(),
                message: msg,
                waiver_ticket: None,
            });
            return Ok(());
        }
    };
    if rule_files.is_empty() {
        return Ok(());
    }
    let crates_dir = repo_root.join("crates");
    if !crates_dir.is_dir() {
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "AST_POLICY_CRATES_DIR_MISSING".to_string(),
            location: "crates/".to_string(),
            message: format!(
                "[AST_POLICY_CRATES_DIR_MISSING] Active declarative AST rules exist ({}), but required scan directory `{}` is missing.",
                rule_files.len(),
                crates_dir.display()
            ),
            waiver_ticket: None,
        });
        return Ok(());
    }

    let mut parsed_rules: Vec<(PathBuf, AstRuleSpec)> = Vec::new();
    for rule_path in &rule_files {
        let rel = rule_path
            .strip_prefix(repo_root)
            .unwrap_or(rule_path)
            .to_string_lossy()
            .replace('\\', "/");
        let raw = match fs::read_to_string(rule_path) {
            Ok(s) => s,
            Err(err) => {
                findings.push(AuditFinding {
                    severity: FindingSeverity::Blocked,
                    rule_id: "AST_RULE_YAML_UNREADABLE".to_string(),
                    location: rel,
                    message: format!("Failed reading declarative AST rule: {err}"),
                    waiver_ticket: None,
                });
                continue;
            }
        };
        match parse_ast_rule_yaml(&raw) {
            Ok(spec) => parsed_rules.push((rule_path.clone(), spec)),
            Err(err) => findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "AST_RULE_YAML_INVALID".to_string(),
                location: rel,
                message: err,
                waiver_ticket: None,
            }),
        }
    }
    if parsed_rules.is_empty() {
        return Ok(());
    }

    let program = match resolve_ast_grep_program() {
        Ok(p) => p,
        Err(err) => {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "AST_GREP_MISSING".to_string(),
                location: AST_RULES_REL_DIR.to_string(),
                message: err.to_string(),
                waiver_ticket: None,
            });
            return Ok(());
        }
    };

    let mut total_violations = 0usize;
    for (rule_path, spec) in &parsed_rules {
        let rel_rule = rule_path
            .strip_prefix(repo_root)
            .unwrap_or(rule_path)
            .to_string_lossy()
            .replace('\\', "/");
        match run_ast_grep_rule_on_paths(program, rule_path, std::slice::from_ref(&crates_dir))
            .and_then(|raw| filter_production_matches(repo_root, spec, raw))
        {
            Ok(violations) => {
                total_violations += violations.len();
                for v in violations {
                    let rule_tag = format!(
                        "AST_POLICY_{}",
                        v.rule_id
                            .chars()
                            .map(|c| if c.is_ascii_alphanumeric() {
                                c.to_ascii_uppercase()
                            } else {
                                '_'
                            })
                            .collect::<String>()
                    );
                    findings.push(AuditFinding {
                        severity: FindingSeverity::Blocked,
                        rule_id: rule_tag,
                        location: format!("{}:{}", v.relative_path, v.line),
                        message: format!(
                            "{} | Snippet: `{}` | Remediation: {}",
                            v.message, v.snippet, v.remediation_hint
                        ),
                        waiver_ticket: None,
                    });
                }
            }
            Err(err) => findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "AST_GREP_EXEC_FAILED".to_string(),
                location: rel_rule,
                message: err.to_string(),
                waiver_ticket: None,
            }),
        }
    }

    if total_violations == 0 {
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "AST_POLICY_RULES_PASSED".to_string(),
            location: AST_RULES_REL_DIR.to_string(),
            message: format!(
                "Verified {} declarative AST policy rule(s) via `{program}` with 0 production violations.",
                parsed_rules.len()
            ),
            waiver_ticket: None,
        });
    }
    evaluate_anti_resurrection_gate(repo_root, None, findings)?;
    Ok(())
}

/// Loads retired tombstones from `docs/architecture/living_architecture_tombstones.json` (`SPEC_WT75B` R2).
pub fn load_tombstones_for_anti_resurrection(
    repo_root: &Path,
) -> Result<Vec<ArchivedTombstoneRecord>> {
    crate::architecture_db_sync::load_local_tombstones_file(repo_root)
}

fn read_git_unified_zero_diff(repo_root: &Path) -> Result<String> {
    let out = Command::new("git")
        .args(["diff", "--unified=0", "HEAD"])
        .current_dir(repo_root)
        .output()
        .with_context(|| {
            format!(
                "[ANTI_RESURRECTION_GIT_DIFF_FAILED] git diff failed in `{}`",
                repo_root.display()
            )
        })?;
    anyhow::ensure!(
        out.status.success(),
        "[ANTI_RESURRECTION_GIT_DIFF_FAILED] git diff exited {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Runs the Stage 1 / Layer 3 `Anti-Resurrection Gate` over unified `git diff` added lines (`SPEC_WT75B` R2).
pub fn verify_anti_resurrection_stage1(
    repo_root: &Path,
    diff_override: Option<&str>,
) -> Result<Vec<AntiResurrectionViolation>> {
    let ts = load_tombstones_for_anti_resurrection(repo_root)?;
    if ts.is_empty() {
        return Ok(Vec::new());
    }
    let diff = match diff_override {
        Some(t) => t.to_string(),
        None => read_git_unified_zero_diff(repo_root)?,
    };
    Ok(scan_added_diff_lines_for_resurrection(&diff, &ts))
}

/// Evaluates the `Anti-Resurrection Gate` for Layer 3 `--audit-quality` (`SPEC_WT75B` R2, `L5_FAIL_CLOSED`).
pub fn evaluate_anti_resurrection_gate(
    repo_root: &Path,
    diff_override: Option<&str>,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    use crate::architecture_db_sync::{TOMBSTONES_JSON_REL_PATH, load_local_tombstones_optional};
    use FindingSeverity::{Blocked, Verified};
    let rel = TOMBSTONES_JSON_REL_PATH;
    let mut add = |severity, id: &str, loc: &str, message: String| {
        findings.push(AuditFinding {
            severity,
            rule_id: id.into(),
            location: loc.into(),
            message,
            waiver_ticket: None,
        });
    };
    let ts =
        match load_local_tombstones_optional(repo_root, "ANTI_RESURRECTION_TOMBSTONES_STAT_FAILED")
        {
            Ok(Some(items)) => items,
            Ok(None) => return Ok(()),
            Err(e) => {
                add(
                    Blocked,
                    "ANTI_RESURRECTION_TOMBSTONES_INVALID",
                    rel,
                    e.to_string(),
                );
                return Ok(());
            }
        };
    let violations = if ts.is_empty() {
        Vec::new()
    } else {
        let diff = match diff_override {
            Some(t) => t.to_string(),
            None => match read_git_unified_zero_diff(repo_root) {
                Ok(d) => d,
                Err(e) => {
                    add(
                        Blocked,
                        "ANTI_RESURRECTION_GIT_DIFF_FAILED",
                        rel,
                        e.to_string(),
                    );
                    return Ok(());
                }
            },
        };
        scan_added_diff_lines_for_resurrection(&diff, &ts)
    };
    if violations.is_empty() {
        let msg = format!(
            "Verified Anti-Resurrection Gate ({} tombstones, 0 resurrected).",
            ts.len()
        );
        add(Verified, "ANTI_RESURRECTION_GATE_PASSED", rel, msg);
        return Ok(());
    }
    for v in violations {
        let loc = format!("{}:{}", v.file_path, v.line_number);
        let msg = format!(
            "[ANTI_RESURRECTION_BLOCKED] Added line references retired {} `{}` (token `{}`, retired in `{}`). Use `{}` | Snippet: `{}`",
            v.tombstone_status.as_sql_str(),
            v.tombstone_node_key,
            v.matched_token,
            v.retired_wt,
            v.replacement_hint,
            v.snippet
        );
        add(Blocked, "ANTI_RESURRECTION_TOMBSTONE_VIOLATION", &loc, msg);
    }
    Ok(())
}

/// Fast Stage 1 (`--verify-halt-gates`) declarative AST check on modified `.rs` files (`REQ-WT72-02`).
pub fn verify_ast_rules_stage1(
    repo_root: &Path,
    modified_files: &[String],
) -> Result<Vec<AstPolicyViolation>> {
    let scan_targets: Vec<PathBuf> = modified_files
        .iter()
        .filter(|f| f.starts_with("crates/") && f.ends_with(".rs"))
        .map(|f| repo_root.join(f))
        .filter(|p| p.is_file())
        .collect();
    if scan_targets.is_empty() {
        return Ok(Vec::new());
    }
    let rule_files = discover_ast_rule_files(repo_root)?;
    if rule_files.is_empty() {
        return Ok(Vec::new());
    }

    let program = resolve_ast_grep_program()?;
    let mut all_violations = Vec::new();
    for rule_path in &rule_files {
        let raw = fs::read_to_string(rule_path)
            .with_context(|| format!("[AST_RULE_YAML_UNREADABLE] `{}`", rule_path.display()))?;
        let spec = parse_ast_rule_yaml(&raw).map_err(anyhow::Error::msg)?;
        let matches = run_ast_grep_rule_on_paths(program, rule_path, &scan_targets)?;
        let prod_violations = filter_production_matches(repo_root, &spec, matches)?;
        all_violations.extend(prod_violations);
    }
    Ok(all_violations)
}

/// Result of Google Tricorder fixture + full-repo dry-run verification (`REQ-WT72-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TricorderDryRunReport {
    /// Candidate rule ID.
    pub rule_id: String,
    /// Number of positive fixtures verified.
    pub positive_fixtures_passed: usize,
    /// Number of negative fixtures verified.
    pub negative_fixtures_passed: usize,
    /// Production false positives detected on existing repo code (MUST be `0` to promote).
    pub repo_false_positives: Vec<AstPolicyViolation>,
}

/// Runs Google Tricorder verification on a candidate YAML AST rule without touching `configs/gates/` (`REQ-WT72-03`).
pub fn run_tricorder_ast_rule_verification(
    repo_root: &Path,
    yaml_content: &str,
) -> Result<TricorderDryRunReport> {
    let spec = parse_ast_rule_yaml(yaml_content).map_err(anyhow::Error::msg)?;
    if spec.must_match.is_empty() || spec.must_not_match.is_empty() {
        anyhow::bail!(
            "[TRICORDER_FIXTURES_REQUIRED] Rule `{}` must include at least one `must_match` and one `must_not_match` fixture before promotion.",
            spec.id
        );
    }
    let program = resolve_ast_grep_program()?;

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir =
        std::env::temp_dir().join(format!("nrh_tricorder_{}_{}", std::process::id(), uniq));
    fs::create_dir_all(&tmp_dir)?;
    let rule_tmp = tmp_dir.join(format!("{}.yml", spec.id));
    fs::write(&rule_tmp, yaml_content)?;

    let verify_result: Result<TricorderDryRunReport> = (|| {
        let mut pos_ok = 0usize;
        for (idx, snippet) in spec.must_match.iter().enumerate() {
            let f = tmp_dir.join(format!("pos_{idx}.rs"));
            fs::write(&f, snippet)?;
            let hits = run_ast_grep_rule_on_paths(program, &rule_tmp, std::slice::from_ref(&f))?;
            if hits.is_empty() {
                anyhow::bail!(
                    "[TRICORDER_POSITIVE_FIXTURE_MISSED] Candidate rule `{}` failed to match `must_match[{idx}]`: `{snippet}`",
                    spec.id
                );
            }
            pos_ok += 1;
        }
        let mut neg_ok = 0usize;
        for (idx, snippet) in spec.must_not_match.iter().enumerate() {
            let f = tmp_dir.join(format!("neg_{idx}.rs"));
            fs::write(&f, snippet)?;
            let hits = run_ast_grep_rule_on_paths(program, &rule_tmp, std::slice::from_ref(&f))?;
            if !hits.is_empty() {
                anyhow::bail!(
                    "[TRICORDER_NEGATIVE_FIXTURE_FALSE_POSITIVE] Candidate rule `{}` matched forbidden `must_not_match[{idx}]`: `{snippet}`",
                    spec.id
                );
            }
            neg_ok += 1;
        }
        let crates_dir = repo_root.join("crates");
        if !crates_dir.is_dir() {
            anyhow::bail!(
                "[TRICORDER_CRATES_DIR_MISSING] Required production scan directory `{}` is missing for Tricorder dry-run verification.",
                crates_dir.display()
            );
        }
        let raw =
            run_ast_grep_rule_on_paths(program, &rule_tmp, std::slice::from_ref(&crates_dir))?;
        let repo_false_positives = filter_production_matches(repo_root, &spec, raw)?;
        Ok(TricorderDryRunReport {
            rule_id: spec.id.clone(),
            positive_fixtures_passed: pos_ok,
            negative_fixtures_passed: neg_ok,
            repo_false_positives,
        })
    })();

    if let Err(err) = fs::remove_dir_all(&tmp_dir) {
        eprintln!(
            "⚠️ [TRICORDER_TMP_CLEANUP_WARN] Failed removing `{}`: {err}",
            tmp_dir.display()
        );
    }
    verify_result
}

fn synthesize_candidate_ast_yaml(cand: &RuleGraduationCandidate) -> Result<(String, String)> {
    let slug: String = cand
        .proposed_rule_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('_')
        .to_string();
    let rule_id = slug.replace('_', "-");
    let combined = format!("{} {}", cand.sample_symptom, cand.sample_remedy).to_ascii_lowercase();
    let hint = if cand.remediation_hint.trim().is_empty() {
        classify_upgrade_lane(
            &cand.recommended_gate_type,
            &cand.target_left_stage,
            &cand.sample_symptom,
            &cand.sample_remedy,
        )
        .1
    } else {
        cand.remediation_hint.trim().to_string()
    };
    let (pattern, must_match, must_not_match) = if combined
        .contains(concat!("ok().", "unwrap_or_default"))
        || (combined.contains("unwrap_or_default") && combined.contains(".ok()"))
    {
        (
            concat!("$EXPR", ".ok()", ".unwrap_or_default()"),
            concat!(
                "fn bad(x: Result<i32, ()>) -> i32 { x",
                ".ok()",
                ".unwrap_or_default() }"
            ),
            "fn good(x: Result<i32, ()>) -> Result<i32, ()> { x }",
        )
    } else if combined.contains("unwrap_or_default") {
        (
            "$EXPR.unwrap_or_default()",
            "fn bad(x: Option<i32>) -> i32 { x.unwrap_or_default() }",
            "fn good(x: Option<i32>) -> Option<i32> { x }",
        )
    } else if combined.contains("unwrap()") || combined.contains("unwrap") {
        (
            "$EXPR.unwrap()",
            "fn bad(x: Option<i32>) -> i32 { x.unwrap() }",
            "fn good(x: Option<i32>) -> Option<i32> { x }",
        )
    } else {
        anyhow::bail!(
            "[PROMOTE_POLICY_NEEDS_EXPLICIT_PATTERN] Candidate `{}` does not map to a safe built-in AST pattern; pass `--rule-file <PATH>` with an explicit declarative YAML rule.",
            cand.proposed_rule_id
        );
    };
    let escaped_msg = cand.sample_symptom.replace('"', "'");
    let escaped_hint = hint.replace('"', "'");
    let yaml = format!(
        "id: {rule_id}\nlanguage: Rust\nseverity: error\nmessage: \"{escaped_msg}\"\nnote: \"{escaped_hint}\"\nmetadata:\n  remediation_hint: \"{escaped_hint}\"\n  must_match:\n    - \"{must_match}\"\n  must_not_match:\n    - \"{must_not_match}\"\nrule:\n  pattern: {pattern}\n"
    );
    Ok((format!("{slug}.yml"), yaml))
}

fn unquote_ast_pattern_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        let inner = &trimmed[1..trimmed.len() - 1];
        let unescaped = if trimmed.starts_with('"') {
            inner
                .replace("\\\"", "\"")
                .replace("\\n", "\n")
                .replace("\\\\", "\\")
        } else {
            inner.replace("''", "'")
        };
        return unescaped.trim().to_string();
    }
    trimmed.to_string()
}

/// Extracts and normalizes the `pattern:` scalar value from an AST rule's `rule:` YAML block
/// independently of sibling fields (`not:`, `inside:`, `has:`, comments) (`REQ-WT78B-02`).
pub fn extract_normalized_ast_pattern(rule_block: &str) -> Option<String> {
    let lines: Vec<&str> = rule_block.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let raw_line = lines[idx].trim_end_matches('\r');
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        let line_indent = raw_line.len().saturating_sub(raw_line.trim_start().len());
        let key_part = trimmed
            .strip_prefix("- ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        if let Some(after_key) = key_part.strip_prefix("pattern:") {
            let val = after_key.trim();
            if matches!(val, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                let fold = val.starts_with('>');
                let mut block_parts = Vec::new();
                idx += 1;
                while idx < lines.len() {
                    let sub_raw = lines[idx].trim_end_matches('\r');
                    let sub_trimmed = sub_raw.trim();
                    if sub_trimmed.is_empty() {
                        idx += 1;
                        continue;
                    }
                    let sub_indent = sub_raw.len().saturating_sub(sub_raw.trim_start().len());
                    if sub_indent <= line_indent {
                        break;
                    }
                    block_parts.push(sub_trimmed);
                    idx += 1;
                }
                let joined = if fold {
                    block_parts.join(" ")
                } else {
                    block_parts.join("\n")
                };
                let norm = joined.trim().to_string();
                if !norm.is_empty() {
                    return Some(norm);
                }
                continue;
            }
            let norm = unquote_ast_pattern_scalar(val);
            if !norm.is_empty() {
                return Some(norm);
            }
        }
        idx += 1;
    }
    None
}

fn normalize_ast_rule_block(rule_block: &str) -> String {
    rule_block
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn check_duplicate_ast_rule(repo_root: &Path, incoming: &AstRuleSpec) -> Result<()> {
    let dir = repo_root.join(AST_RULES_REL_DIR);
    let dir_meta = match fs::metadata(&dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("[PROMOTE_POLICY_DIR_STAT_FAILED] `{}`", dir.display()));
        }
    };
    if !dir_meta.is_dir() {
        anyhow::bail!(
            "[PROMOTE_POLICY_DIR_INVALID] `{}` is not a dir",
            dir.display()
        );
    }
    let inc_pat = extract_normalized_ast_pattern(&incoming.rule_block);
    let inc_blk = normalize_ast_rule_block(&incoming.rule_block);
    let mut entries = Vec::new();
    for entry in fs::read_dir(&dir)
        .with_context(|| format!("[PROMOTE_POLICY_DIR_UNREADABLE] `{}`", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml")
                })
            && !recover_uncommitted_rule(&path)?
        {
            entries.push(path);
        }
    }
    entries.sort();
    for p in entries {
        let raw = fs::read_to_string(&p).with_context(|| {
            format!(
                "[PROMOTE_POLICY_EXISTING_RULE_UNREADABLE] `{}`",
                p.display()
            )
        })?;
        let existing = parse_ast_rule_yaml(&raw).map_err(|e| {
            anyhow::anyhow!(
                "[PROMOTE_POLICY_EXISTING_RULE_INVALID] `{}`: {e}",
                p.display()
            )
        })?;
        if existing.id.eq_ignore_ascii_case(&incoming.id) {
            anyhow::bail!(
                "[PROMOTE_POLICY_DUPLICATE_RULE] id `{}` in `{}`",
                incoming.id,
                p.display()
            );
        }
        let ext_pat = extract_normalized_ast_pattern(&existing.rule_block);
        if let (Some(ip), Some(ep)) = (&inc_pat, &ext_pat) {
            if ip == ep {
                anyhow::bail!(
                    "[PROMOTE_POLICY_DUPLICATE_RULE] pattern `{ip}` duplicates `{}` ({})",
                    existing.id,
                    p.display()
                );
            }
        } else if normalize_ast_rule_block(&existing.rule_block) == inc_blk {
            anyhow::bail!(
                "[PROMOTE_POLICY_DUPLICATE_RULE] block duplicates `{}` ({})",
                existing.id,
                p.display()
            );
        }
    }
    Ok(())
}

/// Builds an atomic PG transaction graduating all `lesson_ids` to `SUPERSEDED` for `rule_id` (`REQ-WT78B-02`).
pub fn build_atomic_graduate_lessons_sql(lesson_ids: &[String], rule_id: &str) -> Result<String> {
    let rid = rule_id.trim();
    if rid.is_empty() || rid.contains('\0') || rid.contains("$nrh_grad$") {
        anyhow::bail!("[GRADUATE_INVALID] Invalid rule_id `{rule_id}`");
    }
    let unique_ids: BTreeSet<String> = lesson_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if unique_ids.is_empty() {
        anyhow::bail!("[GRADUATE_INVALID] Empty lesson_ids");
    }
    let mut quoted_ids = Vec::with_capacity(unique_ids.len());
    for lid in &unique_ids {
        if lid.contains('\0') || lid.contains("$nrh_grad$") {
            anyhow::bail!("[GRADUATE_INVALID] Invalid lesson_id `{lid}`");
        }
        quoted_ids.push(format!("'{}'", lid.replace('\'', "''")));
    }
    let esc_reason = format!("GRADUATED_TO_GATE:{rid}").replace('\'', "''");
    let esc_rid = rid.replace('\'', "''");
    let expected = unique_ids.len();
    let in_list = quoted_ids.join(", ");
    Ok(format!(
        "BEGIN;\nDO $nrh_grad$\nDECLARE v_count INTEGER;\nBEGIN\n\
         WITH updated AS (UPDATE harness.lessons_learned SET validity_state = 'SUPERSEDED', \
         deprecation_reason = '{esc_reason}', deprecated_at = COALESCE(deprecated_at, NOW()), \
         updated_at = NOW() WHERE lesson_id IN ({in_list}) RETURNING lesson_id) \
         SELECT COUNT(*) INTO v_count FROM updated;\n\
         IF v_count <> {expected} THEN RAISE EXCEPTION '[GRADUATE_ROW_COUNT_MISMATCH] Expected % for %, got %', {expected}, '{esc_rid}', v_count; END IF;\n\
         END $nrh_grad$;\nCOMMIT;\n"
    ))
}

fn evict_promoted_linked_lessons(
    repo_root: &Path,
    rule_id: &str,
    linked_lesson_ids: &[String],
) -> Result<usize> {
    let unique_ids: Vec<String> = linked_lesson_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique_ids.is_empty() {
        return Ok(0);
    }
    let cfg = HarnessRuntimeConfig::for_repo_root(repo_root.to_path_buf());
    if cfg.state_backend != StateBackend::Postgres {
        eprintln!(
            "⚠️ [PROMOTE_POLICY_AUTO_EVICT_SKIPPED_FILE_ONLY] `{rule_id}` ({})",
            unique_ids.len()
        );
        return Ok(0);
    }
    let sql = build_atomic_graduate_lessons_sql(&unique_ids, rule_id)?;
    StateStore::new(&cfg)
        .pg
        .exec_sql_batch(&sql)
        .with_context(|| {
            format!(
                "[PROMOTE_POLICY_ATOMIC_EVICT_FAILED] `{rule_id}` ({})",
                unique_ids.len()
            )
        })?;
    Ok(unique_ids.len())
}

fn pending_tx_journal_path(dest: &Path) -> Result<PathBuf> {
    let n = dest
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("[PROMOTE_POLICY_INVALID_DEST]"))?;
    Ok(dest.with_file_name(format!(".{n}.pending_tx")))
}

fn write_durable_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = fs::File::create(path)?;
    std::io::Write::write_all(&mut f, bytes)?;
    f.sync_all()?;
    Ok(())
}

fn rollback_uncommitted_rule_file(dest: &Path, j: &Path) -> Result<()> {
    if dest.exists() {
        if let Err(e) = fs::remove_file(dest) {
            let n = dest.file_name().and_then(|s| s.to_str()).unwrap_or("r.yml");
            let q = dest.with_file_name(format!(".{n}.rolled_back.{}.tmp", std::process::id()));
            fs::rename(dest, &q)
                .with_context(|| format!("[PROMOTE_POLICY_ROLLBACK_DEFERRED] {e}"))?;
        }
    }
    if j.exists() {
        fs::remove_file(j).context("[PROMOTE_POLICY_JOURNAL_CLEANUP_FAILED]")?;
    }
    Ok(())
}

fn recover_uncommitted_rule(rule_path: &Path) -> Result<bool> {
    let j = pending_tx_journal_path(rule_path)?;
    if !j.exists() {
        return Ok(false);
    }
    rollback_uncommitted_rule_file(rule_path, &j)?;
    Ok(true)
}

fn publish_promoted_rule_with_evictor<F>(dest: &Path, yaml: &str, evict_fn: F) -> Result<usize>
where
    F: FnOnce() -> Result<usize>,
{
    let j = pending_tx_journal_path(dest)?;
    if j.exists() {
        rollback_uncommitted_rule_file(dest, &j)?;
    }
    if dest.exists() {
        anyhow::bail!(
            "[PROMOTE_POLICY_DUPLICATE_RULE] `{}` exists",
            dest.display()
        );
    }
    if let Some(p) = dest.parent() {
        fs::create_dir_all(p)?;
    }
    let n = dest.file_name().and_then(|s| s.to_str()).unwrap_or("r.yml");
    let st = dest.with_file_name(format!(".{n}.staging.{}.tmp", std::process::id()));
    write_durable_file(&j, format!("PENDING_TX:{n}\n").as_bytes())
        .context("[PROMOTE_POLICY_JOURNAL_WRITE_FAILED]")?;
    if let Err(e) = write_durable_file(&st, yaml.as_bytes()) {
        let jn = fs::remove_file(&j)
            .err()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        anyhow::bail!("[PROMOTE_POLICY_STAGE_WRITE_FAILED] {e}{jn}");
    }
    if let Err(e) = fs::rename(&st, dest) {
        let sn = fs::remove_file(&st)
            .err()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        let jn = fs::remove_file(&j)
            .err()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        anyhow::bail!("[PROMOTE_POLICY_PUBLISH_FAILED] {e}{sn}{jn}");
    }
    match evict_fn() {
        Ok(ev) => {
            if j.exists() {
                fs::remove_file(&j).context("[PROMOTE_POLICY_COMMIT_JOURNAL_CLEANUP_FAILED]")?;
            }
            Ok(ev)
        }
        Err(err) => {
            if let Err(rb) = rollback_uncommitted_rule_file(dest, &j) {
                return Err(err.context(format!("Rollback deferred: {rb}")));
            }
            Err(err)
        }
    }
}

/// Promotes a `HOT_POLICY_NOW` graduation candidate (or explicit `--rule-file`) after passing
/// duplicate-rule deduplication, Tricorder verification, and optional PG linked-lesson auto-eviction (`REQ-WT72-03`, `REQ-WT78B-02`).
pub fn handle_promote_policy_cli(
    repo: &RepoContext,
    grad_id: &str,
    rule_file_override: Option<&str>,
    dry_run: bool,
) -> Result<PathBuf> {
    let repo_root = &repo.repo_root;
    let (file_name, yaml_content, linked_lesson_ids) = if let Some(override_path) =
        rule_file_override
    {
        let p = PathBuf::from(override_path);
        let raw = fs::read_to_string(&p).with_context(|| {
            format!("[PROMOTE_POLICY_READ_ERR] Failed reading `{override_path}`")
        })?;
        let spec = parse_ast_rule_yaml(&raw).map_err(anyhow::Error::msg)?;
        let fname = format!("{}.yml", spec.id.replace('-', "_"));
        (fname, raw, Vec::new())
    } else {
        let cand_path = repo_root.join("docs/reports/rule_graduation_candidates.json");
        let raw = fs::read_to_string(&cand_path).with_context(|| {
            format!(
                "[PROMOTE_POLICY_CANDIDATES_MISSING] Run `--graduate-lessons` first; missing `{}`",
                cand_path.display()
            )
        })?;
        let val: serde_json::Value = serde_json::from_str(&raw).with_context(
            || "[PROMOTE_POLICY_JSON_CORRUPT] Invalid rule_graduation_candidates.json",
        )?;
        let cands: Vec<RuleGraduationCandidate> =
            serde_json::from_value(val.get("candidates").cloned().ok_or_else(|| {
                anyhow::anyhow!("[PROMOTE_POLICY_SCHEMA_INVALID] Missing `candidates`")
            })?)?;
        let cand = cands
            .iter()
            .find(|c| c.proposed_rule_id == grad_id)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "[PROMOTE_POLICY_NOT_FOUND] Candidate `{grad_id}` not found in `{}`.",
                    cand_path.display()
                )
            })?;
        let lane = if cand.upgrade_lane.trim().is_empty() {
            classify_upgrade_lane(
                &cand.recommended_gate_type,
                &cand.target_left_stage,
                &cand.sample_symptom,
                &cand.sample_remedy,
            )
            .0
        } else {
            UpgradeLane::parse(&cand.upgrade_lane).ok_or_else(|| {
                anyhow::anyhow!(
                    "[PROMOTE_POLICY_LANE_INVALID] Candidate `{grad_id}` has unrecognized `upgrade_lane` (`{}`).",
                    cand.upgrade_lane
                )
            })?
        };
        if lane != UpgradeLane::HotPolicyNow {
            anyhow::bail!(
                "[PROMOTE_POLICY_COMPILED_ENGINE_ONLY] Candidate `{grad_id}` is classified as `COMPILED_ENGINE_NEXT` (`{}` / `{}`). Implement it in the next `NRH` binary release WT rather than hot-promoting a PDI rule.",
                cand.recommended_gate_type,
                cand.target_left_stage
            );
        }
        let (fname, yaml) = synthesize_candidate_ast_yaml(cand)?;
        (fname, yaml, cand.linked_lesson_ids.clone())
    };

    let incoming_spec = parse_ast_rule_yaml(&yaml_content).map_err(anyhow::Error::msg)?;
    check_duplicate_ast_rule(repo_root, &incoming_spec)?;

    let report = run_tricorder_ast_rule_verification(repo_root, &yaml_content)?;
    if !report.repo_false_positives.is_empty() {
        let preview: Vec<String> = report
            .repo_false_positives
            .iter()
            .take(5)
            .map(|v| format!("{}:{} ({})", v.relative_path, v.line, v.snippet))
            .collect();
        anyhow::bail!(
            "[TRICORDER_DRY_RUN_FALSE_POSITIVE] Auto-aborted promotion of `{}`: {} existing production match(es) detected in `crates/` (0 allowed). Rollback guaranteed (configs/gates untouched). Sample: {}",
            report.rule_id,
            report.repo_false_positives.len(),
            preview.join(" ; ")
        );
    }

    let dest = repo_root.join(AST_RULES_REL_DIR).join(&file_name);
    let evicted = if !dry_run {
        publish_promoted_rule_with_evictor(&dest, &yaml_content, || {
            evict_promoted_linked_lessons(repo_root, &report.rule_id, &linked_lesson_ids)
        })?
    } else {
        0
    };
    println!(
        "🛡️ [PROMOTE_POLICY_TRICORDER_PASS] rule=`{}` | fixtures=({}+/{}-) | repo_fp=0 | evicted_lessons={evicted} | dry_run={dry_run} | target=`{}`",
        report.rule_id,
        report.positive_fixtures_passed,
        report.negative_fixtures_passed,
        dest.display()
    );
    Ok(dest)
}

fn validate_jit_target_path(raw: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() || t.chars().any(char::is_control) || t.contains(':') {
        anyhow::bail!("[JIT_LESSONS_INVALID_PATH] `{raw}`");
    }
    let norm = t.replace('\\', "/");
    if norm.starts_with('/') {
        anyhow::bail!("[JIT_LESSONS_INVALID_PATH] `{raw}`");
    }
    let cleaned = norm.trim_start_matches("./");
    if cleaned.is_empty() || cleaned.split('/').any(|seg| seg == "..") {
        anyhow::bail!("[JIT_LESSONS_INVALID_PATH] `{raw}`");
    }
    Ok(cleaned.to_string())
}

fn normalize_anchor_path(raw: &str) -> String {
    let without_sym = raw.trim().split("::").next().unwrap_or("").trim();
    let norm = without_sym.replace('\\', "/");
    let stripped = match norm.rsplit_once(':') {
        Some((head, tail)) if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) => head,
        _ => norm.as_str(),
    };
    stripped.trim_start_matches("./").to_ascii_lowercase()
}

fn score_jit_lesson_for_path(
    entry: &JitLessonEntry,
    norm_lower: &str,
    basename: &str,
    crate_name: Option<&str>,
    dir_prefix: Option<&str>,
) -> u8 {
    let mut best = 0u8;
    for anchor in &entry.anchors {
        let a = normalize_anchor_path(anchor);
        if a.is_empty() {
            continue;
        }
        let exact_or_basename = a == norm_lower
            || norm_lower.ends_with(&format!("/{a}"))
            || a.ends_with(&format!("/{norm_lower}"))
            || (!basename.is_empty() && (a == basename || a.ends_with(&format!("/{basename}"))));
        if exact_or_basename {
            best = best.max(3);
            continue;
        }
        if crate_name.is_some_and(|c| {
            a == c || a.contains(&format!("crates/{c}/")) || a.starts_with(&format!("{c}/"))
        }) {
            best = best.max(2);
            continue;
        }
        if dir_prefix.is_some_and(|d| !d.is_empty() && (a == d || a.starts_with(&format!("{d}/"))))
        {
            best = best.max(1);
        }
    }
    best
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct JitScopedQueryRow {
    lesson_id: String,
    title: String,
    rule_text: String,
    #[serde(default)]
    source_anchors: Vec<String>,
    effectiveness_score: f64,
}

/// Builds the PostgreSQL query loading active (`VALID`) lessons together with their explicit
/// `effectiveness_score` for test verification (`REQ-WT78B-03`).
#[cfg(test)]
fn build_scoped_jit_lessons_with_effectiveness_sql(project_id: &str, limit: usize) -> String {
    let esc_proj = project_id.replace('\'', "''");
    let capped = limit.clamp(1, 200);
    format!(
        "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text FROM (\
            SELECT l.lesson_id, l.title, l.rule_text, \
                   COALESCE(l.source_anchors, ARRAY[]::text[]) AS source_anchors, \
                   COALESCE(l.effectiveness_score, 0.0)::double precision AS effectiveness_score \
            FROM harness.lessons_learned l \
            WHERE l.validity_state = 'VALID' AND (l.project_id = '{esc_proj}' OR l.project_id = 'shared') \
            ORDER BY l.effectiveness_score DESC, l.lesson_id ASC \
            LIMIT {capped}\
         ) t;"
    )
}

/// Builds the anchor-qualified PostgreSQL query for `--jit-lessons <path> [--limit N]`:
/// evaluates all `VALID` anchored lessons across the full candidate set, computes the exact
/// 3-tier module-path anchor score (`exact/basename=3 > crate=2 > dir_prefix=1`), excludes
/// non-matching (`anchor_tier = 0`) rows, and applies `LIMIT` ONLY AFTER qualification and
/// `(anchor_tier DESC, effectiveness_score DESC, lesson_id ASC)` ordering (`REQ-WT78B-03`).
pub fn build_anchor_qualified_jit_lessons_sql(
    project_id: &str,
    target_path: &str,
    limit: usize,
) -> Result<String> {
    let norm = validate_jit_target_path(target_path)?;
    if !(1..=5).contains(&limit) {
        anyhow::bail!("[JIT_LESSONS_INVALID_LIMIT] Limit must be in 1..=5, got `{limit}`.");
    }
    let esc_proj = project_id.replace('\'', "''");
    let norm_lower = norm.to_ascii_lowercase();
    let esc_norm = norm_lower.replace('\'', "''");
    let basename = norm_lower.rsplit('/').next().unwrap_or("");
    let esc_base = basename.replace('\'', "''");
    let crate_name = norm_lower
        .strip_prefix("crates/")
        .and_then(|rest| rest.split('/').next())
        .filter(|c| !c.is_empty());
    let dir_prefix = norm_lower
        .rsplit_once('/')
        .map(|(d, _)| d)
        .filter(|d| !d.is_empty());

    let mut tier3_cond = format!(
        "a = '{esc_norm}' OR right('{esc_norm}', length(a) + 1) = '/' || a OR right(a, length('/{esc_norm}')) = '/{esc_norm}'"
    );
    if !basename.is_empty() {
        tier3_cond.push_str(&format!(
            " OR a = '{esc_base}' OR right(a, length('/{esc_base}')) = '/{esc_base}'"
        ));
    }
    let tier2_branch = match crate_name {
        Some(c) => {
            let esc_c = c.replace('\'', "''");
            format!(
                " WHEN a = '{esc_c}' OR strpos(a, 'crates/{esc_c}/') > 0 OR left(a, length('{esc_c}/')) = '{esc_c}/' THEN 2"
            )
        }
        None => String::new(),
    };
    let tier1_branch = match dir_prefix {
        Some(d) => {
            let esc_d = d.replace('\'', "''");
            format!(" WHEN a = '{esc_d}' OR left(a, length('{esc_d}/')) = '{esc_d}/' THEN 1")
        }
        None => String::new(),
    };

    Ok(format!(
        "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text FROM (\
         SELECT q.lesson_id, q.title, q.rule_text, q.source_anchors, q.effectiveness_score \
         FROM (\
         SELECT l.lesson_id, l.title, l.rule_text, \
         COALESCE(l.source_anchors, ARRAY[]::text[]) AS source_anchors, \
         COALESCE(l.effectiveness_score, 0.0)::double precision AS effectiveness_score, \
         COALESCE((\
         SELECT MAX(CASE WHEN a = '' THEN 0 WHEN {tier3_cond} THEN 3{tier2_branch}{tier1_branch} ELSE 0 END) \
         FROM unnest(COALESCE(l.source_anchors, ARRAY[]::text[])) AS raw_a \
         CROSS JOIN LATERAL (\
         SELECT lower(regexp_replace(regexp_replace(replace(btrim(split_part(btrim(raw_a), '::', 1)), E'\\\\', '/'), ':[0-9]+$', ''), '^(\\./)+', '')) AS a\
         ) norm), 0) AS anchor_tier \
         FROM harness.lessons_learned l \
         WHERE l.validity_state = 'VALID' \
         AND (l.project_id = '{esc_proj}' OR l.project_id = 'shared') \
         AND cardinality(COALESCE(l.source_anchors, ARRAY[]::text[])) > 0\
         ) q WHERE q.anchor_tier > 0 \
         ORDER BY q.anchor_tier DESC, q.effectiveness_score DESC, q.lesson_id ASC LIMIT {limit}) t;"
    ))
}

/// Ranks `VALID` `(lesson, effectiveness_score)` pairs by SPEC 3-tier anchor, `effectiveness DESC`, `lesson_id ASC` (`REQ-WT78B-03`, `L5_FAIL_CLOSED`).
pub fn select_module_scoped_jit_lessons_by_effectiveness(
    lessons: &[(JitLessonEntry, f64)],
    target_path: &str,
    limit: usize,
) -> Result<Vec<JitLessonEntry>> {
    let norm = validate_jit_target_path(target_path)?;
    if !(1..=5).contains(&limit) {
        anyhow::bail!("[JIT_LESSONS_INVALID_LIMIT] Limit must be in 1..=5, got `{limit}`.");
    }
    let norm_lower = norm.to_ascii_lowercase();
    let basename = norm_lower.rsplit('/').next().unwrap_or("");
    let crate_name = norm_lower
        .strip_prefix("crates/")
        .and_then(|rest| rest.split('/').next())
        .filter(|c| !c.is_empty());
    let dir_prefix = norm_lower
        .rsplit_once('/')
        .map(|(d, _)| d)
        .filter(|d| !d.is_empty());

    let mut scored: Vec<(u8, f64, &JitLessonEntry)> = Vec::new();
    for (entry, effectiveness) in lessons {
        if !effectiveness.is_finite() {
            anyhow::bail!(
                "[JIT_LESSONS_INVALID_EFFECTIVENESS] Non-finite effectiveness_score `{effectiveness}` for lesson `{}` (`L5_FAIL_CLOSED`).",
                entry.lesson_id
            );
        }
        let tier = score_jit_lesson_for_path(entry, &norm_lower, basename, crate_name, dir_prefix);
        if tier > 0 {
            scored.push((tier, *effectiveness, entry));
        }
    }
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.lesson_id.cmp(&b.2.lesson_id))
    });
    Ok(scored
        .into_iter()
        .take(limit)
        .map(|(_, _, entry)| entry.clone())
        .collect())
}

/// Ranks `VALID` JIT lessons by 3-tier module anchor + input effectiveness order, capped to `1..=5` (`REQ-WT78B-03`).
pub fn select_module_scoped_jit_lessons(
    lessons: &[JitLessonEntry],
    target_path: &str,
    limit: usize,
) -> Result<Vec<JitLessonEntry>> {
    let total = lessons.len();
    let weighted: Vec<(JitLessonEntry, f64)> = lessons
        .iter()
        .enumerate()
        .map(|(idx, entry)| (entry.clone(), total.saturating_sub(idx) as f64))
        .collect();
    select_module_scoped_jit_lessons_by_effectiveness(&weighted, target_path, limit)
}

/// On-demand CLI handler for `--jit-lessons <path> [--limit N]` (`REQ-WT78B-03`).
pub fn handle_jit_lessons_for_path_cli(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    target_path: &str,
    limit: usize,
) -> Result<Vec<JitLessonEntry>> {
    let norm = validate_jit_target_path(target_path)?;
    if !(1..=5).contains(&limit) {
        anyhow::bail!("[JIT_LESSONS_INVALID_LIMIT] Limit must be in 1..=5, got `{limit}`.");
    }
    let (candidate_count, selected) = if store.backend == StateBackend::Postgres {
        let sql = build_anchor_qualified_jit_lessons_sql(&config.repo.project_id, &norm, limit)?;
        let raw = store.pg.exec_sql(&sql).with_context(|| {
            format!(
                "[JIT_LESSONS_DB_FAILED] PG :{} `{}`",
                store.pg.cfg.port, config.repo.project_id
            )
        })?;
        let rows: Vec<JitScopedQueryRow> = serde_json::from_str(raw.trim())
            .with_context(|| format!("[JIT_LESSONS_PARSE_FAILED] PG :{}", store.pg.cfg.port))?;
        let scored_candidates: Vec<(JitLessonEntry, f64)> = rows
            .into_iter()
            .map(|r| {
                (
                    JitLessonEntry {
                        lesson_id: r.lesson_id,
                        title: r.title,
                        rule_summary: r.rule_text,
                        anchors: r.source_anchors,
                    },
                    r.effectiveness_score,
                )
            })
            .collect();
        let selected =
            select_module_scoped_jit_lessons_by_effectiveness(&scored_candidates, &norm, limit)?;
        (scored_candidates.len(), selected)
    } else {
        let fallback_rows = crate::learning_loop_engine::fetch_jit_lessons(
            store,
            &config.repo.project_id,
            &norm,
            crate::learning_loop_engine::MAX_JIT_CANDIDATES,
        )?;
        let selected = select_module_scoped_jit_lessons(&fallback_rows, &norm, limit)?;
        (fallback_rows.len(), selected)
    };
    println!(
        "📚 [JIT_LESSONS] path=`{norm}` | returned={}/{candidate_count} (limit={limit})",
        selected.len()
    );
    for entry in &selected {
        let anchors = if entry.anchors.is_empty() {
            "-".to_string()
        } else {
            entry.anchors.join(", ")
        };
        println!(
            "  - [{}] {} | {} (anchors: {})",
            entry.lesson_id, entry.title, entry.rule_summary, anchors
        );
    }
    Ok(selected)
}

fn extract_bracketed_symptom_tag(symptom: &str) -> Option<String> {
    let start = symptom.find('[')?;
    let rest = &symptom[start + 1..];
    let end = rest.find(']')?;
    let tag = rest[..end].trim();
    if tag.is_empty()
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':')
    {
        return None;
    }
    Some(tag.to_string())
}

/// Backfills missing `detected_stage`/`root_cause_bucket` for `wt_id` using explicit gate/quality prefixes and `[TAG]` (`REQ-WT78B-01`).
pub fn backfill_wt_defect_stages_and_buckets_scoped(
    defects: &mut [crate::domain::DefectRegistryEntry],
    wt_id: &str,
    gate_root_cause_prefix: &str,
    quality_root_cause_prefix: &str,
) -> bool {
    let mut updated = false;
    for d in defects {
        if d.wt_id == wt_id
            && (d
                .detected_stage
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
                || d.root_cause_bucket
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(str::is_empty))
        {
            let is_gate = if d.root_cause.starts_with(gate_root_cause_prefix) {
                true
            } else if d.root_cause.starts_with(quality_root_cause_prefix) {
                false
            } else {
                eprintln!(
                    "⚠️ [DEFECT_STAGE_BACKFILL_UNKNOWN_SCOPE] `{}` (`{}`): unknown prefix",
                    d.wt_id, d.failure_signature_hash
                );
                continue;
            };
            let Some(tag) = extract_bracketed_symptom_tag(&d.symptom) else {
                eprintln!(
                    "⚠️ [DEFECT_STAGE_BACKFILL_MISSING_TAG] `{}` (`{}`): missing [TAG]",
                    d.wt_id, d.failure_signature_hash
                );
                continue;
            };
            if crate::telemetry_soak_gate::stamp_audit_defect_stage_and_bucket(d, is_gate, &tag) {
                updated = true;
            }
        }
    }
    updated
}

#[cfg(test)]
fn backfill_wt_defect_stages_and_buckets(
    defects: &mut [crate::domain::DefectRegistryEntry],
    wt_id: &str,
    gate_root_cause_prefix: &str,
) -> bool {
    backfill_wt_defect_stages_and_buckets_scoped(
        defects,
        wt_id,
        gate_root_cause_prefix,
        "Quality gate ",
    )
}

/// Atomically syncs `wt_defects` to PG `harness.defect_registry` before JSON write and refreshes `defects_logged` (`REQ-WT78B-01`).
pub fn persist_and_sync_wt_defects(
    repo_root: &Path,
    wt_id: &str,
    all_defects: &[crate::domain::DefectRegistryEntry],
    wt_defects: &[crate::domain::DefectRegistryEntry],
) -> Result<()> {
    let cfg = HarnessRuntimeConfig::for_repo_root(repo_root.to_path_buf());
    let has_store =
        cfg.state_backend == StateBackend::Postgres || cfg.repo.main_state_json_path().exists();
    if has_store && cfg.state_backend == StateBackend::Postgres && !wt_defects.is_empty() {
        let store = StateStore::new(&cfg);
        let mut batch = String::from("BEGIN;\n");
        for defect in wt_defects {
            batch.push_str(&crate::pg_store::build_sync_defect_registry_sql(
                &cfg.repo.project_id,
                defect,
            ));
            batch.push('\n');
        }
        batch.push_str("COMMIT;\n");
        store.pg.exec_sql_batch(&batch).with_context(|| {
            format!("[DEFECT_REGISTRY_PG_SYNC_FAILED] `{wt_id}` PG sync failed")
        })?;
    }
    crate::pg_store::save_defect_registry(repo_root, all_defects)?;
    if has_store {
        let store = StateStore::new(&cfg);
        let cards = store.load_cards()?;
        if let Some(mut card) = cards.into_iter().find(|c| c.wt_id == wt_id)
            && card.defects_logged != wt_defects.len()
        {
            card.defects_logged = wt_defects.len();
            store.upsert_card(&card)?;
        }
    }
    Ok(())
}

/// Resolves per-file mutation cache file under `<repo_root>/.harness/mutation_per_file_cache_<wt_slug>.json`.
pub fn resolve_per_file_mutation_cache_path(repo_root: &Path, wt_id: &str) -> Option<PathBuf> {
    let wt_slug = wt_id
        .trim()
        .to_ascii_lowercase()
        .replace(|c: char| !c.is_ascii_alphanumeric(), "");
    if wt_slug.is_empty() {
        return None;
    }
    Some(
        repo_root
            .join(".harness")
            .join(format!("mutation_per_file_cache_{wt_slug}.json")),
    )
}

/// Best-effort removal of per-file mutation cache file (`L5_FAIL_CLOSED`).
pub fn clear_per_file_mutation_cache(cache_path: Option<&Path>) {
    if let Some(p) = cache_path
        && p.exists()
        && let Err(err) = fs::remove_file(p)
    {
        eprintln!(
            "⚠️ [PER_FILE_MUTATION_CACHE_CLEAR_WARN] Failed removing `{}`: {err}",
            p.display()
        );
    }
}

/// Collects sorted repo-relative paths of regular files under `dir`, optionally skipping `target/` (`REQ-WT72-04`).
pub fn collect_sorted_regular_files_under(
    repo_root: &Path,
    dir: &Path,
    skip_target: bool,
    out: &mut BTreeSet<String>,
) -> Result<()> {
    collect_sorted_files_matching(repo_root, dir, false, false, skip_target, out)
}

fn collect_sorted_files_matching(
    repo_root: &Path,
    dir: &Path,
    only_tests_dirs: bool,
    in_tests_dir: bool,
    skip_target: bool,
    out: &mut BTreeSet<String>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if ft.is_dir() {
            if skip_target && name == "target" {
                continue;
            }
            let next_in_tests = in_tests_dir || name == "tests";
            collect_sorted_files_matching(
                repo_root,
                &path,
                only_tests_dirs,
                next_in_tests,
                skip_target,
                out,
            )?;
        } else if ft.is_file() && (!only_tests_dirs || in_tests_dir) {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
    Ok(())
}

/// Computes SHA-256 fingerprint over Cargo manifests, lockfile, toolchain, nextest/cargo config,
/// SSOT baseline, AND all `crates/*/tests/**` integration test files (`REQ-WT72-04`).
pub fn compute_workspace_env_fingerprint_sha256(
    repo_root: &Path,
    control_plane_root: &Path,
) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut feed = |tag: &[u8], payload: &[u8]| {
        hasher.update((tag.len() as u64).to_le_bytes());
        hasher.update(tag);
        hasher.update((payload.len() as u64).to_le_bytes());
        hasher.update(payload);
    };
    feed(
        b"ENV_SCHEMA",
        PER_FILE_MUTATION_CACHE_SCHEMA_VERSION.as_bytes(),
    );
    let baseline_rel = "harness/config/lint_ssot_baseline.toml";
    let baseline_abs =
        resolve_control_plane_policy_file(repo_root, control_plane_root, baseline_rel);
    for (rel, abs) in [
        ("Cargo.toml", repo_root.join("Cargo.toml")),
        ("Cargo.lock", repo_root.join("Cargo.lock")),
        ("rust-toolchain.toml", repo_root.join("rust-toolchain.toml")),
        (
            ".config/nextest.toml",
            repo_root.join(".config/nextest.toml"),
        ),
        (baseline_rel, baseline_abs),
    ] {
        feed(b"ROOT", rel.as_bytes());
        if abs.symlink_metadata().is_ok() {
            let bytes = fs::read(&abs)?;
            feed(b"PRESENT", &bytes);
        } else {
            feed(b"ABSENT", b"");
        }
    }
    let mut extra = BTreeSet::new();
    let cargo_dir = repo_root.join(".cargo");
    if cargo_dir.is_dir() {
        collect_sorted_files_matching(repo_root, &cargo_dir, false, false, false, &mut extra)?;
    }
    let crates_dir = repo_root.join("crates");
    if crates_dir.is_dir() {
        collect_sorted_files_matching(repo_root, &crates_dir, true, false, true, &mut extra)?;
    }
    for rel in extra {
        let bytes = fs::read(repo_root.join(&rel))?;
        feed(b"EXTRA_PATH", rel.as_bytes());
        feed(b"EXTRA_BYTES", &bytes);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Loads persisted per-file mutation cache if schema and `wt_id` match (`L5_FAIL_CLOSED`).
pub fn load_per_file_mutation_cache(
    cache_path: &Path,
    expected_wt_id: &str,
) -> Option<PerFileMutationCache> {
    let raw = fs::read_to_string(cache_path).ok()?;
    let cache: PerFileMutationCache = serde_json::from_str(&raw).ok()?;
    if cache.schema_version != PER_FILE_MUTATION_CACHE_SCHEMA_VERSION
        || cache.wt_id != expected_wt_id
    {
        return None;
    }
    Some(cache)
}

/// Atomically persists per-file mutation cache (`REQ-WT72-04`).
pub fn save_per_file_mutation_cache(cache_path: &Path, cache: &PerFileMutationCache) -> Result<()> {
    if let Some(parent) = cache_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let payload = serde_json::to_string_pretty(cache)?;
    write_file_atomic(cache_path, payload.as_bytes())
}

/// Incremental per-file mutation plan for `mutation_freeze_gate.rs` (`REQ-WT72-04`).
#[derive(Debug, Clone)]
pub struct IncrementalMutationPlan {
    /// Cached entries proven unchanged, zero-missed, and decoupled from changed files.
    pub reusable_entries: Vec<PerFileMutationEntry>,
    /// Subset of `touched_rs` that MUST be mutated live in this run.
    pub files_to_mutate: Vec<String>,
    /// Filtered unified diff covering only `files_to_mutate`.
    pub incremental_diff_patch: String,
    /// Current SHA-256 digests per touched file blob.
    pub blob_hashes: BTreeMap<String, String>,
    /// Current SHA-256 digests per touched file diff hunk.
    pub hunk_hashes: BTreeMap<String, String>,
    /// Current workspace env SHA-256 fingerprint.
    pub workspace_env_sha256: String,
}

/// Builds an incremental per-file mutation plan; falls back fail-closed to full `touched_rs` on any ambiguity (`REQ-WT72-04`).
pub fn plan_incremental_per_file_mutation(
    repo_root: &Path,
    control_plane_root: &Path,
    wt_id: &str,
    touched_rs: &[String],
    diff_patch: &str,
    no_cache_override: bool,
) -> Result<IncrementalMutationPlan> {
    let workspace_env_sha256 =
        compute_workspace_env_fingerprint_sha256(repo_root, control_plane_root)?;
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

    let cached_map = if no_cache_override {
        BTreeMap::new()
    } else {
        resolve_per_file_mutation_cache_path(repo_root, wt_id)
            .and_then(|p| load_per_file_mutation_cache(&p, wt_id))
            .map(|c| c.entries)
            .unwrap_or_default()
    };

    let (reusable, mut files_to_mutate) = select_reusable_per_file_entries(
        touched_rs,
        &cached_map,
        &blob_hashes,
        &hunk_hashes,
        &sources,
        &workspace_env_sha256,
    );

    if reusable.is_empty() || files_to_mutate.is_empty() {
        return Ok(IncrementalMutationPlan {
            reusable_entries: Vec::new(),
            files_to_mutate: touched_rs.to_vec(),
            incremental_diff_patch: diff_patch.to_string(),
            blob_hashes,
            hunk_hashes,
            workspace_env_sha256,
        });
    }

    let mut incremental_diff = String::new();
    files_to_mutate.sort();
    for rel in &files_to_mutate {
        let Some(section) = split.get(rel) else {
            // Fail-closed: if any changed file lacks a diff hunk section, fall back to full diff.
            return Ok(IncrementalMutationPlan {
                reusable_entries: Vec::new(),
                files_to_mutate: touched_rs.to_vec(),
                incremental_diff_patch: diff_patch.to_string(),
                blob_hashes,
                hunk_hashes,
                workspace_env_sha256,
            });
        };
        incremental_diff.push_str(section);
    }

    Ok(IncrementalMutationPlan {
        reusable_entries: reusable,
        files_to_mutate,
        incremental_diff_patch: incremental_diff,
        blob_hashes,
        hunk_hashes,
        workspace_env_sha256,
    })
}

/// Per-file raw outcome counts extracted from `mutants.out/outcomes.json` (`REQ-WT72-04`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PerFileRawCounts {
    /// Caught mutants.
    pub caught: usize,
    /// Timed-out mutants.
    pub timeout: usize,
    /// Missed mutants.
    pub missed: usize,
    /// Unviable mutants.
    pub unviable: usize,
}

/// Extracts per-file outcome counts from `cargo-mutants` `outcomes.json` under `out_dir` (`REQ-WT72-04`).
pub fn extract_per_file_counts_from_mutants_out(
    out_dir: &Path,
) -> Result<BTreeMap<String, PerFileRawCounts>> {
    let nested = out_dir.join("mutants.out").join("outcomes.json");
    let direct = out_dir.join("outcomes.json");
    let path = if nested.is_file() {
        nested
    } else if direct.is_file() {
        direct
    } else {
        return Ok(BTreeMap::new());
    };
    let raw = fs::read_to_string(&path)?;
    parse_per_file_counts_from_outcomes_str(&raw)
}

/// Pure parser extracting per-file outcome counts from `outcomes.json` text (`REQ-WT72-04`).
pub fn parse_per_file_counts_from_outcomes_str(
    outcomes_json: &str,
) -> Result<BTreeMap<String, PerFileRawCounts>> {
    let root: serde_json::Value = serde_json::from_str(outcomes_json)?;
    let arr = root
        .get("outcomes")
        .and_then(|v| v.as_array())
        .or_else(|| root.as_array())
        .ok_or_else(|| anyhow::anyhow!("Missing `outcomes` array in outcomes.json"))?;
    let mut map: BTreeMap<String, PerFileRawCounts> = BTreeMap::new();
    for item in arr {
        let Some(mutant) = item.get("scenario").and_then(|s| s.get("Mutant")) else {
            continue;
        };
        let Some(file) = mutant.get("file").and_then(|v| v.as_str()) else {
            continue;
        };
        let norm = file.trim().replace('\\', "/");
        let summary = item
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let c = map.entry(norm).or_default();
        match summary {
            "CaughtMutant" => c.caught += 1,
            "Timeout" => c.timeout += 1,
            "MissedMutant" => c.missed += 1,
            "Unviable" => c.unviable += 1,
            _ => {}
        }
    }
    Ok(map)
}

/// Merges Pass 1 per-file counts with targeted Pass 2 fallback counts (`REQ-WT72-04`).
pub fn merge_pass1_and_pass2_per_file_counts(
    pass1: &BTreeMap<String, PerFileRawCounts>,
    pass2: &BTreeMap<String, PerFileRawCounts>,
) -> BTreeMap<String, PerFileRawCounts> {
    let mut merged = pass1.clone();
    for (file, p2) in pass2 {
        let entry = merged.entry(file.clone()).or_default();
        let newly_killed = p2.caught.saturating_add(p2.timeout).min(entry.missed);
        let add_caught = p2.caught.min(newly_killed);
        let add_timeout = newly_killed.saturating_sub(add_caught);
        entry.caught = entry.caught.saturating_add(add_caught);
        entry.timeout = entry.timeout.saturating_add(add_timeout);
        entry.missed = entry.missed.saturating_sub(newly_killed);
    }
    merged
}

/// Builds and persists updated [`PerFileMutationCache`] after a passing mutation run (`REQ-WT72-04`).
pub fn persist_passing_per_file_mutation_cache(
    repo_root: &Path,
    wt_id: &str,
    plan: &IncrementalMutationPlan,
    fresh_counts: &BTreeMap<String, PerFileRawCounts>,
) -> Result<()> {
    let Some(cache_path) = resolve_per_file_mutation_cache_path(repo_root, wt_id) else {
        return Ok(());
    };
    let mut entries: BTreeMap<String, PerFileMutationEntry> = BTreeMap::new();
    for reused in &plan.reusable_entries {
        entries.insert(reused.relative_path.clone(), reused.clone());
    }
    for rel in &plan.files_to_mutate {
        let norm = rel.trim().replace('\\', "/");
        let (Some(blob), Some(hunk), Some(cnt)) = (
            plan.blob_hashes.get(&norm),
            plan.hunk_hashes.get(&norm),
            fresh_counts.get(&norm),
        ) else {
            continue;
        };
        let total_viable = cnt
            .caught
            .saturating_add(cnt.timeout)
            .saturating_add(cnt.missed);
        if total_viable == 0 || cnt.missed > 0 {
            continue;
        }
        entries.insert(
            norm.clone(),
            PerFileMutationEntry {
                relative_path: norm,
                file_blob_sha256: blob.clone(),
                diff_hunk_sha256: hunk.clone(),
                workspace_env_sha256: plan.workspace_env_sha256.clone(),
                total_viable,
                caught: cnt.caught,
                timeout: cnt.timeout,
                missed: cnt.missed,
                unviable: cnt.unviable,
                safety_branch_missed_count: 0,
            },
        );
    }
    if entries.is_empty() {
        return Ok(());
    }
    let cache = PerFileMutationCache {
        schema_version: PER_FILE_MUTATION_CACHE_SCHEMA_VERSION.to_string(),
        wt_id: wt_id.to_string(),
        entries,
    };
    save_per_file_mutation_cache(&cache_path, &cache)
}

/// Extracts per-file mutation counts without silent `.unwrap_or_default()` (`L5_FAIL_CLOSED`).
pub fn extract_per_file_counts_safe(out_dir: &Path) -> BTreeMap<String, PerFileRawCounts> {
    match extract_per_file_counts_from_mutants_out(out_dir) {
        Ok(counts) => counts,
        Err(err) => {
            eprintln!(
                "⚠️ [PER_FILE_MUTATION_COUNTS_READ_WARN] Unable to read per-file outcomes from `{}`: {err}",
                out_dir.display()
            );
            BTreeMap::new()
        }
    }
}

/// Merges Pass 2 per-file counts from `out_dir` into `pass1_counts` (`REQ-WT72-04`).
pub fn merge_pass2_per_file_counts_safe(
    out_dir: &Path,
    pass1_counts: &mut BTreeMap<String, PerFileRawCounts>,
) {
    let p2_counts = extract_per_file_counts_safe(out_dir);
    *pass1_counts = merge_pass1_and_pass2_per_file_counts(pass1_counts, &p2_counts);
}

/// Merges reusable cached per-file mutation counts into a fresh `MutationGateEvaluation` (`REQ-WT72-04`).
pub fn apply_per_file_reusable_merge(
    plan: &IncrementalMutationPlan,
    eval: &mut crate::mutation_freeze_gate::MutationOutcomeEvaluation,
    required_threshold: f64,
) {
    if plan.reusable_entries.is_empty() {
        return;
    }
    let merged = harness_core_pure::policy_graduation::merge_per_file_cached_and_fresh_eval(
        &plan.reusable_entries,
        eval.caught,
        eval.timeout,
        eval.missed,
        eval.unviable,
    );
    eval.total_viable = merged.total_viable;
    eval.caught = merged.caught;
    eval.timeout = merged.timeout;
    eval.missed = merged.missed;
    eval.unviable = merged.unviable;
    eval.kill_rate = merged.kill_rate;
    eval.required_threshold = required_threshold;
    eval.timeout_saturated = crate::mutation_freeze_gate::is_timeout_saturated(
        eval.caught,
        eval.timeout,
        eval.total_viable,
    );
}

/// Evaluates Stage 1 declarative `ast-grep` rules and returns halt banner `(title, details)` on violation/error (`REQ-WT72-02`).
pub fn verify_ast_rules_stage1_halt_details(
    repo_root: &Path,
    modified_files: &[String],
) -> Option<(&'static str, Vec<String>)> {
    match verify_ast_rules_stage1(repo_root, modified_files) {
        Ok(violations) if !violations.is_empty() => {
            let details = violations
                .iter()
                .take(8)
                .map(|v| {
                    format!(
                        "[{}] {}:{} -> {} | Remediation: {}",
                        v.rule_id, v.relative_path, v.line, v.message, v.remediation_hint
                    )
                })
                .collect();
            Some(("STAGE 1 - DECLARATIVE AST POLICY VIOLATION", details))
        }
        Ok(_) => match verify_anti_resurrection_stage1(repo_root, None) {
            Ok(vs) if !vs.is_empty() => Some((
                "STAGE 1 - ANTI-RESURRECTION TOMBSTONE VIOLATION",
                vs.iter()
                    .take(8)
                    .map(|v| {
                        format!(
                            "[ANTI_RESURRECTION] {}:{} references retired {} `{}` (retired in `{}`) -> use `{}`",
                            v.file_path, v.line_number, v.tombstone_status.as_sql_str(), v.tombstone_node_key, v.retired_wt, v.replacement_hint
                        )
                    })
                    .collect(),
            )),
            Ok(_) => None,
            Err(e) => Some(("STAGE 1 - ANTI-RESURRECTION GATE ERROR", vec![e.to_string()])),
        },
        Err(err) => Some((
            "STAGE 1 - DECLARATIVE AST POLICY GATE ERROR",
            vec![err.to_string()],
        )),
    }
}

/// Shift-Left Stage 2 `TRACE_<WT>.md` accountability footer & honesty check (`REQ-WT72-05`).
pub fn append_stage2_trace_shift_left_findings(
    repo_root: &Path,
    wt_id: &str,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    let wt_slug_trace = wt_id.replace('-', "");
    let trace_file_name = format!("TRACE_{wt_slug_trace}.md");
    let trace_file_path = repo_root.join("docs").join("traces").join(&trace_file_name);
    if !trace_file_path.is_file() {
        return Ok(());
    }
    let mut trace_errors = Vec::new();
    crate::quality_audit::audit_trace_file(repo_root, wt_id, &mut trace_errors)?;
    let partial_report = AuditFindingsReport {
        wt_id: wt_id.to_string(),
        head_tree_oid: String::new(),
        terminal_verdict: String::new(),
        blocked_count: 0,
        unverified_count: findings
            .iter()
            .filter(|f| f.severity == FindingSeverity::Unverified)
            .count(),
        degraded_count: findings
            .iter()
            .filter(|f| f.severity == FindingSeverity::Degraded)
            .count(),
        verified_count: 0,
        findings: Vec::new(),
    };
    let defects_logged = crate::pg_store::try_load_defect_registry(repo_root)
        .map(|entries| {
            entries
                .iter()
                .filter(|e| e.wt_id.eq_ignore_ascii_case(wt_id))
                .count()
        })
        .unwrap_or(0);
    let trace_raw = fs::read_to_string(&trace_file_path)?;
    crate::universal_gates::audit_trace_honesty(
        &trace_file_name,
        &trace_raw,
        defects_logged,
        &partial_report,
        &mut trace_errors,
    );
    for err in trace_errors {
        let rule_id = if let Some(rest) = err.strip_prefix('[')
            && let Some((tag, _)) = rest.split_once(']')
        {
            tag.split(':').next().unwrap_or(tag).trim().to_string()
        } else {
            "TRACE_SHIFT_LEFT_VIOLATION".to_string()
        };
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id,
            location: format!("docs/traces/{trace_file_name}"),
            message: err,
            waiver_ticket: None,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tmp(tag: &str) -> Result<PathBuf> {
        let p = std::env::temp_dir().join(format!(
            "nrh_wt72_ast_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&p)?;
        Ok(p)
    }

    #[test]
    fn test_wt72_ast_policy_gate_tricorder_and_per_file_cache() -> Result<()> {
        // 1. Live ast-grep declarative rule evaluation (production caught, #[cfg(test)] ignored)
        let dir = mk_tmp("live_ast")?;
        fs::create_dir_all(dir.join(AST_RULES_REL_DIR))?;
        fs::create_dir_all(dir.join("crates/demo/src"))?;

        let rule_yaml = [
            "id: no-silent-ok-unwrap-or-default",
            "language: Rust",
            "severity: error",
            "message: \"Forbidden silent .ok().unwrap_or_default() in production Rust code.\"",
            "note: \"Replace .ok().unwrap_or_default() with explicit Result propagation (?).\"",
            "metadata:",
            "  remediation_hint: \"Replace .ok().unwrap_or_default() with explicit Result propagation (?).\"",
            "  must_match:",
            "    - \"fn bad(x: Result<i32, ()>) -> i32 { x.ok().unwrap_or_default() }\"",
            "  must_not_match:",
            "    - \"fn good(x: Result<i32, ()>) -> Result<i32, ()> { x }\"",
            "rule:",
            "  pattern: $EXPR.ok().unwrap_or_default()",
            "",
        ]
        .join("\n");
        fs::write(
            dir.join(AST_RULES_REL_DIR)
                .join("no_silent_ok_unwrap_or_default.yml"),
            &rule_yaml,
        )?;
        // Non-yaml file & directory ending in .yml must be ignored by discover_ast_rule_files
        fs::write(dir.join(AST_RULES_REL_DIR).join("README.txt"), "ignore me")?;
        fs::create_dir_all(dir.join(AST_RULES_REL_DIR).join("nested_dir.yml"))?;
        let discovered = discover_ast_rule_files(&dir)?;
        assert_eq!(discovered.len(), 1);
        assert!(discovered[0].ends_with("no_silent_ok_unwrap_or_default.yml"));
        fs::write(
            dir.join("crates/demo/src/lib.rs"),
            "pub fn bad_single(x: Result<i32, ()>) -> i32 {\n    x.ok().unwrap_or_default()\n}\npub fn bad_multi(x: Result<i32, ()>) -> i32 {\n    x\n        .ok()\n        .unwrap_or_default()\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok_in_test() {\n        let _ = Ok::<i32, ()>(1).ok().unwrap_or_default();\n    }\n}\n",
        )?;

        let mut findings = Vec::new();
        evaluate_ast_policy_rules(&dir, &mut findings)?;
        let blocked: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.severity == FindingSeverity::Blocked)
            .collect();
        assert_eq!(
            blocked.len(),
            2,
            "Expected exactly 2 production matches (ignoring #[cfg(test)]), got: {blocked:?}"
        );
        assert!(blocked[0].message.contains("Remediation:"));
        assert!(
            !findings
                .iter()
                .any(|f| f.rule_id == "AST_POLICY_RULES_PASSED"),
            "Dirty repo must NOT emit AST_POLICY_RULES_PASSED: {findings:?}"
        );

        // Stage 1 check catches modified crates/*.rs and ignores existing non-crates .rs or non-.rs paths
        fs::create_dir_all(dir.join("docs"))?;
        fs::write(
            dir.join("docs/demo.rs"),
            "pub fn doc_bad(x: Result<i32, ()>) -> i32 { x.ok().unwrap_or_default() }\n",
        )?;
        let stage1 = verify_ast_rules_stage1(&dir, &["crates/demo/src/lib.rs".to_string()])?;
        assert_eq!(stage1.len(), 2);
        let stage1_ignored = verify_ast_rules_stage1(
            &dir,
            &[
                "docs/demo.rs".to_string(),
                "crates/demo/Cargo.toml".to_string(),
            ],
        )?;
        assert!(stage1_ignored.is_empty());

        // Stage 1 halt details helper (dirty -> Some with exact banner; clean -> None; invalid rule -> ERROR banner)
        let halt_dirty =
            verify_ast_rules_stage1_halt_details(&dir, &["crates/demo/src/lib.rs".to_string()])
                .ok_or_else(|| anyhow::anyhow!("dirty file must produce Stage 1 halt details"))?;
        assert_eq!(halt_dirty.0, "STAGE 1 - DECLARATIVE AST POLICY VIOLATION");
        assert_eq!(halt_dirty.1.len(), 2);
        assert!(halt_dirty.1[0].contains("no-silent-ok-unwrap-or-default"));

        // Tricorder MUST reject missing must_match or missing must_not_match
        let missing_neg = "id: r1\nlanguage: Rust\nseverity: error\nmessage: m\nnote: h\nmetadata:\n  must_match:\n    - \"fn a() {}\"\nrule:\n  pattern: fn a() {}\n";
        assert!(
            run_tricorder_ast_rule_verification(&dir, missing_neg)
                .err()
                .is_some_and(|e| e.to_string().contains("TRICORDER_FIXTURES_REQUIRED"))
        );
        let missing_pos = "id: r2\nlanguage: Rust\nseverity: error\nmessage: m\nnote: h\nmetadata:\n  must_not_match:\n    - \"fn b() {}\"\nrule:\n  pattern: fn a() {}\n";
        assert!(
            run_tricorder_ast_rule_verification(&dir, missing_pos)
                .err()
                .is_some_and(|e| e.to_string().contains("TRICORDER_FIXTURES_REQUIRED"))
        );

        // Tricorder MUST report false positives while bad production code exists
        let tricorder_dirty = run_tricorder_ast_rule_verification(&dir, &rule_yaml)?;
        assert_eq!(tricorder_dirty.repo_false_positives.len(), 2);

        // Clean production code -> 0 violations, Stage 1 halt None, and Tricorder PASS
        fs::write(
            dir.join("crates/demo/src/lib.rs"),
            "pub fn good(x: Result<i32, ()>) -> Result<i32, ()> { x }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok_in_test() { let _ = Ok::<i32, ()>(1).ok().unwrap_or_default(); }\n}\n",
        )?;
        assert!(
            verify_ast_rules_stage1_halt_details(&dir, &["crates/demo/src/lib.rs".to_string()])
                .is_none()
        );
        let mut clean_findings = Vec::new();
        evaluate_ast_policy_rules(&dir, &mut clean_findings)?;
        assert!(
            clean_findings
                .iter()
                .any(|f| f.rule_id == "AST_POLICY_RULES_PASSED")
                && clean_findings
                    .iter()
                    .all(|f| f.severity == FindingSeverity::Verified),
            "Clean repo must pass AST policy rules: {clean_findings:?}"
        );

        // synthesize_candidate_ast_yaml branch coverage
        let mk_cand = |sym: &str, rem: &str| RuleGraduationCandidate {
            proposed_rule_id: "GRAD-TEST".to_string(),
            defect_class: "test".to_string(),
            distinct_wt_ids: vec!["WT-1".to_string()],
            occurrence_count: 2,
            sample_symptom: sym.to_string(),
            sample_remedy: rem.to_string(),
            recommended_gate_type: "harness_invariants.json::forbidden_patterns".to_string(),
            target_left_stage: "STAGE_1_PRE_COMMIT".to_string(),
            upgrade_lane: "HOT_POLICY_NOW".to_string(),
            remediation_hint: String::new(),
            linked_lesson_ids: Vec::new(),
        };
        let (_, y_ok_split) =
            synthesize_candidate_ast_yaml(&mk_cand("chained .ok() with unwrap_or_default", ""))?;
        assert!(y_ok_split.contains(concat!("$EXPR", ".ok()", ".unwrap_or_default()")));
        let (_, y_uod) = synthesize_candidate_ast_yaml(&mk_cand("uses unwrap_or_default", ""))?;
        assert!(y_uod.contains("pattern: $EXPR.unwrap_or_default()"));
        let (_, y_unwrap_paren) = synthesize_candidate_ast_yaml(&mk_cand("calls unwrap()", ""))?;
        assert!(y_unwrap_paren.contains("pattern: $EXPR.unwrap()"));
        let (_, y_unwrap_word) = synthesize_candidate_ast_yaml(&mk_cand("bare unwrap panic", ""))?;
        assert!(y_unwrap_word.contains("pattern: $EXPR.unwrap()"));
        assert!(
            synthesize_candidate_ast_yaml(&mk_cand("unrecognized custom issue", ""))
                .err()
                .is_some_and(|e| e
                    .to_string()
                    .contains("PROMOTE_POLICY_NEEDS_EXPLICIT_PATTERN"))
        );

        let tricorder_clean = run_tricorder_ast_rule_verification(&dir, &rule_yaml)?;
        assert!(tricorder_clean.repo_false_positives.is_empty());
        assert_eq!(tricorder_clean.positive_fixtures_passed, 1);
        assert_eq!(tricorder_clean.negative_fixtures_passed, 1);

        // --promote-policy CLI: rejects COMPILED_ENGINE_NEXT, succeeds on clean HOT_POLICY_NOW
        fs::create_dir_all(dir.join("docs/reports"))?;
        fs::write(
            dir.join("docs/reports/rule_graduation_candidates.json"),
            r#"{"schema_version":"1.0.0","project_id":"demo","candidate_count":2,"candidates":[
                {"proposed_rule_id":"GRAD-COMP","defect_class":"late_footer","distinct_wt_ids":["WT-1","WT-2"],"occurrence_count":2,"sample_symptom":"missing footer","sample_remedy":"shift left","recommended_gate_type":"semantic_gates_or_structural_test","target_left_stage":"STAGE_2_LOCAL_AUDIT","upgrade_lane":"COMPILED_ENGINE_NEXT","remediation_hint":"compile in next NRH","linked_lesson_ids":[]},
                {"proposed_rule_id":"GRAD-HOT","defect_class":"silent_ok","distinct_wt_ids":["WT-1","WT-2"],"occurrence_count":3,"sample_symptom":"uses unwrap_or_default","sample_remedy":"propagate Result","recommended_gate_type":"harness_invariants.json::forbidden_patterns","target_left_stage":"STAGE_1_PRE_COMMIT","upgrade_lane":"HOT_POLICY_NOW","remediation_hint":"use ?","linked_lesson_ids":[]}
            ]}"#,
        )?;
        let repo = RepoContext::from_repo_root(dir.clone());
        let err_comp = handle_promote_policy_cli(&repo, "GRAD-COMP", None, false)
            .err()
            .ok_or_else(|| anyhow::anyhow!("COMPILED_ENGINE_NEXT must fail closed"))?;
        assert!(
            err_comp
                .to_string()
                .contains("PROMOTE_POLICY_COMPILED_ENGINE_ONLY")
        );
        let promoted_path = handle_promote_policy_cli(&repo, "GRAD-HOT", None, false)?;
        assert!(promoted_path.is_file());

        // 2. Per-file mutation cache plan, parse, merge, clear & persist
        let cache_p = resolve_per_file_mutation_cache_path(&dir, "WT-72")
            .ok_or_else(|| anyhow::anyhow!("valid WT id yields cache path"))?;
        assert!(cache_p.ends_with("mutation_per_file_cache_wt72.json"));
        assert!(resolve_per_file_mutation_cache_path(&dir, "---").is_none());

        // collect_sorted_files_matching with only_tests_dirs=true filters strictly to tests/
        fs::create_dir_all(dir.join("crates/demo/tests"))?;
        fs::create_dir_all(dir.join("crates/demo/target"))?;
        fs::write(dir.join("crates/demo/tests/integ.rs"), "// integ\n")?;
        fs::write(dir.join("crates/demo/target/ignored.rs"), "// ignore\n")?;
        let mut only_tests = BTreeSet::new();
        collect_sorted_files_matching(
            &dir,
            &dir.join("crates"),
            true,
            false,
            true,
            &mut only_tests,
        )?;
        assert!(only_tests.contains("crates/demo/tests/integ.rs"));
        assert!(!only_tests.contains("crates/demo/src/lib.rs"));
        assert!(!only_tests.contains("crates/demo/target/ignored.rs"));

        let diff = "diff --git a/crates/demo/src/a.rs b/crates/demo/src/a.rs\n--- a/crates/demo/src/a.rs\n+++ b/crates/demo/src/a.rs\n@@ -1 +1 @@\n-1\n+2\ndiff --git a/crates/demo/src/b.rs b/crates/demo/src/b.rs\n--- a/crates/demo/src/b.rs\n+++ b/crates/demo/src/b.rs\n@@ -1 +1 @@\n-3\n+4\n";
        fs::write(dir.join("Cargo.toml"), "[workspace]\n")?;
        let env_fp1 = compute_workspace_env_fingerprint_sha256(&dir, &dir)?;
        assert_eq!(env_fp1.len(), 64);
        assert!(env_fp1.chars().all(|c| c.is_ascii_hexdigit()));
        fs::write(dir.join("Cargo.toml"), "[workspace]\n# bump\n")?;
        let env_fp2 = compute_workspace_env_fingerprint_sha256(&dir, &dir)?;
        assert_ne!(env_fp1, env_fp2);
        fs::write(dir.join("Cargo.toml"), "[workspace]\n")?;
        fs::write(
            dir.join("crates/demo/src/a.rs"),
            "pub fn a() -> i32 { 2 }\n",
        )?;
        fs::write(
            dir.join("crates/demo/src/b.rs"),
            "pub fn b() -> i32 { 4 }\n",
        )?;
        let touched = vec![
            "crates/demo/src/a.rs".to_string(),
            "crates/demo/src/b.rs".to_string(),
        ];
        let plan1 = plan_incremental_per_file_mutation(&dir, &dir, "WT-72", &touched, diff, false)?;
        assert!(plan1.reusable_entries.is_empty());
        assert_eq!(plan1.files_to_mutate.len(), 2);

        // parse_per_file_counts_from_outcomes_str + extract_per_file_counts_from_mutants_out/safe (all 4 outcomes)
        let outcomes = r#"{"outcomes":[
            {"scenario":"Baseline","summary":"Success"},
            {"scenario":{"Mutant":{"file":"crates/demo/src/a.rs"}},"summary":"CaughtMutant"},
            {"scenario":{"Mutant":{"file":"crates/demo/src/b.rs"}},"summary":"CaughtMutant"},
            {"scenario":{"Mutant":{"file":"crates/demo/src/b.rs"}},"summary":"Timeout"},
            {"scenario":{"Mutant":{"file":"crates/demo/src/c.rs"}},"summary":"MissedMutant"},
            {"scenario":{"Mutant":{"file":"crates/demo/src/c.rs"}},"summary":"MissedMutant"},
            {"scenario":{"Mutant":{"file":"crates/demo/src/c.rs"}},"summary":"Unviable"},
            {"scenario":{"Mutant":{"file":"crates/demo/src/c.rs"}},"summary":"Unviable"}
        ]}"#;
        let out_dir_p1 = dir.join("tmp_mut_out_p1");
        fs::create_dir_all(out_dir_p1.join("mutants.out"))?;
        fs::write(out_dir_p1.join("mutants.out/outcomes.json"), outcomes)?;
        let parsed_disk = extract_per_file_counts_from_mutants_out(&out_dir_p1)?;
        assert_eq!(parsed_disk["crates/demo/src/c.rs"].missed, 2);
        assert_eq!(parsed_disk["crates/demo/src/c.rs"].unviable, 2);
        let safe_disk = extract_per_file_counts_safe(&out_dir_p1);
        assert_eq!(safe_disk["crates/demo/src/b.rs"].caught, 1);
        assert_eq!(safe_disk["crates/demo/src/b.rs"].timeout, 1);

        // persist_passing_per_file_mutation_cache skips missed > 0 or total_viable == 0
        let mut counts_with_missed = parsed_disk.clone();
        counts_with_missed.insert(
            "crates/demo/src/a.rs".to_string(),
            PerFileRawCounts {
                caught: 1,
                timeout: 0,
                missed: 1,
                unviable: 0,
            },
        );
        persist_passing_per_file_mutation_cache(&dir, "WT-72", &plan1, &counts_with_missed)?;
        let loaded_partial = load_per_file_mutation_cache(&cache_p, "WT-72")
            .ok_or_else(|| anyhow::anyhow!("cache must load for WT-72"))?;
        assert!(
            !loaded_partial.entries.contains_key("crates/demo/src/a.rs"),
            "file with missed > 0 must NOT be persisted"
        );
        assert!(loaded_partial.entries.contains_key("crates/demo/src/b.rs"));
        assert!(
            load_per_file_mutation_cache(&cache_p, "WT-99").is_none(),
            "wrong wt_id must fail closed"
        );
        let bad_schema = fs::read_to_string(&cache_p)?
            .replace(PER_FILE_MUTATION_CACHE_SCHEMA_VERSION, "bad_schema_v0");
        let bad_schema_p = dir.join(".harness/bad_schema.json");
        fs::write(&bad_schema_p, bad_schema)?;
        assert!(load_per_file_mutation_cache(&bad_schema_p, "WT-72").is_none());

        // Persist clean counts for BOTH a.rs and b.rs
        persist_passing_per_file_mutation_cache(&dir, "WT-72", &plan1, &parsed_disk)?;

        // When BOTH files are unchanged (files_to_mutate empty), plan falls back fail-closed to full touched
        let plan_all_cached =
            plan_incremental_per_file_mutation(&dir, &dir, "WT-72", &touched, diff, false)?;
        assert!(plan_all_cached.reusable_entries.is_empty());
        assert_eq!(plan_all_cached.files_to_mutate, touched);

        // Modify ONLY a.rs -> b.rs must be reused and incremental diff contains only a.rs!
        fs::write(
            dir.join("crates/demo/src/a.rs"),
            "pub fn a() -> i32 { 99 }\n",
        )?;
        let diff2 = "diff --git a/crates/demo/src/a.rs b/crates/demo/src/a.rs\n--- a/crates/demo/src/a.rs\n+++ b/crates/demo/src/a.rs\n@@ -1 +1 @@\n-1\n+99\ndiff --git a/crates/demo/src/b.rs b/crates/demo/src/b.rs\n--- a/crates/demo/src/b.rs\n+++ b/crates/demo/src/b.rs\n@@ -1 +1 @@\n-3\n+4\n";
        let plan2 =
            plan_incremental_per_file_mutation(&dir, &dir, "WT-72", &touched, diff2, false)?;
        assert_eq!(plan2.reusable_entries.len(), 1);
        assert_eq!(
            plan2.reusable_entries[0].relative_path,
            "crates/demo/src/b.rs"
        );
        assert_eq!(plan2.files_to_mutate, vec!["crates/demo/src/a.rs"]);
        assert!(plan2.incremental_diff_patch.contains("a.rs"));
        assert!(!plan2.incremental_diff_patch.contains("b.rs"));

        // clear_per_file_mutation_cache removes the cache file
        assert!(cache_p.exists());
        clear_per_file_mutation_cache(Some(&cache_p));
        assert!(!cache_p.exists());

        // Merge Pass 1 + Pass 2 counts
        let mut p1 = BTreeMap::new();
        p1.insert(
            "crates/demo/src/a.rs".to_string(),
            PerFileRawCounts {
                caught: 2,
                timeout: 0,
                missed: 1,
                unviable: 0,
            },
        );
        let mut p2 = BTreeMap::new();
        p2.insert(
            "crates/demo/src/a.rs".to_string(),
            PerFileRawCounts {
                caught: 1,
                timeout: 0,
                missed: 0,
                unviable: 0,
            },
        );
        let m = merge_pass1_and_pass2_per_file_counts(&p1, &p2);
        assert_eq!(m["crates/demo/src/a.rs"].caught, 3);
        assert_eq!(m["crates/demo/src/a.rs"].missed, 0);

        let out_dir_p2 = dir.join("tmp_mut_out_p2");
        fs::create_dir_all(out_dir_p2.join("mutants.out"))?;
        fs::write(
            out_dir_p2.join("mutants.out/outcomes.json"),
            r#"{"outcomes":[{"scenario":{"Mutant":{"file":"crates/demo/src/a.rs"}},"summary":"CaughtMutant"}]}"#,
        )?;
        merge_pass2_per_file_counts_safe(&out_dir_p2, &mut p1);
        assert_eq!(p1["crates/demo/src/a.rs"].caught, 3);
        assert_eq!(p1["crates/demo/src/a.rs"].missed, 0);

        // Invalid YAML triggers Stage 1 gate error banner
        fs::write(
            dir.join(AST_RULES_REL_DIR).join("broken.yml"),
            "not valid yaml line",
        )?;
        let halt_err =
            verify_ast_rules_stage1_halt_details(&dir, &["crates/demo/src/lib.rs".to_string()])
                .ok_or_else(|| anyhow::anyhow!("broken YAML must produce Stage 1 error banner"))?;
        assert_eq!(halt_err.0, "STAGE 1 - DECLARATIVE AST POLICY GATE ERROR");

        // filter_production_matches MUST fail closed on uncanonicalizable repo_root or matched file
        let dummy_spec = parse_ast_rule_yaml(&rule_yaml).map_err(anyhow::Error::msg)?;
        let missing_root = dir.join("does_not_exist_root");
        assert!(
            filter_production_matches(&missing_root, &dummy_spec, Vec::new())
                .err()
                .is_some_and(|e| e.to_string().contains("AST_POLICY_CANONICALIZE_FAILED"))
        );
        let phantom_match = AstGrepRawMatch {
            file: "crates/demo/src/nonexistent_non_rs.txt".to_string(),
            rule_id: "r".to_string(),
            message: "m".to_string(),
            text: "t".to_string(),
            range: AstGrepRange {
                start: AstGrepRangePos { line: 0 },
            },
        };
        assert!(
            filter_production_matches(&dir, &dummy_spec, vec![phantom_match])
                .err()
                .is_some_and(|e| e.to_string().contains("AST_POLICY_CANONICALIZE_FAILED"))
        );
        // Missing crates/ directory fails closed across filter_production_matches, evaluate_ast_policy_rules, and Tricorder
        let no_crates_dir = mk_tmp("no_crates_root")?;
        assert!(
            filter_production_matches(&no_crates_dir, &dummy_spec, Vec::new())
                .err()
                .is_some_and(|e| e.to_string().contains("AST_POLICY_CRATES_DIR_INVALID"))
        );
        fs::create_dir_all(no_crates_dir.join(AST_RULES_REL_DIR))?;
        fs::write(
            no_crates_dir
                .join(AST_RULES_REL_DIR)
                .join("no_silent_ok_unwrap_or_default.yml"),
            &rule_yaml,
        )?;
        let mut missing_crates_findings = Vec::new();
        evaluate_ast_policy_rules(&no_crates_dir, &mut missing_crates_findings)?;
        assert!(missing_crates_findings.iter().any(|f| {
            f.severity == FindingSeverity::Blocked && f.rule_id == "AST_POLICY_CRATES_DIR_MISSING"
        }));
        assert!(
            run_tricorder_ast_rule_verification(&no_crates_dir, &rule_yaml)
                .err()
                .is_some_and(|e| e.to_string().contains("TRICORDER_CRATES_DIR_MISSING"))
        );
        // Existing file outside canonical repo_root fails closed
        let outside_file = no_crates_dir.join("outside.rs");
        fs::write(&outside_file, "pub fn outside() {}\n")?;
        let outside_match = AstGrepRawMatch {
            file: outside_file.to_string_lossy().to_string(),
            rule_id: "r".to_string(),
            message: "m".to_string(),
            text: "t".to_string(),
            range: AstGrepRange {
                start: AstGrepRangePos { line: 0 },
            },
        };
        assert!(
            filter_production_matches(&dir, &dummy_spec, vec![outside_match])
                .err()
                .is_some_and(|e| e.to_string().contains("AST_POLICY_OUTSIDE_REPO_ROOT"))
        );
        // Existing file inside repo_root but outside crates/ (docs/demo.rs) fails closed
        let non_crates_match = AstGrepRawMatch {
            file: "docs/demo.rs".to_string(),
            rule_id: "r".to_string(),
            message: "m".to_string(),
            text: "t".to_string(),
            range: AstGrepRange {
                start: AstGrepRangePos { line: 0 },
            },
        };
        assert!(
            filter_production_matches(&dir, &dummy_spec, vec![non_crates_match])
                .err()
                .is_some_and(|e| e.to_string().contains("AST_POLICY_OUTSIDE_CRATES_SCOPE"))
        );
        // Empty file, empty ruleId, or empty message in ast-grep JSON output MUST fail closed (zero synthesis)
        let empty_file_match = AstGrepRawMatch {
            file: "  ".to_string(),
            rule_id: "r".to_string(),
            message: "m".to_string(),
            text: "t".to_string(),
            range: AstGrepRange {
                start: AstGrepRangePos { line: 0 },
            },
        };
        assert!(
            filter_production_matches(&dir, &dummy_spec, vec![empty_file_match])
                .err()
                .is_some_and(|e| e.to_string().contains("AST_GREP_JSON_INVALID"))
        );
        let empty_rule_id_match = AstGrepRawMatch {
            file: "crates/demo/src/lib.rs".to_string(),
            rule_id: "   ".to_string(),
            message: "m".to_string(),
            text: "t".to_string(),
            range: AstGrepRange {
                start: AstGrepRangePos { line: 0 },
            },
        };
        assert!(
            filter_production_matches(&dir, &dummy_spec, vec![empty_rule_id_match])
                .err()
                .is_some_and(|e| e.to_string().contains("AST_GREP_JSON_INVALID"))
        );
        let empty_msg_match = AstGrepRawMatch {
            file: "crates/demo/src/lib.rs".to_string(),
            rule_id: "no-silent-ok-unwrap-or-default".to_string(),
            message: "".to_string(),
            text: "t".to_string(),
            range: AstGrepRange {
                start: AstGrepRangePos { line: 0 },
            },
        };
        assert!(
            filter_production_matches(&dir, &dummy_spec, vec![empty_msg_match])
                .err()
                .is_some_and(|e| e.to_string().contains("AST_GREP_JSON_INVALID"))
        );
        // Unrecognized upgrade_lane in rule_graduation_candidates.json fails closed
        let bad_lane_dir = mk_tmp("bad_lane")?;
        fs::create_dir_all(bad_lane_dir.join("docs/reports"))?;
        fs::write(
            bad_lane_dir.join("docs/reports/rule_graduation_candidates.json"),
            r#"{"candidates":[{"proposed_rule_id":"GRAD-BAD-LANE","defect_class":"x","distinct_wt_ids":["WT-1"],"occurrence_count":2,"sample_symptom":"unwrap","sample_remedy":"fix","recommended_gate_type":"ast_rules::x","target_left_stage":"STAGE_1","upgrade_lane":"BOGUS_LANE","remediation_hint":"fix","linked_lesson_ids":[]}]}"#,
        )?;
        let bad_lane_ctx = crate::config::RepoContext {
            repo_root: bad_lane_dir.clone(),
            main_root: bad_lane_dir.clone(),
            project_id: "harness-flow".to_string(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: bad_lane_dir.clone(),
            harness_flow_root: bad_lane_dir.clone(),
            nautilus_rust_root: bad_lane_dir.clone(),
            vault_root: bad_lane_dir.clone(),
        };
        assert!(
            handle_promote_policy_cli(&bad_lane_ctx, "GRAD-BAD-LANE", None, true)
                .err()
                .is_some_and(|e| e.to_string().contains("PROMOTE_POLICY_LANE_INVALID"))
        );
        if let Err(err) = fs::remove_dir_all(&bad_lane_dir) {
            eprintln!("cleanup warn: {err}");
        }
        if let Err(err) = fs::remove_dir_all(&no_crates_dir) {
            eprintln!("cleanup warn: {err}");
        }

        // Removing `configs/gates/ast_rules` in a repo with `crates/` (or emptying it / replacing with a file) MUST fail closed
        fs::remove_dir_all(dir.join(AST_RULES_REL_DIR))?;
        let mut missing_rules_dir_findings = Vec::new();
        evaluate_ast_policy_rules(&dir, &mut missing_rules_dir_findings)?;
        assert!(missing_rules_dir_findings.iter().any(|f| {
            f.severity == FindingSeverity::Blocked && f.rule_id == "AST_RULE_DIR_MISSING"
        }));
        assert!(
            verify_ast_rules_stage1(&dir, &["crates/demo/src/lib.rs".to_string()])
                .err()
                .is_some_and(|e| e.to_string().contains("AST_RULE_DIR_MISSING"))
        );

        fs::create_dir_all(dir.join(AST_RULES_REL_DIR))?;
        let mut empty_rules_dir_findings = Vec::new();
        evaluate_ast_policy_rules(&dir, &mut empty_rules_dir_findings)?;
        assert!(empty_rules_dir_findings.iter().any(|f| {
            f.severity == FindingSeverity::Blocked && f.rule_id == "AST_RULE_DIR_EMPTY"
        }));

        fs::remove_dir_all(dir.join(AST_RULES_REL_DIR))?;
        fs::write(dir.join(AST_RULES_REL_DIR), "not-a-dir")?;
        let mut invalid_rules_dir_findings = Vec::new();
        evaluate_ast_policy_rules(&dir, &mut invalid_rules_dir_findings)?;
        assert!(invalid_rules_dir_findings.iter().any(|f| {
            f.severity == FindingSeverity::Blocked && f.rule_id == "AST_RULE_DIR_INVALID"
        }));

        // Minimal non-Rust dir without `crates/` or `configs/gates/` returns empty cleanly
        let bare_dir = mk_tmp("bare_non_rust")?;
        assert!(discover_ast_rule_files(&bare_dir)?.is_empty());
        let mut bare_findings = Vec::new();
        evaluate_ast_policy_rules(&bare_dir, &mut bare_findings)?;
        assert!(bare_findings.is_empty());
        if let Err(err) = fs::remove_dir_all(&bare_dir) {
            eprintln!("cleanup warn: {err}");
        }

        // Verify safe extractor & apply_per_file_reusable_merge
        let empty_counts = extract_per_file_counts_safe(&dir.join("missing_out_dir"));
        assert!(empty_counts.is_empty());
        let mut merged_eval = crate::mutation_freeze_gate::MutationOutcomeEvaluation {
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
            baseline_ok: true,
            baseline_skipped: false,
            timeout_saturated: false,
        };
        apply_per_file_reusable_merge(&plan2, &mut merged_eval, 0.85);
        assert_eq!(merged_eval.total_viable, 4);
        assert_eq!(merged_eval.caught, 3);
        assert_eq!(merged_eval.timeout, 1);
        assert!((merged_eval.kill_rate - 1.0).abs() < 1e-9);

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt72_stage2_shift_left_trace_honesty_and_footer_gate() -> Result<()> {
        let dir = mk_tmp("trace_shift_left")?;
        fs::create_dir_all(dir.join("docs/traces"))?;
        let trace_path = dir.join("docs/traces/TRACE_WT72.md");

        // Case 1: Incomplete ACCOUNTABILITY_FOOTER (missing RISKS) -> BLOCKED
        let incomplete_trace = [
            "## [DECISIONS]",
            "- Decided to implement shift-left trace check.",
            "## [DEFECTS_AND_BUGS_FIXED]",
            "- None.",
            "## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]",
            "- 1 pass.",
            "## [FRICTION_TAGS]",
            "- None.",
            "## [LESSON_CANDIDATES]",
            "- Shift-left validation prevents late close-prepare rejects.",
            "## [ACCOUNTABILITY_FOOTER]",
            "- SKIPPED: None",
            "- UNCHECKED: None",
        ]
        .join("\n");
        fs::write(&trace_path, &incomplete_trace)?;
        let mut findings1 = Vec::new();
        append_stage2_trace_shift_left_findings(&dir, "WT-72", &mut findings1)?;
        assert!(
            findings1.iter().any(|f| {
                f.severity == FindingSeverity::Blocked
                    && f.message.contains("ACCOUNTABILITY_FOOTER_INCOMPLETE")
                    && f.message.contains("RISKS")
            }),
            "Expected missing RISKS in ACCOUNTABILITY_FOOTER to block: {findings1:?}"
        );

        // Case 2: Dishonest `SKIPPED: None` + `UNCHECKED: None` while UNVERIFIED finding exists -> BLOCKED
        let dishonest_trace = format!("{incomplete_trace}\n- RISKS: Low\n");
        fs::write(&trace_path, &dishonest_trace)?;
        let mut findings2 = vec![AuditFinding {
            severity: FindingSeverity::Unverified,
            rule_id: "SYNTHETIC_UNVERIFIED".to_string(),
            location: "crates/demo/src/lib.rs".to_string(),
            message: "synthetic unverified check".to_string(),
            waiver_ticket: None,
        }];
        append_stage2_trace_shift_left_findings(&dir, "WT-72", &mut findings2)?;
        assert!(
            findings2.iter().any(|f| {
                f.severity == FindingSeverity::Blocked
                    && f.message.contains("DISHONEST_TRACE_RECONCILIATION")
            }),
            "Expected dishonest SKIPPED/UNCHECKED=None with UNVERIFIED finding to block: {findings2:?}"
        );

        // Case 3: Complete & honest TRACE with 0 prior findings -> 0 new Blocked findings
        let mut findings3 = Vec::new();
        append_stage2_trace_shift_left_findings(&dir, "WT-72", &mut findings3)?;
        assert!(
            findings3.is_empty(),
            "Expected clean complete TRACE to pass with 0 findings: {findings3:?}"
        );

        // Case 3b: Complete & honest TRACE with 1 Verified finding -> 0 new Blocked findings
        let mut findings3b = vec![AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "SYNTHETIC_VERIFIED".to_string(),
            location: "crates/demo/src/lib.rs".to_string(),
            message: "synthetic verified check".to_string(),
            waiver_ticket: None,
        }];
        append_stage2_trace_shift_left_findings(&dir, "WT-72", &mut findings3b)?;
        assert_eq!(
            findings3b.len(),
            1,
            "Expected clean complete TRACE with Verified finding to add 0 Blocked findings: {findings3b:?}"
        );

        // Case 4: Degraded finding with SKIPPED/UNCHECKED=None -> MUST trigger DISHONEST_TRACE_RECONCILIATION
        let mut findings4 = vec![AuditFinding {
            severity: FindingSeverity::Degraded,
            rule_id: "SYNTHETIC_DEGRADED".to_string(),
            location: "crates/demo/src/lib.rs".to_string(),
            message: "synthetic degraded check".to_string(),
            waiver_ticket: None,
        }];
        append_stage2_trace_shift_left_findings(&dir, "WT-72", &mut findings4)?;
        assert!(
            findings4.iter().any(|f| {
                f.severity == FindingSeverity::Blocked
                    && f.message.contains("DISHONEST_TRACE_RECONCILIATION")
            }),
            "Expected dishonest TRACE with Degraded finding to block: {findings4:?}"
        );

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt72_ast_grep_version_probe_rejects_shadow_utils_sg() -> Result<()> {
        assert!(is_verified_ast_grep_version_output(
            true,
            b"ast-grep 0.51.4\n",
            b""
        ));
        assert!(is_verified_ast_grep_version_output(
            true,
            b"",
            b"AST-GREP 0.51.4\n"
        ));
        assert!(!is_verified_ast_grep_version_output(
            false,
            b"ast-grep 0.51.4\n",
            b""
        ));
        assert!(!is_verified_ast_grep_version_output(
            true,
            b"sg (shadow-utils) 4.13\n",
            b""
        ));
        assert!(!is_verified_ast_grep_version_output(
            true,
            b"",
            b"sg: unrecognized option '--rule'\n"
        ));
        let resolved = resolve_ast_grep_program()?;
        assert!(
            resolved == "ast-grep" || resolved == "sg",
            "unexpected resolved ast-grep program: {resolved}"
        );
        Ok(())
    }

    #[test]
    fn test_wt74b_downstream_governance_sync_parity() -> Result<()> {
        assert_eq!(AST_RULES_REL_DIR, ".agents/ast_rules");
        for ok in [
            ".agents/ast_rules/no_silent_ok_unwrap_or_default.yml",
            ".agents/ast_rules/custom_rule.yaml",
            r".agents\ast_rules\UPPER_RULE.YML",
            " .agents/ast_rules/trimmed.YAML ",
        ] {
            assert!(
                is_runtime_auto_synced_ast_rule_path(ok),
                "expected valid AST rule path: {ok}"
            );
            assert!(
                is_runtime_auto_synced_governance_path(ok),
                "expected valid governance path: {ok}"
            );
        }
        assert!(is_runtime_auto_synced_governance_path(
            ".agents/harness_runtime_lock.json"
        ));
        assert!(!is_runtime_auto_synced_ast_rule_path(
            ".agents/harness_runtime_lock.json"
        ));
        for bad in [
            "",
            ".agents/ast_rules/",
            ".agents/ast_rules/.yml",
            ".agents/ast_rules/.yaml",
            ".agents/ast_rules/nested/rule.yml",
            ".agents/ast_rules/../rules/escape.yml",
            ".agents/ast_rules/rule..bad.yml",
            ".agents/ast_rules/evil.rs",
            ".agents/rules/maker_checker_policy.md",
            "configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml",
        ] {
            assert!(
                !is_runtime_auto_synced_ast_rule_path(bad),
                "must reject invalid AST rule path: {bad}"
            );
            assert!(
                !is_runtime_auto_synced_governance_path(bad),
                "must reject invalid governance path: {bad}"
            );
        }

        let dir = mk_tmp("wt74b_perm_ast")?;
        fs::create_dir_all(dir.join(".agents/ast_rules/dir_as_file.yml"))?;
        let valid_yaml = concat!(
            "id: sample-rule\n",
            "language: Rust\n",
            "severity: error\n",
            "message: \"forbidden\"\n",
            "note: \"fix it\"\n",
            "rule:\n",
            "  pattern: foo()\n"
        );
        fs::write(dir.join(".agents/ast_rules/valid.yml"), valid_yaml)?;
        fs::write(dir.join(".agents/ast_rules/invalid.yml"), "id: broken\n")?;

        assert!(is_valid_runtime_auto_synced_ast_rule(
            &dir,
            ".agents/ast_rules/valid.yml"
        ));
        assert!(crate::universal_gates::is_permitted_system_artifact(
            &dir,
            ".agents/ast_rules/valid.yml",
            &["crates/**".to_string()]
        ));
        assert!(!is_valid_runtime_auto_synced_ast_rule(
            &dir,
            ".agents/ast_rules/invalid.yml"
        ));
        assert!(!crate::universal_gates::is_permitted_system_artifact(
            &dir,
            ".agents/ast_rules/invalid.yml",
            &["crates/**".to_string()]
        ));
        assert!(!is_valid_runtime_auto_synced_ast_rule(
            &dir,
            ".agents/ast_rules/missing.yml"
        ));
        assert!(!is_valid_runtime_auto_synced_ast_rule(
            &dir,
            ".agents/ast_rules/dir_as_file.yml"
        ));
        assert!(!is_valid_runtime_auto_synced_ast_rule(
            &dir,
            "configs/gates/ast_rules/valid.yml"
        ));

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_anti_resurrection_gate_and_stage1_fail_closed() -> Result<()> {
        let dir = mk_tmp("wt75b_anti_res")?;
        // 1. Missing tombstones file -> no-op pass (backward-compatible)
        assert!(load_tombstones_for_anti_resurrection(&dir)?.is_empty());
        let mut f_missing = Vec::new();
        evaluate_anti_resurrection_gate(&dir, Some(""), &mut f_missing)?;
        assert!(f_missing.is_empty());

        // 2. Corrupt tombstones JSON -> Fail-closed Blocked + Stage 1 Err
        fs::create_dir_all(dir.join("docs/architecture"))?;
        fs::write(
            dir.join(crate::architecture_db_sync::TOMBSTONES_JSON_REL_PATH),
            "{broken json",
        )?;
        let err_corrupt = load_tombstones_for_anti_resurrection(&dir)
            .unwrap_err()
            .to_string();
        assert!(
            err_corrupt.contains("TOMBSTONES_PARSE_FAILED"),
            "{err_corrupt}"
        );
        let mut f_corrupt = Vec::new();
        evaluate_anti_resurrection_gate(&dir, Some(""), &mut f_corrupt)?;
        assert_eq!(f_corrupt[0].severity, FindingSeverity::Blocked);
        assert_eq!(f_corrupt[0].rule_id, "ANTI_RESURRECTION_TOMBSTONES_INVALID");

        // 3. Valid tombstones JSON + resurrected SQL/Rust diff -> Blocked + Stage 1 violations
        let snap = harness_core_pure::architecture_ssot::ArchitectureSnapshot {
            schema_version: "living-ssot-v1".to_string(),
            project_id: "harness-flow".to_string(),
            commit_sha: "abc1234".to_string(),
            snapshot_hash: "0123456789abcdef".to_string(),
            nodes: vec![],
            edges: vec![],
            tombstones: vec![ArchivedTombstoneRecord {
                project_id: "harness-flow".to_string(),
                node_key: "pg5442:harness.buried_orders".to_string(),
                node_kind: harness_core_pure::architecture_ssot::NodeKind::DbTable,
                storage_engine: harness_core_pure::architecture_ssot::StorageEngine::Postgres5442,
                source_path: "sql/01_buried.sql".to_string(),
                status: harness_core_pure::architecture_ssot::NodeStatus::Superseded,
                retired_wt: "WT-65".to_string(),
                superseded_by_key: Some("pg5442:harness.live_orders".to_string()),
                replacement_source_path: None,
                archive_reason: Some("migrated".to_string()),
            }],
        };
        fs::write(
            dir.join(crate::architecture_db_sync::TOMBSTONES_JSON_REL_PATH),
            serde_json::to_string_pretty(&snap)?,
        )?;
        let bad_diff = concat!(
            "diff --git a/crates/nautilus-rust-harness/src/pg_store.rs b/crates/nautilus-rust-harness/src/pg_store.rs\n",
            "+++ b/crates/nautilus-rust-harness/src/pg_store.rs\n",
            "+let q = \"SELECT * FROM harness.buried_orders\";\n"
        );
        let mut f_bad = Vec::new();
        evaluate_anti_resurrection_gate(&dir, Some(bad_diff), &mut f_bad)?;
        assert_eq!(f_bad.len(), 1);
        assert_eq!(f_bad[0].severity, FindingSeverity::Blocked);
        assert_eq!(f_bad[0].rule_id, "ANTI_RESURRECTION_TOMBSTONE_VIOLATION");
        assert!(f_bad[0].message.contains("WT-65"));
        assert!(f_bad[0].message.contains("pg5442:harness.live_orders"));
        let s1_violations = verify_anti_resurrection_stage1(&dir, Some(bad_diff))?;
        assert_eq!(s1_violations.len(), 1);
        assert_eq!(
            s1_violations[0].tombstone_node_key,
            "pg5442:harness.buried_orders"
        );

        // 4. Clean diff (no buried tokens) -> Verified + Stage 1 empty
        let clean_diff = concat!(
            "diff --git a/crates/nautilus-rust-harness/src/pg_store.rs b/crates/nautilus-rust-harness/src/pg_store.rs\n",
            "+++ b/crates/nautilus-rust-harness/src/pg_store.rs\n",
            "+let q = \"SELECT * FROM harness.live_orders\";\n"
        );
        let mut f_ok = Vec::new();
        evaluate_anti_resurrection_gate(&dir, Some(clean_diff), &mut f_ok)?;
        assert_eq!(f_ok.len(), 1);
        assert_eq!(f_ok[0].severity, FindingSeverity::Verified);
        assert_eq!(f_ok[0].rule_id, "ANTI_RESURRECTION_GATE_PASSED");
        assert!(verify_anti_resurrection_stage1(&dir, Some(clean_diff))?.is_empty());

        // 5. End-to-end Stage 1 halt details against live git diff in temp repo
        let git_ok = |args: &[&str]| -> Result<()> {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .status()?;
            anyhow::ensure!(status.success(), "git {args:?} failed");
            Ok(())
        };
        git_ok(&["init"])?;
        git_ok(&["config", "user.email", "test@harness.local"])?;
        git_ok(&["config", "user.name", "Harness Test"])?;
        fs::create_dir_all(dir.join("crates/target/src"))?;
        fs::write(dir.join("crates/target/src/lib.rs"), "pub fn ok() {}\n")?;
        git_ok(&["add", "-A"])?;
        git_ok(&["commit", "-m", "init"])?;
        assert!(verify_ast_rules_stage1_halt_details(&dir, &[]).is_none());
        fs::write(
            dir.join("crates/target/src/lib.rs"),
            "pub fn ok() { let _q = \"SELECT * FROM harness.buried_orders\"; }\n",
        )?;
        let halt = verify_ast_rules_stage1_halt_details(&dir, &[])
            .context("expected Stage 1 Anti-Resurrection halt details")?;
        assert_eq!(halt.0, "STAGE 1 - ANTI-RESURRECTION TOMBSTONE VIOLATION");
        assert!(
            halt.1
                .iter()
                .any(|d| d.contains("pg5442:harness.buried_orders")),
            "got: {:?}",
            halt.1
        );

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_anti_resurrection_gate_blocks_non_file_tombstone_path() -> Result<()> {
        let dir = mk_tmp("wt75b_anti_res_nonfile")?;
        fs::create_dir_all(dir.join(crate::architecture_db_sync::TOMBSTONES_JSON_REL_PATH))?;
        let mut findings = Vec::new();
        evaluate_anti_resurrection_gate(&dir, Some(""), &mut findings)?;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, FindingSeverity::Blocked);
        assert_eq!(findings[0].rule_id, "ANTI_RESURRECTION_TOMBSTONES_INVALID");
        assert!(
            findings[0]
                .message
                .contains("ANTI_RESURRECTION_TOMBSTONES_STAT_FAILED"),
            "{}",
            findings[0].message
        );
        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt78b_promote_policy_dedup_and_module_scoped_jit_lessons() -> Result<()> {
        let dir = mk_tmp("wt78b_dedup_jit")?;
        fs::create_dir_all(dir.join(AST_RULES_REL_DIR))?;
        fs::create_dir_all(dir.join("crates/demo/src"))?;
        fs::write(
            dir.join("crates/demo/src/lib.rs"),
            "pub fn clean(x: Result<i32, ()>) -> Result<i32, ()> { x }\n",
        )?;
        let existing_rule = [
            "id: existing-no-unwrap",
            "language: Rust",
            "severity: error",
            "message: \"No unwrap\"",
            "note: \"Use ?\"",
            "metadata:",
            "  must_match:",
            "    - \"fn bad(x: Option<i32>) -> i32 { x.unwrap() }\"",
            "  must_not_match:",
            "    - \"fn good(x: Option<i32>) -> Option<i32> { x }\"",
            "rule:",
            "  pattern: $EXPR.unwrap()",
            "",
        ]
        .join("\n");
        fs::write(
            dir.join(AST_RULES_REL_DIR).join("existing_no_unwrap.yml"),
            &existing_rule,
        )?;
        let repo = RepoContext::from_repo_root(dir.clone());

        // 1. REQ-WT78B-02: Duplicate ID fails closed with PROMOTE_POLICY_DUPLICATE_RULE
        let dup_id_path = dir.join("dup_id.yml");
        fs::write(
            &dup_id_path,
            existing_rule.replace("pattern: $EXPR.unwrap()", "pattern: $EXPR.expect($MSG)"),
        )?;
        let err_id = handle_promote_policy_cli(&repo, "DUP-ID", dup_id_path.to_str(), true)
            .unwrap_err()
            .to_string();
        assert!(err_id.contains("PROMOTE_POLICY_DUPLICATE_RULE"), "{err_id}");

        // 2. REQ-WT78B-02: Different ID but identical trimmed pattern fails closed
        let dup_pat_path = dir.join("dup_pat.yml");
        fs::write(
            &dup_pat_path,
            existing_rule.replace("id: existing-no-unwrap", "id: different-id-same-pat"),
        )?;
        let err_pat = handle_promote_policy_cli(&repo, "DUP-PAT", dup_pat_path.to_str(), true)
            .unwrap_err()
            .to_string();
        assert!(
            err_pat.contains("PROMOTE_POLICY_DUPLICATE_RULE"),
            "{err_pat}"
        );

        // 3. REQ-WT78B-02: Single-TX atomic graduation SQL + staged publish rollback on PG error
        let sql = build_atomic_graduate_lessons_sql(
            &["HL-2".into(), "HL-1".into(), "HL-1".into()],
            "no_silent_ok",
        )?;
        assert!(sql.starts_with("BEGIN;\nDO $nrh_grad$"));
        assert!(sql.contains("WHERE lesson_id IN ('HL-1', 'HL-2')"));
        assert!(sql.contains("IF v_count <> 2 THEN"));
        assert!(sql.contains("RAISE EXCEPTION '[GRADUATE_ROW_COUNT_MISMATCH]"));
        assert!(sql.ends_with("COMMIT;\n"));
        assert!(
            build_atomic_graduate_lessons_sql(&[], "r1")
                .unwrap_err()
                .to_string()
                .contains("GRADUATE_INVALID")
        );
        for bad_rid in ["", "r\x00x", "r$nrh_grad$x"] {
            assert!(
                build_atomic_graduate_lessons_sql(&["HL-1".into()], bad_rid)
                    .unwrap_err()
                    .to_string()
                    .contains("GRADUATE_INVALID")
            );
        }
        for bad_lid in ["HL\x001", "HL$nrh_grad$1"] {
            assert!(
                build_atomic_graduate_lessons_sql(&[bad_lid.into()], "r1")
                    .unwrap_err()
                    .to_string()
                    .contains("GRADUATE_INVALID")
            );
        }
        let esc_sql = build_atomic_graduate_lessons_sql(&["L'1".into()], "r'1")?;
        assert!(esc_sql.contains("IN ('L''1')"));
        assert!(esc_sql.contains("GRADUATED_TO_GATE:r''1"));

        let staged_dest = dir.join(AST_RULES_REL_DIR).join("atomic_fail.yml");
        let err_evict = publish_promoted_rule_with_evictor(&staged_dest, "id: test\n", || {
            assert!(
                staged_dest.is_file(),
                "rule file must be published BEFORE PG graduation commits (zero post-commit rename window)"
            );
            anyhow::bail!("[PG_TX_ABORTED] simulated rollback")
        })
        .unwrap_err()
        .to_string();
        assert!(err_evict.contains("PG_TX_ABORTED"), "{err_evict}");
        assert!(
            !staged_dest.exists(),
            "rule file must NOT be published when PG graduation fails"
        );
        let leftover_staging: Vec<_> = fs::read_dir(dir.join(AST_RULES_REL_DIR))?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".staging."))
            .collect();
        assert!(
            leftover_staging.is_empty(),
            "staging temp file must be cleaned up on eviction failure"
        );

        let published_dest = dir.join(AST_RULES_REL_DIR).join("atomic_ok.yml");
        let evicted_n =
            publish_promoted_rule_with_evictor(&published_dest, "id: ok_rule\n", || Ok(2))?;
        assert_eq!(evicted_n, 2);
        assert_eq!(fs::read_to_string(&published_dest)?, "id: ok_rule\n");
        let mut evict_called_on_dup = false;
        let err_overwrite =
            publish_promoted_rule_with_evictor(&published_dest, "id: dup\n", || {
                evict_called_on_dup = true;
                Ok(1)
            })
            .unwrap_err()
            .to_string();
        assert!(
            err_overwrite.contains("PROMOTE_POLICY_DUPLICATE_RULE"),
            "{err_overwrite}"
        );
        assert!(
            !evict_called_on_dup,
            "PG eviction must never run when rule destination already exists"
        );

        // 4. REQ-WT78B-03: Strict 3-tier anchor ranking (exact > crate > dir > effectiveness) & zero-score exclusion
        let pool = vec![
            JitLessonEntry {
                lesson_id: "HL-GEN".into(),
                title: "ast_policy_gate.rs mentioned in text only".into(),
                rule_summary: "nautilus-rust-harness text match without module anchor".into(),
                anchors: vec!["docs/README.md".into()],
            },
            JitLessonEntry {
                lesson_id: "HL-CRATE".into(),
                title: "Crate rule".into(),
                rule_summary: "Keep module tight".into(),
                anchors: vec!["crates/nautilus-rust-harness/src/other.rs:10".into()],
            },
            JitLessonEntry {
                lesson_id: "HL-EXACT".into(),
                title: "Exact file rule".into(),
                rule_summary: "Validate AST dedup".into(),
                anchors: vec!["ast_policy_gate.rs:808".into()],
            },
        ];
        let ranked = select_module_scoped_jit_lessons(
            &pool,
            "crates/nautilus-rust-harness/src/ast_policy_gate.rs",
            2,
        )?;
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].lesson_id, "HL-EXACT");
        assert_eq!(ranked[1].lesson_id, "HL-CRATE");

        // Even with limit=5, zero-score text-only (HL-GEN) and unrelated lessons MUST be strictly excluded
        let full_pool = vec![
            pool[0].clone(),
            JitLessonEntry {
                lesson_id: "HL-UNRELATED".into(),
                title: "Unrelated crate".into(),
                rule_summary: "Different module".into(),
                anchors: vec!["crates/other-crate/src/foo.rs:12".into()],
            },
            JitLessonEntry {
                lesson_id: "HL-CRATE-HIGH".into(),
                title: "Crate rule high effectiveness".into(),
                rule_summary: "Keep module tight".into(),
                anchors: vec!["crates/nautilus-rust-harness/src/other.rs:10".into()],
            },
            JitLessonEntry {
                lesson_id: "HL-CRATE-LOW".into(),
                title: "Crate rule lower effectiveness".into(),
                rule_summary: "Secondary crate rule".into(),
                anchors: vec!["crates/nautilus-rust-harness/src/extra.rs:20".into()],
            },
            pool[2].clone(),
        ];
        let ranked_strict = select_module_scoped_jit_lessons(
            &full_pool,
            "crates/nautilus-rust-harness/src/ast_policy_gate.rs",
            5,
        )?;
        let ids: Vec<&str> = ranked_strict.iter().map(|e| e.lesson_id.as_str()).collect();
        assert_eq!(ids, vec!["HL-EXACT", "HL-CRATE-HIGH", "HL-CRATE-LOW"]);

        // Directory-prefix tier works for non-crate paths and excludes unrelated dirs
        let doc_pool = vec![
            JitLessonEntry {
                lesson_id: "HL-PLAN".into(),
                title: "Plan only".into(),
                rule_summary: "SPEC_WT78B text mention".into(),
                anchors: vec!["docs/plans/PLAN_WT78B.md".into()],
            },
            JitLessonEntry {
                lesson_id: "HL-DIR".into(),
                title: "Specs dir rule".into(),
                rule_summary: "Same directory prefix".into(),
                anchors: vec!["docs/specs/SPEC_OTHER.md".into()],
            },
            JitLessonEntry {
                lesson_id: "HL-SPEC-EXACT".into(),
                title: "Exact spec rule".into(),
                rule_summary: "Exact file".into(),
                anchors: vec!["docs/specs/SPEC_WT78B.md".into()],
            },
        ];
        let doc_ranked =
            select_module_scoped_jit_lessons(&doc_pool, "docs/specs/SPEC_WT78B.md", 5)?;
        let doc_ids: Vec<&str> = doc_ranked.iter().map(|e| e.lesson_id.as_str()).collect();
        assert_eq!(doc_ids, vec!["HL-SPEC-EXACT", "HL-DIR"]);

        // Unmatched path returns 0 lessons (never backfills with zero-score lessons)
        let none = select_module_scoped_jit_lessons(&pool, "crates/no-match/src/lib.rs", 5)?;
        assert!(none.is_empty());

        // Negative bounds: traversal, empty, absolute path, limit 0 and limit 6 fail closed
        for bad_path in ["", "   ", "../etc/passwd", "/abs/path.rs", "C:\\win\\a.rs"] {
            let err = select_module_scoped_jit_lessons(&pool, bad_path, 3)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("JIT_LESSONS_INVALID_PATH"),
                "bad_path={bad_path} err={err}"
            );
        }
        for bad_limit in [0usize, 6] {
            let err = select_module_scoped_jit_lessons(&pool, "crates/demo/src/lib.rs", bad_limit)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("JIT_LESSONS_INVALID_LIMIT"),
                "bad_limit={bad_limit} err={err}"
            );
        }

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt78b_pattern_dedup_extra_fields_jit_effectiveness_and_no_synthetic_tag() -> Result<()>
    {
        let dir = mk_tmp("wt78b_r3_p1s")?;
        fs::create_dir_all(dir.join(AST_RULES_REL_DIR))?;
        fs::create_dir_all(dir.join("crates/demo/src"))?;
        fs::write(
            dir.join("crates/demo/src/lib.rs"),
            "pub fn ok(x: Option<i32>) -> Option<i32> { x }\n",
        )?;

        let existing_rule = [
            "id: existing-unwrap-rule",
            "language: Rust",
            "severity: error",
            "message: \"No unwrap\"",
            "note: \"Use ?\"",
            "metadata:",
            "  must_match:",
            "    - \"fn bad(x: Option<i32>) -> i32 { x.unwrap() }\"",
            "  must_not_match:",
            "    - \"fn good(x: Option<i32>) -> Option<i32> { x }\"",
            "rule:",
            "  pattern: $EXPR.unwrap()",
            "",
        ]
        .join("\n");
        fs::write(
            dir.join(AST_RULES_REL_DIR).join("existing_unwrap_rule.yml"),
            &existing_rule,
        )?;
        let repo = RepoContext::from_repo_root(dir.clone());

        // 1. Same trimmed pattern with DIFFERENT id, DIFFERENT metadata, AND extra rule-block fields (`not:`) -> REJECTED
        let extra_fields_dup = [
            "id: brand-new-id-extra-rule-fields",
            "language: Rust",
            "severity: warning",
            "message: \"Different message\"",
            "note: \"Different hint\"",
            "metadata:",
            "  must_match:",
            "    - \"fn bad(x: Option<i32>) -> i32 { x.unwrap() }\"",
            "  must_not_match:",
            "    - \"fn good(x: Option<i32>) -> Option<i32> { x }\"",
            "rule:",
            "  pattern: \"  $EXPR.unwrap()  \"",
            "  not:",
            "    inside:",
            "      kind: function_item",
            "",
        ]
        .join("\n");
        let extra_path = dir.join("extra_dup.yml");
        fs::write(&extra_path, &extra_fields_dup)?;
        let err_extra = handle_promote_policy_cli(&repo, "EXTRA-DUP", extra_path.to_str(), true)
            .unwrap_err()
            .to_string();
        assert!(
            err_extra.contains("PROMOTE_POLICY_DUPLICATE_RULE"),
            "Same trimmed pattern with extra rule fields must fail closed: {err_extra}"
        );
        assert_eq!(
            extract_normalized_ast_pattern("  pattern: |\n    $EXPR.unwrap()\n  not:\n    kind: x"),
            Some("$EXPR.unwrap()".to_string())
        );

        // 2. Explicit effectiveness_score tie-break in SAME tier with deliberately REVERSED input order
        let sql = build_scoped_jit_lessons_with_effectiveness_sql("harness-flow", 50);
        assert!(sql.contains("validity_state = 'VALID'"));
        assert!(sql.contains("effectiveness_score"));
        assert!(sql.contains("LIMIT 50"));

        let reversed_scored = vec![
            (
                JitLessonEntry {
                    lesson_id: "HL-UNRELATED-TOP".into(),
                    title: "Unrelated high score".into(),
                    rule_summary: "Should be excluded".into(),
                    anchors: vec!["crates/other/src/z.rs:1".into()],
                },
                1.00,
            ),
            (
                JitLessonEntry {
                    lesson_id: "HL-CRATE-LOW".into(),
                    title: "Crate low".into(),
                    rule_summary: "Low effectiveness".into(),
                    anchors: vec!["crates/nautilus-rust-harness/src/a.rs:1".into()],
                },
                0.20,
            ),
            (
                JitLessonEntry {
                    lesson_id: "HL-CRATE-MID".into(),
                    title: "Crate mid".into(),
                    rule_summary: "Mid effectiveness".into(),
                    anchors: vec!["crates/nautilus-rust-harness/src/b.rs:2".into()],
                },
                0.60,
            ),
            (
                JitLessonEntry {
                    lesson_id: "HL-CRATE-HIGH".into(),
                    title: "Crate high".into(),
                    rule_summary: "High effectiveness".into(),
                    anchors: vec!["crates/nautilus-rust-harness/src/c.rs:3".into()],
                },
                0.95,
            ),
            (
                JitLessonEntry {
                    lesson_id: "HL-EXACT-LOW".into(),
                    title: "Exact path low eff".into(),
                    rule_summary: "Exact anchor wins tier".into(),
                    anchors: vec!["crates/nautilus-rust-harness/src/ast_policy_gate.rs:42".into()],
                },
                0.10,
            ),
        ];
        let ranked_eff = select_module_scoped_jit_lessons_by_effectiveness(
            &reversed_scored,
            "crates/nautilus-rust-harness/src/ast_policy_gate.rs",
            5,
        )?;
        let eff_ids: Vec<&str> = ranked_eff.iter().map(|e| e.lesson_id.as_str()).collect();
        assert_eq!(
            eff_ids,
            vec![
                "HL-EXACT-LOW",
                "HL-CRATE-HIGH",
                "HL-CRATE-MID",
                "HL-CRATE-LOW"
            ]
        );
        for non_finite in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let err_nf = select_module_scoped_jit_lessons_by_effectiveness(
                &[(reversed_scored[4].0.clone(), non_finite)],
                "crates/nautilus-rust-harness/src/ast_policy_gate.rs",
                3,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err_nf.contains("JIT_LESSONS_INVALID_EFFECTIVENESS"),
                "non_finite={non_finite} err={err_nf}"
            );
        }

        // 3. Zero synthetic `AUDIT_FAIL` tag backfill when symptom lacks valid `[TAG]`
        let mut defects = vec![
            crate::domain::DefectRegistryEntry {
                wt_id: "WT-78B".into(),
                failure_signature_hash: "sig_no_tag".into(),
                attempt_count: 1,
                symptom: "plain unstructured error without bracketed rule tag".into(),
                root_cause: "Quality gate failed".into(),
                fix_applied: "PENDING_FIX".into(),
                lesson_candidate: "none".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
            crate::domain::DefectRegistryEntry {
                wt_id: "WT-78B".into(),
                failure_signature_hash: "sig_empty_tag".into(),
                attempt_count: 1,
                symptom: "[] malformed empty tag".into(),
                root_cause: "Quality gate failed".into(),
                fix_applied: "PENDING_FIX".into(),
                lesson_candidate: "none".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
            crate::domain::DefectRegistryEntry {
                wt_id: "WT-78B".into(),
                failure_signature_hash: "sig_valid_tag".into(),
                attempt_count: 1,
                symptom: "[AST_FAIL_OPEN_SUBPROCESS] fail open".into(),
                root_cause: "Quality gate `AST_FAIL_OPEN_SUBPROCESS` failed".into(),
                fix_applied: "PENDING_FIX".into(),
                lesson_candidate: "fix".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
        ];
        let changed =
            backfill_wt_defect_stages_and_buckets(&mut defects, "WT-78B", "Lifecycle gate `");
        assert!(changed);
        assert!(
            defects[0].detected_stage.is_none() && defects[0].root_cause_bucket.is_none(),
            "Missing bracketed tag must preserve None (never fabricate synthetic AUDIT_FAIL): {:?}",
            defects[0]
        );
        assert!(
            defects[1].detected_stage.is_none() && defects[1].root_cause_bucket.is_none(),
            "Empty bracketed tag must preserve None: {:?}",
            defects[1]
        );
        assert_eq!(defects[2].detected_stage.as_deref(), Some("PRE_COMMIT"));
        assert_eq!(defects[2].root_cause_bucket.as_deref(), Some("FAIL_OPEN"));

        if let Err(err) = fs::remove_dir_all(&dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt78b_anchor_qualified_jit_sql_filters_before_limit() -> Result<()> {
        let sql = build_anchor_qualified_jit_lessons_sql(
            "harness-flow",
            "crates/nautilus-rust-harness/src/ast_policy_gate.rs",
            5,
        )?;
        assert!(sql.contains("WHERE l.validity_state = 'VALID'"));
        assert!(sql.contains("WHERE q.anchor_tier > 0"));
        assert!(sql.contains(
            "ORDER BY q.anchor_tier DESC, q.effectiveness_score DESC, q.lesson_id ASC LIMIT 5"
        ));
        assert!(sql.contains("ast_policy_gate.rs"));
        assert!(sql.contains("crates/nautilus-rust-harness/"));
        // Verify LIMIT appears ONLY after anchor_tier qualification (never inside inner subquery)
        let tier_filter_pos = sql.find("WHERE q.anchor_tier > 0").context("tier filter")?;
        let first_limit_pos = sql.find("LIMIT ").context("limit clause")?;
        assert!(
            first_limit_pos > tier_filter_pos,
            "LIMIT must apply ONLY after anchor_tier qualification, never before: {sql}"
        );
        // Invalid path / limit bounds fail closed
        assert!(
            build_anchor_qualified_jit_lessons_sql("harness-flow", "../escape.rs", 5)
                .unwrap_err()
                .to_string()
                .contains("JIT_LESSONS_INVALID_PATH")
        );
        assert!(
            build_anchor_qualified_jit_lessons_sql("harness-flow", "crates/a/src/lib.rs", 0)
                .unwrap_err()
                .to_string()
                .contains("JIT_LESSONS_INVALID_LIMIT")
        );
        assert!(
            build_anchor_qualified_jit_lessons_sql("harness-flow", "crates/a/src/lib.rs", 6)
                .unwrap_err()
                .to_string()
                .contains("JIT_LESSONS_INVALID_LIMIT")
        );
        Ok(())
    }

    #[test]
    fn test_wt78b_backfill_explicit_gate_vs_quality_and_unknown_scope() {
        let mut defects = vec![
            crate::domain::DefectRegistryEntry {
                wt_id: "WT-78B".into(),
                failure_signature_hash: "sig_gate".into(),
                attempt_count: 1,
                symptom: "[PREFLIGHT_SPEC_HASH_DRIFT] drift".into(),
                root_cause: "Lifecycle gate `PREFLIGHT_SPEC_HASH_DRIFT` failed".into(),
                fix_applied: "PENDING_FIX".into(),
                lesson_candidate: "fix".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
            crate::domain::DefectRegistryEntry {
                wt_id: "WT-78B".into(),
                failure_signature_hash: "sig_quality".into(),
                attempt_count: 1,
                symptom: "[AST_FAIL_OPEN_SAFETY] fail open".into(),
                root_cause: "Quality gate `AST_FAIL_OPEN_SAFETY` failed".into(),
                fix_applied: "PENDING_FIX".into(),
                lesson_candidate: "fix".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
            crate::domain::DefectRegistryEntry {
                wt_id: "WT-78B".into(),
                failure_signature_hash: "sig_unknown_scope".into(),
                attempt_count: 1,
                symptom: "[C3_RUBRIC_AXIS_FAILED] external review finding".into(),
                root_cause: "External manual note without gate or quality prefix".into(),
                fix_applied: "PENDING_FIX".into(),
                lesson_candidate: "fix".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
        ];
        let changed = backfill_wt_defect_stages_and_buckets_scoped(
            &mut defects,
            "WT-78B",
            "Lifecycle gate ",
            "Quality gate ",
        );
        assert!(changed);
        assert_eq!(defects[0].detected_stage.as_deref(), Some("PRE_SEAL"));
        assert_eq!(defects[0].root_cause_bucket.as_deref(), Some("SSOT_DRIFT"));
        assert_eq!(defects[1].detected_stage.as_deref(), Some("PRE_COMMIT"));
        assert_eq!(defects[1].root_cause_bucket.as_deref(), Some("FAIL_OPEN"));
        assert!(
            defects[2].detected_stage.is_none() && defects[2].root_cause_bucket.is_none(),
            "Unknown scope prefix must preserve None instead of silently defaulting to QualityAudit: {:?}",
            defects[2]
        );
    }

    #[test]
    fn test_wt78b_policy_jit_and_defect_branch_kills() {
        assert_eq!(unquote_ast_pattern_scalar("\"abc"), "\"abc");
        assert_eq!(unquote_ast_pattern_scalar("abc\""), "abc\"");
        assert_eq!(unquote_ast_pattern_scalar("'abc"), "'abc");
        assert_eq!(unquote_ast_pattern_scalar("abc'"), "abc'");
        assert_eq!(unquote_ast_pattern_scalar("\"a\\\"b\""), "a\"b");
        assert_eq!(unquote_ast_pattern_scalar("'a''b'"), "a'b");

        assert_eq!(
            extract_normalized_ast_pattern(
                "\n# c\nnot: x\npattern: |\n  \n  foo()\n  bar()\nnot: y"
            )
            .as_deref(),
            Some("foo()\nbar()")
        );
        assert_eq!(
            extract_normalized_ast_pattern("pattern: >\n  a\n  b\n").as_deref(),
            Some("a b")
        );
        assert_eq!(
            extract_normalized_ast_pattern("pattern: |\n  \npattern: baz").as_deref(),
            Some("baz")
        );
        assert_eq!(
            normalize_ast_rule_block("  a: 1 \n\n  b: 2  "),
            "a: 1\nb: 2"
        );

        let dir = std::env::temp_dir().join(format!("nrh_wt78b_ast_kills_{}", std::process::id()));
        let _cleanup = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".agents")).expect("mkdir");
        fs::create_dir_all(dir.join("crates/demo/src")).expect("mkdir");
        fs::write(dir.join("crates/demo/src/lib.rs"), "pub fn ok() {}\n").expect("write");

        let mk_rule = |id: &str, block: &str| {
            format!(
                "id: {id}\nlanguage: Rust\nseverity: error\nmessage: \"m\"\nnote: \"n\"\nmetadata:\n  remediation_hint: \"h\"\n  must_match:\n    - \"fn a() {{ std::process::exit(1); }}\"\n  must_not_match:\n    - \"fn b() {{ let _ = 1; }}\"\nrule:\n{block}\n"
            )
        };
        let non_pat_a =
            parse_ast_rule_yaml(&mk_rule("r-a", "  kind: call_expression")).expect("parse");
        let non_pat_b =
            parse_ast_rule_yaml(&mk_rule("r-b", "  kind: if_expression")).expect("parse");
        assert!(check_duplicate_ast_rule(&dir, &non_pat_a).is_ok());

        let rules_path = dir.join(AST_RULES_REL_DIR);
        fs::write(&rules_path, "not a dir").expect("write file");
        let err_dir = check_duplicate_ast_rule(&dir, &non_pat_a).expect_err("file not dir");
        assert!(err_dir.to_string().contains("PROMOTE_POLICY_DIR_INVALID"));
        fs::remove_file(&rules_path).expect("rm");

        fs::create_dir_all(&rules_path).expect("mkdir rules");
        fs::write(
            rules_path.join("existing.yml"),
            mk_rule("r-ext", "  kind: call_expression"),
        )
        .expect("write");
        assert!(check_duplicate_ast_rule(&dir, &non_pat_b).is_ok());
        assert!(check_duplicate_ast_rule(&dir, &non_pat_a).is_err());

        let repo = RepoContext::from_repo_root(dir.clone());
        let good_ov = dir.join("ov_good.yml");
        fs::write(
            &good_ov,
            mk_rule("my-rule_1", "  pattern: std::process::exit($X)"),
        )
        .expect("w");
        assert!(handle_promote_policy_cli(&repo, "G", good_ov.to_str(), true).is_ok());
        let bad_ov = dir.join("ov_bad.yml");
        fs::write(
            &bad_ov,
            mk_rule("bad/rule", "  pattern: std::process::exit($X)"),
        )
        .expect("w");
        let bad_err =
            handle_promote_policy_cli(&repo, "G", bad_ov.to_str(), true).expect_err("bad id");
        assert!(bad_err.to_string().contains("AST_RULE_YAML_INVALID"));

        assert!(validate_jit_target_path("").is_err());
        assert!(validate_jit_target_path("a\nb.rs").is_err());
        assert!(validate_jit_target_path("C:/a.rs").is_err());
        assert_eq!(
            validate_jit_target_path("crates/a.rs").expect("ok"),
            "crates/a.rs"
        );

        assert_eq!(normalize_anchor_path("crates/a.rs:"), "crates/a.rs:");
        assert_eq!(normalize_anchor_path("crates/a.rs:abc"), "crates/a.rs:abc");
        assert_eq!(normalize_anchor_path("crates/a.rs:42"), "crates/a.rs");

        let mk_j = |a: &str| JitLessonEntry {
            lesson_id: "L".into(),
            title: "T".into(),
            rule_summary: "R".into(),
            anchors: vec![a.into()],
        };
        let sc = |a: &str| {
            score_jit_lesson_for_path(
                &mk_j(a),
                "crates/x/src/foo.rs",
                "foo.rs",
                Some("x"),
                Some("crates/x/src"),
            )
        };
        assert_eq!(sc("crates/x/src/foo.rs"), 3);
        assert_eq!(sc("src/foo.rs"), 3);
        assert_eq!(sc("repo/crates/x/src/foo.rs"), 3);
        assert_eq!(sc("foo.rs"), 3);
        assert_eq!(sc("other/foo.rs"), 3);
        assert_eq!(sc("x"), 2);
        assert_eq!(sc("repo/crates/x/bar.rs"), 2);
        assert_eq!(sc("x/bar.rs"), 2);
        let sc_dir = |a: &str| {
            score_jit_lesson_for_path(&mk_j(a), "sql/08/foo.sql", "foo.sql", None, Some("sql/08"))
        };
        assert_eq!(sc_dir("sql/08"), 1);
        assert_eq!(sc_dir("sql/08/bar.sql"), 1);
        assert_eq!(sc("unrelated.rs"), 0);

        let sql_empty_crate =
            build_anchor_qualified_jit_lessons_sql("harness-flow", "crates//foo.rs", 2)
                .expect("sql");
        assert!(!sql_empty_crate.contains("THEN 2"));
        let sql_root =
            build_anchor_qualified_jit_lessons_sql("harness-flow", "foo.rs", 2).expect("sql");
        assert!(!sql_root.contains("THEN 1"));
        let sql_dir =
            build_anchor_qualified_jit_lessons_sql("harness-flow", "crates/x/", 2).expect("sql");
        assert!(!sql_dir.contains("OR a = ''"));
        assert!(
            select_module_scoped_jit_lessons_by_effectiveness(
                &[(mk_j("x"), 1.0)],
                "crates//foo.rs",
                2
            )
            .expect("sel")
            .is_empty()
        );

        assert_eq!(
            extract_bracketed_symptom_tag("[A_1-B:C] msg").as_deref(),
            Some("A_1-B:C")
        );

        let mut dlist = vec![
            crate::domain::DefectRegistryEntry {
                wt_id: "WT-OTHER".into(),
                failure_signature_hash: "s1".into(),
                attempt_count: 1,
                symptom: "[AST_FAIL_OPEN_SAFETY] x".into(),
                root_cause: "Quality gate x".into(),
                fix_applied: "P".into(),
                lesson_candidate: "c".into(),
                detected_stage: None,
                root_cause_bucket: None,
            },
            crate::domain::DefectRegistryEntry {
                wt_id: "WT-78B".into(),
                failure_signature_hash: "s2".into(),
                attempt_count: 1,
                symptom: "[AST_FAIL_OPEN_SAFETY] y".into(),
                root_cause: "Quality gate y".into(),
                fix_applied: "P".into(),
                lesson_candidate: "c".into(),
                detected_stage: Some("PRE_COMMIT".into()),
                root_cause_bucket: None,
            },
        ];
        assert!(backfill_wt_defect_stages_and_buckets_scoped(
            &mut dlist,
            "WT-78B",
            "Lifecycle gate ",
            "Quality gate "
        ));
        assert!(dlist[0].detected_stage.is_none());
        assert_eq!(dlist[1].root_cause_bucket.as_deref(), Some("FAIL_OPEN"));

        assert_eq!(
            evict_promoted_linked_lessons(&dir, "r1", &[" ".into()]).expect("ev"),
            0
        );
        let cfg = HarnessRuntimeConfig::for_repo_root(dir.clone());
        let store = StateStore::new(&cfg);
        let c1 = crate::domain::WorktreeHarnessCardState {
            wt_id: "WT-78B".into(),
            ..Default::default()
        };
        let c2 = crate::domain::WorktreeHarnessCardState {
            wt_id: "WT-99".into(),
            ..Default::default()
        };
        store.upsert_card(&c1).expect("u1");
        store.upsert_card(&c2).expect("u2");
        persist_and_sync_wt_defects(&dir, "WT-78B", &dlist, &dlist[1..]).expect("sync1");
        let cards_after = store.load_cards().expect("load");
        assert_eq!(
            cards_after
                .iter()
                .find(|c| c.wt_id == "WT-78B")
                .expect("c")
                .defects_logged,
            1
        );
        assert_eq!(
            cards_after
                .iter()
                .find(|c| c.wt_id == "WT-99")
                .expect("c")
                .defects_logged,
            0
        );
        persist_and_sync_wt_defects(&dir, "WT-78B", &dlist, &dlist[1..]).expect("sync2");
        let _cleanup = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_wt78b_durable_pending_tx_rollback_and_recovery() -> Result<()> {
        let dir = mk_tmp("tx")?;
        let rd = dir.join(AST_RULES_REL_DIR);
        fs::create_dir_all(&rd)?;
        let mk = |id: &str, p: &str| {
            format!(
                "id: {id}\nlanguage: Rust\nseverity: error\nmessage: \"m\"\nnote: \"n\"\nmetadata:\n  must_match:\n    - \"fn a() {{ {p}; }}\"\n  must_not_match:\n    - \"fn b() {{ let _ = 1; }}\"\nrule:\n  pattern: {p}\n"
            )
        };
        let (ye, yv) = (
            mk("l", "std::process::exit($X)"),
            mk("d", "std::env::var($X)"),
        );
        let (live, orph, dup, ro, rec, q, st, fs_) = (
            rd.join("l.yml"),
            rd.join("o.yml"),
            rd.join("d.yml"),
            rd.join("r.yml"),
            rd.join("c.yml"),
            rd.join("q.yml"),
            rd.join("s.yml"),
            rd.join("f.yml"),
        );
        fs::write(&live, &ye)?;
        let oj = pending_tx_journal_path(&orph)?;
        fs::write(&orph, &ye)?;
        write_durable_file(&oj, b"P\n")?;
        assert_eq!(discover_ast_rule_files(&dir)?, vec![live]);
        assert!(!orph.exists());
        assert!(!oj.exists());
        let dj = pending_tx_journal_path(&dup)?;
        fs::write(&dup, &yv)?;
        write_durable_file(&dj, b"P\n")?;
        let inc = parse_ast_rule_yaml(&yv).map_err(anyhow::Error::msg)?;
        check_duplicate_ast_rule(&dir, &inc)?;
        assert!(!dup.exists());
        assert!(!dj.exists());
        let rj = pending_tx_journal_path(&ro)?;
        let ro_err = publish_promoted_rule_with_evictor(&ro, "id: r\n", || {
            assert!(ro.is_file());
            assert!(rj.is_file());
            let mut p = fs::metadata(&ro)?.permissions();
            p.set_readonly(true);
            fs::set_permissions(&ro, p)?;
            anyhow::bail!("[PG_RO_FAIL]")
        })
        .unwrap_err()
        .to_string();
        assert!(ro_err.contains("PG_RO_FAIL"));
        assert!(!ro.exists());
        assert!(!rj.exists());
        let recj = pending_tx_journal_path(&rec)?;
        fs::write(&rec, "id: s\n")?;
        write_durable_file(&recj, b"P\n")?;
        assert_eq!(
            publish_promoted_rule_with_evictor(&rec, "id: ok\n", || Ok(1))?,
            1
        );
        assert_eq!(fs::read_to_string(&rec)?, "id: ok\n");
        assert!(!recj.exists());
        let qj = pending_tx_journal_path(&q)?;
        fs::create_dir_all(&q)?;
        fs::write(q.join("n"), "x")?;
        write_durable_file(&qj, b"P\n")?;
        rollback_uncommitted_rule_file(&q, &qj)?;
        assert!(!q.exists());
        assert!(!qj.exists());
        let stj = pending_tx_journal_path(&st)?;
        let stq = rd.join(format!(".s.yml.rolled_back.{}.tmp", std::process::id()));
        fs::create_dir_all(&st)?;
        fs::write(st.join("a"), "a")?;
        fs::create_dir_all(&stq)?;
        fs::write(stq.join("b"), "b")?;
        write_durable_file(&stj, b"P\n")?;
        assert!(
            rollback_uncommitted_rule_file(&st, &stj)
                .unwrap_err()
                .to_string()
                .contains("PROMOTE_POLICY_ROLLBACK_DEFERRED")
        );
        assert!(stj.exists());
        assert!(recover_uncommitted_rule(&st).is_err());
        let fsj = pending_tx_journal_path(&fs_)?;
        fs::write(&fs_, &yv)?;
        fs::create_dir_all(&fsj)?;
        fs::write(fsj.join("k"), "1")?;
        assert!(discover_ast_rule_files(&dir).is_err());
        fs::write(&fs_, &yv)?;
        assert!(check_duplicate_ast_rule(&dir, &inc).is_err());
        let _cleanup = fs::remove_dir_all(&dir);
        Ok(())
    }
}
