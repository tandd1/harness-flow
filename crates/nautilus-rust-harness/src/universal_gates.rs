//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: scripts/guards/anti_cheat_audit_guard.py, scripts/guards/anti_patchwork_diff_scanner.py, scripts/guards/ast_blast_radius_guard.py, harness/src/nautilus_harness_runtime/verifiers/execution_binding_verifier.py
//! @q1_owner: Động cơ kiểm toán phổ quát thuần Rust (0 Python): chẩn đoán 4 trạng thái, đối soát TRACE, Clippy JSON AST, Manifest bất biến repo, ma trận đa-binary và ExecutionBinding
//! @q2_coupling: Upstream(lifecycle.rs, quality_audit.rs, pg_store.rs, runtime_gates.rs, doct_scanner.rs, semantic_gates.rs, learning_release.rs) -> Downstream(config.rs, semantic_gates.rs, Cargo.toml, git, cargo fmt/clippy/test, configs/gates/harness_invariants.json, docs/reports/audit_findings_*.json)
//! @q3_bounds: 0 Python subprocesses, BLOCKED > 0 hoặc UNVERIFIED > 0 -> chặn cứng; allowed_paths rỗng -> BLOCKED; cargo fmt luôn chạy khi có Cargo.toml; 0 fallback sang WT khác
//! @q4_test: crates/nautilus-rust-harness/src/universal_gates.rs::test_universal_gates_end_to_end_fail_closed

use crate::process_io::{
    FileCaptureOptions as IoOpts, StreamCapture as IoCap, run_command_file_captured,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Four deterministic per-check diagnostic severities (`U1`: never hide warnings or skips).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingSeverity {
    /// Check executed on real target artifacts and passed.
    Verified,
    /// Non-blocking technical debt or pre-existing defect requiring explicit waiver & `ACCEPTED_WITH_DEFERRED_FINDINGS`.
    Degraded,
    /// Check was skipped, missing inputs, or could not observe runtime proof (always blocks closure).
    Unverified,
    /// Hard blocker or policy/invariant breach (always blocks closure).
    Blocked,
}

/// Machine-readable diagnostic entry emitted into `reports/<WT-X>/audit_findings.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    /// Four-state severity (`VERIFIED`, `DEGRADED`, `UNVERIFIED`, `BLOCKED`).
    pub severity: FindingSeverity,
    /// Stable rule identifier (e.g., `NEW_DEAD_CODE_IN_DIFF`, `UNWIRED_DEAD_ARTIFACT`).
    pub rule_id: String,
    /// Repository-relative location (`path:line` or subsystem label).
    pub location: String,
    /// Human-readable explanation of observed defect or gap.
    pub message: String,
    /// Optional Owner waiver ticket ID (required for `DEGRADED` findings to close as deferred).
    #[serde(default)]
    pub waiver_ticket: Option<String>,
}

/// Aggregated audit findings report persisted per Worktree under `reports/<WT-X>/audit_findings.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFindingsReport {
    /// Target Worktree ID (`WT-X`).
    pub wt_id: String,
    /// Current Git `HEAD^{tree}` OID or `NON_GIT_WORKSPACE`.
    pub head_tree_oid: String,
    /// Deterministic terminal verdict (`ACCEPTED`, `ACCEPTED_WITH_DEFERRED_FINDINGS`, or `BLOCKED`).
    pub terminal_verdict: String,
    /// Total `BLOCKED` findings count.
    pub blocked_count: usize,
    /// Total `UNVERIFIED` findings count.
    pub unverified_count: usize,
    /// Total `DEGRADED` findings count.
    pub degraded_count: usize,
    /// Total `VERIFIED` findings count.
    pub verified_count: usize,
    /// Full diagnostic entries.
    pub findings: Vec<AuditFinding>,
}

/// Optional repo-level architectural invariant manifest (`configs/gates/harness_invariants.json`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HarnessInvariantManifest {
    /// Schema version string (`"1.0.0"`).
    #[serde(default)]
    pub schema_version: String,
    /// Generic token/pattern rules evaluated across target source/SQL/config files.
    #[serde(default)]
    pub forbidden_patterns: Vec<ForbiddenPatternRule>,
    /// Required production call/reference edges between source files and target symbols.
    #[serde(default)]
    pub required_call_edges: Vec<RequiredCallEdgeRule>,
    /// Generic numeric bounds across JSON configuration files.
    #[serde(default)]
    pub config_bounds: Vec<ConfigBoundRule>,
    /// Required strategy/profile override keys on shared configuration files.
    #[serde(default)]
    pub required_key_separations: Vec<ConfigKeySeparationRule>,
    /// Optional opt-in to run `cargo test --workspace` with `--test-threads=1` (avoids SLA CPU contention flakes).
    #[serde(default)]
    pub serialize_workspace_tests: bool,
    /// Optional explicit `--test-threads=<N>` (`[1, 64]`) override for `execute_local_rust_verification_suite`.
    #[serde(default)]
    pub test_threads: Option<usize>,
    /// Optional allowlist of top-level public symbol names exempted from `[DUPLICATE_SSOT_SYMBOL]`.
    #[serde(default)]
    pub duplicate_symbol_allowlist: Vec<String>,
    /// Optional ignore list of retired string literals exempted from `[PARTIAL_SITE_FIX_SURVIVING_OCCURRENCE]`.
    #[serde(default)]
    pub sibling_literal_ignore: Vec<String>,
}

/// Generic forbidden token/pattern rule loaded from repo `harness_invariants.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForbiddenPatternRule {
    /// Stable rule ID reported on violation.
    pub rule_id: String,
    /// Scan scope: `"production_only"`, `"sql_only"`, `"config_only"`, or `"all"`.
    #[serde(default = "default_scope_production")]
    pub scope: String,
    /// File path substrings that must match (empty = match all files in scope).
    #[serde(default)]
    pub file_path_contains: Vec<String>,
    /// File path substrings to exclude from this rule.
    #[serde(default)]
    pub exclude_path_contains: Vec<String>,
    /// All listed tokens must appear on the same scanned non-comment line to trigger.
    #[serde(default)]
    pub contains_all_tokens: Vec<String>,
    /// Diagnostic severity (`"BLOCKED"` or `"DEGRADED"`).
    #[serde(default = "default_severity_blocked")]
    pub severity: String,
    /// Optional waiver ticket if `severity == "DEGRADED"`.
    #[serde(default)]
    pub waiver_ticket: Option<String>,
    /// Violation message emitted to `audit_findings.json`.
    pub message: String,
}

fn default_scope_production() -> String {
    "production_only".to_string()
}

fn default_severity_blocked() -> String {
    "BLOCKED".to_string()
}

/// Required call-edge or symbol reference from a source file outside `#[cfg(test)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequiredCallEdgeRule {
    /// Stable rule ID reported when the required symbol edge is missing.
    pub rule_id: String,
    /// Repository-relative path of the source file (`crates/.../*.rs`).
    pub source_path: String,
    /// Required target symbol identifiers in production code (`!cfg(test)`).
    pub target_symbols: Vec<String>,
    /// Matching mode: `"all"` (every symbol must appear) or `"any"` (at least one).
    #[serde(default = "default_mode_all")]
    pub mode: String,
    /// Explanation emitted when the edge is missing.
    pub message: String,
}

fn default_mode_all() -> String {
    "all".to_string()
}

/// Numeric invariant across fields inside JSON config files (`lhs <op> rhs * factor`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigBoundRule {
    /// Stable rule ID.
    pub rule_id: String,
    /// Relative prefix/glob for JSON config files (e.g., `"configs/symbols/"`).
    pub file_prefix: String,
    /// Left-hand numeric field name (dot path inside object, e.g., `"params.trail_atr_mult"`).
    pub lhs_key: String,
    /// Right-hand numeric field name (dot path inside object, e.g., `"params.sl_atr_mult"`).
    pub rhs_key: String,
    /// Optional dot-path multiplier key inside the same object; falls back to `default_factor`.
    #[serde(default)]
    pub factor_key: Option<String>,
    /// Default multiplier when `factor_key` is unset (`1.0`).
    #[serde(default = "default_factor_one")]
    pub default_factor: f64,
    /// Comparison operator: `"gte"`, `"gt"`, `"lte"`, or `"lt"`.
    #[serde(default = "default_op_gte")]
    pub op: String,
    /// Optional nested map field (e.g., `"strategy_overrides"`) whose entries are also validated.
    #[serde(default)]
    pub override_map_key: Option<String>,
    /// Optional prefix inside each override entry when overrides omit outer wrapper (`e.g. "params."`).
    #[serde(default)]
    pub strip_prefix_in_override: Option<String>,
    /// Human-readable violation message.
    pub message: String,
}

fn default_factor_one() -> f64 {
    1.0
}

fn default_op_gte() -> String {
    "gte".to_string()
}

/// Ensures shared config files declare explicit per-strategy/per-consumer override keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigKeySeparationRule {
    /// Stable rule ID.
    pub rule_id: String,
    /// Repository-relative JSON config path.
    pub file_path: String,
    /// Nested map key (`"strategy_overrides"`).
    pub override_map_key: String,
    /// Required keys inside `override_map_key`.
    pub required_keys: Vec<String>,
    /// Human-readable violation message.
    pub message: String,
}

/// Pure-Rust representation of the 26-field `ExecutionBinding` provenance artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionBinding {
    pub schema_version: String,
    pub canonicalization_version: String,
    pub task_id: String,
    pub run_id: String,
    pub git_object_format: String,
    pub candidate_git_oid: String,
    pub candidate_tree_oid: String,
    pub candidate_content_manifest_sha256: String,
    pub contract_sha256: String,
    pub package_revision: String,
    pub package_sha256: String,
    pub stage_graph_sha256: String,
    pub command_manifest_sha256: String,
    pub runtime_release_id: String,
    pub runtime_source_git_oid: String,
    pub runtime_manifest_sha256: String,
    pub binary_artifact_id: String,
    pub binary_relative_path: String,
    pub binary_sha256: String,
    pub binary_signature_envelope_sha256: String,
    pub signer_key_id: String,
    pub trust_policy_sha256: String,
    pub workload_artifact_id: String,
    pub workload_relative_path: String,
    pub workload_sha256: String,
    pub binding_sha256: String,
}

/// Result returned from running `cargo clippy` JSON AST + dead-code analysis.
#[derive(Debug, Clone)]
pub struct ClippyDiagnosticItem {
    /// Clippy/rustc lint code (`dead_code`, `unused_imports`, etc.).
    pub code: String,
    /// Rendered compiler diagnostic message.
    pub message: String,
    /// Normalized repo-relative file path.
    pub file_name: String,
    /// 1-based start line.
    pub line_start: usize,
    /// Diagnostic level (`"error"`, `"warning"`).
    pub level: String,
}

/// Computes `git rev-parse HEAD^{tree}` or returns `"NON_GIT_WORKSPACE"`.
pub fn resolve_head_tree_oid(repo_root: &Path) -> String {
    if !repo_root.join(".git").exists() {
        return "NON_GIT_WORKSPACE".to_string();
    }
    Command::new("git")
        .args([
            "-C",
            repo_root.to_str().unwrap_or("."),
            "rev-parse",
            "HEAD^{tree}",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "UNKNOWN_HEAD_TREE".to_string())
}

/// Evaluates findings into a deterministic terminal verdict (`BLOCKED`, `ACCEPTED_WITH_DEFERRED_FINDINGS`, or `ACCEPTED`) and writes `reports/<WT-X>/audit_findings.json`.
pub fn finalize_and_write_findings_report(
    repo_root: &Path,
    wt_id: &str,
    findings: Vec<AuditFinding>,
) -> Result<AuditFindingsReport> {
    let mut normalized = findings;
    // Any DEGRADED finding missing a waiver_ticket fails closed to UNVERIFIED.
    for item in &mut normalized {
        if item.severity == FindingSeverity::Degraded
            && item
                .waiver_ticket
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            item.severity = FindingSeverity::Unverified;
            item.message = format!(
                "{} [AUTO_ESCALATED_UNWAIVED_DEGRADED: missing waiver_ticket]",
                item.message
            );
        }
    }

    let blocked_count = normalized
        .iter()
        .filter(|f| f.severity == FindingSeverity::Blocked)
        .count();
    let unverified_count = normalized
        .iter()
        .filter(|f| f.severity == FindingSeverity::Unverified)
        .count();
    let degraded_count = normalized
        .iter()
        .filter(|f| f.severity == FindingSeverity::Degraded)
        .count();
    let verified_count = normalized
        .iter()
        .filter(|f| f.severity == FindingSeverity::Verified)
        .count();

    let terminal_verdict = if blocked_count > 0 || unverified_count > 0 || verified_count == 0 {
        "BLOCKED".to_string()
    } else if degraded_count > 0 {
        "ACCEPTED_WITH_DEFERRED_FINDINGS".to_string()
    } else {
        "ACCEPTED".to_string()
    };

    let report = AuditFindingsReport {
        wt_id: wt_id.to_string(),
        head_tree_oid: resolve_head_tree_oid(repo_root),
        terminal_verdict,
        blocked_count,
        unverified_count,
        degraded_count,
        verified_count,
        findings: normalized,
    };

    let wt_lower = wt_id.to_ascii_lowercase().replace('-', "");
    let target_file = if repo_root.join("docs").join("reports").exists() {
        repo_root
            .join("docs")
            .join("reports")
            .join(format!("audit_findings_{wt_lower}.json"))
    } else {
        let out_dir = repo_root.join("reports").join(wt_id);
        fs::create_dir_all(&out_dir)?;
        out_dir.join("audit_findings.json")
    };
    if let Some(parent) = target_file.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&target_file, serde_json::to_string_pretty(&report)?)?;

    Ok(report)
}

/// Reconciles `TRACE_WT*.md` accountability fields against observed defects and findings (`U4`).
pub fn audit_trace_honesty(
    trace_file_name: &str,
    trace_text: &str,
    defects_logged_count: usize,
    findings_report: &AuditFindingsReport,
    errors: &mut Vec<String>,
) {
    let extract_line_after_key = |key: &str| -> String {
        for line in trace_text.lines() {
            let trimmed = line.trim();
            if trimmed.contains(key) {
                return trimmed.to_ascii_lowercase();
            }
        }
        String::new()
    };

    let claims_none_like = |line: &str| -> bool {
        if line.is_empty() {
            return false;
        }
        let after_colon = line.split_once(':').map(|(_, r)| r.trim()).unwrap_or(line);
        after_colon == "none"
            || after_colon == "none."
            || after_colon == "0"
            || after_colon == "n/a"
            || after_colon == "không"
            || after_colon == "không có"
            || after_colon.starts_with("none (")
    };

    if findings_report.unverified_count > 0 || findings_report.degraded_count > 0 {
        let skipped_line = extract_line_after_key("SKIPPED");
        let unchecked_line = extract_line_after_key("UNCHECKED");
        if claims_none_like(&skipped_line) && claims_none_like(&unchecked_line) {
            errors.push(format!(
                "[DISHONEST_TRACE_RECONCILIATION] `{trace_file_name}` claims `SKIPPED/UNCHECKED: None`, but audit recorded {} UNVERIFIED and {} DEGRADED findings!",
                findings_report.unverified_count, findings_report.degraded_count
            ));
        }
    }

    let defects_section = extract_markdown_section(trace_text, "## [DEFECTS_AND_BUGS_FIXED]");
    let defects_section_lower = defects_section.to_ascii_lowercase();
    let claims_zero_defects = defects_section_lower.contains("zero defects")
        || defects_section_lower.contains("0 defects")
        || defects_section_lower.contains("no defects");
    if (defects_logged_count > 0 || findings_report.blocked_count > 0) && claims_zero_defects {
        errors.push(format!(
            "[DISHONEST_TRACE_RECONCILIATION] `{trace_file_name}` claims zero defects while defect_registry={defects_logged_count} and blocked_findings={}.",
            findings_report.blocked_count
        ));
    }
    let documented_defect_bullets = defects_section
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("<!--"))
        .filter(|l| {
            let lower = l.to_ascii_lowercase();
            let body = lower.trim_start_matches('-').trim_start_matches('*').trim();
            !body.is_empty()
                && body != "none"
                && body != "none."
                && body != "n/a"
                && body != "0"
                && !body.starts_with("none recorded")
                && !body.contains("không có")
        })
        .count();
    if defects_logged_count == 0 && !claims_zero_defects && documented_defect_bullets > 0 {
        errors.push(format!(
            "[DISHONEST_TRACE_RECONCILIATION] `{trace_file_name}` documents {documented_defect_bullets} defect/fix item(s) under `## [DEFECTS_AND_BUGS_FIXED]`, but `defect_and_bug_registry.json` has 0 entries! Run `--log-defect <WT_ID> --symptom ... --cause ... --fix ... --lesson ...` before closing."
        ));
    }
}

fn extract_markdown_section(markdown: &str, header: &str) -> String {
    let mut capturing = false;
    let mut buf = String::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed == header {
            capturing = true;
            continue;
        }
        if capturing && trimmed.starts_with("## [") {
            break;
        }
        if capturing {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    buf
}

/// Resolves `git merge-base HEAD <main|master|origin/main|origin/master>` when on a feature/worktree branch (`HEAD != base`).
pub fn resolve_git_branch_base(repo_root: &Path) -> Option<String> {
    if !repo_root.join(".git").exists() {
        return None;
    }
    let root_str = repo_root.to_str().unwrap_or(".");
    let head_oid = Command::new("git")
        .args(["-C", root_str, "rev-parse", "--verify", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;

    for base_ref in ["main", "master", "origin/main", "origin/master"] {
        let base_oid = Command::new("git")
            .args(["-C", root_str, "merge-base", "HEAD", base_ref])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(oid) = base_oid {
            if oid != head_oid {
                return Some(oid);
            }
            // Local/primary base ref exists and equals HEAD (0 branch commits yet); do not fall back to a stale remote ref.
            return None;
        }
    }
    None
}

/// Parses `git diff -U0 <branch_base|HEAD>` plus untracked `.rs` files into normalized repo-relative paths mapped to added 1-based line numbers.
pub fn parse_git_diff_added_lines(repo_root: &Path) -> BTreeMap<String, BTreeSet<usize>> {
    let mut map: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let root_str = repo_root.to_str().unwrap_or(".");
    let diff_out = if let Some(base_oid) = resolve_git_branch_base(repo_root) {
        Command::new("git")
            .args(["-C", root_str, "diff", "-U0", &base_oid])
            .output()
            .ok()
            .filter(|o| o.status.success())
    } else {
        None
    }
    .or_else(|| {
        Command::new("git")
            .args(["-C", root_str, "diff", "-U0", "HEAD"])
            .output()
            .ok()
            .filter(|o| o.status.success())
    })
    .or_else(|| {
        Command::new("git")
            .args(["-C", root_str, "diff", "-U0"])
            .output()
            .ok()
            .filter(|o| o.status.success())
    });

    if let Some(out) = diff_out {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut current_file: Option<String> = None;

        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("+++ b/") {
                let clean = rest.trim().replace('\\', "/");
                map.entry(clean.clone()).or_default();
                current_file = Some(clean);
            } else if line.starts_with("@@ ")
                && let Some(ref file) = current_file
                && let Some(plus_idx) = line.find('+')
            {
                let after_plus = &line[plus_idx + 1..];
                let hunk_spec = after_plus.split_whitespace().next().unwrap_or("");
                let (start_str, count_str) = hunk_spec.split_once(',').unwrap_or((hunk_spec, "1"));
                if let (Ok(start), Ok(count)) =
                    (start_str.parse::<usize>(), count_str.parse::<usize>())
                    && let Some(set) = map.get_mut(file)
                {
                    for offset in 0..count {
                        set.insert(start + offset);
                    }
                }
            }
        }
    }

    if let Ok(dirty) = collect_git_dirty_paths(repo_root) {
        for (rel, is_untracked) in dirty {
            if is_untracked
                && rel.ends_with(".rs")
                && let Ok(raw) = fs::read_to_string(repo_root.join(&rel))
            {
                let set = map.entry(rel).or_default();
                for ln in 1..=raw.lines().count() {
                    set.insert(ln);
                }
            }
        }
    }

    map
}

/// Collects modified/staged/untracked file paths from `git status --porcelain -uall`.
pub fn collect_git_dirty_paths(repo_root: &Path) -> Result<Vec<(String, bool)>> {
    let out = Command::new("git")
        .args([
            "-C",
            repo_root.to_str().unwrap_or("."),
            "status",
            "--porcelain",
            "-uall",
        ])
        .output()
        .context("Failed to execute `git status --porcelain -uall`")?;
    if !out.status.success() {
        anyhow::bail!(
            "git status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut res = Vec::new();
    for line in text.lines() {
        if line.len() <= 3 {
            continue;
        }
        let is_untracked = line.starts_with("?? ");
        let rest = &line[3..];
        let raw_path = if let Some((_, rhs)) = rest.split_once(" -> ") {
            rhs.trim()
        } else {
            rest.trim()
        };
        let cleaned = raw_path.trim_matches('"').replace('\\', "/");
        if !cleaned.is_empty() {
            res.push((cleaned, is_untracked));
        }
    }
    Ok(res)
}

/// Collects all paths changed on the current branch since `merge-base(main|master, HEAD)` plus working-tree dirty/untracked paths.
pub fn collect_git_changed_paths_since_base(repo_root: &Path) -> Result<Vec<(String, bool)>> {
    let mut merged: BTreeMap<String, bool> = BTreeMap::new();
    for (path, is_untracked) in collect_git_dirty_paths(repo_root)? {
        if crate::git_worktree::is_untracked_ephemeral_harness_artifact(&path, is_untracked) {
            continue;
        }
        merged
            .entry(path)
            .and_modify(|u| *u = *u || is_untracked)
            .or_insert(is_untracked);
    }
    if let Some(base_oid) = resolve_git_branch_base(repo_root)
        && let Ok(diff_out) = Command::new("git")
            .args([
                "-C",
                repo_root.to_str().unwrap_or("."),
                "diff",
                "--name-only",
                &base_oid,
            ])
            .output()
        && diff_out.status.success()
    {
        for line in String::from_utf8_lossy(&diff_out.stdout).lines() {
            let cleaned = line.trim().trim_matches('"').replace('\\', "/");
            if !cleaned.is_empty() {
                merged.entry(cleaned).or_insert(false);
            }
        }
    }
    Ok(merged.into_iter().collect())
}

/// Parses `cargo clippy --message-format=json` lines into structured diagnostics.
pub fn parse_clippy_json_messages(json_stdout: &str) -> Vec<ClippyDiagnosticItem> {
    let mut items = Vec::new();
    for line in json_stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(|v| v.as_str()) != Some("compiler-message") {
            continue;
        }
        let Some(msg) = val.get("message") else {
            continue;
        };
        let level = msg
            .get("level")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let code = msg
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let text = msg
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut file_name = String::new();
        let mut line_start = 0usize;
        if let Some(spans) = msg.get("spans").and_then(|v| v.as_array())
            && let Some(primary) = spans
                .iter()
                .find(|s| s.get("is_primary").and_then(|b| b.as_bool()) == Some(true))
                .or_else(|| spans.first())
        {
            file_name = primary
                .get("file_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .replace('\\', "/");
            line_start = primary
                .get("line_start")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
        }
        if !code.is_empty() || level == "error" {
            items.push(ClippyDiagnosticItem {
                code,
                message: text,
                file_name,
                line_start,
                level,
            });
        }
    }
    items
}

/// Evaluates parsed Clippy diagnostics against git diff lines and untracked `.rs` files (`WP-02`: 0 Python).
pub fn evaluate_clippy_diagnostics_against_diff(
    diagnostics: &[ClippyDiagnosticItem],
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let dead_codes = [
        "dead_code",
        "unused_imports",
        "unused_variables",
        "unused_mut",
        "unreachable_code",
    ];
    let mut new_dead_found = false;

    for diag in diagnostics {
        let is_dead = dead_codes.iter().any(|c| diag.code.contains(c));
        let in_new_diff = untracked_rs.contains(&diag.file_name)
            || added_lines
                .get(&diag.file_name)
                .is_some_and(|lines| lines.contains(&diag.line_start));

        if diag.level == "error" {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: format!("CLIPPY_ERROR_{}", diag.code),
                location: format!("{}:{}", diag.file_name, diag.line_start),
                message: diag.message.clone(),
                waiver_ticket: None,
            });
        } else if is_dead && in_new_diff {
            new_dead_found = true;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "NEW_DEAD_CODE_IN_DIFF".to_string(),
                location: format!("{}:{}", diag.file_name, diag.line_start),
                message: format!("[{}] {}", diag.code, diag.message),
                waiver_ticket: None,
            });
        } else if is_dead {
            findings.push(AuditFinding {
                severity: FindingSeverity::Degraded,
                rule_id: "PREEXISTING_DEAD_CODE".to_string(),
                location: format!("{}:{}", diag.file_name, diag.line_start),
                message: format!("[{}] {}", diag.code, diag.message),
                waiver_ticket: Some("TECH-DEBT-DEAD-CODE".to_string()),
            });
        }
    }

    if !new_dead_found && !diagnostics.iter().any(|d| d.level == "error") {
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "CLIPPY_JSON_AST_DEAD_CODE_CLEAN".to_string(),
            location: "Cargo.toml".to_string(),
            message: "0 new dead_code warnings and 0 compiler lint errors in workspace diff."
                .to_string(),
            waiver_ticket: None,
        });
    }
}

/// Runs Pure-Rust `cargo clippy --workspace --all-targets --message-format=json` (`WP-02`: 0 Python).
pub fn run_pure_rust_clippy_dead_code_audit(
    repo_root: &Path,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    let manifest_path = repo_root.join("Cargo.toml");
    if !manifest_path.exists() {
        findings.push(AuditFinding {
            severity: FindingSeverity::Unverified,
            rule_id: "MISSING_CARGO_TOML_FOR_CLIPPY".to_string(),
            location: "Cargo.toml".to_string(),
            message: "Cannot run Pure-Rust Clippy AST guard: missing Cargo.toml.".to_string(),
            waiver_ticket: None,
        });
        return Ok(());
    }

    let manifest_arg = manifest_path.to_str().unwrap_or("Cargo.toml");
    let clippy_args = [
        "clippy",
        "--manifest-path",
        manifest_arg,
        "--workspace",
        "--all-targets",
        "--message-format=json",
        "--",
        "-W",
        "dead_code",
        "-W",
        "unused_imports",
        "-W",
        "unused_variables",
        "-D",
        "warnings",
    ];
    let out = run_command_file_captured(
        Command::new("cargo").args(clippy_args),
        IoOpts::simple(IoCap::File, IoCap::Null),
        |_| {},
    );

    match out {
        Ok(o) => {
            let stdout_str = String::from_utf8_lossy(&o.stdout);
            let diags = parse_clippy_json_messages(&stdout_str);
            evaluate_clippy_diagnostics_against_diff(&diags, added_lines, untracked_rs, findings);
            if !o.status.success()
                && !findings
                    .iter()
                    .any(|f| f.severity == FindingSeverity::Blocked)
            {
                let stderr_tail: String = String::from_utf8_lossy(&o.stderr)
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
                    rule_id: "CLIPPY_NONZERO_EXIT".to_string(),
                    location: "Cargo.toml".to_string(),
                    message: format!("cargo clippy exited non-zero: {stderr_tail}"),
                    waiver_ticket: None,
                });
            }
        }
        Err(e) => {
            findings.push(AuditFinding {
                severity: FindingSeverity::Unverified,
                rule_id: "CLIPPY_EXEC_UNAVAILABLE".to_string(),
                location: "Cargo.toml".to_string(),
                message: format!("Failed to invoke cargo clippy: {e}"),
                waiver_ticket: None,
            });
        }
    }
    Ok(())
}

/// Checks whether `path` matches a simple wildcard pattern supporting `**` and `*`.
pub fn path_matches_glob(path: &str, pattern: &str) -> bool {
    let p = path.replace('\\', "/");
    let pat = pattern.replace('\\', "/");
    if pat == p || pat == "**" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix("/**") {
        return p == prefix || p.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pat.strip_suffix("/*") {
        return p.starts_with(&format!("{prefix}/")) && !p[prefix.len() + 1..].contains('/');
    }
    if let Some((lhs, rhs)) = pat.split_once('*') {
        return p.starts_with(lhs) && p.ends_with(rhs);
    }
    false
}

pub(crate) fn is_permitted_system_artifact(
    repo_root: &Path,
    rel: &str,
    allowed: &[String],
) -> bool {
    let is_reg = rel == "docs/architecture/migration_ssot_registry.json";
    if is_reg || crate::telemetry_soak_gate::is_auto_generated_governance_receipt_json(rel) {
        if !allowed.iter().any(|pat| path_matches_glob(rel, pat)) {
            return false;
        }
        return fs::read_to_string(repo_root.join(rel))
            .ok()
            .is_some_and(|raw| {
                if is_reg {
                    serde_json::from_str::<Vec<serde_json::Value>>(&raw).is_ok()
                } else {
                    serde_json::from_str::<serde_json::Value>(&raw).is_ok()
                }
            });
    }

    if rel == "Cargo.lock" {
        return allowed
            .iter()
            .any(|pat| pat == "Cargo.toml" || pat == "Cargo.lock" || pat == "**");
    }

    if rel == ".agents/harness_runtime_lock.json" {
        let Ok(raw_lock) = fs::read_to_string(repo_root.join(rel)) else {
            return false;
        };
        let Ok(lock_val) = serde_json::from_str::<serde_json::Value>(&raw_lock) else {
            return false;
        };
        let Some(pin) = lock_val.get("runtime_version_pin").and_then(|v| v.as_str()) else {
            return false;
        };
        let Some(vault) = lock_val.get("central_vault_path").and_then(|v| v.as_str()) else {
            return false;
        };
        let repo_ctx = crate::config::RepoContext::from_repo_root(repo_root.to_path_buf());
        let expected_releases_prefix = format!(
            "{}/",
            repo_ctx
                .releases_dir()
                .to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
        );
        let vault_norm = vault.replace('\\', "/");
        if !pin.starts_with("NRH-")
            || !vault_norm
                .to_ascii_lowercase()
                .starts_with(&expected_releases_prefix.to_ascii_lowercase())
        {
            return false;
        }
        let reg_path = repo_ctx.runtime_registry_path();
        if reg_path.exists()
            && let Ok(reg_raw) = fs::read_to_string(&reg_path)
            && let Ok(reg_val) = serde_json::from_str::<serde_json::Value>(&reg_raw)
        {
            let active = reg_val
                .get("active_version")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let latest = reg_val
                .get("latest_active_runtime")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            return pin == active || pin == latest;
        }
        return true;
    }

    crate::ast_policy_gate::is_valid_runtime_auto_synced_ast_rule(repo_root, rel)
}

/// Pure-Rust Scope Containment & 7-File Surgical Blast Radius Guard (`WP-02`: 0 Python).
pub fn run_pure_rust_scope_and_blast_guard(
    repo_root: &Path,
    wt_id: &str,
    plan_text_opt: Option<&str>,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    if !repo_root.join(".git").exists() {
        findings.push(AuditFinding {
            severity: FindingSeverity::Unverified,
            rule_id: "NON_GIT_SCOPE_UNVERIFIED".to_string(),
            location: wt_id.to_string(),
            message: "Directory lacks .git metadata; git diff scope cannot be attested."
                .to_string(),
            waiver_ticket: None,
        });
        return Ok(());
    }

    let contract_path = repo_root.join("task_contract.json");
    if !contract_path.exists() {
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "MISSING_TASK_CONTRACT_SCOPE".to_string(),
            location: "task_contract.json".to_string(),
            message: format!("Missing `task_contract.json` while auditing `{wt_id}`."),
            waiver_ticket: None,
        });
        return Ok(());
    }

    let raw_contract = fs::read_to_string(&contract_path)?;
    let val: serde_json::Value =
        serde_json::from_str(&raw_contract).context("Invalid JSON in task_contract.json")?;
    let allowed: Vec<String> = val
        .get("allowed_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.replace('\\', "/")))
                .collect()
        })
        .unwrap_or_default();
    let forbidden: Vec<String> = val
        .get("forbidden_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.replace('\\', "/")))
                .collect()
        })
        .unwrap_or_default();

    let dirty = collect_git_changed_paths_since_base(repo_root)?;
    let mut touched_rs_sources = 0usize;
    let mut scope_violations = 0usize;

    if allowed.is_empty() {
        scope_violations += 1;
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "EMPTY_ALLOWED_PATHS_FORBIDDEN".to_string(),
            location: "task_contract.json::allowed_paths".to_string(),
            message: format!(
                "`task_contract.json.allowed_paths` is empty for `{wt_id}` (fail-closed: unrestricted mutation boundary is forbidden)."
            ),
            waiver_ticket: None,
        });
    }

    for (rel, is_untracked) in &dirty {
        if is_permitted_system_artifact(repo_root, rel, &allowed) {
            continue;
        }
        // Validate strictly against forbidden_paths and allowed_paths (fail-closed when allowed is empty).
        let is_forbidden = forbidden.iter().any(|pat| path_matches_glob(rel, pat));
        let is_allowed =
            !allowed.is_empty() && allowed.iter().any(|pat| path_matches_glob(rel, pat));

        if is_forbidden {
            scope_violations += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "FORBIDDEN_PATH_MODIFIED".to_string(),
                location: rel.clone(),
                message: format!("Modified forbidden path `{rel}` in `{wt_id}`."),
                waiver_ticket: None,
            });
        } else if !is_allowed {
            scope_violations += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: if *is_untracked {
                    "UNTRACKED_FILE_OUTSIDE_SCOPE"
                } else {
                    "SCOPE_EXPANSION_OUTSIDE_CONTRACT"
                }
                .to_string(),
                location: rel.clone(),
                message: format!(
                    "Dirty path `{rel}` is outside `task_contract.json.allowed_paths`."
                ),
                waiver_ticket: None,
            });
        }

        if rel.starts_with("crates/") && rel.ends_with(".rs") && !rel.contains("/tests/") {
            touched_rs_sources += 1;
        }
    }

    if touched_rs_sources > 7 {
        let has_impact = plan_text_opt
            .map(|t| t.contains("## Impact Analysis"))
            .unwrap_or(false);
        if !has_impact {
            scope_violations += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "BLAST_RADIUS_EXCEEDED_NO_IMPACT_ANALYSIS".to_string(),
                location: format!("crates/ ({touched_rs_sources} .rs files)"),
                message: format!(
                    "Diff touches {touched_rs_sources} Rust source files (> 7 threshold) without `## Impact Analysis` in active PLAN."
                ),
                waiver_ticket: None,
            });
        }
    }

    scope_violations += crate::mutation_freeze_gate::evaluate_atomic_scope_cap(
        repo_root, wt_id, &dirty, &allowed, &val, findings,
    );

    if scope_violations == 0 {
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "PURE_RUST_SCOPE_AND_BLAST_RADIUS_OK".to_string(),
            location: "task_contract.json".to_string(),
            message: format!(
                "All {} dirty paths contained in allowed_paths; touched_rs_sources={touched_rs_sources}.",
                dirty.len()
            ),
            waiver_ticket: None,
        });
    }

    Ok(())
}

/// Locates and loads `configs/gates/harness_invariants.json` or `harness_invariants.json`.
pub fn load_repo_invariant_manifest(
    repo_root: &Path,
) -> Result<Option<(PathBuf, HarnessInvariantManifest)>> {
    for rel in [
        "configs/gates/harness_invariants.json",
        "harness_invariants.json",
        ".agents/harness_invariants.json",
    ] {
        let candidate = repo_root.join(rel);
        if candidate.exists() {
            let raw = fs::read_to_string(&candidate)
                .with_context(|| format!("Failed to read {}", candidate.display()))?;
            let manifest: HarnessInvariantManifest = serde_json::from_str(&raw)
                .with_context(|| format!("Invalid JSON in {}", candidate.display()))?;
            return Ok(Some((candidate, manifest)));
        }
    }
    Ok(None)
}

fn collect_ext_files(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    if !dir.exists() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | ".git" | ".worktrees" | "node_modules") {
                continue;
            }
            collect_ext_files(&p, exts, out);
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str())
            && exts.iter().any(|x| x.eq_ignore_ascii_case(ext))
        {
            out.push(p);
        }
    }
}

/// Extracts dot-path JSON numeric value (`"params.trail_atr_mult"`).
fn lookup_json_f64(val: &serde_json::Value, dot_path: &str) -> Option<f64> {
    let mut cur = val;
    for seg in dot_path.split('.') {
        cur = cur.get(seg)?;
    }
    cur.as_f64()
}

/// Extracts non-`#[cfg(test)]` lines as `(1-based line_no, line_slice)` with brace-depth-aware skipping.
fn extract_production_lines(raw: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut brace_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut block_comment_depth: usize = 0;
    let mut in_string = false;
    let mut raw_string_hashes: Option<usize> = None;

    let mut skipping_cfg_test = false;
    let mut skip_start_depth: usize = 0;
    let mut saw_open_brace_in_skip = false;

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let was_skipping = skipping_cfg_test;
        let mut started_skip_this_line = false;

        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;

        while i < len {
            if block_comment_depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_comment_depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_comment_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }

            if let Some(hashes) = raw_string_hashes {
                if bytes[i] == b'"'
                    && i + hashes < len
                    && bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
                {
                    raw_string_hashes = None;
                    i += 1 + hashes;
                } else {
                    i += 1;
                }
                continue;
            }

            if in_string {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    in_string = false;
                    i += 1;
                } else {
                    i += 1;
                }
                continue;
            }

            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                break;
            }
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                i += 2;
                continue;
            }

            if !skipping_cfg_test && bracket_depth == 0 && bytes[i..].starts_with(b"#[cfg(test)]") {
                skipping_cfg_test = true;
                started_skip_this_line = true;
                skip_start_depth = brace_depth;
                saw_open_brace_in_skip = false;
                i += b"#[cfg(test)]".len();
                continue;
            }

            if bytes[i] == b'r' {
                let is_raw_prefix = i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_')
                    || ((bytes[i - 1] == b'b' || bytes[i - 1] == b'c')
                        && (i == 1
                            || !(bytes[i - 2].is_ascii_alphanumeric() || bytes[i - 2] == b'_')));
                if is_raw_prefix {
                    let mut j = i + 1;
                    while j < len && bytes[j] == b'#' {
                        j += 1;
                    }
                    if j < len && bytes[j] == b'"' {
                        raw_string_hashes = Some(j - (i + 1));
                        i = j + 1;
                        continue;
                    }
                }
            }

            if bytes[i] == b'"' {
                in_string = true;
                i += 1;
                continue;
            }

            if bytes[i] == b'\'' {
                if i + 1 < len && bytes[i + 1] == b'\\' {
                    let mut k = i + 2;
                    if k < len {
                        k += 1;
                    }
                    while k < len && bytes[k] != b'\'' {
                        k += 1;
                    }
                    i = if k < len { k + 1 } else { len };
                    continue;
                }
                if let Some(ch) = line.get(i + 1..).and_then(|s| s.chars().next()) {
                    let after_ch = i + 1 + ch.len_utf8();
                    if ch != '\'' && after_ch < len && bytes[after_ch] == b'\'' {
                        i = after_ch + 1;
                        continue;
                    }
                }
                i += 1;
                continue;
            }

            match bytes[i] {
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'{' => {
                    brace_depth += 1;
                    if skipping_cfg_test && bracket_depth == 0 {
                        saw_open_brace_in_skip = true;
                    }
                }
                b'}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                    if skipping_cfg_test
                        && bracket_depth == 0
                        && saw_open_brace_in_skip
                        && brace_depth == skip_start_depth
                    {
                        skipping_cfg_test = false;
                        saw_open_brace_in_skip = false;
                    }
                }
                b';' => {
                    if skipping_cfg_test
                        && bracket_depth == 0
                        && !saw_open_brace_in_skip
                        && brace_depth == skip_start_depth
                    {
                        skipping_cfg_test = false;
                    }
                }
                _ => {}
            }
            i += 1;
        }

        if !was_skipping && !started_skip_this_line {
            out.push((line_no, line));
        }
    }

    out
}

/// Joins non-`#[cfg(test)]`, non-comment-only production lines for call-edge and dead-symbol scans.
fn extract_production_code(raw: &str) -> String {
    extract_production_lines(raw)
        .into_iter()
        .map(|(_, line)| line)
        .filter(|l| !l.trim().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Evaluates any repo's declarative `HarnessInvariantManifest` purely in Rust (`WP-03`: domain-agnostic).
pub fn evaluate_invariant_manifest(
    repo_root: &Path,
    manifest_rel: &str,
    manifest: &HarnessInvariantManifest,
    findings: &mut Vec<AuditFinding>,
) -> Result<()> {
    let mut rs_files = Vec::new();
    collect_ext_files(&repo_root.join("crates"), &["rs"], &mut rs_files);
    let mut sql_files = Vec::new();
    collect_ext_files(&repo_root.join("sql"), &["sql"], &mut sql_files);
    let mut cfg_files = Vec::new();
    collect_ext_files(
        &repo_root.join("configs"),
        &["json", "yaml", "yml"],
        &mut cfg_files,
    );
    let mut violation_count = 0usize;
    // 1. Generic Forbidden Pattern Rules
    for rule in &manifest.forbidden_patterns {
        let files_for_scope: Vec<&PathBuf> = match rule.scope.as_str() {
            "sql_only" => sql_files.iter().collect(),
            "config_only" => cfg_files.iter().collect(),
            "all" => rs_files
                .iter()
                .chain(sql_files.iter())
                .chain(cfg_files.iter())
                .collect(),
            _ => rs_files.iter().collect(),
        };
        for file in files_for_scope {
            let rel = file
                .strip_prefix(repo_root)
                .unwrap_or(file)
                .to_string_lossy()
                .replace('\\', "/");
            if rule.scope == "production_only"
                && (rel.contains("/tests/") || rel.ends_with("arch_doc_sync.rs"))
            {
                continue;
            }
            if !rule.file_path_contains.is_empty()
                && !rule.file_path_contains.iter().any(|s| rel.contains(s))
            {
                continue;
            }
            if rule.exclude_path_contains.iter().any(|s| rel.contains(s)) {
                continue;
            }
            let Ok(content) = fs::read_to_string(file) else {
                continue;
            };
            let scanned_lines: Vec<(usize, &str)> = if rule.scope == "production_only" {
                extract_production_lines(&content)
            } else {
                content
                    .lines()
                    .enumerate()
                    .map(|(idx, line)| (idx + 1, line))
                    .collect()
            };
            for (line_no, line) in scanned_lines {
                let trimmed = line.trim();
                if trimmed.starts_with("//") || trimmed.starts_with("--") {
                    continue;
                }
                if !rule.contains_all_tokens.is_empty()
                    && rule
                        .contains_all_tokens
                        .iter()
                        .all(|tok| line.contains(tok))
                {
                    violation_count += 1;
                    let sev = if rule.severity.eq_ignore_ascii_case("DEGRADED") {
                        FindingSeverity::Degraded
                    } else {
                        FindingSeverity::Blocked
                    };
                    findings.push(AuditFinding {
                        severity: sev,
                        rule_id: rule.rule_id.clone(),
                        location: format!("{rel}:{line_no}"),
                        message: rule.message.clone(),
                        waiver_ticket: rule.waiver_ticket.clone(),
                    });
                }
            }
        }
    }
    // 2. Generic Required Production Call-Edge Rules
    for edge in &manifest.required_call_edges {
        let src_path = repo_root.join(&edge.source_path);
        if !src_path.exists() {
            violation_count += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: edge.rule_id.clone(),
                location: edge.source_path.clone(),
                message: format!("Required source `{}` does not exist.", edge.source_path),
                waiver_ticket: None,
            });
            continue;
        }
        let raw = fs::read_to_string(&src_path)?;
        let prod_only = extract_production_code(&raw);
        let hits = edge
            .target_symbols
            .iter()
            .filter(|sym| count_identifier_occurrences(&prod_only, sym.as_str()) > 0)
            .count();
        let satisfied = if edge.mode.eq_ignore_ascii_case("any") {
            hits >= 1
        } else {
            hits == edge.target_symbols.len()
        };
        if !satisfied {
            violation_count += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: edge.rule_id.clone(),
                location: edge.source_path.clone(),
                message: edge.message.clone(),
                waiver_ticket: None,
            });
        }
    }
    // 3. Generic JSON Config Numeric Bounds Rules
    for bound in &manifest.config_bounds {
        for cfg in &cfg_files {
            if cfg.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let rel = cfg
                .strip_prefix(repo_root)
                .unwrap_or(cfg)
                .to_string_lossy()
                .replace('\\', "/");
            if !rel.starts_with(&bound.file_prefix) {
                continue;
            }
            let Ok(raw) = fs::read_to_string(cfg) else {
                continue;
            };
            let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                violation_count += 1;
                findings.push(AuditFinding {
                    severity: FindingSeverity::Blocked,
                    rule_id: format!("{}_INVALID_JSON", bound.rule_id),
                    location: rel,
                    message: "Invalid JSON config file".to_string(),
                    waiver_ticket: None,
                });
                continue;
            };
            let check_obj = |obj: &serde_json::Value,
                             lhs_p: &str,
                             rhs_p: &str,
                             scope_label: &str,
                             findings_vec: &mut Vec<AuditFinding>,
                             viol_cnt: &mut usize| {
                if let (Some(lhs), Some(rhs)) =
                    (lookup_json_f64(obj, lhs_p), lookup_json_f64(obj, rhs_p))
                {
                    let factor = bound
                        .factor_key
                        .as_deref()
                        .and_then(|fk| lookup_json_f64(obj, fk))
                        .unwrap_or(bound.default_factor);
                    let threshold = rhs * factor;
                    let ok = match bound.op.as_str() {
                        "gt" => lhs > threshold,
                        "lte" => lhs <= threshold + 1e-12,
                        "lt" => lhs < threshold,
                        _ => lhs + 1e-12 >= threshold,
                    };
                    if !ok {
                        *viol_cnt += 1;
                        findings_vec.push(AuditFinding {
                            severity: FindingSeverity::Blocked,
                            rule_id: bound.rule_id.clone(),
                            location: format!("{rel}::{scope_label}"),
                            message: format!(
                                "{} (observed lhs={lhs:.4}, rhs*factor={threshold:.4})",
                                bound.message
                            ),
                            waiver_ticket: None,
                        });
                    }
                }
            };
            check_obj(
                &json_val,
                &bound.lhs_key,
                &bound.rhs_key,
                "base",
                findings,
                &mut violation_count,
            );
            if let Some(ref map_key) = bound.override_map_key
                && let Some(map_obj) = json_val.get(map_key).and_then(|v| v.as_object())
            {
                let strip_p = bound.strip_prefix_in_override.as_deref().unwrap_or("");
                let ov_lhs = bound
                    .lhs_key
                    .strip_prefix(strip_p)
                    .unwrap_or(&bound.lhs_key);
                let ov_rhs = bound
                    .rhs_key
                    .strip_prefix(strip_p)
                    .unwrap_or(&bound.rhs_key);
                for (entry_key, entry_val) in map_obj {
                    check_obj(
                        entry_val,
                        ov_lhs,
                        ov_rhs,
                        entry_key,
                        findings,
                        &mut violation_count,
                    );
                }
            }
        }
    }
    // 4. Generic Required Key Separation Rules
    for sep in &manifest.required_key_separations {
        let cfg_path = repo_root.join(&sep.file_path);
        if !cfg_path.exists() {
            violation_count += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: sep.rule_id.clone(),
                location: sep.file_path.clone(),
                message: format!("Missing required config `{}`.", sep.file_path),
                waiver_ticket: None,
            });
            continue;
        }
        let raw = fs::read_to_string(&cfg_path)?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        let map_opt = val.get(&sep.override_map_key).and_then(|v| v.as_object());
        let missing: Vec<&str> = sep
            .required_keys
            .iter()
            .filter(|k| map_opt.is_none_or(|m| !m.contains_key(k.as_str())))
            .map(|k| k.as_str())
            .collect();
        if !missing.is_empty() {
            violation_count += 1;
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: sep.rule_id.clone(),
                location: sep.file_path.clone(),
                message: format!("{} (missing keys: {:?})", sep.message, missing),
                waiver_ticket: None,
            });
        }
    }
    if violation_count == 0 {
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "UNIVERSAL_INVARIANT_MANIFEST_CLEAN".to_string(),
            location: manifest_rel.to_string(),
            message: format!(
                "Verified {} pattern rules, {} call-edges, {} config bounds, {} key separations.",
                manifest.forbidden_patterns.len(),
                manifest.required_call_edges.len(),
                manifest.config_bounds.len(),
                manifest.required_key_separations.len()
            ),
            waiver_ticket: None,
        });
    }
    Ok(())
}

/// Discovers all binary targets across Cargo workspace crates (`WP-04`: Multi-Binary Matrix).
pub fn discover_workspace_binaries(repo_root: &Path) -> Vec<(String, String)> {
    let mut bins = Vec::new();
    let root_cargo = repo_root.join("Cargo.toml");
    let Ok(root_raw) = fs::read_to_string(&root_cargo) else {
        return bins;
    };
    let mut crate_dirs = Vec::new();
    let mut in_members = false;
    for line in root_raw.lines() {
        let t = line.trim();
        if t.starts_with("members") && t.contains('[') {
            in_members = true;
            continue;
        }
        if in_members {
            if t.starts_with(']') {
                in_members = false;
                continue;
            }
            let cleaned = t
                .trim_matches(',')
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if !cleaned.is_empty() && !cleaned.starts_with('#') {
                crate_dirs.push(repo_root.join(cleaned));
            }
        }
    }
    if crate_dirs.is_empty() {
        crate_dirs.push(repo_root.to_path_buf());
    }
    for crate_dir in crate_dirs {
        let rel_crate = crate_dir
            .strip_prefix(repo_root)
            .unwrap_or(&crate_dir)
            .to_string_lossy()
            .replace('\\', "/");
        if crate_dir.join("src").join("main.rs").exists() {
            let bin_name = crate_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("main")
                .to_string();
            bins.push((bin_name, format!("{rel_crate}/src/main.rs")));
        }
        let bin_dir = crate_dir.join("src").join("bin");
        if let Ok(entries) = fs::read_dir(&bin_dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) == Some("rs")
                    && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                {
                    bins.push((stem.to_string(), format!("{rel_crate}/src/bin/{stem}.rs")));
                }
            }
        }
    }
    bins.sort();
    bins.dedup();
    bins
}

/// Checks multi-binary impact checklist when diff modifies shared library crates or `configs/` (`U6`).
pub fn audit_multi_binary_impact_matrix(
    repo_root: &Path,
    dirty_paths: &[(String, bool)],
    contract_json: &serde_json::Value,
    findings: &mut Vec<AuditFinding>,
) {
    audit_multi_binary_impact_matrix_with_opts(
        repo_root,
        dirty_paths,
        contract_json,
        findings,
        false,
    );
}

/// Checks multi-binary impact matrix AND executes real `cargo check --bin <name>` verification for each declared binary (`WT-54` R4).
pub fn audit_multi_binary_impact_matrix_with_cargo_check(
    repo_root: &Path,
    dirty_paths: &[(String, bool)],
    contract_json: &serde_json::Value,
    findings: &mut Vec<AuditFinding>,
) {
    audit_multi_binary_impact_matrix_with_opts(
        repo_root,
        dirty_paths,
        contract_json,
        findings,
        true,
    );
}

fn audit_multi_binary_impact_matrix_with_opts(
    repo_root: &Path,
    dirty_paths: &[(String, bool)],
    contract_json: &serde_json::Value,
    findings: &mut Vec<AuditFinding>,
    run_cargo_check: bool,
) {
    let binaries = discover_workspace_binaries(repo_root);
    if binaries.len() <= 1 {
        return;
    }
    let touches_shared = dirty_paths.iter().any(|(p, _)| {
        p.starts_with("configs/")
            || (p.starts_with("crates/")
                && p.ends_with(".rs")
                && !p.contains("/src/main.rs")
                && !p.contains("/src/bin/")
                && !p.contains("/tests/"))
    });
    if !touches_shared {
        return;
    }
    let impacted_map = contract_json
        .get("impacted_binaries")
        .and_then(|v| v.as_object());
    let mut missing_bins = Vec::new();
    for (bin_name, _) in &binaries {
        let has_valid = impacted_map
            .and_then(|m| m.get(bin_name))
            .and_then(|v| v.as_str())
            .is_some_and(|s| {
                let norm = s.trim().to_ascii_uppercase();
                !norm.is_empty()
                    && !matches!(
                        norm.as_str(),
                        "TODO" | "SKIPPED" | "TBD" | "N/A" | "NA" | "NONE" | "PENDING"
                    )
            });
        if !has_valid {
            missing_bins.push(bin_name.clone());
        }
    }
    if !missing_bins.is_empty() {
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "MULTI_BINARY_IMPACT_UNATTESTED".to_string(),
            location: "task_contract.json::impacted_binaries".to_string(),
            message: format!(
                "Diff modifies shared crate/config in multi-binary workspace ({} binaries), but `task_contract.json.impacted_binaries` omits: {:?}",
                binaries.len(),
                missing_bins
            ),
            waiver_ticket: None,
        });
        return;
    }
    if run_cargo_check && repo_root.join("Cargo.toml").is_file() {
        let manifest_path = repo_root.join("Cargo.toml");
        let manifest_str = manifest_path.to_str().unwrap_or("Cargo.toml");
        let isolated_target = std::env::temp_dir().join("harness-multi-bin-check-target");
        let mut failed_bins = Vec::new();
        for (bin_name, _) in &binaries {
            let mut cmd = Command::new("cargo");
            cmd.current_dir(repo_root).args([
                "check",
                "--manifest-path",
                manifest_str,
                "--bin",
                bin_name,
            ]);
            if std::env::var_os("CARGO_TARGET_DIR").is_none() {
                cmd.env("CARGO_TARGET_DIR", &isolated_target);
            }
            match run_command_file_captured(
                &mut cmd,
                IoOpts::simple(IoCap::Null, IoCap::File),
                |_| {},
            ) {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    let stderr_snippet = String::from_utf8_lossy(&out.stderr)
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" | ");
                    failed_bins.push(format!("{bin_name} ({stderr_snippet})"));
                }
                Err(err) => {
                    failed_bins.push(format!("{bin_name} (spawn error: {err})"));
                }
            }
        }
        if !failed_bins.is_empty() {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "MULTI_BINARY_CARGO_CHECK_FAILED".to_string(),
                location: "task_contract.json::impacted_binaries".to_string(),
                message: format!(
                    "Real `cargo check --bin <name>` failed for impacted binary(ies): {}",
                    failed_bins.join("; ")
                ),
                waiver_ticket: None,
            });
            return;
        }
    }
    findings.push(AuditFinding {
        severity: FindingSeverity::Verified,
        rule_id: "MULTI_BINARY_IMPACT_COMPLETE".to_string(),
        location: "task_contract.json::impacted_binaries".to_string(),
        message: if run_cargo_check {
            format!(
                "All {} workspace binaries verified via `impacted_binaries` and real `cargo check --bin`.",
                binaries.len()
            )
        } else {
            format!(
                "All {} workspace binaries explicitly accounted for in `impacted_binaries`.",
                binaries.len()
            )
        },
        waiver_ticket: None,
    });
}

/// Counts whole-identifier occurrences of `ident` in `haystack` (bounded by non-`[A-Za-z0-9_]`).
pub fn count_identifier_occurrences(haystack: &str, ident: &str) -> usize {
    if ident.is_empty() {
        return 0;
    }
    let bytes = haystack.as_bytes();
    let ident_len = ident.len();
    let is_ident_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut count = 0usize;
    let mut search_from = 0usize;
    while let Some(rel_idx) = haystack[search_from..].find(ident) {
        let abs_idx = search_from + rel_idx;
        let left_ok = abs_idx == 0 || !is_ident_byte(bytes[abs_idx - 1]);
        let end_idx = abs_idx + ident_len;
        let right_ok = end_idx == bytes.len() || !is_ident_byte(bytes[end_idx]);
        if left_ok && right_ok {
            count += 1;
        }
        search_from = abs_idx + ident_len;
    }
    count
}

/// Checks whether `graphify-out/GRAPH_REPORT.md` matches the current Git `HEAD` (or worktree `merge-base` when pre-code) and reports `.codegraph/` presence.
pub fn inspect_graph_index_freshness(repo_root: &Path) -> (bool, String) {
    let main_root = if repo_root
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some(".worktrees")
    {
        repo_root
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or(repo_root)
    } else {
        repo_root
    };
    let is_worktree = main_root != repo_root;
    let has_codegraph =
        repo_root.join(".codegraph").is_dir() || main_root.join(".codegraph").is_dir();
    let has_graphify_dir =
        repo_root.join("graphify-out").is_dir() || main_root.join("graphify-out").is_dir();
    let local_report = repo_root.join("graphify-out").join("GRAPH_REPORT.md");
    let main_report = main_root.join("graphify-out").join("GRAPH_REPORT.md");
    let (report_path, used_main_fallback) = if local_report.exists() {
        (local_report, false)
    } else {
        (main_report, is_worktree)
    };
    if !report_path.exists() {
        if has_codegraph || has_graphify_dir {
            return (
                false,
                format!(
                    "[GRAPH_INDEX_MISSING] Graph index tooling is present (codegraph={has_codegraph}) but `graphify-out/GRAPH_REPORT.md` is missing; run `graphify update .`."
                ),
            );
        }
        return (
            true,
            "Graphify/CodeGraph unindexed fixture; freshness check skipped.".to_string(),
        );
    }
    let Ok(report_raw) = fs::read_to_string(&report_path) else {
        return (
            false,
            "[GRAPH_INDEX_STALE] Unable to read graphify-out/GRAPH_REPORT.md".to_string(),
        );
    };
    let built_commit = report_raw
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            trimmed
                .strip_prefix("- Built from commit:")
                .map(|rest| rest.trim().trim_matches('`').to_string())
        })
        .unwrap_or_default();
    if built_commit.is_empty() {
        return (
            false,
            "[GRAPH_INDEX_STALE] graphify-out/GRAPH_REPORT.md lacks `Built from commit:` header; run `graphify update .`."
                .to_string(),
        );
    }
    let git_short_rev = |dir: &Path, rev: &str| -> String {
        Command::new("git")
            .args([
                "-C",
                dir.to_str().unwrap_or("."),
                "rev-parse",
                "--short",
                rev,
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let head_short = git_short_rev(repo_root, "HEAD");
    if head_short.is_empty() {
        return (
            true,
            format!(
                "Graphify built at `{built_commit}` (HEAD unavailable; codegraph={has_codegraph})."
            ),
        );
    }
    if built_commit.starts_with(&head_short) || head_short.starts_with(&built_commit) {
        return (
            true,
            format!(
                "Graphify `{built_commit}` matches HEAD `{head_short}` (codegraph={has_codegraph})."
            ),
        );
    }
    if used_main_fallback {
        let base_ref = resolve_git_branch_base(repo_root).unwrap_or_else(|| "main".to_string());
        let merge_base_short = Command::new("git")
            .args([
                "-C",
                repo_root.to_str().unwrap_or("."),
                "merge-base",
                "HEAD",
                &base_ref,
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| {
                s.trim()
                    .chars()
                    .take(head_short.len().max(7))
                    .collect::<String>()
            })
            .unwrap_or_default();
        let diff_paths = crate::semantic_gates::collect_live_diff_paths(repo_root);
        let has_code_or_sql_changes = diff_paths
            .iter()
            .any(|p| p.ends_with(".rs") || p.ends_with(".sql"));
        if !has_code_or_sql_changes
            && ((!merge_base_short.is_empty()
                && (built_commit.starts_with(&merge_base_short)
                    || merge_base_short.starts_with(&built_commit)))
                || crate::git_worktree::is_graph_commit_topology_fresh(repo_root, &built_commit))
        {
            return (
                true,
                format!(
                    "Worktree pre-code: main Graphify `{built_commit}` matches merge-base `{merge_base_short}` (codegraph={has_codegraph})."
                ),
            );
        }
        return (
            false,
            format!(
                "[GRAPH_INDEX_STALE] Worktree has code/SQL drift or stale main graph (`{built_commit}` vs HEAD `{head_short}` / base `{merge_base_short}`); run `graphify update .` in `{}` and `codegraph sync .`.",
                repo_root.display()
            ),
        );
    }
    if crate::git_worktree::is_graph_commit_topology_fresh(repo_root, &built_commit) {
        return (
            true,
            format!(
                "Graphify `{built_commit}` topology-fresh for HEAD `{head_short}` (0 .rs/.sql drift; codegraph={has_codegraph})."
            ),
        );
    }
    (
        false,
        format!(
            "[GRAPH_INDEX_STALE] graphify-out/GRAPH_REPORT.md built at `{built_commit}`, HEAD is `{head_short}`; run `graphify update .` and `codegraph sync .`."
        ),
    )
}

/// Detects newly added `pub fn`/`pub struct`/`pub enum` items in library crates that have 0 production callers (`U6`).
pub fn audit_unwired_new_pub_symbols(
    repo_root: &Path,
    added_lines: &BTreeMap<String, BTreeSet<usize>>,
    findings: &mut Vec<AuditFinding>,
) {
    let mut rs_files = Vec::new();
    collect_ext_files(&repo_root.join("crates"), &["rs"], &mut rs_files);
    let mut prod_corpus: Vec<(String, String)> = Vec::new();
    for f in &rs_files {
        let rel = f
            .strip_prefix(repo_root)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(f) {
            prod_corpus.push((rel, extract_production_code(&raw)));
        }
    }
    let mut new_candidates: Vec<(String, usize, String)> = Vec::new();
    for (rel, line_set) in added_lines {
        if !rel.starts_with("crates/")
            || !rel.ends_with(".rs")
            || rel.contains("/tests/")
            || rel.ends_with("/src/main.rs")
            || rel.contains("/src/bin/")
        {
            continue;
        }
        let full = repo_root.join(rel);
        let Ok(raw) = fs::read_to_string(&full) else {
            continue;
        };
        let lines: Vec<&str> = raw.lines().collect();
        for &ln in line_set {
            if ln == 0 || ln > lines.len() {
                continue;
            }
            let trimmed = lines[ln - 1].trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for prefix in ["pub fn ", "pub async fn ", "pub struct ", "pub enum "] {
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    let sym: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !sym.is_empty() && !sym.starts_with("test_") {
                        new_candidates.push((rel.clone(), ln, sym));
                    }
                    break;
                }
            }
        }
    }
    for (def_rel, ln, sym) in new_candidates {
        let mut total_occurrences = 0usize;
        for (_, body) in &prod_corpus {
            total_occurrences += count_identifier_occurrences(body, &sym);
        }
        // Only 1 occurrence in the whole workspace's production code means just its own definition!
        if total_occurrences <= 1 {
            findings.push(AuditFinding {
                severity: FindingSeverity::Blocked,
                rule_id: "UNWIRED_DEAD_ARTIFACT".to_string(),
                location: format!("{def_rel}:{ln}"),
                message: format!(
                    "Newly added public symbol `{sym}` has 0 production call-sites/references across `crates/*/src`."
                ),
                waiver_ticket: None,
            });
        }
    }
}

/// Validates exact 26-field `ExecutionBinding` schema, SHA-256 hex fields, OID lengths, and relative path safety (`WP-05`: 0 Python).
pub fn validate_execution_binding(binding: &ExecutionBinding) -> std::result::Result<(), String> {
    let is_hex_len = |s: &str, min_len: usize, max_len: usize| -> bool {
        (min_len..=max_len).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
    };
    let is_ident = |s: &str| -> bool {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    if binding.schema_version != "1" {
        return Err(format!(
            "INVALID_VALUE: schema_version must be '1', got '{}'",
            binding.schema_version
        ));
    }
    if binding.canonicalization_version != "RFC8785" {
        return Err(format!(
            "INVALID_VALUE: canonicalization_version must be 'RFC8785', got '{}'",
            binding.canonicalization_version
        ));
    }
    if binding.git_object_format != "sha1" && binding.git_object_format != "sha256" {
        return Err(format!(
            "INVALID_VALUE: git_object_format must be 'sha1' or 'sha256', got '{}'",
            binding.git_object_format
        ));
    }
    if !is_ident(&binding.task_id) || !is_ident(&binding.run_id) {
        return Err("INVALID_IDENTIFIER: task_id and run_id must match ^[A-Za-z0-9_-]+$".into());
    }
    for (name, val) in [
        ("candidate_git_oid", binding.candidate_git_oid.as_str()),
        ("candidate_tree_oid", binding.candidate_tree_oid.as_str()),
        (
            "runtime_source_git_oid",
            binding.runtime_source_git_oid.as_str(),
        ),
    ] {
        if !is_hex_len(val, 40, 64) {
            return Err(format!("INVALID_OID: {name} must be 40-64 hex chars"));
        }
    }
    for (name, val) in [
        (
            "candidate_content_manifest_sha256",
            binding.candidate_content_manifest_sha256.as_str(),
        ),
        ("contract_sha256", binding.contract_sha256.as_str()),
        ("package_sha256", binding.package_sha256.as_str()),
        ("stage_graph_sha256", binding.stage_graph_sha256.as_str()),
        (
            "command_manifest_sha256",
            binding.command_manifest_sha256.as_str(),
        ),
        (
            "runtime_manifest_sha256",
            binding.runtime_manifest_sha256.as_str(),
        ),
        ("binary_sha256", binding.binary_sha256.as_str()),
        (
            "binary_signature_envelope_sha256",
            binding.binary_signature_envelope_sha256.as_str(),
        ),
        ("trust_policy_sha256", binding.trust_policy_sha256.as_str()),
        ("workload_sha256", binding.workload_sha256.as_str()),
        ("binding_sha256", binding.binding_sha256.as_str()),
    ] {
        if !is_hex_len(val, 64, 64) {
            return Err(format!("INVALID_HASH: {name} must be 64 hex chars"));
        }
    }
    for (name, rel) in [
        (
            "binary_relative_path",
            binding.binary_relative_path.as_str(),
        ),
        (
            "workload_relative_path",
            binding.workload_relative_path.as_str(),
        ),
    ] {
        if rel.is_empty()
            || rel.starts_with('/')
            || rel.starts_with('\\')
            || rel.contains(':')
            || Path::new(rel)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "PATH_TRAVERSAL_RISK: {name} '{rel}' must be safe relative path"
            ));
        }
    }
    // Canonical RFC-8785 deterministic digest of all fields except `binding_sha256`.
    let canonical = serde_json::json!({
        "binary_artifact_id": binding.binary_artifact_id,
        "binary_relative_path": binding.binary_relative_path,
        "binary_sha256": binding.binary_sha256,
        "binary_signature_envelope_sha256": binding.binary_signature_envelope_sha256,
        "candidate_content_manifest_sha256": binding.candidate_content_manifest_sha256,
        "candidate_git_oid": binding.candidate_git_oid,
        "candidate_tree_oid": binding.candidate_tree_oid,
        "canonicalization_version": binding.canonicalization_version,
        "command_manifest_sha256": binding.command_manifest_sha256,
        "contract_sha256": binding.contract_sha256,
        "git_object_format": binding.git_object_format,
        "package_revision": binding.package_revision,
        "package_sha256": binding.package_sha256,
        "run_id": binding.run_id,
        "runtime_manifest_sha256": binding.runtime_manifest_sha256,
        "runtime_release_id": binding.runtime_release_id,
        "runtime_source_git_oid": binding.runtime_source_git_oid,
        "schema_version": binding.schema_version,
        "signer_key_id": binding.signer_key_id,
        "stage_graph_sha256": binding.stage_graph_sha256,
        "task_id": binding.task_id,
        "trust_policy_sha256": binding.trust_policy_sha256,
        "workload_artifact_id": binding.workload_artifact_id,
        "workload_relative_path": binding.workload_relative_path,
        "workload_sha256": binding.workload_sha256,
    });
    let serialized = serde_json::to_vec(&canonical).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(&serialized);
    let actual_hex = format!("{:x}", hasher.finalize());
    if !actual_hex.eq_ignore_ascii_case(&binding.binding_sha256) {
        return Err(format!(
            "HASH_MISMATCH: binding_sha256 expected '{}', computed '{actual_hex}'",
            binding.binding_sha256
        ));
    }
    Ok(())
}

/// Resolves optional `--test-threads` from `HARNESS_TEST_THREADS` env or `HarnessInvariantManifest` (`[1, 64]`).
pub fn resolve_workspace_test_threads(repo_root: &Path) -> Option<usize> {
    if let Ok(raw_env) = std::env::var("HARNESS_TEST_THREADS")
        && let Ok(parsed) = raw_env.trim().parse::<usize>()
        && parsed >= 1
    {
        return Some(parsed.clamp(1, 64));
    }
    if let Ok(Some((_, manifest))) = load_repo_invariant_manifest(repo_root) {
        if let Some(threads) = manifest.test_threads
            && threads >= 1
        {
            return Some(threads.clamp(1, 64));
        }
        if manifest.serialize_workspace_tests {
            return Some(1);
        }
    }
    None
}

/// Builds `cargo test --manifest-path ... --workspace` arguments, appending `-- --test-threads=<N>` when set.
pub fn build_cargo_test_args(manifest_str: &str, test_threads: Option<usize>) -> Vec<String> {
    let mut args = vec![
        "test".to_string(),
        "--manifest-path".to_string(),
        manifest_str.to_string(),
        "--workspace".to_string(),
    ];
    if let Some(threads) = test_threads {
        let clamped = threads.clamp(1, 64);
        args.push("--".to_string());
        args.push(format!("--test-threads={clamped}"));
    }
    args
}

/// Verifies `cargo fmt --check`, `cargo clippy`, and `cargo test --workspace` for `--cicd-verify` and Behavioral ACs (`U5`).
pub fn execute_local_rust_verification_suite(
    repo_root: &Path,
    required_test_names: &[String],
    findings: &mut Vec<AuditFinding>,
) -> bool {
    run_local_rust_verification_suite_dedup(repo_root, required_test_names, false, None, findings).0
}

/// Internal deduplicated suite runner (`SPEC_WT77A` R2/R4): always runs live `cargo fmt --check`,
/// optionally reuses verified strict Layer-3 clippy and/or workspace test stdout.
pub(crate) fn run_local_rust_verification_suite_dedup(
    repo_root: &Path,
    required_test_names: &[String],
    reuse_clippy_clean: bool,
    reuse_workspace_test_stdout: Option<&str>,
    findings: &mut Vec<AuditFinding>,
) -> (bool, Option<String>) {
    let manifest_path = repo_root.join("Cargo.toml");
    use FindingSeverity as Sev;
    let mut all_ok = true;
    let mut record = |sev, id: &str, loc: &str, msg: String| {
        if !matches!(sev, Sev::Verified) {
            all_ok = false;
        }
        findings.push(AuditFinding {
            severity: sev,
            rule_id: id.into(),
            location: loc.into(),
            message: msg,
            waiver_ticket: None,
        });
    };
    if !manifest_path.exists() {
        record(
            Sev::Unverified,
            "LOCAL_CI_MISSING_CARGO_TOML",
            "Cargo.toml",
            "Cargo.toml missing; local CI parity unverified.".into(),
        );
        return (false, None);
    }
    let manifest_str = manifest_path.to_str().unwrap_or("Cargo.toml");
    let nested_rustfmt = repo_root.join(".nautilus-engineering").join("rustfmt.toml");
    let (fmt_loc, fmt_cfg) = if repo_root.join("rustfmt.toml").is_file() {
        ("rustfmt.toml", None)
    } else if nested_rustfmt.is_file() {
        (".nautilus-engineering/rustfmt.toml", Some(nested_rustfmt))
    } else {
        ("Cargo.toml (default rustfmt)", None)
    };
    let opts_both = IoOpts::simple(IoCap::File, IoCap::File);
    let mut fmt_cmd = Command::new("cargo");
    fmt_cmd.current_dir(repo_root).args([
        "fmt",
        "--manifest-path",
        manifest_str,
        "--all",
        "--",
        "--check",
    ]);
    if let Some(ref cfg_path) = fmt_cfg {
        fmt_cmd.arg("--config-path").arg(cfg_path);
    }
    match run_command_file_captured(&mut fmt_cmd, opts_both, |_| {}) {
        Ok(o) if o.status.success() => record(
            Sev::Verified,
            "LOCAL_RUSTFMT_PASS",
            fmt_loc,
            if fmt_cfg.is_some() {
                "cargo fmt --all -- --check --config-path .nautilus-engineering/rustfmt.toml exited 0.".into()
            } else {
                "cargo fmt --all -- --check exited 0.".into()
            },
        ),
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.stdout)
                .lines()
                .chain(String::from_utf8_lossy(&o.stderr).lines())
                .filter(|l| !l.trim().is_empty())
                .take(5)
                .collect::<Vec<_>>()
                .join(" | ");
            record(
                Sev::Blocked,
                "LOCAL_RUSTFMT_FAILED",
                fmt_loc,
                format!("cargo fmt --all -- --check failed: {detail}"),
            );
        }
        Err(e) => record(
            Sev::Unverified,
            "LOCAL_RUSTFMT_EXEC_ERR",
            fmt_loc,
            format!("Failed running cargo fmt: {e}"),
        ),
    }
    if reuse_clippy_clean {
        record(Sev::Verified, "LOCAL_CLIPPY_STRICT_PASS", "Cargo.toml", "Reused verified Layer-3 strict cargo clippy --workspace --all-targets -- -D warnings pass (dedup).".into());
    } else {
        let clippy_args = [
            "clippy",
            "--manifest-path",
            manifest_str,
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ];
        match run_command_file_captured(
            Command::new("cargo")
                .current_dir(repo_root)
                .args(clippy_args),
            IoOpts::simple(IoCap::Null, IoCap::File),
            |_| {},
        ) {
            Ok(o) if o.status.success() => record(
                Sev::Verified,
                "LOCAL_CLIPPY_STRICT_PASS",
                "Cargo.toml",
                "cargo clippy --workspace --all-targets -- -D warnings exited 0.".into(),
            ),
            Ok(o) => record(
                Sev::Blocked,
                "LOCAL_CLIPPY_FAILED",
                "Cargo.toml",
                format!(
                    "cargo clippy failed: {}",
                    String::from_utf8_lossy(&o.stderr)
                        .lines()
                        .take(5)
                        .collect::<Vec<_>>()
                        .join(" | ")
                ),
            ),
            Err(e) => record(
                Sev::Unverified,
                "LOCAL_CLIPPY_EXEC_ERR",
                "Cargo.toml",
                format!("Failed running cargo clippy: {e}"),
            ),
        }
    }
    if let Some(reused) = reuse_workspace_test_stdout {
        let (reused_ok, cap) = crate::git_worktree::verify_reused_workspace_test_stdout(
            reused,
            required_test_names,
            findings,
        );
        return (all_ok && reused_ok, cap);
    }
    let mut captured_stdout: Option<String> = None;
    let test_threads = resolve_workspace_test_threads(repo_root);
    let test_args = build_cargo_test_args(manifest_str, test_threads);
    let mut test_cmd = Command::new("cargo");
    test_cmd
        .current_dir(repo_root)
        .args(&test_args)
        .env_remove("HARNESS_MUTATION_OFFLOAD");
    if let Some(threads) = test_threads {
        test_cmd.env("RUST_TEST_THREADS", threads.to_string());
    }
    match run_command_file_captured(&mut test_cmd, opts_both, |_| {}) {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout).to_string();
            let missing: Vec<String> = required_test_names
                .iter()
                .filter(|f| !f.trim().is_empty() && !stdout.contains(f.trim()))
                .cloned()
                .collect();
            if stdout.contains("test result: ok.") && missing.is_empty() {
                let note = test_threads
                    .map(|t| format!(" (--test-threads={t})"))
                    .unwrap_or_default();
                record(
                    Sev::Verified,
                    "LOCAL_CARGO_TEST_PASS",
                    "Cargo.toml",
                    format!(
                        "cargo test --workspace{note} passed and executed {} required protecting tests.",
                        required_test_names.len()
                    ),
                );
                captured_stdout = Some(stdout);
            } else {
                record(
                    Sev::Blocked,
                    "REQUIRED_TESTS_NOT_EXECUTED",
                    "Cargo.toml",
                    format!(
                        "Required tests missing from `cargo test` execution output: {missing:?}"
                    ),
                );
            }
        }
        Ok(o) => {
            let (out_s, err_s) = (
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr),
            );
            let fails: Vec<&str> = out_s
                .lines()
                .chain(err_s.lines())
                .filter(|l| {
                    l.contains("FAILED")
                        || l.contains("panicked at")
                        || l.contains("error[")
                        || l.contains("assertion")
                })
                .take(8)
                .collect();
            let detail = if fails.is_empty() {
                err_s.lines().take(5).collect::<Vec<_>>().join(" | ")
            } else {
                fails.join(" | ")
            };
            record(
                Sev::Blocked,
                "LOCAL_CARGO_TEST_FAILED",
                "Cargo.toml",
                format!("cargo test failed: {detail}"),
            );
        }
        Err(e) => record(
            Sev::Unverified,
            "LOCAL_CARGO_TEST_EXEC_ERR",
            "Cargo.toml",
            format!("Failed running cargo test: {e}"),
        ),
    }
    (all_ok, captured_stdout)
}

#[cfg(test)]
#[allow(clippy::let_underscore_must_use)]
mod tests {
    use super::*;

    fn sample_hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    #[test]
    fn test_universal_gates_end_to_end_fail_closed() {
        // 1. 4-state verdict rules: unwaived DEGRADED escalates to UNVERIFIED -> BLOCKED.
        let tmp = std::env::temp_dir().join(format!(
            "harness_u_gates_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1)
        ));
        fs::create_dir_all(tmp.join("reports/WT-U1")).unwrap();
        let rep_blocked = finalize_and_write_findings_report(
            &tmp,
            "WT-U1",
            vec![AuditFinding {
                severity: FindingSeverity::Degraded,
                rule_id: "TEST_DEGRADED".to_string(),
                location: "src/lib.rs:10".to_string(),
                message: "Unwaived debt".to_string(),
                waiver_ticket: None,
            }],
        )
        .unwrap();
        assert_eq!(rep_blocked.terminal_verdict, "BLOCKED");
        assert_eq!(rep_blocked.unverified_count, 1);

        // Waived DEGRADED + VERIFIED -> ACCEPTED_WITH_DEFERRED_FINDINGS (never ACCEPTED).
        let rep_deferred = finalize_and_write_findings_report(
            &tmp,
            "WT-U1",
            vec![
                AuditFinding {
                    severity: FindingSeverity::Verified,
                    rule_id: "OK_CHECK".to_string(),
                    location: "Cargo.toml".to_string(),
                    message: "ok".to_string(),
                    waiver_ticket: None,
                },
                AuditFinding {
                    severity: FindingSeverity::Degraded,
                    rule_id: "TEST_DEGRADED".to_string(),
                    location: "src/lib.rs:10".to_string(),
                    message: "Waived".to_string(),
                    waiver_ticket: Some("TECH-101".to_string()),
                },
            ],
        )
        .unwrap();
        assert_eq!(
            rep_deferred.terminal_verdict,
            "ACCEPTED_WITH_DEFERRED_FINDINGS"
        );

        // 2. Dishonest TRACE reconciliation fails when claims None while findings exist.
        let mut trace_errs = Vec::new();
        audit_trace_honesty(
            "TRACE_WTU1.md",
            "## [DEFECTS_AND_BUGS_FIXED]\n- Zero defects logged.\n## [ACCOUNTABILITY_FOOTER]\n- SKIPPED: None\n- UNCHECKED: None\n",
            1,
            &rep_deferred,
            &mut trace_errs,
        );
        assert!(
            trace_errs
                .iter()
                .any(|e| e.contains("DISHONEST_TRACE_RECONCILIATION"))
        );

        // 3. Reverse reconciliation: TRACE documents defects fixed while defect_registry == 0 must fail closed.
        let mut reverse_errs = Vec::new();
        audit_trace_honesty(
            "TRACE_WTU2.md",
            "## [DEFECTS_AND_BUGS_FIXED]\n- Fixed SQL query timeout by adding index.\n## [ACCOUNTABILITY_FOOTER]\n- SKIPPED: None\n- UNCHECKED: None\n",
            0,
            &rep_deferred,
            &mut reverse_errs,
        );
        assert!(
            reverse_errs
                .iter()
                .any(|e| e.contains("DISHONEST_TRACE_RECONCILIATION"))
        );

        // 4. Genuine zero-defect WT with "- None recorded." and defects_logged_count == 0 passes.
        let mut clean_errs = Vec::new();
        audit_trace_honesty(
            "TRACE_WTU3.md",
            "## [DEFECTS_AND_BUGS_FIXED]\n- None recorded.\n## [ACCOUNTABILITY_FOOTER]\n- SKIPPED: Deferred UI\n- UNCHECKED: None\n",
            0,
            &rep_deferred,
            &mut clean_errs,
        );
        assert!(
            clean_errs.is_empty(),
            "clean zero-defect trace should pass, got: {clean_errs:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_clippy_json_dead_code_diff_and_unwired_symbol() {
        let json_stream = r#"{"reason":"compiler-message","message":{"code":{"code":"dead_code"},"level":"warning","message":"function `unused_helper` is never used","spans":[{"file_name":"crates/mod_a/src/lib.rs","line_start":42,"is_primary":true}]}}"#;
        let diags = parse_clippy_json_messages(json_stream);
        assert_eq!(diags.len(), 1);

        let mut added = BTreeMap::new();
        let mut lines = BTreeSet::new();
        lines.insert(42usize);
        added.insert("crates/mod_a/src/lib.rs".to_string(), lines);

        let mut findings = Vec::new();
        evaluate_clippy_diagnostics_against_diff(&diags, &added, &BTreeSet::new(), &mut findings);
        assert!(findings.iter().any(|f| {
            f.severity == FindingSeverity::Blocked && f.rule_id == "NEW_DEAD_CODE_IN_DIFF"
        }));
    }

    #[test]
    fn test_universal_invariant_manifest_generic_rules() {
        let tmp = std::env::temp_dir().join(format!(
            "harness_manifest_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(2)
        ));
        fs::create_dir_all(tmp.join("crates/core/src")).unwrap();
        fs::create_dir_all(tmp.join("crates/app/src")).unwrap();
        fs::create_dir_all(tmp.join("configs/sym")).unwrap();

        fs::write(
            tmp.join("crates/core/src/lib.rs"),
            "pub fn helper_a() {}\npub fn orphan_pub_fn() {}\n",
        )
        .unwrap();
        fs::write(
            tmp.join("crates/app/src/main.rs"),
            "fn main() { helper_a(); let _ = std::process::Command::new(\"x\").output(); }\n",
        )
        .unwrap();
        fs::write(
            tmp.join("configs/sym/TEST.json"),
            r#"{"params":{"sl":3.0,"trail":2.5,"min_rr":1.5}}"#,
        )
        .unwrap();

        let manifest = HarnessInvariantManifest {
            schema_version: "1.0.0".to_string(),
            forbidden_patterns: vec![ForbiddenPatternRule {
                rule_id: "NO_IGNORED_CMD".to_string(),
                scope: "production_only".to_string(),
                file_path_contains: vec![],
                exclude_path_contains: vec![],
                contains_all_tokens: vec!["let _ =".to_string(), "Command::".to_string()],
                severity: "BLOCKED".to_string(),
                waiver_ticket: None,
                message: "Ignored Command output".to_string(),
            }],
            required_call_edges: vec![RequiredCallEdgeRule {
                rule_id: "MISSING_REQUIRED_EDGE".to_string(),
                source_path: "crates/app/src/main.rs".to_string(),
                target_symbols: vec!["missing_pipeline_fn".to_string()],
                mode: "all".to_string(),
                message: "App must invoke pipeline".to_string(),
            }],
            config_bounds: vec![ConfigBoundRule {
                rule_id: "RR_INVARIANT".to_string(),
                file_prefix: "configs/sym/".to_string(),
                lhs_key: "params.trail".to_string(),
                rhs_key: "params.sl".to_string(),
                factor_key: Some("params.min_rr".to_string()),
                default_factor: 1.0,
                op: "gte".to_string(),
                override_map_key: None,
                strip_prefix_in_override: None,
                message: "Trail must be >= sl * min_rr".to_string(),
            }],
            required_key_separations: vec![],
            ..Default::default()
        };

        let mut findings = Vec::new();
        evaluate_invariant_manifest(&tmp, "manifest.json", &manifest, &mut findings).unwrap();
        assert!(findings.iter().any(|f| f.rule_id == "NO_IGNORED_CMD"));
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "MISSING_REQUIRED_EDGE")
        );
        assert!(findings.iter().any(|f| f.rule_id == "RR_INVARIANT"));

        // Verify zero-caller pub symbol & multi-binary matrix checks.
        let mut added = BTreeMap::new();
        let mut lns = BTreeSet::new();
        lns.insert(2usize);
        added.insert("crates/core/src/lib.rs".to_string(), lns);
        let mut unwired_findings = Vec::new();
        audit_unwired_new_pub_symbols(&tmp, &added, &mut unwired_findings);
        assert!(
            unwired_findings
                .iter()
                .any(|f| f.rule_id == "UNWIRED_DEAD_ARTIFACT")
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_execution_binding_verifier_pure_rust() {
        let mut binding = ExecutionBinding {
            schema_version: "1".to_string(),
            canonicalization_version: "RFC8785".to_string(),
            task_id: "WT-36".to_string(),
            run_id: "RUN-1".to_string(),
            git_object_format: "sha1".to_string(),
            candidate_git_oid: "a".repeat(40),
            candidate_tree_oid: "b".repeat(40),
            candidate_content_manifest_sha256: sample_hex64('1'),
            contract_sha256: sample_hex64('2'),
            package_revision: "rev1".to_string(),
            package_sha256: sample_hex64('3'),
            stage_graph_sha256: sample_hex64('4'),
            command_manifest_sha256: sample_hex64('5'),
            runtime_release_id: "NRH-1.4.0".to_string(),
            runtime_source_git_oid: "c".repeat(40),
            runtime_manifest_sha256: sample_hex64('6'),
            binary_artifact_id: "bin-1".to_string(),
            binary_relative_path: "bin/releases/NRH-1.4.0/nautilus-rust-harness.exe".to_string(),
            binary_sha256: sample_hex64('7'),
            binary_signature_envelope_sha256: sample_hex64('8'),
            signer_key_id: "owner-ed25519".to_string(),
            trust_policy_sha256: sample_hex64('9'),
            workload_artifact_id: "wl-1".to_string(),
            workload_relative_path: "reports/WT-36/audit_findings.json".to_string(),
            workload_sha256: sample_hex64('a'),
            binding_sha256: sample_hex64('0'),
        };
        // Reject hash mismatch first.
        assert!(
            validate_execution_binding(&binding)
                .unwrap_err()
                .contains("HASH_MISMATCH")
        );

        // Verify valid canonical SHA-256 binding passes.
        let canonical = serde_json::json!({
            "binary_artifact_id": binding.binary_artifact_id,
            "binary_relative_path": binding.binary_relative_path,
            "binary_sha256": binding.binary_sha256,
            "binary_signature_envelope_sha256": binding.binary_signature_envelope_sha256,
            "candidate_content_manifest_sha256": binding.candidate_content_manifest_sha256,
            "candidate_git_oid": binding.candidate_git_oid,
            "candidate_tree_oid": binding.candidate_tree_oid,
            "canonicalization_version": binding.canonicalization_version,
            "command_manifest_sha256": binding.command_manifest_sha256,
            "contract_sha256": binding.contract_sha256,
            "git_object_format": binding.git_object_format,
            "package_revision": binding.package_revision,
            "package_sha256": binding.package_sha256,
            "run_id": binding.run_id,
            "runtime_manifest_sha256": binding.runtime_manifest_sha256,
            "runtime_release_id": binding.runtime_release_id,
            "runtime_source_git_oid": binding.runtime_source_git_oid,
            "schema_version": binding.schema_version,
            "signer_key_id": binding.signer_key_id,
            "stage_graph_sha256": binding.stage_graph_sha256,
            "task_id": binding.task_id,
            "trust_policy_sha256": binding.trust_policy_sha256,
            "workload_artifact_id": binding.workload_artifact_id,
            "workload_relative_path": binding.workload_relative_path,
            "workload_sha256": binding.workload_sha256,
        });
        let mut hasher = Sha256::new();
        hasher.update(serde_json::to_vec(&canonical).unwrap());
        binding.binding_sha256 = format!("{:x}", hasher.finalize());
        assert!(validate_execution_binding(&binding).is_ok());

        // Reject path traversal.
        binding.binary_relative_path = "../evil.exe".to_string();
        assert!(
            validate_execution_binding(&binding)
                .unwrap_err()
                .contains("PATH_TRAVERSAL_RISK")
        );
    }

    #[test]
    fn test_multi_binary_impact_matrix_blocks_missing_binary_and_passes_complete() {
        let tmp = std::env::temp_dir().join(format!(
            "harness_multibin_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(3)
        ));
        fs::create_dir_all(tmp.join("crates/node/src/bin")).unwrap();
        fs::create_dir_all(tmp.join("crates/shared/src")).unwrap();
        fs::write(
            tmp.join("Cargo.toml"),
            "[workspace]\nmembers = [\n  \"crates/shared\",\n  \"crates/node\",\n]\n",
        )
        .unwrap();
        fs::write(tmp.join("crates/node/src/main.rs"), "fn main() {}").unwrap();
        fs::write(tmp.join("crates/node/src/bin/worker.rs"), "fn main() {}").unwrap();

        let dirty = vec![("crates/shared/src/lib.rs".to_string(), false)];
        let mut findings = Vec::new();
        let incomplete_contract = serde_json::json!({
            "impacted_binaries": { "node": "UPDATED_AND_TESTED" }
        });
        audit_multi_binary_impact_matrix(&tmp, &dirty, &incomplete_contract, &mut findings);
        assert!(findings.iter().any(|f| {
            f.severity == FindingSeverity::Blocked && f.rule_id == "MULTI_BINARY_IMPACT_UNATTESTED"
        }));

        let mut ok_findings = Vec::new();
        let complete_contract = serde_json::json!({
            "impacted_binaries": {
                "node": "UPDATED_AND_TESTED",
                "worker": "UPDATED_AND_TESTED"
            }
        });
        audit_multi_binary_impact_matrix(&tmp, &dirty, &complete_contract, &mut ok_findings);
        assert!(ok_findings.iter().any(|f| {
            f.severity == FindingSeverity::Verified && f.rule_id == "MULTI_BINARY_IMPACT_COMPLETE"
        }));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_system_artifact_exemptions_fail_closed() {
        let tmp = std::env::temp_dir().join(format!(
            "harness_sys_art_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(5)
        ));
        fs::create_dir_all(tmp.join("docs/architecture")).unwrap();
        fs::write(
            tmp.join("docs/architecture/migration_ssot_registry.json"),
            "[]",
        )
        .unwrap();

        let docs_allowed = vec!["docs/**".to_string(), "Cargo.toml".to_string()];
        assert!(is_permitted_system_artifact(
            &tmp,
            "docs/architecture/migration_ssot_registry.json",
            &docs_allowed
        ));
        assert!(is_permitted_system_artifact(
            &tmp,
            "Cargo.lock",
            &docs_allowed
        ));

        // Fail closed when Cargo.toml or docs/** is out of scope, or JSON is corrupt.
        let src_only = vec!["crates/common-icd/**".to_string()];
        assert!(!is_permitted_system_artifact(
            &tmp,
            "docs/architecture/migration_ssot_registry.json",
            &src_only
        ));
        assert!(!is_permitted_system_artifact(&tmp, "Cargo.lock", &src_only));

        fs::write(
            tmp.join("docs/architecture/migration_ssot_registry.json"),
            "{not_an_array}",
        )
        .unwrap();
        assert!(!is_permitted_system_artifact(
            &tmp,
            "docs/architecture/migration_ssot_registry.json",
            &docs_allowed
        ));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_serialized_test_execution_manifest_opt_in() {
        let tmp = std::env::temp_dir().join(format!(
            "harness_serial_tests_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(11)
        ));
        fs::create_dir_all(tmp.join("configs/gates")).unwrap();

        // Default: no manifest -> None (parallel default args).
        assert_eq!(resolve_workspace_test_threads(&tmp), None);
        assert_eq!(
            build_cargo_test_args("Cargo.toml", None),
            vec!["test", "--manifest-path", "Cargo.toml", "--workspace"]
        );

        // Manifest opts in via `serialize_workspace_tests: true` -> Some(1).
        fs::write(
            tmp.join("configs/gates/harness_invariants.json"),
            r#"{"schema_version":"1.0.0","serialize_workspace_tests":true}"#,
        )
        .unwrap();
        let resolved = resolve_workspace_test_threads(&tmp);
        assert_eq!(resolved, Some(1));
        assert_eq!(
            build_cargo_test_args("Cargo.toml", resolved),
            vec![
                "test",
                "--manifest-path",
                "Cargo.toml",
                "--workspace",
                "--",
                "--test-threads=1"
            ]
        );

        // Explicit `test_threads` overrides boolean and clamps into [1, 64].
        fs::write(
            tmp.join("configs/gates/harness_invariants.json"),
            r#"{"schema_version":"1.0.0","serialize_workspace_tests":true,"test_threads":128}"#,
        )
        .unwrap();
        assert_eq!(resolve_workspace_test_threads(&tmp), Some(64));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_zero_python_subprocess_in_rust_harness() {
        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut rs_files = Vec::new();
        collect_ext_files(&src_dir, &["rs"], &mut rs_files);
        assert!(!rs_files.is_empty());
        for f in rs_files {
            let content = fs::read_to_string(&f).unwrap();
            for (line_no, line) in extract_production_lines(&content) {
                assert!(
                    !line.contains("Command::new(\"python\")"),
                    "Forbidden Python subprocess call in {} line {}: {}",
                    f.display(),
                    line_no,
                    line
                );
            }
        }
    }

    #[test]
    fn test_local_rust_verification_suite_enforces_rustfmt_when_configured() {
        let tmp = std::env::temp_dir().join(format!(
            "harness_fmt_gate_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(29)
        ));
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::write(
            tmp.join("Cargo.toml"),
            "[package]\nname = \"fmt_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(tmp.join("rustfmt.toml"), "max_width = 100\n").unwrap();
        fs::write(
            tmp.join("src/lib.rs"),
            "pub fn   add_one( x: i32 ) -> i32 {   x + 1 }\n",
        )
        .unwrap();

        let mut drift_findings = Vec::new();
        let drift_ok = execute_local_rust_verification_suite(&tmp, &[], &mut drift_findings);
        assert!(!drift_ok);
        assert!(
            drift_findings
                .iter()
                .any(|f| f.rule_id == "LOCAL_RUSTFMT_FAILED"
                    && f.severity == FindingSeverity::Blocked)
        );

        fs::write(
            tmp.join("src/lib.rs"),
            "pub fn add_one(x: i32) -> i32 {\n    x + 1\n}\n",
        )
        .unwrap();
        let mut clean_findings = Vec::new();
        let clean_ok = execute_local_rust_verification_suite(&tmp, &[], &mut clean_findings);
        assert!(clean_ok);
        assert!(
            clean_findings
                .iter()
                .any(|f| f.rule_id == "LOCAL_RUSTFMT_PASS"
                    && f.severity == FindingSeverity::Verified)
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_branch_base_diff_catches_committed_changes_after_git_commit() {
        let tmp = std::env::temp_dir().join(format!(
            "harness_branch_diff_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(37)
        ));
        fs::create_dir_all(tmp.join("crates/mod_a/src")).unwrap();
        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&tmp)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test User"]);
        fs::write(tmp.join("crates/mod_a/src/lib.rs"), "pub fn base() {}\n").unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "init"]);

        run_git(&["checkout", "-b", "feat/wt-test"]);
        fs::write(
            tmp.join("crates/mod_a/src/lib.rs"),
            "pub fn base() {}\npub fn committed_unwired() {}\n",
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "add symbol"]);

        // Clean working tree after commit must still report branch changes vs `main`.
        assert!(collect_git_dirty_paths(&tmp).unwrap().is_empty());
        let changed = collect_git_changed_paths_since_base(&tmp).unwrap();
        assert!(
            changed
                .iter()
                .any(|(p, untracked)| p == "crates/mod_a/src/lib.rs" && !untracked)
        );
        let added = parse_git_diff_added_lines(&tmp);
        assert!(
            added
                .get("crates/mod_a/src/lib.rs")
                .is_some_and(|lines| lines.contains(&2))
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_word_boundary_unwired_symbol_and_graph_freshness() {
        assert_eq!(
            count_identifier_occurrences("fn run() {} run_pipeline(); dry_run();", "run"),
            1
        );
        assert_eq!(count_identifier_occurrences("fn run() {} run();", "run"), 2);

        let tmp = std::env::temp_dir().join(format!(
            "harness_word_boundary_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(59)
        ));
        fs::create_dir_all(tmp.join("crates/core/src")).unwrap();
        fs::create_dir_all(tmp.join("crates/app/src")).unwrap();
        fs::create_dir_all(tmp.join("graphify-out")).unwrap();

        fs::write(tmp.join("crates/core/src/lib.rs"), "pub fn run() {}\n").unwrap();
        // `run_pipeline` contains substring `run`, which must NOT hide that `run` has 0 callers!
        fs::write(
            tmp.join("crates/app/src/main.rs"),
            "fn run_pipeline() {}\nfn main() { run_pipeline(); }\n",
        )
        .unwrap();

        let mut added = BTreeMap::new();
        let mut lns = BTreeSet::new();
        lns.insert(1usize);
        added.insert("crates/core/src/lib.rs".to_string(), lns);
        let mut findings = Vec::new();
        audit_unwired_new_pub_symbols(&tmp, &added, &mut findings);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UNWIRED_DEAD_ARTIFACT"),
            "word-boundary check must flag `pub fn run` despite `run_pipeline` substring"
        );

        // Graph freshness check with a non-matching commit SHA
        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&tmp)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success());
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test User"]);
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "init"]);

        fs::write(
            tmp.join("graphify-out/GRAPH_REPORT.md"),
            "# Report\n- Built from commit: `0000000`\n",
        )
        .unwrap();
        let (fresh, msg) = inspect_graph_index_freshness(&tmp);
        assert!(!fresh);
        assert!(msg.contains("GRAPH_INDEX_STALE"));

        let head_short = String::from_utf8(
            Command::new("git")
                .current_dir(&tmp)
                .args(["rev-parse", "--short", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        fs::write(
            tmp.join("graphify-out/GRAPH_REPORT.md"),
            format!("# Report\n- Built from commit: `{}`\n", head_short.trim()),
        )
        .unwrap();
        let (fresh_now, _) = inspect_graph_index_freshness(&tmp);
        assert!(fresh_now);

        // When `main` == `HEAD` and `origin/main` lags behind, `resolve_git_branch_base` must return None (not stale `origin/main`).
        run_git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        fs::write(
            tmp.join("crates/core/src/lib.rs"),
            "pub fn run() {}\npub fn next() {}\n",
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "advance local main"]);
        run_git(&["checkout", "-b", "feat/wt-new"]);
        assert_eq!(resolve_git_branch_base(&tmp), None);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_nrh_1_4_10_blast_radius_guard_impact_analysis_gate() {
        let tmp =
            std::env::temp_dir().join(format!("nrh_1_4_10_blast_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("crates/core/src")).unwrap();
        let contract = serde_json::json!({
            "task_id": "WT-52",
            "allowed_paths": ["task_contract.json", "crates/**"],
            "forbidden_paths": []
        });
        fs::write(
            tmp.join("task_contract.json"),
            serde_json::to_string_pretty(&contract).unwrap(),
        )
        .unwrap();
        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&tmp)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test User"]);
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "init"]);

        // Create 8 dirty .rs source files (> 7 threshold) inside allowed_paths.
        for i in 0..8 {
            fs::write(
                tmp.join(format!("crates/core/src/f{i}.rs")),
                format!("pub fn f{i}() {{}}\n"),
            )
            .unwrap();
        }

        // Without Impact Analysis -> BLOCKED
        let mut findings_blocked = Vec::new();
        run_pure_rust_scope_and_blast_guard(
            &tmp,
            "WT-52",
            Some("# PLAN\nNo section\n"),
            &mut findings_blocked,
        )
        .unwrap();
        assert!(
            findings_blocked
                .iter()
                .any(|f| f.rule_id == "BLAST_RADIUS_EXCEEDED_NO_IMPACT_ANALYSIS"),
            "8 touched .rs files without Impact Analysis must be BLOCKED"
        );

        // With `## Impact Analysis` -> VERIFIED
        let mut findings_ok = Vec::new();
        run_pure_rust_scope_and_blast_guard(
            &tmp,
            "WT-52",
            Some("# PLAN\n## Impact Analysis\n- 8 files verified\n"),
            &mut findings_ok,
        )
        .unwrap();
        assert!(
            findings_ok
                .iter()
                .any(|f| f.rule_id == "PURE_RUST_SCOPE_AND_BLAST_RADIUS_OK"),
            "8 touched .rs files with `## Impact Analysis` must PASS"
        );
        assert!(
            !findings_ok
                .iter()
                .any(|f| f.severity == FindingSeverity::Blocked)
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_midfile_cfg_test_helper_does_not_hide_production_code_below() {
        let tmp = std::env::temp_dir().join(format!(
            "harness_midfile_cfg_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(73)
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("crates/app/src")).unwrap();

        let sample_rs = concat!(
            "pub fn before_helper() {}\n",
            "#[cfg(test)]\n",
            "fn test_only_helper() {\n",
            "    let braces_in_str = \"{{{\";\n",
            "    let _ = braces_in_str;\n",
            "}\n",
            "#[cfg(test)]\n",
            "use std::collections::HashMap;\n",
            "pub fn is_cicd_status_passed(status: &str) -> bool {\n",
            "    status == \"REMOTE_CI_PASSED\"\n",
            "}\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    #[test]\n",
            "    fn hidden_in_tests() {\n",
            "        let _ = \"FORBIDDEN_TOKEN\";\n",
            "    }\n",
            "}\n",
        );
        fs::write(tmp.join("crates/app/src/main.rs"), sample_rs).unwrap();

        let prod_code = extract_production_code(sample_rs);
        assert!(prod_code.contains("before_helper"));
        assert!(!prod_code.contains("test_only_helper"));
        assert!(!prod_code.contains("HashMap"));
        assert!(
            prod_code.contains("is_cicd_status_passed"),
            "Production fn below mid-file #[cfg(test)] item must remain visible: {prod_code}"
        );
        assert!(prod_code.contains("REMOTE_CI_PASSED"));
        assert!(!prod_code.contains("hidden_in_tests"));

        let manifest = HarnessInvariantManifest {
            schema_version: "1.0.0".to_string(),
            forbidden_patterns: vec![ForbiddenPatternRule {
                rule_id: "TEST_FORBIDDEN".to_string(),
                scope: "production_only".to_string(),
                file_path_contains: Vec::new(),
                exclude_path_contains: Vec::new(),
                contains_all_tokens: vec!["FORBIDDEN_TOKEN".to_string()],
                severity: "BLOCKED".to_string(),
                message: "Forbidden token in production".to_string(),
                waiver_ticket: None,
            }],
            required_call_edges: vec![RequiredCallEdgeRule {
                rule_id: "HARNESS-PASS2-CICD-PARITY".to_string(),
                source_path: "crates/app/src/main.rs".to_string(),
                target_symbols: vec![
                    "is_cicd_status_passed".to_string(),
                    "REMOTE_CI_PASSED".to_string(),
                ],
                mode: "all".to_string(),
                message: "Parity symbol must be visible below mid-file #[cfg(test)]".to_string(),
            }],
            ..Default::default()
        };

        let mut findings = Vec::new();
        evaluate_invariant_manifest(
            &tmp,
            "configs/gates/harness_invariants.json",
            &manifest,
            &mut findings,
        )
        .unwrap();
        assert!(
            !findings
                .iter()
                .any(|f| f.severity == FindingSeverity::Blocked),
            "Unexpected blocked findings: {findings:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_wt54_ac04_empty_allowed_paths_blocked_and_nested_rustfmt_executed() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = std::env::temp_dir().join(format!("nrh_wt54_ug_{unique}"));
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::create_dir_all(tmp.join(".nautilus-engineering")).unwrap();

        // 1. Minimal valid Cargo crate with rustfmt.toml nested under .nautilus-engineering/
        fs::write(
            tmp.join("Cargo.toml"),
            "[package]\nname = \"wt54_fmt_probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            tmp.join("src/lib.rs"),
            "pub fn ping() -> u32 {\n    42\n}\n",
        )
        .unwrap();
        fs::write(
            tmp.join(".nautilus-engineering/rustfmt.toml"),
            "edition = \"2024\"\n",
        )
        .unwrap();

        let mut fmt_findings = Vec::new();
        let suite_ok = execute_local_rust_verification_suite(&tmp, &[], &mut fmt_findings);
        assert!(
            suite_ok,
            "Expected nested .nautilus-engineering/rustfmt.toml suite to pass: {fmt_findings:?}"
        );
        assert!(
            fmt_findings
                .iter()
                .any(|f| f.rule_id == "LOCAL_RUSTFMT_PASS"
                    && f.location == ".nautilus-engineering/rustfmt.toml"),
            "Expected LOCAL_RUSTFMT_PASS on .nautilus-engineering/rustfmt.toml: {fmt_findings:?}"
        );

        // 2. Removing rustfmt.toml must STILL execute cargo fmt --check with defaults (never silently skip)
        fs::remove_file(tmp.join(".nautilus-engineering/rustfmt.toml")).unwrap();
        let mut default_fmt_findings = Vec::new();
        let _ = execute_local_rust_verification_suite(&tmp, &[], &mut default_fmt_findings);
        assert!(
            default_fmt_findings
                .iter()
                .any(|f| f.rule_id == "LOCAL_RUSTFMT_PASS"
                    && f.location == "Cargo.toml (default rustfmt)"),
            "Expected default rustfmt execution without rustfmt.toml: {default_fmt_findings:?}"
        );

        // 3. Empty allowed_paths in task_contract.json MUST be BLOCKED (`EMPTY_ALLOWED_PATHS_FORBIDDEN`)
        for git_args in [
            &["init"][..],
            &["config", "user.email", "wt54@test.local"][..],
            &["config", "user.name", "WT54 Test"][..],
            &["add", "."][..],
            &["commit", "-m", "init"][..],
        ] {
            let st = Command::new("git")
                .current_dir(&tmp)
                .args(git_args)
                .status()
                .unwrap();
            assert!(st.success(), "git {git_args:?} failed");
        }
        fs::write(
            tmp.join("task_contract.json"),
            r#"{"task_id":"WT-54","allowed_paths":[],"forbidden_paths":[]}"#,
        )
        .unwrap();
        fs::write(
            tmp.join("src/lib.rs"),
            "pub fn ping() -> u32 {\n    43\n}\n",
        )
        .unwrap();

        let mut scope_findings = Vec::new();
        run_pure_rust_scope_and_blast_guard(&tmp, "WT-54", None, &mut scope_findings).unwrap();
        assert!(
            scope_findings.iter().any(|f| {
                f.severity == FindingSeverity::Blocked
                    && f.rule_id == "EMPTY_ALLOWED_PATHS_FORBIDDEN"
            }),
            "Empty allowed_paths must be BLOCKED: {scope_findings:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_wt58_six_auto_generated_receipt_jsons_fail_closed() {
        let tmp = std::env::temp_dir().join(format!(
            "harness_wt58_receipts_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(58)
        ));
        fs::create_dir_all(tmp.join("docs/reports/sub")).unwrap();
        fs::create_dir_all(tmp.join("docs/architecture")).unwrap();

        let six_paths = [
            "docs/reports/reviewer_attestation_wt58.json",
            "docs/reports/audit_findings_wt58.json",
            "docs/reports/defect_and_bug_registry.json",
            "docs/architecture/living_atlas_status.json",
            "docs/reports/living_architecture_snapshot_prev.json",
            "docs/reports/migration_audit_summary.json",
        ];
        for rel in six_paths {
            fs::write(tmp.join(rel), "{\"ok\":true}").unwrap();
        }
        fs::write(
            tmp.join("docs/reports/sub/reviewer_attestation_wt58.json"),
            "{}",
        )
        .unwrap();
        fs::write(tmp.join("docs/reports/other.json"), "{}").unwrap();

        let docs_allowed = vec!["docs/**".to_string()];
        let src_only = vec!["crates/**".to_string()];
        for rel in six_paths {
            assert!(
                is_permitted_system_artifact(&tmp, rel, &docs_allowed),
                "expected exempt valid receipt: {rel}"
            );
            assert!(
                !is_permitted_system_artifact(&tmp, rel, &src_only),
                "must fail closed without docs/** allowed: {rel}"
            );
        }
        assert!(!is_permitted_system_artifact(
            &tmp,
            "docs/reports/sub/reviewer_attestation_wt58.json",
            &docs_allowed
        ));
        assert!(!is_permitted_system_artifact(
            &tmp,
            "docs/reports/reviewer_attestation_..wt58.json",
            &docs_allowed
        ));
        assert!(!is_permitted_system_artifact(
            &tmp,
            "docs/reports/other.json",
            &docs_allowed
        ));

        // Corrupt JSON must fail closed
        fs::write(
            tmp.join("docs/reports/audit_findings_wt58.json"),
            "{not_valid_json",
        )
        .unwrap();
        assert!(!is_permitted_system_artifact(
            &tmp,
            "docs/reports/audit_findings_wt58.json",
            &docs_allowed
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_wt64_r1_untracked_ephemeral_harness_excluded_tracked_blocked() {
        use crate::git_worktree::is_untracked_ephemeral_harness_artifact;
        assert!(is_untracked_ephemeral_harness_artifact(".harness", true));
        assert!(is_untracked_ephemeral_harness_artifact(
            ".harness/mutants_out/outcomes.json",
            true
        ));
        assert!(is_untracked_ephemeral_harness_artifact(
            r".harness\wt_diff.patch",
            true
        ));
        assert!(!is_untracked_ephemeral_harness_artifact(".harness", false));
        assert!(!is_untracked_ephemeral_harness_artifact(
            ".harness/tracked.rs",
            false
        ));
        assert!(!is_untracked_ephemeral_harness_artifact(
            ".harness_other/a.rs",
            true
        ));
        assert!(!is_untracked_ephemeral_harness_artifact(
            "crates/a.rs",
            true
        ));

        let tmp = std::env::temp_dir().join(format!(
            "harness_wt64_r1_scope_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(64)
        ));
        fs::create_dir_all(tmp.join(".harness/mutants_out")).unwrap();
        let run_git = |args: &[&str]| {
            let st = Command::new("git")
                .current_dir(&tmp)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "wt64@test"]);
        run_git(&["config", "user.name", "WT64"]);
        fs::write(tmp.join("README.md"), "init\n").unwrap();
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-q", "-m", "init"]);

        // Untracked .harness scratch + untracked stray + tracked .harness file
        fs::write(tmp.join(".harness/mutants_out/outcomes.json"), "{}").unwrap();
        fs::write(tmp.join("stray.rs"), "fn x() {}\n").unwrap();
        fs::write(tmp.join(".harness/tracked.rs"), "fn t() {}\n").unwrap();
        run_git(&["add", "-f", ".harness/tracked.rs"]);

        let changed = collect_git_changed_paths_since_base(&tmp).unwrap();
        assert!(
            !changed
                .iter()
                .any(|(p, _)| p == ".harness/mutants_out/outcomes.json"),
            "untracked .harness scratch must be excluded: {changed:?}"
        );
        assert!(
            changed.iter().any(|(p, u)| p == "stray.rs" && *u),
            "untracked stray.rs must remain flagged: {changed:?}"
        );
        assert!(
            changed
                .iter()
                .any(|(p, u)| p == ".harness/tracked.rs" && !*u),
            "tracked .harness/tracked.rs must remain fail-closed: {changed:?}"
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
    }

    #[test]
    fn test_wt75c_universal_gates_clippy_and_local_suite_invariants() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "harness_wt75c_ug_suite_{}_{nanos}",
            std::process::id()
        ));
        let empty_dir = base.join("empty");
        let mini_dir = base.join("mini_crate");
        fs::create_dir_all(&empty_dir).unwrap();
        fs::create_dir_all(mini_dir.join("src")).unwrap();
        let _cleanup_guard = crate::process_io::TempDirCleanupGuard::new(base, None);

        // 1. Missing Cargo.toml fails closed for both Clippy AST audit and local verification suite.
        let mut clippy_findings = Vec::new();
        run_pure_rust_clippy_dead_code_audit(
            &empty_dir,
            &BTreeMap::new(),
            &BTreeSet::new(),
            &mut clippy_findings,
        )
        .unwrap();
        assert!(
            clippy_findings
                .iter()
                .any(|f| f.rule_id == "MISSING_CARGO_TOML_FOR_CLIPPY"),
            "expected MISSING_CARGO_TOML_FOR_CLIPPY finding: {clippy_findings:?}"
        );

        let mut empty_suite_findings = Vec::new();
        assert!(!execute_local_rust_verification_suite(
            &empty_dir,
            &[],
            &mut empty_suite_findings,
        ));
        assert!(
            empty_suite_findings
                .iter()
                .any(|f| f.rule_id == "LOCAL_CI_MISSING_CARGO_TOML")
        );

        // 2. Real mini Cargo crate verifies required test presence + blank-entry filtering + missing test failure.
        fs::write(
            mini_dir.join("Cargo.toml"),
            "[package]\nname = \"wt75c_mini_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            mini_dir.join("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn test_mini_ok() {\n        assert_eq!(1 + 1, 2);\n    }\n}\n",
        )
        .unwrap();

        let mut pass_findings = Vec::new();
        assert!(
            execute_local_rust_verification_suite(
                &mini_dir,
                &["test_mini_ok".to_string(), "   ".to_string()],
                &mut pass_findings,
            ),
            "expected mini crate suite to pass: {pass_findings:?}"
        );
        assert!(
            pass_findings
                .iter()
                .any(|f| f.rule_id == "LOCAL_CARGO_TEST_PASS")
        );

        let mut missing_findings = Vec::new();
        assert!(
            !execute_local_rust_verification_suite(
                &mini_dir,
                &["nonexistent_required_test_wt75c".to_string()],
                &mut missing_findings,
            ),
            "expected missing required test to fail closed: {missing_findings:?}"
        );
        assert!(
            missing_findings
                .iter()
                .any(|f| f.rule_id == "REQUIRED_TESTS_NOT_EXECUTED")
        );
    }

    #[test]
    fn test_wt77a_graph_topology_freshness_and_dedup_suite() {
        let tmp = std::env::temp_dir().join(format!(
            "wt77a_ugates_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(77)
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::create_dir_all(tmp.join("graphify-out")).unwrap();
        fs::create_dir_all(tmp.join("docs/reports")).unwrap();
        fs::write(
            tmp.join("Cargo.toml"),
            "[package]\nname = \"wt77a_mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            tmp.join("src/lib.rs"),
            "pub fn one() -> usize {\n    1\n}\n",
        )
        .unwrap();

        let run_git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&tmp)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "wt77a@test"]);
        run_git(&["config", "user.name", "WT77A"]);
        run_git(&["add", "Cargo.toml", "src/lib.rs"]);
        run_git(&["commit", "-m", "init code"]);
        let built_short = String::from_utf8(
            Command::new("git")
                .current_dir(&tmp)
                .args(["rev-parse", "--short", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        fs::write(
            tmp.join("graphify-out/GRAPH_REPORT.md"),
            format!("# Report\n- Built from commit: `{built_short}`\n"),
        )
        .unwrap();

        // 1. Non-code attestation commit keeps graph topology-fresh
        fs::write(
            tmp.join("docs/reports/reviewer_attestation_wt77a.json"),
            "{}\n",
        )
        .unwrap();
        run_git(&["add", "docs/reports/reviewer_attestation_wt77a.json"]);
        run_git(&["commit", "-m", "chore: attestation only"]);
        let (fresh_after_att, msg_att) = inspect_graph_index_freshness(&tmp);
        assert!(
            fresh_after_att,
            "non-code commit must stay topology-fresh: {msg_att}"
        );
        assert!(msg_att.contains("topology-fresh"));

        // 2. Code (.rs) commit invalidates graph freshness fail-closed
        fs::write(
            tmp.join("src/lib.rs"),
            "pub fn one() -> usize {\n    2\n}\n",
        )
        .unwrap();
        run_git(&["add", "src/lib.rs"]);
        run_git(&["commit", "-m", "feat: code change"]);
        let (fresh_after_rs, msg_rs) = inspect_graph_index_freshness(&tmp);
        assert!(!fresh_after_rs);
        assert!(msg_rs.contains("GRAPH_INDEX_STALE"));

        // 3. Dedup runner reuses verified clippy + test stdout and fails closed when required test missing
        let good_stdout =
            "running 1 test\ntest test_req_ok ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        let mut ok_findings = Vec::new();
        let (ok, cap) = run_local_rust_verification_suite_dedup(
            &tmp,
            &["test_req_ok".to_string()],
            true,
            Some(good_stdout),
            &mut ok_findings,
        );
        assert!(ok, "expected dedup pass: {ok_findings:?}");
        assert!(cap.is_some());
        assert!(
            ok_findings
                .iter()
                .any(|f| f.rule_id == "LOCAL_CLIPPY_STRICT_PASS")
        );
        assert!(
            ok_findings
                .iter()
                .any(|f| f.rule_id == "LOCAL_CARGO_TEST_PASS")
        );

        let mut bad_findings = Vec::new();
        let (bad_ok, _) = run_local_rust_verification_suite_dedup(
            &tmp,
            &["missing_test_name".to_string()],
            true,
            Some(good_stdout),
            &mut bad_findings,
        );
        assert!(!bad_ok);
        assert!(
            bad_findings
                .iter()
                .any(|f| f.rule_id == "REQUIRED_TESTS_NOT_EXECUTED")
        );

        // 4. Worktree main-fallback graph freshness (merge-base, ancestor non-code commit, bogus commit, and .rs drift)
        let wt_sub = tmp.join(".worktrees").join("wt77a-sub");
        fs::create_dir_all(tmp.join(".worktrees")).unwrap();
        let main_head = String::from_utf8(
            Command::new("git")
                .current_dir(&tmp)
                .args(["rev-parse", "--short", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        run_git(&[
            "worktree",
            "add",
            "-b",
            "feat/wt77a-sub",
            wt_sub.to_str().unwrap(),
        ]);
        fs::write(
            tmp.join("graphify-out/GRAPH_REPORT.md"),
            format!("# Report\n- Built from commit: `{main_head}`\n"),
        )
        .unwrap();
        let (wt_fresh_mb, _) = inspect_graph_index_freshness(&wt_sub);
        assert!(wt_fresh_mb, "worktree pre-code at merge-base must be fresh");

        fs::write(
            tmp.join("graphify-out/GRAPH_REPORT.md"),
            "# Report\n- Built from commit: `deadbeef0000`\n",
        )
        .unwrap();
        let (wt_stale_bogus, _) = inspect_graph_index_freshness(&wt_sub);
        assert!(!wt_stale_bogus, "bogus main commit must be stale");

        // Non-code commit on main after graph build -> topology-fresh fallback
        fs::write(
            tmp.join("graphify-out/GRAPH_REPORT.md"),
            format!("# Report\n- Built from commit: `{main_head}`\n"),
        )
        .unwrap();
        fs::write(wt_sub.join("docs/note.md"), "doc\n").unwrap();
        let _ = Command::new("git")
            .current_dir(&wt_sub)
            .args(["add", "docs/note.md"])
            .status();
        let _ = Command::new("git")
            .current_dir(&wt_sub)
            .args(["commit", "-m", "doc only"])
            .status();
        let (wt_fresh_doc, _) = inspect_graph_index_freshness(&wt_sub);
        assert!(wt_fresh_doc, "worktree doc-only commit must remain fresh");

        // Code edit inside worktree invalidates main fallback
        fs::write(wt_sub.join("src/lib.rs"), "pub fn one() -> usize { 9 }\n").unwrap();
        let (wt_stale_rs, _) = inspect_graph_index_freshness(&wt_sub);
        assert!(
            !wt_stale_rs,
            "worktree .rs edit must invalidate main fallback"
        );

        let _ = Command::new("git")
            .current_dir(&tmp)
            .args(["worktree", "remove", "--force", wt_sub.to_str().unwrap()])
            .status();
        let _ = fs::remove_dir_all(&tmp);
    }
}
