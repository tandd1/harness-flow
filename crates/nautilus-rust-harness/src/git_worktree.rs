//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Single Git and Worktree adapter resolving --git-common-dir, enforcing clean-tree/non-main gates, verifying C3 reviewer HEAD binding, and resolving exact main merge commits
//! @q2_coupling: Upstream(config.rs, quality_audit.rs, runtime_gates.rs, lifecycle.rs) -> Downstream(git CLI subprocess)
//! @q3_bounds: Clean working tree excludes .gitignored receipts; HEAD != main; Reviewer attestation allows at most 1 attestation-only commit above reviewed_head_sha
//! @q4_test: crates/nautilus-rust-harness/src/git_worktree.rs::test_git_worktree_guards_and_merge_resolution

use crate::domain::{CommitSha, TreeDigest};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Resolves the canonical main repository root from any working directory or Git worktree
/// using `git rev-parse --git-common-dir` (with `.worktrees/<wt>` structural fallback).
pub fn resolve_main_root(repo_root: &Path) -> PathBuf {
    if let Ok(out) = Command::new("git")
        .args([
            "-C",
            &repo_root.to_string_lossy(),
            "rev-parse",
            "--git-common-dir",
        ])
        .output()
        && out.status.success()
    {
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !raw.is_empty() {
            let common_path = PathBuf::from(&raw);
            let abs_common = if common_path.is_absolute() {
                common_path
            } else {
                repo_root.join(&common_path)
            };
            let normalized = abs_common.canonicalize().unwrap_or(abs_common);
            if normalized.file_name().and_then(|n| n.to_str()) == Some(".git")
                && let Some(parent) = normalized.parent()
            {
                return strip_windows_verbatim_prefix(parent);
            }
        }
    }

    if let Some(parent) = repo_root.parent()
        && parent.file_name().and_then(|n| n.to_str()) == Some(".worktrees")
        && let Some(main_root) = parent.parent()
    {
        return main_root.to_path_buf();
    }
    repo_root.to_path_buf()
}

/// Resolves the Git working directory for a given worktree directory name relative to `repo_root`.
pub fn resolve_worktree_git_dir(repo_root: &Path, worktree_dir_name: &str) -> PathBuf {
    let main_root = resolve_main_root(repo_root);
    if !worktree_dir_name.trim().is_empty() {
        let candidate = main_root.join(".worktrees").join(worktree_dir_name.trim());
        if candidate.exists() {
            return candidate;
        }
    }
    repo_root.to_path_buf()
}

/// Returns the current `HEAD` commit SHA validated as a 40-char lowercase hex `CommitSha`.
pub fn current_head_sha(git_dir: &Path) -> Result<CommitSha> {
    let raw = run_git_stdout(git_dir, &["rev-parse", "HEAD"])?;
    CommitSha::parse(&raw).map_err(|e| anyhow::anyhow!("[GIT_HEAD_INVALID] {e}"))
}

/// Returns the current `HEAD^{tree}` digest validated as a 40-char lowercase hex `TreeDigest`.
pub fn current_tree_digest(git_dir: &Path) -> Result<TreeDigest> {
    commit_tree_digest(git_dir, "HEAD")
}

/// Returns the tree digest (`<rev>^{tree}`) for an arbitrary Git revision validated as a 40-char lowercase hex `TreeDigest`.
pub fn commit_tree_digest(git_dir: &Path, rev: &str) -> Result<TreeDigest> {
    let spec = format!("{rev}^{{tree}}");
    let raw = run_git_stdout(git_dir, &["rev-parse", &spec])?;
    TreeDigest::parse(&raw).map_err(|e| anyhow::anyhow!("[GIT_TREE_INVALID] {e}"))
}

/// Returns `true` when `rev` is an ancestor of `HEAD` inside `git_dir`.
pub fn is_rev_ancestor_of_head(git_dir: &Path, rev: &str) -> bool {
    is_ancestor_of_head(git_dir, rev)
}

/// Returns `true` when `ancestor_rev` is an ancestor of `descendant_rev` inside `git_dir`.
pub fn is_rev_ancestor_of(git_dir: &Path, ancestor_rev: &str, descendant_rev: &str) -> bool {
    Command::new("git")
        .args([
            "-C",
            &git_dir.to_string_lossy(),
            "merge-base",
            "--is-ancestor",
            ancestor_rev,
            descendant_rev,
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Lists normalized repository-relative file paths changed in `base_rev..head_rev`.
pub fn changed_files_between(
    git_dir: &Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<Vec<String>> {
    let range = format!("{base_rev}..{head_rev}");
    let out = run_git_stdout(git_dir, &["diff", "--name-only", &range])?;
    Ok(out
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect())
}

/// Lists uncommitted or untracked paths in `git_dir` excluding ephemeral Harness receipt files
/// and untracked `.harness/` scratch artifacts (`SPEC_WT67` R1).
pub fn list_dirty_non_receipt_files(git_dir: &Path) -> Result<Vec<String>> {
    let status_out = run_git_stdout(git_dir, &["status", "--porcelain", "--untracked-files=all"])?;
    Ok(status_out
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| {
            let is_untracked = l.starts_with("??");
            let trimmed = l.trim();
            let path_part = trimmed
                .get(2..)
                .map(str::trim)
                .unwrap_or(trimmed)
                .trim_matches('"');
            if is_ephemeral_harness_receipt_path(path_part)
                || is_untracked_ephemeral_harness_artifact(path_part, is_untracked)
            {
                None
            } else {
                Some(trimmed.to_string())
            }
        })
        .collect())
}

/// Returns the active branch name (`git rev-parse --abbrev-ref HEAD`).
pub fn current_branch_name(git_dir: &Path) -> Result<String> {
    run_git_stdout(git_dir, &["rev-parse", "--abbrev-ref", "HEAD"])
}

/// Resolves an arbitrary git ref (`main`, `origin/main`, branch name) to a `CommitSha` if it exists.
pub fn resolve_ref_sha(git_dir: &Path, git_ref: &str) -> Option<CommitSha> {
    let raw = run_git_stdout(git_dir, &["rev-parse", "--verify", git_ref]).ok()?;
    CommitSha::parse(&raw).ok()
}

/// Fail-closed pre-gate readiness guard required before `--close-prepare`, `--pipeline` Pass 1/2,
/// `--owner-sign`, `--cicd-verify`, and `--complete-seal`.
/// Rejects: (1) execution on `main`/`master`, (2) non-empty `git status --porcelain`, (3) `HEAD == main`.
pub fn assert_worktree_ready_for_gate(
    git_dir: &Path,
    wt_id: &str,
) -> Result<(CommitSha, TreeDigest)> {
    let branch = current_branch_name(git_dir).with_context(|| {
        format!(
            "[GATE_BLOCKED] Failed to inspect Git branch for `{wt_id}` at {}",
            git_dir.display()
        )
    })?;
    if branch == "main" || branch == "master" {
        anyhow::bail!(
            "[GATE_BLOCKED: ON_MAIN_BRANCH] Worktree `{wt_id}` cannot run lifecycle gates directly on `{branch}` (`{}`). Switch to the isolated feature worktree.",
            git_dir.display()
        );
    }

    let dirty_lines = list_dirty_non_receipt_files(git_dir)?;
    if !dirty_lines.is_empty() {
        let preview = dirty_lines
            .iter()
            .take(8)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        anyhow::bail!(
            "[GATE_BLOCKED: DIRTY_WORKTREE] Worktree `{wt_id}` has {} uncommitted/untracked file(s) (`{preview}`). Commit or clean all changes before running lifecycle gates.",
            dirty_lines.len()
        );
    }

    let head_sha = current_head_sha(git_dir)?;
    if let Some(main_sha) = resolve_ref_sha(git_dir, "refs/heads/main")
        .or_else(|| resolve_ref_sha(git_dir, "refs/heads/master"))
        && head_sha == main_sha
    {
        anyhow::bail!(
            "[GATE_BLOCKED: NO_COMMITS_AHEAD_OF_MAIN] Worktree `{wt_id}` HEAD (`{}`) is identical to `main`. Commit implementation changes before running lifecycle gates.",
            head_sha.as_str()
        );
    }

    let tree_digest = current_tree_digest(git_dir)?;
    Ok((head_sha, tree_digest))
}

/// Returns `true` for untracked ephemeral `.harness/` scratch artifacts generated by Harness OS (`SPEC_WT64` R1).
/// Tracked files under `.harness/` always return `false` so scope containment remains fail-closed.
pub fn is_untracked_ephemeral_harness_artifact(rel: &str, is_untracked: bool) -> bool {
    if !is_untracked {
        return false;
    }
    let norm = rel.trim().replace('\\', "/");
    norm == ".harness" || norm.starts_with(".harness/")
}

/// Returns `true` when `rel` is either the expected C3 attestation receipt or one of the 5
/// pre-commit auto-generated Living Doct metadata artifacts (`SPEC_WT64` R2).
pub fn is_permitted_attestation_commit_file(rel: &str, expected_attestation_rel: &str) -> bool {
    let norm = rel.trim().replace('\\', "/");
    let expected_norm = expected_attestation_rel.trim().replace('\\', "/");
    norm == expected_norm
        || matches!(
            norm.as_str(),
            "docs/architecture/living_atlas_status.json"
                | "docs/architecture/migration_ssot_registry.json"
                | "docs/reports/migration_audit_summary.json"
                | "docs/reports/living_architecture_interactive.html"
                | "docs/reports/living_architecture_snapshot_prev.json"
        )
}

/// Verifies that a C3 Reviewer `reviewed_head_sha` matches `HEAD`, OR allows ONLY a single top
/// attestation commit above `reviewed_head_sha` whose diff includes `expected_attestation_rel`
/// and touches exclusively `expected_attestation_rel` plus pre-commit Living Doct metadata.
pub fn verify_reviewer_head_binding(
    git_dir: &Path,
    reviewed_head_sha: &str,
    expected_attestation_rel: &str,
) -> Result<(), String> {
    let reviewed = CommitSha::parse(reviewed_head_sha)
        .map_err(|e| format!("[REVIEWER_ATTESTATION_STALE_HEAD] Invalid reviewed_head_sha: {e}"))?;
    let head = current_head_sha(git_dir)
        .map_err(|e| format!("[REVIEWER_ATTESTATION_STALE_HEAD] Unable to read HEAD: {e}"))?;

    if reviewed == head {
        return Ok(());
    }

    if !is_ancestor_of_head(git_dir, reviewed.as_str()) {
        return Err(format!(
            "[REVIEWER_ATTESTATION_STALE_HEAD] reviewed_head_sha `{}` is not an ancestor of current HEAD `{}`.",
            reviewed.as_str(),
            head.as_str()
        ));
    }

    let range = format!("{}..{}", reviewed.as_str(), head.as_str());
    let count_raw = run_git_stdout(git_dir, &["rev-list", "--count", &range]).map_err(|_| {
        format!(
            "[REVIEWER_ATTESTATION_STALE_HEAD] reviewed_head_sha `{}` is not an ancestor of current HEAD `{}`.",
            reviewed.as_str(),
            head.as_str()
        )
    })?;
    let commit_delta: usize = count_raw.trim().parse().unwrap_or(usize::MAX);
    if commit_delta != 1 {
        return Err(format!(
            "[REVIEWER_ATTESTATION_STALE_HEAD] reviewed_head_sha `{}` is {commit_delta} commits behind HEAD `{}` (max 1 attestation-only commit permitted).",
            reviewed.as_str(),
            head.as_str()
        ));
    }

    let changed_raw = run_git_stdout(git_dir, &["diff", "--name-only", &range]).map_err(|e| {
        format!("[REVIEWER_ATTESTATION_STALE_HEAD] Failed inspecting diff `{range}`: {e}")
    })?;
    let expected_norm = expected_attestation_rel.replace('\\', "/");
    let changed_files: Vec<String> = changed_raw
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect();
    let has_expected = changed_files.iter().any(|f| f == &expected_norm);
    if !has_expected
        || changed_files
            .iter()
            .any(|f| !is_permitted_attestation_commit_file(f, &expected_norm))
    {
        return Err(format!(
            "[REVIEWER_ATTESTATION_STALE_HEAD] Commit above reviewed_head_sha `{}` modified non-attestation files: {:?} (only `{expected_norm}` and pre-commit Living Doct metadata permitted).",
            reviewed.as_str(),
            changed_files
        ));
    }

    Ok(())
}

/// Resolves the exact merge commit SHA on `main` for a sealed worktree card.
/// Primary path (immutable): `sealed_head_sha` ancestry + `--ancestry-path --merges` (or `sealed_head_sha` itself on FF merge).
/// Historical fallback (ONLY for pre-WT39 cards lacking `sealed_head_sha`): branch ref / first-parent merge log lookup.
pub fn resolve_merge_commit_on_main(
    main_root: &Path,
    sealed_head_sha: Option<&CommitSha>,
    branch_name: &str,
    wt_id: &str,
) -> Result<Option<CommitSha>> {
    // 1. Primary immutable path: sealed_head_sha
    if let Some(sealed_sha) = sealed_head_sha {
        if is_ancestor_of_head(main_root, sealed_sha.as_str()) {
            let range = format!("{}..HEAD", sealed_sha.as_str());
            if let Ok(merges) = run_git_stdout(
                main_root,
                &[
                    "rev-list",
                    "--ancestry-path",
                    "--merges",
                    "--reverse",
                    &range,
                ],
            ) && let Some(first_merge) = merges.lines().map(str::trim).find(|l| !l.is_empty())
                && let Ok(parsed) = CommitSha::parse(first_merge)
            {
                return Ok(Some(parsed));
            }
            // Fast-forward merge: sealed_head_sha itself is directly on main
            return Ok(Some(sealed_sha.clone()));
        }
        return Ok(None);
    }

    // 2. Historical fallback (pre-WT39 cards without sealed_head_sha)
    if !branch_name.trim().is_empty() {
        for cand_ref in [
            branch_name.trim().to_string(),
            format!("origin/{}", branch_name.trim()),
        ] {
            if is_ancestor_of_head(main_root, &cand_ref)
                && let Some(tip_sha) = resolve_ref_sha(main_root, &cand_ref)
            {
                let range = format!("{}..HEAD", tip_sha.as_str());
                if let Ok(merges) = run_git_stdout(
                    main_root,
                    &[
                        "rev-list",
                        "--ancestry-path",
                        "--merges",
                        "--reverse",
                        &range,
                    ],
                ) && let Some(first_merge) =
                    merges.lines().map(str::trim).find(|l| !l.is_empty())
                    && let Ok(parsed) = CommitSha::parse(first_merge)
                {
                    return Ok(Some(parsed));
                }
                return Ok(Some(tip_sha));
            }
        }
    }

    // 3. Final historical fallback: first-parent merge/commit log subject search for deleted branches (e.g., WT-61)
    if let Ok(log_out) = run_git_stdout(
        main_root,
        &["log", "--first-parent", "--format=%H%x09%s", "-n", "500"],
    ) {
        let wt_lower = wt_id.trim().to_ascii_lowercase();
        let wt_compact = wt_lower.replace('-', "");
        let branch_lower = branch_name.trim().to_ascii_lowercase();
        for line in log_out.lines() {
            if let Some((sha_part, subject)) = line.split_once('\t') {
                let subj_lower = subject.to_ascii_lowercase();
                let matched_branch = !branch_lower.is_empty() && subj_lower.contains(&branch_lower);
                let matched_wt = (!wt_lower.is_empty()
                    && contains_token_boundary(&subj_lower, &wt_lower))
                    || (!wt_compact.is_empty()
                        && contains_token_boundary(&subj_lower, &wt_compact));
                if (matched_branch || matched_wt)
                    && let Ok(parsed) = CommitSha::parse(sha_part)
                {
                    return Ok(Some(parsed));
                }
            }
        }
    }

    Ok(None)
}

fn is_ancestor_of_head(git_dir: &Path, rev: &str) -> bool {
    Command::new("git")
        .args([
            "-C",
            &git_dir.to_string_lossy(),
            "merge-base",
            "--is-ancestor",
            rev,
            "HEAD",
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_git_stdout(git_dir: &Path, args: &[&str]) -> Result<String> {
    Ok(run_git_stdout_raw(git_dir, args)?.trim().to_string())
}

fn run_git_stdout_raw(git_dir: &Path, args: &[&str]) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(git_dir);
    cmd.args(args);
    let out = cmd.output().with_context(|| {
        format!(
            "Failed executing `git {}` in {}",
            args.join(" "),
            git_dir.display()
        )
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!(
            "git `{}` failed in {}: {stderr}",
            args.join(" "),
            git_dir.display()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn is_code_or_sql_path(raw: &str) -> bool {
    let lower = raw.trim().trim_matches('"').to_ascii_lowercase();
    lower.ends_with(".rs") || lower.ends_with(".sql")
}

/// Returns `true` when `built_commit` is a verified ancestor of `HEAD` and ZERO `.rs` or `.sql`
/// files changed between `built_commit..HEAD` or in the dirty working tree (`SPEC_WT77A` R1).
pub(crate) fn is_graph_commit_topology_fresh(repo_root: &Path, built_commit: &str) -> bool {
    let built = built_commit.trim();
    if !is_ancestor_of_head(repo_root, built) {
        return false;
    }
    let Ok(committed_diff) = changed_files_between(repo_root, built, "HEAD") else {
        return false;
    };
    if committed_diff.iter().any(|p| is_code_or_sql_path(p)) {
        return false;
    }
    let Ok(dirty_lines) = list_dirty_non_receipt_files(repo_root) else {
        return false;
    };
    for line in &dirty_lines {
        let path_part = line.get(2..).map(str::trim).unwrap_or(line.as_str());
        for segment in path_part.split(" -> ") {
            if is_code_or_sql_path(segment) {
                return false;
            }
        }
    }
    true
}

/// Validates reused workspace test stdout against `test result: ok.`, absence of `test result: FAILED`,
/// and presence of all `required_test_names` (`SPEC_WT77A` R2/R4, `L5_FAIL_CLOSED`).
pub(crate) fn verify_reused_workspace_test_stdout(
    reused: &str,
    required_test_names: &[String],
    findings: &mut Vec<crate::universal_gates::AuditFinding>,
) -> (bool, Option<String>) {
    use crate::universal_gates::{AuditFinding, FindingSeverity};
    let missing: Vec<String> = required_test_names
        .iter()
        .filter(|f| !f.trim().is_empty() && !reused.contains(f.trim()))
        .cloned()
        .collect();
    if reused.contains("test result: ok.")
        && !reused.contains("test result: FAILED")
        && missing.is_empty()
    {
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "LOCAL_CARGO_TEST_PASS".to_string(),
            location: "Cargo.toml".to_string(),
            message: format!(
                "Reused verified workspace cargo test output covering {} required protecting tests (dedup).",
                required_test_names.len()
            ),
            waiver_ticket: None,
        });
        return (true, Some(reused.to_string()));
    }
    if !reused.contains("test result: ok.") || reused.contains("test result: FAILED") {
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "LOCAL_CARGO_TEST_FAILED".to_string(),
            location: "Cargo.toml".to_string(),
            message: "Reused workspace test stdout lacked `test result: ok.` or reported FAILED."
                .to_string(),
            waiver_ticket: None,
        });
    } else {
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "REQUIRED_TESTS_NOT_EXECUTED".to_string(),
            location: "Cargo.toml".to_string(),
            message: format!(
                "Required tests missing from reused `cargo test` execution output: {missing:?}"
            ),
            waiver_ticket: None,
        });
    }
    (false, None)
}

/// Machine-verified summary of whether a worktree diff touches zero production code lines (`SPEC_WT77A` R3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZeroProdDiffReport {
    /// `true` ONLY when >= 1 `.rs` file changed and 0 production lines / 0 governed non-Rust files changed.
    pub is_zero_prod_diff: bool,
    /// Human-readable fail-closed justification or disqualification reason.
    pub reason: String,
    /// Count of modified `.rs` files verified.
    pub inspected_rs_files: usize,
}

/// Evaluates whether the entire worktree diff relative to its branch base is strictly test-only (`ZERO_PROD_DIFF`, `SPEC_WT77A` R3).
/// Fail-closed: any production line edit, `#[cfg(test)]` header edit, new non-`/tests/` `.rs` file,
/// or governed non-Rust file change returns `is_zero_prod_diff = false`.
pub fn evaluate_repo_zero_prod_diff(repo_root: &Path) -> Result<ZeroProdDiffReport> {
    let merge_base =
        if let Some(base_ref) = crate::universal_gates::resolve_git_branch_base(repo_root) {
            match run_git_stdout(repo_root, &["merge-base", "HEAD", &base_ref]) {
                Ok(mb) => mb,
                Err(_) => {
                    return Ok(ZeroProdDiffReport {
                        is_zero_prod_diff: false,
                        reason: format!(
                            "Unable to compute merge-base against `{base_ref}` (fail-closed)."
                        ),
                        inspected_rs_files: 0,
                    });
                }
            }
        } else if let Ok(head_sha) = current_head_sha(repo_root) {
            head_sha.as_str().to_string()
        } else {
            return Ok(ZeroProdDiffReport {
                is_zero_prod_diff: false,
                reason: "Unable to resolve git branch base or HEAD (fail-closed).".to_string(),
                inspected_rs_files: 0,
            });
        };
    let changed = crate::universal_gates::collect_git_changed_paths_since_base(repo_root)?;
    let mut inspected_rs_files = 0usize;
    let empty_set = BTreeSet::new();

    for (raw_path, is_untracked) in changed {
        let norm = raw_path.trim().replace('\\', "/");
        if is_ephemeral_harness_receipt_path(&norm)
            || is_untracked_ephemeral_harness_artifact(&norm, is_untracked)
        {
            continue;
        }
        if harness_core_pure::mutation_policy::is_zero_prod_diff_governed_non_rust_path(&norm) {
            return Ok(ZeroProdDiffReport {
                is_zero_prod_diff: false,
                reason: format!("Governed non-Rust file modified: `{norm}`."),
                inspected_rs_files,
            });
        }
        if norm == "task_contract.json" || norm.starts_with("docs/") {
            continue;
        }
        if !norm.ends_with(".rs") {
            return Ok(ZeroProdDiffReport {
                is_zero_prod_diff: false,
                reason: format!("Non-Rust file outside docs/ modified: `{norm}`."),
                inspected_rs_files,
            });
        }

        inspected_rs_files = inspected_rs_files.saturating_add(1);
        let is_test_path = norm.contains("/tests/") || norm.starts_with("tests/");
        if is_test_path {
            if is_untracked {
                if fs::read_to_string(repo_root.join(&norm)).is_err() {
                    return Ok(ZeroProdDiffReport {
                        is_zero_prod_diff: false,
                        reason: format!("Unreadable/non-UTF-8 test file: `{norm}`."),
                        inspected_rs_files,
                    });
                }
            } else {
                let diff_text = run_git_stdout_raw(
                    repo_root,
                    &["diff", "--unified=0", &merge_base, "--", &norm],
                )
                .unwrap_or_default();
                if !harness_core_pure::mutation_policy::classify_zero_prod_diff_for_file(
                    &diff_text, true, &empty_set, &empty_set,
                ) {
                    return Ok(ZeroProdDiffReport {
                        is_zero_prod_diff: false,
                        reason: format!("Binary or unsafe test diff in `{norm}`."),
                        inspected_rs_files,
                    });
                }
            }
            continue;
        }

        if is_untracked {
            return Ok(ZeroProdDiffReport {
                is_zero_prod_diff: false,
                reason: format!("Untracked non-`/tests/` Rust file added: `{norm}`."),
                inspected_rs_files,
            });
        }
        let Ok(base_content) =
            run_git_stdout_raw(repo_root, &["show", &format!("{merge_base}:{norm}")])
        else {
            return Ok(ZeroProdDiffReport {
                is_zero_prod_diff: false,
                reason: format!("Newly added non-`/tests/` Rust file: `{norm}`."),
                inspected_rs_files,
            });
        };
        let Ok(head_content) = fs::read_to_string(repo_root.join(&norm)) else {
            return Ok(ZeroProdDiffReport {
                is_zero_prod_diff: false,
                reason: format!("Deleted or unreadable Rust file: `{norm}`."),
                inspected_rs_files,
            });
        };
        let base_prod: BTreeSet<usize> =
            crate::semantic_gates::extract_production_code_lines(&base_content)
                .into_iter()
                .map(|(ln, _, _)| ln)
                .collect();
        let head_prod: BTreeSet<usize> =
            crate::semantic_gates::extract_production_code_lines(&head_content)
                .into_iter()
                .map(|(ln, _, _)| ln)
                .collect();
        let Ok(diff_text) = run_git_stdout_raw(
            repo_root,
            &["diff", "--unified=0", &merge_base, "--", &norm],
        ) else {
            return Ok(ZeroProdDiffReport {
                is_zero_prod_diff: false,
                reason: format!("Unable to compute unified diff for `{norm}`."),
                inspected_rs_files,
            });
        };
        if !harness_core_pure::mutation_policy::classify_zero_prod_diff_for_file(
            &diff_text, false, &base_prod, &head_prod,
        ) {
            return Ok(ZeroProdDiffReport {
                is_zero_prod_diff: false,
                reason: format!("Production line or `#[cfg(test)]` boundary modified in `{norm}`."),
                inspected_rs_files,
            });
        }
    }

    if inspected_rs_files == 0 {
        return Ok(ZeroProdDiffReport {
            is_zero_prod_diff: false,
            reason: "No `.rs` files modified in worktree diff.".to_string(),
            inspected_rs_files: 0,
        });
    }

    Ok(ZeroProdDiffReport {
        is_zero_prod_diff: true,
        reason: format!(
            "Verified 0 production lines and 0 governed non-Rust files modified across {inspected_rs_files} Rust file(s)."
        ),
        inspected_rs_files,
    })
}

const AUDIT_REUSE_SCHEMA_VERSION: &str = "wt77a-audit-reuse-v1";

/// Cryptographic receipt persisted under `<git-dir>/harness_state/` for attestation-only audit reuse (`SPEC_WT77A` R4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedAuditReuseReceipt {
    /// Fixed schema tag (`wt77a-audit-reuse-v1`).
    pub schema_version: String,
    /// Worktree identifier (`WT-77A`).
    pub wt_id: String,
    /// 40-char `HEAD` SHA when the cold audit passed.
    pub audited_head_sha: String,
    /// SHA-256 digest of all non-attestation, non-ephemeral workspace files.
    pub non_attestation_digest_sha256: String,
    /// Sorted required test names verified in the cached workspace test run.
    pub required_test_names: Vec<String>,
    /// SHA-256 of the verified workspace test stdout file stored in `<git-dir>/harness_state/`.
    pub test_stdout_sha256: String,
    /// Optional SHA-256 of `docs/reports/ac_behavior_<wt>.log` verified when present at cold audit.
    #[serde(default)]
    pub ac_behavior_log_sha256: Option<String>,
    /// Whether strict Clippy passed during the cold audit.
    pub clippy_strict_passed: bool,
    /// Whether workspace tests passed during the cold audit.
    pub workspace_test_passed: bool,
}

/// Verified cache hit returned to `quality_audit::execute_quality_audit_detailed` (`SPEC_WT77A` R4).
#[derive(Debug, Clone)]
pub(crate) struct VerifiedAuditReuseMatch {
    pub audited_head_sha: String,
    pub digest_short: String,
    pub verified_test_stdout: String,
}

fn audit_reuse_state_paths(repo_root: &Path, wt_id: &str) -> Result<(PathBuf, PathBuf)> {
    let raw_git_dir = run_git_stdout(repo_root, &["rev-parse", "--git-dir"])?;
    let git_dir_path = PathBuf::from(&raw_git_dir);
    let abs_git_dir = if git_dir_path.is_absolute() {
        git_dir_path
    } else {
        repo_root.join(git_dir_path)
    };
    let state_dir = abs_git_dir.join("harness_state");
    let wt_lower = wt_id.trim().to_ascii_lowercase().replace('-', "");
    Ok((
        state_dir.join(format!("verified_audit_reuse_{wt_lower}.json")),
        state_dir.join(format!("verified_audit_test_stdout_{wt_lower}.log")),
    ))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

/// Computes a deterministic SHA-256 digest over every tracked and untracked non-ignored file in `repo_root`
/// EXCLUDING ONLY `reviewer_attestation_<wt>.json`, pre-commit Living Doct auto-metadata, and ephemeral receipts (`SPEC_WT77A` R4).
/// Any single-byte edit to Rust source, Cargo manifests, SQL, configs, hooks, specs, plans, or TRACE changes the digest.
pub fn compute_non_attestation_audit_digest(repo_root: &Path, wt_id: &str) -> Result<String> {
    let wt_lower = wt_id.trim().to_ascii_lowercase().replace('-', "");
    let expected_att_rel = format!("docs/reports/reviewer_attestation_{wt_lower}.json");
    let mut files: BTreeSet<(String, bool)> = BTreeSet::new();

    for (args, is_untracked) in [
        (&["ls-files", "-z"][..], false),
        (
            &["ls-files", "--others", "--exclude-standard", "-z"][..],
            true,
        ),
    ] {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(args)
            .output()
            .with_context(|| format!("Failed running `git {}`", args.join(" ")))?;
        if !out.status.success() {
            anyhow::bail!(
                "git `{}` failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        for chunk in out.stdout.split(|b| *b == 0) {
            if chunk.is_empty() {
                continue;
            }
            let rel = String::from_utf8_lossy(chunk).replace('\\', "/");
            if is_permitted_attestation_commit_file(&rel, &expected_att_rel)
                || is_ephemeral_harness_receipt_path(&rel)
                || is_untracked_ephemeral_harness_artifact(&rel, is_untracked)
            {
                continue;
            }
            files.insert((rel, is_untracked));
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(AUDIT_REUSE_SCHEMA_VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(wt_lower.as_bytes());
    hasher.update(b"\0");
    for (rel, _) in &files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let full = repo_root.join(rel);
        match fs::read(&full) {
            Ok(bytes) => {
                hasher.update(b"F");
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(&bytes);
                hasher.update(b"\0");
            }
            Err(_) => {
                hasher.update(b"D\0");
            }
        }
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn parse_env_truthy_value(raw: Option<&str>) -> bool {
    raw.map(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
    .unwrap_or(false)
}

/// Attempts to load a cryptographically verified audit reuse receipt for an attestation-only transition (`SPEC_WT77A` R4).
/// Fails closed (returns `None`) on `HARNESS_AUDIT_NO_CACHE=1`, digest mismatch, HEAD binding failure, or log tamper.
pub(crate) fn try_load_verified_audit_reuse(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
) -> Option<VerifiedAuditReuseMatch> {
    let no_cache = parse_env_truthy_value(std::env::var("HARNESS_AUDIT_NO_CACHE").ok().as_deref());
    try_load_verified_audit_reuse_with_no_cache(repo_root, wt_id, required_test_names, no_cache)
}

/// Deterministic internal helper accepting an explicit `no_cache_override` flag for unit-testable `HARNESS_AUDIT_NO_CACHE` invalidation (`SPEC_WT77A` R4).
pub(crate) fn try_load_verified_audit_reuse_with_no_cache(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
    no_cache_override: bool,
) -> Option<VerifiedAuditReuseMatch> {
    if no_cache_override {
        return None;
    }
    let (receipt_path, stdout_path) = audit_reuse_state_paths(repo_root, wt_id).ok()?;
    let raw = fs::read_to_string(&receipt_path).ok()?;
    let receipt: VerifiedAuditReuseReceipt = serde_json::from_str(&raw).ok()?;
    if receipt.schema_version != AUDIT_REUSE_SCHEMA_VERSION
        || !receipt.wt_id.eq_ignore_ascii_case(wt_id.trim())
        || !receipt.clippy_strict_passed
        || !receipt.workspace_test_passed
    {
        return None;
    }
    let wt_lower = wt_id.trim().to_ascii_lowercase().replace('-', "");
    let expected_att_rel = format!("docs/reports/reviewer_attestation_{wt_lower}.json");
    if verify_reviewer_head_binding(repo_root, &receipt.audited_head_sha, &expected_att_rel)
        .is_err()
    {
        return None;
    }
    let live_digest = compute_non_attestation_audit_digest(repo_root, wt_id).ok()?;
    if live_digest != receipt.non_attestation_digest_sha256 {
        return None;
    }
    if let Some(ref expected_ac_sha) = receipt.ac_behavior_log_sha256 {
        let ac_log_path = repo_root.join(format!("docs/reports/ac_behavior_{wt_lower}.log"));
        let ac_bytes = fs::read(&ac_log_path).ok()?;
        if sha256_hex(&ac_bytes) != *expected_ac_sha {
            return None;
        }
        let ac_text = String::from_utf8(ac_bytes).ok()?;
        if !ac_text.contains("test result: ok.") || ac_text.contains("test result: FAILED") {
            return None;
        }
    }
    let stdout_bytes = fs::read(&stdout_path).ok()?;
    if sha256_hex(&stdout_bytes) != receipt.test_stdout_sha256 {
        return None;
    }
    let stdout_text = String::from_utf8(stdout_bytes).ok()?;
    if !stdout_text.contains("test result: ok.") || stdout_text.contains("test result: FAILED") {
        return None;
    }
    if required_test_names.iter().any(|t| {
        let trimmed = t.trim();
        !trimmed.is_empty() && !stdout_text.contains(trimmed)
    }) {
        return None;
    }
    let digest_short = live_digest.chars().take(12).collect();
    Some(VerifiedAuditReuseMatch {
        audited_head_sha: receipt.audited_head_sha,
        digest_short,
        verified_test_stdout: stdout_text,
    })
}

/// Fail-closed gate determining whether a completed quality audit may persist an attestation-only reuse receipt (`SPEC_WT77A` R4).
pub(crate) fn should_persist_audit_reuse_receipt(
    is_git_workspace: bool,
    terminal_verdict: &str,
    blocked_count: usize,
    unverified_count: usize,
) -> bool {
    is_git_workspace && terminal_verdict != "BLOCKED" && blocked_count == 0 && unverified_count == 0
}

/// Persists a cryptographic audit reuse receipt under `<git-dir>/harness_state/` after a clean cold audit (`SPEC_WT77A` R4).
pub(crate) fn save_verified_audit_reuse(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
    verified_test_stdout: &str,
) -> Result<()> {
    if !verified_test_stdout.contains("test result: ok.")
        || verified_test_stdout.contains("test result: FAILED")
    {
        return Ok(());
    }
    let head_sha = current_head_sha(repo_root)?;
    let digest = compute_non_attestation_audit_digest(repo_root, wt_id)?;
    let (receipt_path, stdout_path) = audit_reuse_state_paths(repo_root, wt_id)?;
    if let Some(parent) = receipt_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&stdout_path, verified_test_stdout.as_bytes())?;
    let wt_lower = wt_id.trim().to_ascii_lowercase().replace('-', "");
    let ac_log_path = repo_root.join(format!("docs/reports/ac_behavior_{wt_lower}.log"));
    let ac_behavior_log_sha256 = fs::read(&ac_log_path).ok().map(|b| sha256_hex(&b));
    let mut sorted_req: Vec<String> = required_test_names
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    sorted_req.sort();
    sorted_req.dedup();
    let receipt = VerifiedAuditReuseReceipt {
        schema_version: AUDIT_REUSE_SCHEMA_VERSION.to_string(),
        wt_id: wt_id.trim().to_string(),
        audited_head_sha: head_sha.as_str().to_string(),
        non_attestation_digest_sha256: digest,
        required_test_names: sorted_req,
        test_stdout_sha256: sha256_hex(verified_test_stdout.as_bytes()),
        ac_behavior_log_sha256,
        clippy_strict_passed: true,
        workspace_test_passed: true,
    };
    let json = serde_json::to_string_pretty(&receipt)?;
    fs::write(&receipt_path, json)?;
    Ok(())
}

const DISALLOWED_SCOPED_TEST_FLAGS: &[&str] =
    &[" -p ", "--package", "--bin", "--test ", "--lib", "--doc"];

fn is_layer3_clippy_slice_clean(slice: &[crate::universal_gates::AuditFinding]) -> bool {
    use crate::universal_gates::FindingSeverity;
    slice
        .iter()
        .any(|f| f.rule_id == "CLIPPY_JSON_AST_DEAD_CODE_CLEAN")
        && !slice.iter().any(|f| f.severity == FindingSeverity::Blocked)
}

/// Checks whether Layer 2 already executed a workspace-wide `cargo test --workspace` Behavioral AC
/// and returns its verified stdout so Layer 3 can eliminate redundant `cargo test` (`SPEC_WT77A` R2).
pub(crate) fn resolve_reusable_layer2_workspace_test_stdout(
    repo_root: &Path,
    wt_id: &str,
) -> Option<String> {
    let raw = fs::read_to_string(repo_root.join("task_contract.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let mut candidates = Vec::new();
    for key in ["behavioral_acs", "acceptance_criteria"] {
        if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                let ac_id = item.get("ac_id").and_then(|v| v.as_str()).unwrap_or("");
                let cmd = item
                    .get("verification_command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let ev = item
                    .get("evidence_path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let is_behavioral = key == "behavioral_acs" || ac_id.starts_with("AC-BEHAVIOR-");
                let is_full_workspace_cargo_test = cmd.contains("cargo test")
                    && cmd.contains("--workspace")
                    && !DISALLOWED_SCOPED_TEST_FLAGS.iter().any(|f| cmd.contains(f));
                if is_behavioral && is_full_workspace_cargo_test && !ev.trim().is_empty() {
                    candidates.push(ev.trim().to_string());
                }
            }
        }
    }
    let _ = wt_id;
    for rel in candidates {
        let full = repo_root.join(&rel);
        if let Ok(text) = fs::read_to_string(&full)
            && !text.trim().is_empty()
            && text.contains("test result: ok.")
            && !text.contains("test result: FAILED")
        {
            return Some(text);
        }
    }
    None
}

/// Runs Layer-3 Rust checks with intra-audit clippy/test deduplication (`REQ-WT77A-02`) and
/// cryptographic attestation-only reuse (`REQ-WT77A-04`), returning verified workspace test stdout when available.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_layer3_rust_checks_dedup(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
    added_lines: &std::collections::BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    layer2_contract_ok: bool,
    audit_reuse: Option<&VerifiedAuditReuseMatch>,
    findings: &mut Vec<crate::universal_gates::AuditFinding>,
) -> Result<Option<String>> {
    use crate::universal_gates::{AuditFinding, FindingSeverity};

    let (reuse_clippy_clean, reuse_stdout_opt) = if let Some(hit) = audit_reuse {
        let short_head: String = hit.audited_head_sha.chars().take(12).collect();
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "AUDIT_ATTESTATION_ONLY_REUSE_VERIFIED".to_string(),
            location: format!("docs/reports/reviewer_attestation_{}.json", wt_id.to_ascii_lowercase().replace('-', "")),
            message: format!(
                "Cryptographic attestation-only reuse HIT [sha256:{}] from audited HEAD `{short_head}` (0-byte non-attestation drift).",
                hit.digest_short
            ),
            waiver_ticket: None,
        });
        findings.push(AuditFinding {
            severity: FindingSeverity::Verified,
            rule_id: "CLIPPY_JSON_AST_DEAD_CODE_CLEAN".to_string(),
            location: "Cargo.toml".to_string(),
            message: format!(
                "Reused verified strict Clippy AST pass [sha256:{}] (attestation-only commit).",
                hit.digest_short
            ),
            waiver_ticket: None,
        });
        (true, Some(hit.verified_test_stdout.clone()))
    } else {
        let pre_clippy = findings.len();
        crate::universal_gates::run_pure_rust_clippy_dead_code_audit(
            repo_root,
            added_lines,
            untracked_rs,
            findings,
        )?;
        let clippy_clean = is_layer3_clippy_slice_clean(&findings[pre_clippy..]);
        let l2_stdout = if layer2_contract_ok {
            resolve_reusable_layer2_workspace_test_stdout(repo_root, wt_id)
        } else {
            None
        };
        (clippy_clean, l2_stdout)
    };

    crate::universal_gates::audit_unwired_new_pub_symbols(repo_root, added_lines, findings);
    let contract_val_opt = fs::read_to_string(repo_root.join("task_contract.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
    crate::semantic_gates::audit_syn_ast_semantic_gates(
        repo_root,
        added_lines,
        untracked_rs,
        contract_val_opt.as_ref(),
        findings,
    );

    let (_local_suite_ok, captured_stdout) =
        crate::universal_gates::run_local_rust_verification_suite_dedup(
            repo_root,
            required_test_names,
            reuse_clippy_clean,
            reuse_stdout_opt.as_deref(),
            findings,
        );

    let pre_mut_len = findings.len();
    crate::mutation_freeze_gate::run_diff_mutation_gate(repo_root, wt_id, findings)?;
    if let Err(err) = crate::telemetry_soak_gate::record_mutation_gate_outcome(
        repo_root,
        wt_id,
        &findings[pre_mut_len..],
    ) {
        findings.push(AuditFinding {
            severity: FindingSeverity::Blocked,
            rule_id: "GATE_HISTORY_PERSIST_FAILED".to_string(),
            location: ".git/harness_state/".to_string(),
            message: format!("Failed persisting mutation gate history: {err}"),
            waiver_ticket: None,
        });
    }

    Ok(captured_stdout.or(reuse_stdout_opt))
}

fn is_ephemeral_harness_receipt_path(raw_path: &str) -> bool {
    let p = raw_path.replace('\\', "/");
    if crate::ast_policy_gate::is_runtime_auto_synced_governance_path(&p)
        || matches!(
            p.as_str(),
            "docs/traces/ENGINEERING_LESSONS_LEDGER.md"
                | "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"
        )
    {
        return true;
    }
    let Some(file_name) = p.strip_prefix("docs/reports/") else {
        return false;
    };
    if file_name.contains('/') {
        return false;
    }
    matches!(
        file_name,
        "defect_and_bug_registry.json"
            | "learning_loop_scorecard.json"
            | "harness_learning_scorecard.json"
            | "rust_binary_release_manifest.json"
    ) || (file_name.ends_with(".log") && file_name.starts_with("ac_behavior_"))
        || (file_name.ends_with(".json")
            && (file_name.starts_with("watchdog_cognitive_report_")
                || file_name.starts_with("audit_findings_")
                || file_name.starts_with("preflight_receipt_")
                || file_name.starts_with("ci_attestation_receipt_")
                || file_name.starts_with("dbtest_canary_receipt_")
                || file_name.starts_with("settled_state_card_")
                || file_name.starts_with("aerr_checkpoint_")))
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

fn contains_token_boundary(haystack: &str, needle: &str) -> bool {
    let h_bytes = haystack.as_bytes();
    let n_len = needle.len();
    if n_len == 0 || n_len > h_bytes.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let left_ok = abs == 0 || !h_bytes[abs - 1].is_ascii_alphanumeric();
        let right_idx = abs + n_len;
        let right_ok = right_idx == h_bytes.len() || !h_bytes[right_idx].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) -> Result<()> {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .with_context(|| format!("git {args:?} spawn failed"))?;
        if !out.status.success() {
            anyhow::bail!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(())
    }

    #[test]
    fn test_git_worktree_guards_and_merge_resolution() -> Result<()> {
        let unique = format!(
            "wt39_git_worktree_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(&root)?;

        git(&root, &["init", "-b", "main"])?;
        git(&root, &["config", "user.email", "test@harness.local"])?;
        git(&root, &["config", "user.name", "Harness Test"])?;
        fs::write(root.join("README.md"), "init\n")?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "chore: init main"])?;

        let wt_dir = root.join(".worktrees").join("wt99-unit");
        fs::create_dir_all(root.join(".worktrees"))?;
        git(
            &root,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt99-unit",
                &wt_dir.to_string_lossy(),
            ],
        )?;

        // 1. resolve_main_root via --git-common-dir
        let resolved_main = resolve_main_root(&wt_dir);
        assert_eq!(resolved_main.canonicalize().ok(), root.canonicalize().ok());

        // 2. HEAD == main rejected
        assert!(assert_worktree_ready_for_gate(&wt_dir, "WT-99").is_err());

        // 3. Commit a change -> ready!
        fs::write(wt_dir.join("feature.txt"), "v1\n")?;
        git(&wt_dir, &["add", "."])?;
        git(&wt_dir, &["commit", "-m", "feat: implement wt99"])?;
        let (head1, _tree1) = assert_worktree_ready_for_gate(&wt_dir, "WT-99")?;

        // 4. Dirty file rejected, while Harness auto-synced metadata files remain exempt
        assert!(is_ephemeral_harness_receipt_path(
            ".agents/harness_runtime_lock.json"
        ));
        assert!(is_ephemeral_harness_receipt_path(
            ".agents/ast_rules/no_silent_ok_unwrap_or_default.yml"
        ));
        assert!(!is_ephemeral_harness_receipt_path(
            ".agents/ast_rules/nested/evil.yml"
        ));
        assert!(!is_ephemeral_harness_receipt_path(
            ".agents/ast_rules/evil.rs"
        ));
        assert!(is_ephemeral_harness_receipt_path(
            "docs/reports/rust_binary_release_manifest.json"
        ));
        assert!(is_ephemeral_harness_receipt_path(
            "docs/traces/ENGINEERING_LESSONS_LEDGER.md"
        ));
        assert!(is_ephemeral_harness_receipt_path(
            "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"
        ));
        assert!(!is_ephemeral_harness_receipt_path(
            "docs/traces/TRACE_WT99.md"
        ));
        fs::write(wt_dir.join("dirty.tmp"), "untracked\n")?;
        assert!(assert_worktree_ready_for_gate(&wt_dir, "WT-99").is_err());
        fs::remove_file(wt_dir.join("dirty.tmp"))?;

        // 5. Reviewer attestation commit-binding check
        let att_rel = "docs/reports/reviewer_attestation_wt99.json";
        fs::create_dir_all(wt_dir.join("docs/reports"))?;
        fs::write(wt_dir.join(att_rel), "{}\n")?;
        git(&wt_dir, &["add", "."])?;
        git(&wt_dir, &["commit", "-m", "chore: reviewer attestation"])?;
        assert!(verify_reviewer_head_binding(&wt_dir, head1.as_str(), att_rel).is_ok());

        // Code edit after attestation invalidates reviewer_head_sha
        fs::write(wt_dir.join("feature.txt"), "v2 tamper\n")?;
        git(&wt_dir, &["add", "."])?;
        git(&wt_dir, &["commit", "-m", "feat: post-review tamper"])?;
        assert!(verify_reviewer_head_binding(&wt_dir, head1.as_str(), att_rel).is_err());

        // 6. Merge --no-ff into main and verify resolve_merge_commit_on_main returns the exact merge commit
        let sealed_head = current_head_sha(&wt_dir)?;
        git(
            &root,
            &[
                "merge",
                "--no-ff",
                "feat/wt99-unit",
                "-m",
                "merge(wt99): seal",
            ],
        )?;
        let main_merge_sha = current_head_sha(&root)?;
        let resolved =
            resolve_merge_commit_on_main(&root, Some(&sealed_head), "feat/wt99-unit", "WT-99")?;
        assert_eq!(resolved, Some(main_merge_sha));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_verify_reviewer_head_binding_rejects_amended_diverged_commit() -> Result<()> {
        let unique = format!(
            "wt40_reviewer_amend_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(&root)?;

        git(&root, &["init", "-b", "main"])?;
        git(&root, &["config", "user.email", "test@harness.local"])?;
        git(&root, &["config", "user.name", "Harness Test"])?;
        fs::write(root.join("README.md"), "init\n")?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "chore: init main"])?;

        let wt_dir = root.join(".worktrees").join("wt98-amend");
        fs::create_dir_all(root.join(".worktrees"))?;
        git(
            &root,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt98-amend",
                &wt_dir.to_string_lossy(),
            ],
        )?;

        fs::write(wt_dir.join("feature.txt"), "v1\n")?;
        git(&wt_dir, &["add", "."])?;
        git(&wt_dir, &["commit", "-m", "feat: initial"])?;
        let reviewed_sha = current_head_sha(&wt_dir)?;
        let tree_before = current_tree_digest(&wt_dir)?;

        // Amend commit message with identical tree -> commit diverges (non-ancestor of HEAD)
        git(&wt_dir, &["commit", "--amend", "-m", "feat: amended"])?;
        let head_after = current_head_sha(&wt_dir)?;
        let tree_after = current_tree_digest(&wt_dir)?;
        assert_ne!(reviewed_sha, head_after);
        assert_eq!(tree_before, tree_after);

        let att_rel = "docs/reports/reviewer_attestation_wt98.json";
        let res = verify_reviewer_head_binding(&wt_dir, reviewed_sha.as_str(), att_rel);
        assert!(res.is_err());
        let err_msg = res.err().unwrap_or_default();
        assert!(
            err_msg.contains("REVIEWER_ATTESTATION_STALE_HEAD")
                && err_msg.contains("is not an ancestor of current HEAD"),
            "Unexpected error message: {err_msg}"
        );

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt61a_r4_ephemeral_harness_receipt_paths() {
        for allowed in [
            "docs/reports/ac_behavior_wt61a.log",
            "docs/reports/audit_findings_wt61a.json",
            "docs/reports/preflight_receipt_wt61a.json",
            "docs/reports/watchdog_cognitive_report_wt61a.json",
            "docs/reports/ci_attestation_receipt_wt61a.json",
            "docs/reports/dbtest_canary_receipt_wt61a.json",
            "docs/reports/settled_state_card_wt61a.json",
            "docs/reports/aerr_checkpoint_wt61a.json",
            "docs/reports/defect_and_bug_registry.json",
            r"docs\reports\ac_behavior_wt60a.log",
        ] {
            assert!(
                is_ephemeral_harness_receipt_path(allowed),
                "Expected ephemeral receipt path: {allowed}"
            );
        }
        for rejected in [
            "docs/reports/nested/ac_behavior_wt61a.log",
            "docs/reports/ac_behavior_wt61a.txt",
            "docs/reports/audit_findings_wt61a.txt",
            "docs/reports/other_output.log",
            "docs/reports/reviewer_attestation_wt61a.json",
            "crates/nautilus-rust-harness/src/git_worktree.rs",
        ] {
            assert!(
                !is_ephemeral_harness_receipt_path(rejected),
                "Must not treat as ephemeral receipt: {rejected}"
            );
        }
    }

    #[test]
    fn test_wt64_r2_attestation_commit_allows_precommit_doct_rejects_code() -> Result<()> {
        let expected = "docs/reports/reviewer_attestation_wt64.json";
        for ok_path in [
            expected,
            "docs/architecture/living_atlas_status.json",
            "docs/architecture/migration_ssot_registry.json",
            "docs/reports/migration_audit_summary.json",
            "docs/reports/living_architecture_interactive.html",
            "docs/reports/living_architecture_snapshot_prev.json",
        ] {
            assert!(
                is_permitted_attestation_commit_file(ok_path, expected),
                "expected allowed attestation commit path: {ok_path}"
            );
        }
        for bad_path in [
            "crates/nautilus-rust-harness/src/git_worktree.rs",
            "task_contract.json",
            "docs/specs/SPEC_WT64.md",
            "docs/reports/reviewer_attestation_wt99.json",
        ] {
            assert!(
                !is_permitted_attestation_commit_file(bad_path, expected),
                "expected rejected attestation commit path: {bad_path}"
            );
        }

        let root = std::env::temp_dir().join(format!(
            "harness_wt64_r2_att_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(64)
        ));
        fs::create_dir_all(root.join("docs/architecture"))?;
        fs::create_dir_all(root.join("docs/reports"))?;
        git(&root, &["init", "-b", "main"])?;
        git(&root, &["config", "user.email", "wt64@test"])?;
        git(&root, &["config", "user.name", "WT64"])?;
        fs::write(root.join("README.md"), "base\n")?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "init"])?;
        let reviewed = current_head_sha(&root)?;

        // Case 1: Attestation receipt + pre-commit Living Doct metadata -> PASS
        fs::write(root.join(expected), "{\"verdict\":\"APPROVED\"}\n")?;
        fs::write(
            root.join("docs/architecture/living_atlas_status.json"),
            "{\"ok\":true}\n",
        )?;
        fs::write(
            root.join("docs/reports/migration_audit_summary.json"),
            "{\"ok\":true}\n",
        )?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "chore: commit attestation + doct"])?;
        assert!(verify_reviewer_head_binding(&root, reviewed.as_str(), expected).is_ok());

        // Case 2: Commit touching only living_atlas_status.json (missing receipt) -> FAIL
        let reviewed2 = current_head_sha(&root)?;
        fs::write(
            root.join("docs/architecture/living_atlas_status.json"),
            "{\"ok\":false}\n",
        )?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "chore: doct only without receipt"])?;
        let err_missing = verify_reviewer_head_binding(&root, reviewed2.as_str(), expected)
            .expect_err("commit missing expected attestation receipt must fail closed");
        assert!(err_missing.contains("REVIEWER_ATTESTATION_STALE_HEAD"));

        // Case 3: Commit touching receipt + code file -> FAIL
        let reviewed3 = current_head_sha(&root)?;
        fs::write(root.join(expected), "{\"verdict\":\"APPROVED\",\"r\":2}\n")?;
        fs::write(root.join("README.md"), "mutated\n")?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "chore: receipt + code drift"])?;
        let err_code = verify_reviewer_head_binding(&root, reviewed3.as_str(), expected)
            .expect_err("commit modifying non-doct file must fail closed");
        assert!(err_code.contains("REVIEWER_ATTESTATION_STALE_HEAD"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt67_list_dirty_filters_untracked_dot_harness_only() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "harness_wt67_r1_dirty_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(67)
        ));
        fs::create_dir_all(root.join(".harness"))?;
        git(&root, &["init", "-b", "main"])?;
        git(&root, &["config", "user.email", "wt67@test"])?;
        git(&root, &["config", "user.name", "WT67"])?;
        fs::write(root.join("README.md"), "base\n")?;
        git(&root, &["add", "README.md"])?;
        git(&root, &["commit", "-m", "init"])?;

        // 1. Untracked .harness/ artifacts must be ignored
        fs::write(
            root.join(".harness/session_verify_state.json"),
            "{\"conversation_id\":\"cid-67\"}\n",
        )?;
        fs::write(
            root.join(".harness/mutation_cache_wt67.json"),
            "{\"files\":[]}\n",
        )?;
        assert!(
            list_dirty_non_receipt_files(&root)?.is_empty(),
            "untracked .harness/ artifacts must not trigger DIRTY_WORKTREE"
        );

        // 2. Untracked non-harness file must still fail closed
        fs::write(root.join("scratch.txt"), "dirty\n")?;
        let dirty_non_harness = list_dirty_non_receipt_files(&root)?;
        assert_eq!(dirty_non_harness.len(), 1);
        assert!(dirty_non_harness[0].contains("scratch.txt"));
        fs::remove_file(root.join("scratch.txt"))?;

        // 3. Staged (tracked) .harness/ file must fail closed
        git(&root, &["add", ".harness/session_verify_state.json"])?;
        let dirty_staged = list_dirty_non_receipt_files(&root)?;
        assert_eq!(dirty_staged.len(), 1);
        assert!(dirty_staged[0].contains(".harness/session_verify_state.json"));

        // 4. Committed and subsequently modified .harness/ file must fail closed
        git(&root, &["commit", "-m", "chore: track harness file"])?;
        assert!(list_dirty_non_receipt_files(&root)?.is_empty());
        fs::write(
            root.join(".harness/session_verify_state.json"),
            "{\"conversation_id\":\"mutated\"}\n",
        )?;
        let dirty_modified = list_dirty_non_receipt_files(&root)?;
        assert_eq!(dirty_modified.len(), 1);
        assert!(dirty_modified[0].contains(".harness/session_verify_state.json"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt77a_topology_fresh_zero_prod_diff_and_audit_reuse() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "harness_wt77a_git_worktree_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(77)
        ));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(root.join("crates/demo/src"))?;
        fs::create_dir_all(root.join("docs/reports"))?;
        git(&root, &["init", "-b", "main"])?;
        git(&root, &["config", "user.email", "wt77a@test"])?;
        git(&root, &["config", "user.name", "WT77A"])?;
        fs::write(
            root.join("crates/demo/src/lib.rs"),
            "pub fn add(a: f64, b: f64) -> f64 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t_add() {\n        assert_eq!(add(1.0, 2.0), 3.0);\n    }\n}\n",
        )?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "init main"])?;
        git(&root, &["checkout", "-b", "feat/wt77a-unit"])?;

        // 1. Pure inline #[cfg(test)] edit + docs/task_contract/ephemeral -> ZERO_PROD_DIFF = true
        fs::create_dir_all(root.join("docs/traces"))?;
        fs::create_dir_all(root.join(".harness"))?;
        fs::write(
            root.join("crates/demo/src/lib.rs"),
            "pub fn add(a: f64, b: f64) -> f64 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t_add() {\n        assert!((add(1.0, 2.0) - 3.0).abs() < 1e-12);\n    }\n}\n",
        )?;
        fs::write(root.join("docs/traces/TRACE_WT77A.md"), "# trace\n")?;
        fs::write(root.join("task_contract.json"), "{}\n")?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "test: pure test-only edit"])?;
        fs::write(root.join(".harness/scratch.json"), "{}\n")?;
        fs::write(root.join("docs/reports/audit_findings_wt77a.json"), "{}\n")?;
        let z_ok = evaluate_repo_zero_prod_diff(&root)?;
        assert!(z_ok.is_zero_prod_diff, "expected zero-prod-diff: {z_ok:?}");
        assert_eq!(z_ok.inspected_rs_files, 1);

        // Also cover integration `tests/` path while preserving the 1-file assertion above
        fs::create_dir_all(root.join("tests"))?;
        fs::write(root.join("tests/int_test.rs"), "#[test]\nfn t_int() {}\n")?;
        git(&root, &["add", "tests/int_test.rs"])?;
        git(&root, &["commit", "-m", "test: add integration test file"])?;
        let built_sha = current_head_sha(&root)?;
        let z_ok_with_tests = evaluate_repo_zero_prod_diff(&root)?;
        assert!(
            z_ok_with_tests.is_zero_prod_diff,
            "expected zero-prod-diff with tests/: {z_ok_with_tests:?}"
        );
        assert_eq!(z_ok_with_tests.inspected_rs_files, 2);

        // Kill sha256_hex, parse_env_truthy_value, empty built_commit, and ephemeral digest invariance mutants
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(parse_env_truthy_value(Some("1")));
        assert!(parse_env_truthy_value(Some("TRUE")));
        assert!(!parse_env_truthy_value(Some("0")));
        assert!(!parse_env_truthy_value(None));
        assert!(!is_graph_commit_topology_fresh(&root, ""));

        let digest_with_ephemeral = compute_non_attestation_audit_digest(&root, "WT-77A")?;
        fs::write(
            root.join("docs/reports/audit_findings_wt77a.json"),
            "{\"x\":1}\n",
        )?;
        fs::write(root.join(".harness/scratch.json"), "{\"y\":2}\n")?;
        assert_eq!(
            digest_with_ephemeral,
            compute_non_attestation_audit_digest(&root, "WT-77A")?
        );

        // 2. Save cryptographic audit reuse receipt at built_sha, then commit ONLY reviewer_attestation -> topology fresh + reuse HIT
        let fake_stdout =
            "running 1 test\ntest t_add ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        fs::write(root.join("docs/reports/ac_behavior_wt77a.log"), fake_stdout)?;
        save_verified_audit_reuse(&root, "WT-77A", &["t_add".to_string()], fake_stdout)?;
        fs::write(
            root.join("docs/reports/reviewer_attestation_wt77a.json"),
            "{\"verdict\":\"APPROVED\"}\n",
        )?;
        git(
            &root,
            &["add", "docs/reports/reviewer_attestation_wt77a.json"],
        )?;
        git(&root, &["commit", "-m", "chore: commit attestation only"])?;
        assert!(is_graph_commit_topology_fresh(&root, built_sha.as_str()));
        let hit = try_load_verified_audit_reuse(&root, "WT-77A", &["t_add".to_string()]);
        assert!(
            hit.is_some(),
            "attestation-only commit must hit audit reuse"
        );

        // Verify fail-closed rejection on missing required test, FAILED stdout, and tampered receipt fields
        assert!(
            try_load_verified_audit_reuse(&root, "WT-77A", &["missing_test".to_string()]).is_none()
        );
        let mut reuse_findings = Vec::new();
        assert!(
            verify_reused_workspace_test_stdout(
                fake_stdout,
                &["t_add".to_string()],
                &mut reuse_findings
            )
            .0
        );
        assert!(
            !verify_reused_workspace_test_stdout(
                "test result: FAILED.",
                &["t_add".to_string()],
                &mut reuse_findings
            )
            .0
        );
        assert!(
            !verify_reused_workspace_test_stdout(
                fake_stdout,
                &["missing_t".to_string()],
                &mut reuse_findings
            )
            .0
        );

        let (receipt_path, stdout_path) = audit_reuse_state_paths(&root, "WT-77A")?;
        let orig_receipt_raw = fs::read_to_string(&receipt_path)?;
        let orig_receipt: VerifiedAuditReuseReceipt = serde_json::from_str(&orig_receipt_raw)?;
        for mut tampered in [
            {
                let mut r = orig_receipt.clone();
                r.schema_version = "old".into();
                r
            },
            {
                let mut r = orig_receipt.clone();
                r.wt_id = "WT-99".into();
                r
            },
            {
                let mut r = orig_receipt.clone();
                r.clippy_strict_passed = false;
                r
            },
            {
                let mut r = orig_receipt.clone();
                r.workspace_test_passed = false;
                r
            },
        ] {
            tampered.required_test_names.sort();
            fs::write(&receipt_path, serde_json::to_string_pretty(&tampered)?)?;
            assert!(
                try_load_verified_audit_reuse(&root, "WT-77A", &["t_add".to_string()]).is_none()
            );
        }
        fs::write(&receipt_path, &orig_receipt_raw)?;
        let fail_stdout = "test result: ok.\ntest result: FAILED.\n";
        fs::write(&stdout_path, fail_stdout)?;
        let mut fail_receipt = orig_receipt.clone();
        fail_receipt.test_stdout_sha256 = sha256_hex(fail_stdout.as_bytes());
        fs::write(&receipt_path, serde_json::to_string_pretty(&fail_receipt)?)?;
        assert!(try_load_verified_audit_reuse(&root, "WT-77A", &[]).is_none());
        fs::write(root.join("docs/reports/ac_behavior_wt77a.log"), fail_stdout)?;
        let mut fail_ac_receipt = orig_receipt.clone();
        fail_ac_receipt.ac_behavior_log_sha256 = Some(sha256_hex(fail_stdout.as_bytes()));
        fs::write(&stdout_path, fake_stdout)?;
        fs::write(
            &receipt_path,
            serde_json::to_string_pretty(&fail_ac_receipt)?,
        )?;
        assert!(try_load_verified_audit_reuse(&root, "WT-77A", &[]).is_none());
        fs::write(root.join("docs/reports/ac_behavior_wt77a.log"), fake_stdout)?;
        fs::write(&receipt_path, &orig_receipt_raw)?;

        // 3. Single-byte edit in production code -> topology stale + reuse MISS + ZERO_PROD_DIFF = false
        fs::write(
            root.join("crates/demo/src/lib.rs"),
            "pub fn add(a: f64, b: f64) -> f64 {\n    a + b + 0.0\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t_add() {\n        assert!((add(1.0, 2.0) - 3.0).abs() < 1e-12);\n    }\n}\n",
        )?;
        assert!(!is_graph_commit_topology_fresh(&root, built_sha.as_str()));
        assert!(
            try_load_verified_audit_reuse(&root, "WT-77A", &["t_add".to_string()]).is_none(),
            "single-byte code edit must immediately invalidate audit reuse"
        );
        let z_prod = evaluate_repo_zero_prod_diff(&root)?;
        assert!(!z_prod.is_zero_prod_diff);

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt77a_layer2_reuse_layer3_dedup_and_safety_branches() -> Result<()> {
        use crate::universal_gates::{AuditFinding, FindingSeverity};

        // 1. Pure safety-branch matrix for is_layer3_clippy_slice_clean & should_persist_audit_reuse_receipt
        assert!(should_persist_audit_reuse_receipt(true, "VERIFIED", 0, 0));
        assert!(!should_persist_audit_reuse_receipt(false, "VERIFIED", 0, 0));
        assert!(!should_persist_audit_reuse_receipt(true, "BLOCKED", 0, 0));
        assert!(!should_persist_audit_reuse_receipt(true, "VERIFIED", 1, 0));
        assert!(!should_persist_audit_reuse_receipt(true, "VERIFIED", 0, 1));
        let mk = |sev, rule: &str| AuditFinding {
            severity: sev,
            rule_id: rule.into(),
            location: "Cargo.toml".into(),
            message: "m".into(),
            waiver_ticket: None,
        };
        assert!(is_layer3_clippy_slice_clean(&[mk(
            FindingSeverity::Verified,
            "CLIPPY_JSON_AST_DEAD_CODE_CLEAN"
        )]));
        assert!(!is_layer3_clippy_slice_clean(&[mk(
            FindingSeverity::Verified,
            "OTHER_RULE"
        )]));
        assert!(!is_layer3_clippy_slice_clean(&[
            mk(FindingSeverity::Verified, "CLIPPY_JSON_AST_DEAD_CODE_CLEAN"),
            mk(FindingSeverity::Blocked, "CLIPPY_FAILED"),
        ]));
        assert!(is_layer3_clippy_slice_clean(&[
            mk(FindingSeverity::Verified, "CLIPPY_JSON_AST_DEAD_CODE_CLEAN"),
            mk(FindingSeverity::Degraded, "MINOR_NOTE"),
        ]));

        // 2. verify_reused_workspace_test_stdout exact rule_id discrimination (kills && vs || safety branch)
        let mut f_mixed = Vec::new();
        assert!(
            !verify_reused_workspace_test_stdout(
                "test t_a ... ok\ntest result: ok.\ntest result: FAILED.\n",
                &["t_a".into()],
                &mut f_mixed
            )
            .0
        );
        assert_eq!(
            f_mixed.last().map(|f| f.rule_id.as_str()),
            Some("LOCAL_CARGO_TEST_FAILED")
        );
        let mut f_no_ok = Vec::new();
        assert!(!verify_reused_workspace_test_stdout("running 0 tests\n", &[], &mut f_no_ok).0);
        assert_eq!(
            f_no_ok.last().map(|f| f.rule_id.as_str()),
            Some("LOCAL_CARGO_TEST_FAILED")
        );
        let mut f_miss = Vec::new();
        assert!(
            !verify_reused_workspace_test_stdout(
                "test result: ok.\n",
                &["missing_fn".into()],
                &mut f_miss
            )
            .0
        );
        assert_eq!(
            f_miss.last().map(|f| f.rule_id.as_str()),
            Some("REQUIRED_TESTS_NOT_EXECUTED")
        );

        // 3. Temp git workspace for resolve_reusable_layer2_workspace_test_stdout, save_verified_audit_reuse,
        //    ephemeral receipt outside docs/, non-ancestor sibling commit, and run_layer3_rust_checks_dedup
        let root = std::env::temp_dir().join(format!(
            "harness_wt77a_l2_l3_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(99)
        ));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(root.join("crates/mini/src"))?;
        fs::create_dir_all(root.join("docs/reports"))?;
        fs::create_dir_all(root.join(".agents"))?;
        git(&root, &["init", "-b", "main"])?;
        git(&root, &["config", "user.email", "wt77a@test"])?;
        git(&root, &["config", "user.name", "WT77A"])?;
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/mini\"]\nresolver = \"2\"\n",
        )?;
        fs::write(
            root.join("crates/mini/Cargo.toml"),
            "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(
            root.join("crates/mini/src/lib.rs"),
            "pub fn f() -> u32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_ok() {}\n}\n",
        )?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "init"])?;

        // Sibling non-ancestor branch with 0 .rs/.sql diff -> is_graph_commit_topology_fresh MUST be false
        git(&root, &["checkout", "-b", "sibling-branch"])?;
        fs::write(root.join("docs/note.md"), "sibling\n")?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "sibling doc"])?;
        let sibling_sha = current_head_sha(&root)?;
        git(&root, &["checkout", "-b", "feat/wt77a-l2", "main"])?;
        assert!(!is_graph_commit_topology_fresh(&root, sibling_sha.as_str()));

        // Ephemeral receipt outside docs/ (.agents/harness_runtime_lock.json) must not disqualify ZERO_PROD_DIFF
        fs::write(
            root.join("crates/mini/src/lib.rs"),
            "pub fn f() -> u32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_ok() { assert_eq!(1, 1); }\n}\n",
        )?;
        fs::write(root.join(".agents/harness_runtime_lock.json"), "{}\n")?;
        let z_ephem = evaluate_repo_zero_prod_diff(&root)?;
        assert!(
            z_ephem.is_zero_prod_diff,
            "ephemeral .agents lock must be ignored: {z_ephem:?}"
        );

        // save_verified_audit_reuse rejects mixed ok+FAILED and missing ok, and filters blank required_test_names
        let (rcpt_path, _) = audit_reuse_state_paths(&root, "WT-77A")?;
        save_verified_audit_reuse(
            &root,
            "WT-77A",
            &[],
            "test result: ok.\ntest result: FAILED.\n",
        )?;
        assert!(!rcpt_path.exists());
        save_verified_audit_reuse(&root, "WT-77A", &[], "no ok line\n")?;
        assert!(!rcpt_path.exists());
        let good_log = "running 1 test\ntest t_ok ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        save_verified_audit_reuse(&root, "WT-77A", &["t_ok".into(), "  ".into()], good_log)?;
        let saved: VerifiedAuditReuseReceipt =
            serde_json::from_str(&fs::read_to_string(&rcpt_path)?)?;
        assert_eq!(saved.required_test_names, vec!["t_ok".to_string()]);

        // resolve_reusable_layer2_workspace_test_stdout matrix
        fs::write(root.join("docs/reports/ac_behavior_wt77a.log"), good_log)?;
        fs::write(
            root.join("task_contract.json"),
            r#"{"behavioral_acs":[{"ac_id":"AC-B1","verification_command":"cargo test --workspace","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
        )?;
        assert_eq!(
            resolve_reusable_layer2_workspace_test_stdout(&root, "WT-77A").as_deref(),
            Some(good_log)
        );
        fs::write(
            root.join("task_contract.json"),
            r#"{"acceptance_criteria":[{"ac_id":"AC-BEHAVIOR-WT77A","verification_command":"cargo test --workspace","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
        )?;
        assert_eq!(
            resolve_reusable_layer2_workspace_test_stdout(&root, "WT-77A").as_deref(),
            Some(good_log)
        );
        for bad_contract in [
            r#"{"acceptance_criteria":[{"ac_id":"AC-OTHER","verification_command":"cargo test --workspace","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
            r#"{"behavioral_acs":[{"ac_id":"AC-B","verification_command":"cargo check --workspace","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
            r#"{"behavioral_acs":[{"ac_id":"AC-B","verification_command":"cargo test","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
            r#"{"behavioral_acs":[{"ac_id":"AC-B","verification_command":"cargo test --workspace -p mini","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
            r#"{"behavioral_acs":[{"ac_id":"AC-B","verification_command":"cargo test --workspace --package mini","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
            r#"{"behavioral_acs":[{"ac_id":"AC-B","verification_command":"cargo test --workspace --bin mini","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
            r#"{"behavioral_acs":[{"ac_id":"AC-B","verification_command":"cargo test --workspace --test t","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
            r#"{"behavioral_acs":[{"ac_id":"AC-B","verification_command":"cargo test --workspace --lib","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
            r#"{"behavioral_acs":[{"ac_id":"AC-B","verification_command":"cargo test --workspace --doc","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
            r#"{"behavioral_acs":[{"ac_id":"AC-B","verification_command":"cargo test --workspace","evidence_path":"   "}]}"#,
        ] {
            fs::write(root.join("task_contract.json"), bad_contract)?;
            assert!(
                resolve_reusable_layer2_workspace_test_stdout(&root, "WT-77A").is_none(),
                "must reject contract: {bad_contract}"
            );
        }
        fs::write(
            root.join("task_contract.json"),
            r#"{"behavioral_acs":[{"ac_id":"AC-B1","verification_command":"cargo test --workspace","evidence_path":"docs/reports/ac_behavior_wt77a.log"}]}"#,
        )?;
        for bad_log in [
            "   \n",
            "no ok\n",
            "test result: ok.\ntest result: FAILED.\n",
        ] {
            fs::write(root.join("docs/reports/ac_behavior_wt77a.log"), bad_log)?;
            assert!(resolve_reusable_layer2_workspace_test_stdout(&root, "WT-77A").is_none());
        }

        // run_layer3_rust_checks_dedup with audit_reuse hit returns exact verified stdout
        let hit = VerifiedAuditReuseMatch {
            audited_head_sha: current_head_sha(&root)?.as_str().to_string(),
            digest_short: "abcdef012345".into(),
            verified_test_stdout: good_log.into(),
        };
        let mut l3_findings = Vec::new();
        let cap = run_layer3_rust_checks_dedup(
            &root,
            "WT-77A",
            &["t_ok".into()],
            &std::collections::BTreeMap::new(),
            &BTreeSet::new(),
            true,
            Some(&hit),
            &mut l3_findings,
        )?;
        assert_eq!(cap.as_deref(), Some(good_log));
        assert!(
            l3_findings
                .iter()
                .any(|f| f.rule_id == "AUDIT_ATTESTATION_ONLY_REUSE_VERIFIED")
        );

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }
}
