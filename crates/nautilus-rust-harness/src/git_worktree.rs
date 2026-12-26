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
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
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
    use std::fs;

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
}
