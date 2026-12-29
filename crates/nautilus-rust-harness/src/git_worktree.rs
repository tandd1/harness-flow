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

/// True iff `built_commit` is an ancestor of `HEAD` and 0 `.rs`/`.sql` files changed (`SPEC_WT77A` R1).
pub(crate) fn is_graph_commit_topology_fresh(repo_root: &Path, built_commit: &str) -> bool {
    let built = built_commit.trim();
    if !is_ancestor_of_head(repo_root, built) {
        return false;
    }
    let Ok(committed) = changed_files_between(repo_root, built, "HEAD") else {
        return false;
    };
    if committed.iter().any(|p| is_code_or_sql_path(p)) {
        return false;
    }
    let Ok(dirty) = list_dirty_non_receipt_files(repo_root) else {
        return false;
    };
    !dirty.iter().any(|line| {
        let part = line.get(2..).map(str::trim).unwrap_or(line.as_str());
        part.split(" -> ").any(is_code_or_sql_path)
    })
}

/// Validates reused workspace test stdout (`SPEC_WT77A` R2/R4, `L5_FAIL_CLOSED`).
pub(crate) fn verify_reused_workspace_test_stdout(
    reused: &str,
    required_test_names: &[String],
    findings: &mut Vec<crate::universal_gates::AuditFinding>,
) -> (bool, Option<String>) {
    use crate::universal_gates::{AuditFinding, FindingSeverity as Sev};
    let mut push = |severity, rule_id: &str, message: String| {
        findings.push(AuditFinding {
            severity,
            rule_id: rule_id.into(),
            location: "Cargo.toml".into(),
            message,
            waiver_ticket: None,
        });
    };
    let missing: Vec<String> = required_test_names
        .iter()
        .filter(|f| !f.trim().is_empty() && !reused.contains(f.trim()))
        .cloned()
        .collect();
    if reused.contains("test result: ok.")
        && !reused.contains("test result: FAILED")
        && missing.is_empty()
    {
        push(
            Sev::Verified,
            "LOCAL_CARGO_TEST_PASS",
            format!(
                "Reused workspace test stdout covering {} required tests (dedup).",
                required_test_names.len()
            ),
        );
        return (true, Some(reused.to_string()));
    }
    if !reused.contains("test result: ok.") || reused.contains("test result: FAILED") {
        push(
            Sev::Blocked,
            "LOCAL_CARGO_TEST_FAILED",
            "Reused workspace test stdout lacked `test result: ok.` or reported FAILED.".into(),
        );
    } else {
        push(
            Sev::Blocked,
            "REQUIRED_TESTS_NOT_EXECUTED",
            format!("Required tests missing from reused `cargo test` output: {missing:?}"),
        );
    }
    (false, None)
}

/// Machine-verified summary of whether a worktree diff touches 0 production lines (`SPEC_WT77A` R3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZeroProdDiffReport {
    /// True iff >= 1 `.rs` file changed and 0 production lines / 0 governed non-Rust files changed.
    pub is_zero_prod_diff: bool,
    /// Fail-closed justification or disqualification reason.
    pub reason: String,
    /// Count of inspected `.rs` files.
    pub inspected_rs_files: usize,
}

fn is_valid_wt_slug(slug: &str) -> bool {
    slug.starts_with("wt")
        && slug.as_bytes().get(2).is_some_and(u8::is_ascii_digit)
        && slug.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn load_active_wt_slug(repo_root: &Path) -> Option<String> {
    let val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(repo_root.join("task_contract.json")).ok()?)
            .ok()?;
    let slug = val.get("task_id").and_then(|v| v.as_str()).map(wt_slug)?;
    if !is_valid_wt_slug(&slug) {
        return None;
    }
    let branch = run_git_stdout(repo_root, &["rev-parse", "--abbrev-ref", "HEAD"]).ok()?;
    let tail = branch
        .rsplit('/')
        .next()
        .unwrap_or(&branch)
        .to_ascii_lowercase();
    if !tail.starts_with(&format!("{slug}-")) {
        return None;
    }
    Some(slug)
}

fn is_zero_prod_diff_allowed_wt_metadata_path(norm: &str, active_slug: Option<&str>) -> bool {
    let Some(slug) = active_slug.filter(|s| is_valid_wt_slug(s)) else {
        return false;
    };
    if norm == "task_contract.json" {
        return true;
    }
    let lower = norm.to_ascii_lowercase();
    if lower == format!("docs/traces/trace_{slug}.md")
        || lower == format!("docs/reports/reviewer_attestation_{slug}.json")
    {
        return true;
    }
    let is_wt_doc = |dir: &str, pfx: &str| {
        lower.strip_prefix(dir).is_some_and(|rest| {
            !rest.contains('/')
                && rest.ends_with(".md")
                && (rest == format!("{pfx}{slug}.md") || rest.starts_with(&format!("{pfx}{slug}_")))
        })
    };
    is_wt_doc("docs/specs/", "spec_") || is_wt_doc("docs/plans/", "plan_")
}

/// Evaluates whether the worktree diff since branch base is strictly test-only (`SPEC_WT77A` R3, fail-closed).
pub fn evaluate_repo_zero_prod_diff(repo_root: &Path) -> Result<ZeroProdDiffReport> {
    use crate::semantic_gates::extract_production_code_lines;
    use crate::universal_gates::{collect_git_changed_paths_since_base, resolve_git_branch_base};
    use harness_core_pure::mutation_policy::{
        classify_zero_prod_diff_for_file, is_zero_prod_diff_governed_non_rust_path,
    };
    let deny = |n, reason: String| {
        Ok(ZeroProdDiffReport {
            is_zero_prod_diff: false,
            reason,
            inspected_rs_files: n,
        })
    };
    let merge_base = if let Some(base_ref) = resolve_git_branch_base(repo_root) {
        match run_git_stdout(repo_root, &["merge-base", "HEAD", &base_ref]) {
            Ok(mb) => mb,
            Err(_) => return deny(0, format!("Unable to compute merge-base for `{base_ref}`.")),
        }
    } else if let Ok(head_sha) = current_head_sha(repo_root) {
        head_sha.as_str().to_string()
    } else {
        return deny(0, "Unable to resolve git branch base or HEAD.".into());
    };
    let active_slug = load_active_wt_slug(repo_root);
    let changed = collect_git_changed_paths_since_base(repo_root)?;
    let (mut inspected, empty) = (0usize, BTreeSet::new());
    for (raw_path, is_untracked) in changed {
        let norm = raw_path.trim().replace('\\', "/");
        if is_ephemeral_harness_receipt_path(&norm)
            || is_untracked_ephemeral_harness_artifact(&norm, is_untracked)
        {
            continue;
        }
        if is_zero_prod_diff_governed_non_rust_path(&norm) {
            return deny(inspected, format!("Governed non-Rust modified: `{norm}`."));
        }
        if norm == "task_contract.json" || norm.starts_with("docs/") {
            if is_zero_prod_diff_allowed_wt_metadata_path(&norm, active_slug.as_deref()) {
                continue;
            }
            return deny(
                inspected,
                format!("Non-allowed metadata/docs modified: `{norm}`."),
            );
        }
        if !norm.ends_with(".rs") {
            return deny(inspected, format!("Non-Rust outside docs/: `{norm}`."));
        }
        inspected = inspected.saturating_add(1);
        if norm.contains("/tests/") || norm.starts_with("tests/") {
            if is_untracked {
                if fs::read_to_string(repo_root.join(&norm)).is_err() {
                    return deny(inspected, format!("Unreadable test file: `{norm}`."));
                }
            } else {
                let Ok(diff) = run_git_stdout_raw(
                    repo_root,
                    &["diff", "--unified=0", &merge_base, "--", &norm],
                ) else {
                    return deny(inspected, format!("Diff failed for `{norm}`."));
                };
                if !classify_zero_prod_diff_for_file(&diff, true, &empty, &empty) {
                    return deny(inspected, format!("Unsafe test diff in `{norm}`."));
                }
            }
            continue;
        }
        if is_untracked {
            return deny(inspected, format!("Untracked non-`/tests/` .rs: `{norm}`."));
        }
        let Ok(base_src) =
            run_git_stdout_raw(repo_root, &["show", &format!("{merge_base}:{norm}")])
        else {
            return deny(inspected, format!("New non-`/tests/` .rs: `{norm}`."));
        };
        let Ok(head_src) = fs::read_to_string(repo_root.join(&norm)) else {
            return deny(inspected, format!("Deleted/unreadable .rs: `{norm}`."));
        };
        let base_prod: BTreeSet<usize> = extract_production_code_lines(&base_src)
            .into_iter()
            .map(|(ln, _, _)| ln)
            .collect();
        let head_prod: BTreeSet<usize> = extract_production_code_lines(&head_src)
            .into_iter()
            .map(|(ln, _, _)| ln)
            .collect();
        let Ok(diff) = run_git_stdout_raw(
            repo_root,
            &["diff", "--unified=0", &merge_base, "--", &norm],
        ) else {
            return deny(inspected, format!("Diff failed for `{norm}`."));
        };
        if !classify_zero_prod_diff_for_file(&diff, false, &base_prod, &head_prod) {
            return deny(
                inspected,
                format!("Production line or `#[cfg(test)]` boundary edited in `{norm}`."),
            );
        }
    }
    if inspected == 0 {
        return deny(0, "No `.rs` files modified in worktree diff.".into());
    }
    Ok(ZeroProdDiffReport {
        is_zero_prod_diff: true,
        reason: format!(
            "Verified 0 prod lines / 0 governed non-Rust across {inspected} .rs file(s)."
        ),
        inspected_rs_files: inspected,
    })
}

const AUDIT_REUSE_SCHEMA_VERSION: &str = "wt77a-audit-reuse-v1";

/// Cryptographic receipt under `<git-dir>/harness_state/` for attestation-only audit reuse (`SPEC_WT77A` R4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedAuditReuseReceipt {
    /// Fixed schema tag (`wt77a-audit-reuse-v1`).
    pub schema_version: String,
    /// Worktree identifier.
    pub wt_id: String,
    /// 40-char `HEAD` SHA when the cold audit passed.
    pub audited_head_sha: String,
    /// SHA-256 digest of all non-attestation, non-ephemeral workspace files.
    pub non_attestation_digest_sha256: String,
    /// Sorted required test names verified in the cached test run.
    pub required_test_names: Vec<String>,
    /// SHA-256 of cached workspace test stdout.
    pub test_stdout_sha256: String,
    /// Optional SHA-256 of `docs/reports/ac_behavior_<wt>.log`.
    #[serde(default)]
    pub ac_behavior_log_sha256: Option<String>,
    /// Whether strict Clippy passed during the cold audit.
    pub clippy_strict_passed: bool,
    /// Whether workspace tests passed during the cold audit.
    pub workspace_test_passed: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedAuditReuseMatch {
    pub audited_head_sha: String,
    pub digest_short: String,
    pub verified_test_stdout: String,
}

fn wt_slug(wt_id: &str) -> String {
    wt_id.trim().to_ascii_lowercase().replace('-', "")
}

fn audit_reuse_state_paths(repo_root: &Path, wt_id: &str) -> Result<(PathBuf, PathBuf)> {
    let raw = run_git_stdout(repo_root, &["rev-parse", "--git-dir"])?;
    let p = PathBuf::from(&raw);
    let state = if p.is_absolute() {
        p
    } else {
        repo_root.join(p)
    }
    .join("harness_state");
    let slug = wt_slug(wt_id);
    Ok((
        state.join(format!("verified_audit_reuse_{slug}.json")),
        state.join(format!("verified_audit_test_stdout_{slug}.log")),
    ))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

/// Deterministic SHA-256 over all workspace files (tracked, untracked, and ignored outside build/cache dirs) excluding attestation receipt, doct metadata, and ephemeral receipts (`SPEC_WT77A` R4).
pub fn compute_non_attestation_audit_digest(repo_root: &Path, wt_id: &str) -> Result<String> {
    let slug = wt_slug(wt_id);
    let att_rel = format!("docs/reports/reviewer_attestation_{slug}.json");
    let mut files: BTreeSet<(String, bool)> = BTreeSet::new();
    let ignored_args: &[&str] = &[
        "ls-files",
        "--others",
        "--ignored",
        "--exclude-standard",
        "-z",
        "--",
        ".",
        ":(exclude)target",
        ":(exclude).worktrees",
        ":(exclude).harness",
        ":(exclude)graphify-out",
        ":(exclude).codegraph",
        ":(exclude)data",
        ":(exclude).venv",
        ":(exclude)node_modules",
        ":(exclude)**/mutants.out*",
    ];
    for (args, is_untracked) in [
        (&["ls-files", "-z"][..], false),
        (
            &["ls-files", "--others", "--exclude-standard", "-z"][..],
            true,
        ),
        (ignored_args, true),
    ] {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(args)
            .output()
            .with_context(|| format!("Failed `git {}`", args.join(" ")))?;
        if !out.status.success() {
            anyhow::bail!("git failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        for chunk in out.stdout.split(|b| *b == 0).filter(|c| !c.is_empty()) {
            let rel = String::from_utf8_lossy(chunk).replace('\\', "/");
            if !is_permitted_attestation_commit_file(&rel, &att_rel)
                && !is_ephemeral_harness_receipt_path(&rel)
                && !is_untracked_ephemeral_harness_artifact(&rel, is_untracked)
            {
                files.insert((rel, is_untracked));
            }
        }
    }
    let mut h = Sha256::new();
    h.update(AUDIT_REUSE_SCHEMA_VERSION.as_bytes());
    h.update(b"\0");
    h.update(slug.as_bytes());
    h.update(b"\0");
    for (rel, _) in &files {
        h.update(rel.as_bytes());
        h.update(b"\0");
        match fs::read(repo_root.join(rel)) {
            Ok(bytes) => {
                h.update(b"F");
                h.update((bytes.len() as u64).to_le_bytes());
                h.update(&bytes);
                h.update(b"\0");
            }
            Err(_) => h.update(b"D\0"),
        }
    }
    Ok(format!("{:x}", h.finalize()))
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

/// Loads a cryptographically verified audit reuse receipt for attestation-only transitions (`SPEC_WT77A` R4, fail-closed).
pub(crate) fn try_load_verified_audit_reuse(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
) -> Option<VerifiedAuditReuseMatch> {
    let no_cache = parse_env_truthy_value(std::env::var("HARNESS_AUDIT_NO_CACHE").ok().as_deref());
    try_load_verified_audit_reuse_with_no_cache(repo_root, wt_id, required_test_names, no_cache)
}

/// Deterministic helper accepting explicit `no_cache_override` for unit-testable `HARNESS_AUDIT_NO_CACHE` invalidation (`SPEC_WT77A` R4).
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
    let receipt: VerifiedAuditReuseReceipt =
        serde_json::from_str(&fs::read_to_string(&receipt_path).ok()?).ok()?;
    if receipt.schema_version != AUDIT_REUSE_SCHEMA_VERSION
        || !receipt.wt_id.eq_ignore_ascii_case(wt_id.trim())
        || !receipt.clippy_strict_passed
        || !receipt.workspace_test_passed
    {
        return None;
    }
    let slug = wt_slug(wt_id);
    let att_rel = format!("docs/reports/reviewer_attestation_{slug}.json");
    verify_reviewer_head_binding(repo_root, &receipt.audited_head_sha, &att_rel).ok()?;
    let live_digest = compute_non_attestation_audit_digest(repo_root, wt_id).ok()?;
    if live_digest != receipt.non_attestation_digest_sha256 {
        return None;
    }
    let ac_sha = receipt.ac_behavior_log_sha256.as_ref()?;
    let bytes = fs::read(repo_root.join(format!("docs/reports/ac_behavior_{slug}.log"))).ok()?;
    let txt = String::from_utf8(bytes.clone()).ok()?;
    if sha256_hex(&bytes) != *ac_sha
        || !txt.contains("test result: ok.")
        || txt.contains("test result: FAILED")
    {
        return None;
    }
    let out_bytes = fs::read(&stdout_path).ok()?;
    if sha256_hex(&out_bytes) != receipt.test_stdout_sha256 {
        return None;
    }
    let out_txt = String::from_utf8(out_bytes).ok()?;
    if !out_txt.contains("test result: ok.")
        || out_txt.contains("test result: FAILED")
        || required_test_names
            .iter()
            .any(|t| !t.trim().is_empty() && !out_txt.contains(t.trim()))
    {
        return None;
    }
    Some(VerifiedAuditReuseMatch {
        audited_head_sha: receipt.audited_head_sha,
        digest_short: live_digest.chars().take(12).collect(),
        verified_test_stdout: out_txt,
    })
}

/// Fail-closed gate determining whether a completed audit may persist an attestation-only reuse receipt (`SPEC_WT77A` R4).
pub(crate) fn should_persist_audit_reuse_receipt(
    is_git_workspace: bool,
    terminal_verdict: &str,
    blocked_count: usize,
    unverified_count: usize,
) -> bool {
    is_git_workspace
        && terminal_verdict == "ACCEPTED"
        && blocked_count == 0
        && unverified_count == 0
}

/// Persists a cryptographic audit reuse receipt under `<git-dir>/harness_state/` (`SPEC_WT77A` R4).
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
    let slug = wt_slug(wt_id);
    let Ok(ac_bytes) = fs::read(repo_root.join(format!("docs/reports/ac_behavior_{slug}.log")))
    else {
        return Ok(());
    };
    let Ok(ac_txt) = String::from_utf8(ac_bytes.clone()) else {
        return Ok(());
    };
    if !ac_txt.contains("test result: ok.") || ac_txt.contains("test result: FAILED") {
        return Ok(());
    }
    let ac_sha = Some(sha256_hex(&ac_bytes));
    let head_sha = current_head_sha(repo_root)?;
    let digest = compute_non_attestation_audit_digest(repo_root, wt_id)?;
    let (receipt_path, stdout_path) = audit_reuse_state_paths(repo_root, wt_id)?;
    if let Some(parent) = receipt_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&stdout_path, verified_test_stdout.as_bytes())?;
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
        ac_behavior_log_sha256: ac_sha,
        clippy_strict_passed: true,
        workspace_test_passed: true,
    };
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt)?)?;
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

/// Returns verified Layer-2 `cargo test --workspace` Behavioral AC stdout for Layer-3 dedup (`SPEC_WT77A` R2).
pub(crate) fn resolve_reusable_layer2_workspace_test_stdout(
    repo_root: &Path,
    _wt_id: &str,
) -> Option<String> {
    let val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(repo_root.join("task_contract.json")).ok()?)
            .ok()?;
    for key in ["behavioral_acs", "acceptance_criteria"] {
        for item in val
            .get(key)
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let ac_id = item.get("ac_id").and_then(|v| v.as_str()).unwrap_or("");
            let cmd = item
                .get("verification_command")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ev = item
                .get("evidence_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let is_beh = key == "behavioral_acs" || ac_id.starts_with("AC-BEHAVIOR-");
            let is_ws = cmd.contains("cargo test")
                && cmd.contains("--workspace")
                && !DISALLOWED_SCOPED_TEST_FLAGS.iter().any(|f| cmd.contains(f));
            if is_beh
                && is_ws
                && !ev.is_empty()
                && let Ok(text) = fs::read_to_string(repo_root.join(ev))
                && !text.trim().is_empty()
                && text.contains("test result: ok.")
                && !text.contains("test result: FAILED")
            {
                return Some(text);
            }
        }
    }
    None
}

/// Runs Layer-3 Rust checks with clippy/test dedup (`REQ-WT77A-02`), attestation-only reuse (`REQ-WT77A-04`),
/// and optional pre-C3 mutation deferral (`REQ-WT77B-03`, strictly disallowed in `--close-prepare` / `--complete-seal`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_layer3_rust_checks_dedup(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
    added_lines: &std::collections::BTreeMap<String, BTreeSet<usize>>,
    untracked_rs: &BTreeSet<String>,
    layer2_contract_ok: bool,
    audit_reuse: Option<&VerifiedAuditReuseMatch>,
    skip_mutation_for_pre_c3: bool,
    findings: &mut Vec<crate::universal_gates::AuditFinding>,
) -> Result<Option<String>> {
    use crate::universal_gates::{AuditFinding, FindingSeverity as Sev};
    let (reuse_clippy, reuse_stdout) = if let Some(hit) = audit_reuse {
        let sh: String = hit.audited_head_sha.chars().take(12).collect();
        let att = format!("docs/reports/reviewer_attestation_{}.json", wt_slug(wt_id));
        findings.push(AuditFinding {
            severity: Sev::Verified,
            rule_id: "AUDIT_ATTESTATION_ONLY_REUSE_VERIFIED".into(),
            location: att,
            message: format!(
                "Attestation-only reuse HIT [sha256:{}] from `{sh}` (0-byte non-attestation drift).",
                hit.digest_short
            ),
            waiver_ticket: None,
        });
        findings.push(AuditFinding {
            severity: Sev::Verified,
            rule_id: "CLIPPY_JSON_AST_DEAD_CODE_CLEAN".into(),
            location: "Cargo.toml".into(),
            message: format!(
                "Reused strict Clippy AST pass [sha256:{}].",
                hit.digest_short
            ),
            waiver_ticket: None,
        });
        (true, Some(hit.verified_test_stdout.clone()))
    } else {
        let pre = findings.len();
        crate::universal_gates::run_pure_rust_clippy_dead_code_audit(
            repo_root,
            added_lines,
            untracked_rs,
            findings,
        )?;
        let l2 = if layer2_contract_ok {
            resolve_reusable_layer2_workspace_test_stdout(repo_root, wt_id)
        } else {
            None
        };
        (is_layer3_clippy_slice_clean(&findings[pre..]), l2)
    };
    crate::universal_gates::audit_unwired_new_pub_symbols(repo_root, added_lines, findings);
    let contract_val = fs::read_to_string(repo_root.join("task_contract.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
    crate::semantic_gates::audit_syn_ast_semantic_gates(
        repo_root,
        added_lines,
        untracked_rs,
        contract_val.as_ref(),
        findings,
    );
    let (_, cap) = crate::universal_gates::run_local_rust_verification_suite_dedup(
        repo_root,
        required_test_names,
        reuse_clippy,
        reuse_stdout.as_deref(),
        findings,
    );
    if skip_mutation_for_pre_c3 {
        findings.push(AuditFinding {
            severity: Sev::Verified,
            rule_id: "MUTATION_DEFERRED_FOR_PRE_C3_FAST".into(),
            location: format!("WT:{wt_id}"),
            message: "Deferred diff mutation gate for fast pre-C3 review (--pre-c3-fast); full CI mutation remains mandatory before --close-prepare / --complete-seal.".into(),
            waiver_ticket: None,
        });
    } else {
        let pre_mut = findings.len();
        crate::mutation_freeze_gate::run_diff_mutation_gate(repo_root, wt_id, findings)?;
        if let Err(err) = crate::telemetry_soak_gate::record_mutation_gate_outcome(
            repo_root,
            wt_id,
            &findings[pre_mut..],
        ) {
            findings.push(AuditFinding {
                severity: Sev::Blocked,
                rule_id: "GATE_HISTORY_PERSIST_FAILED".into(),
                location: ".git/harness_state/".into(),
                message: format!("Failed persisting mutation gate history: {err}"),
                waiver_ticket: None,
            });
        }
    }
    Ok(cap.or(reuse_stdout))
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

/// Hard Stage 1 byte ceiling for `task_contract.json` matching C3 inline budget (`REQ-WT77B-01`).
pub const STAGE1_TASK_CONTRACT_MAX_BYTES: usize = 6 * 1024;

fn strip_yaml_scalar_quotes(raw: &str) -> std::result::Result<&str, &'static str> {
    let t = raw.trim();
    for q in ['"', '\''] {
        if let Some(rest) = t.strip_prefix(q) {
            return rest
                .strip_suffix(q)
                .map(str::trim)
                .ok_or("has unclosed quoted YAML scalar");
        }
    }
    if t.starts_with('{') || t.starts_with('[') {
        return Err("uses unsupported nested YAML collection");
    }
    Ok(t)
}

/// Validates Antigravity YAML frontmatter on `.agents/rules/*.md` against Silent-Drop (`REQ-WT77B-07`).
pub fn validate_rule_frontmatter(rel_path: &str, content: &str) -> std::result::Result<(), String> {
    let text = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut lines = text.lines();
    let fail = |msg: &str| {
        Err(format!(
            "[RULE_SILENT_DROP_FRONTMATTER_INVALID] `{rel_path}` {msg}"
        ))
    };
    let Some(first_line) = lines.next() else {
        return fail("is empty and lacks YAML frontmatter `---`.");
    };
    if first_line.trim_end_matches('\r') != "---" {
        return fail(
            "must start with YAML frontmatter `---` (Antigravity silently drops rules without valid frontmatter).",
        );
    }

    let mut closed = false;
    let mut trigger: Option<String> = None;
    let mut seen_description = false;
    let mut description_non_empty = false;
    let mut seen_globs = false;
    let mut globs_non_empty = false;
    let mut active_field: Option<&str> = None;

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line == "---" {
            closed = true;
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            match active_field {
                Some("globs") => {
                    let Some(item) = trimmed.strip_prefix('-') else {
                        return fail("has non-list indented line under `globs:`.");
                    };
                    let cleaned = strip_yaml_scalar_quotes(item).map_err(|e| {
                        format!("[RULE_SILENT_DROP_FRONTMATTER_INVALID] `{rel_path}` {e}.")
                    })?;
                    if cleaned.is_empty() {
                        return fail("has empty list item under `globs:`.");
                    }
                    globs_non_empty = true;
                }
                Some("description") => {
                    if trimmed.starts_with('-') || trimmed.contains(": ") {
                        return fail("has malformed indented YAML under `description:`.");
                    }
                    description_non_empty = true;
                }
                _ => return fail("has unexpected indented YAML line in frontmatter."),
            }
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            return fail("has malformed YAML frontmatter line missing `:`.");
        };
        let key = raw_key.trim();
        let raw_val_t = raw_val.trim();
        match key {
            "trigger" => {
                if trigger.is_some() {
                    return fail("declares duplicate `trigger:` key in YAML frontmatter.");
                }
                let val = strip_yaml_scalar_quotes(raw_val_t).map_err(|e| {
                    format!("[RULE_SILENT_DROP_FRONTMATTER_INVALID] `{rel_path}` {e}.")
                })?;
                trigger = Some(val.to_string());
                active_field = None;
            }
            "description" => {
                if seen_description {
                    return fail("declares duplicate `description:` key in YAML frontmatter.");
                }
                seen_description = true;
                let val = strip_yaml_scalar_quotes(raw_val_t).map_err(|e| {
                    format!("[RULE_SILENT_DROP_FRONTMATTER_INVALID] `{rel_path}` {e}.")
                })?;
                if !val.is_empty() {
                    description_non_empty = true;
                }
                active_field = Some("description");
            }
            "globs" => {
                if seen_globs {
                    return fail("declares duplicate `globs:` key in YAML frontmatter.");
                }
                seen_globs = true;
                if raw_val_t.is_empty() {
                    active_field = Some("globs");
                } else if let Some(inner) = raw_val_t.strip_prefix('[') {
                    let Some(body) = inner.strip_suffix(']') else {
                        return fail("has unclosed `[` in `globs:` YAML array.");
                    };
                    for elem in body.split(',') {
                        let cleaned = strip_yaml_scalar_quotes(elem).map_err(|e| {
                            format!("[RULE_SILENT_DROP_FRONTMATTER_INVALID] `{rel_path}` {e}.")
                        })?;
                        if !cleaned.is_empty() {
                            globs_non_empty = true;
                        }
                    }
                    active_field = None;
                } else {
                    let cleaned = strip_yaml_scalar_quotes(raw_val_t).map_err(|e| {
                        format!("[RULE_SILENT_DROP_FRONTMATTER_INVALID] `{rel_path}` {e}.")
                    })?;
                    if !cleaned.is_empty() {
                        globs_non_empty = true;
                    }
                    active_field = None;
                }
            }
            other => {
                return fail(&format!(
                    "declares unsupported YAML frontmatter key `{other}` (allowed: trigger, description, globs)."
                ));
            }
        }
    }

    if !closed {
        return fail("has unclosed YAML frontmatter (missing closing `---`).");
    }

    let Some(trig) = trigger.filter(|t| !t.is_empty()) else {
        return fail(
            "frontmatter is missing required `trigger:` field (allowed: always_on, model_decision, glob, manual).",
        );
    };

    match trig.as_str() {
        "always_on" | "manual" => Ok(()),
        "model_decision" => {
            if description_non_empty {
                Ok(())
            } else {
                fail("uses `trigger: model_decision` without a non-empty `description:`.")
            }
        }
        "glob" => {
            if globs_non_empty {
                Ok(())
            } else {
                fail("uses `trigger: glob` without non-empty `globs:`.")
            }
        }
        other => fail(&format!(
            "uses unsupported `trigger: {other}` (allowed: always_on, model_decision, glob, manual)."
        )),
    }
}

/// Scans `.agents/rules/*.md` in `< 100ms` and returns all Silent-Drop frontmatter violations (`REQ-WT77B-07`).
/// Fails closed if `.agents` exists as a governed directory while `.agents/rules` is missing or unreadable.
pub fn audit_rules_frontmatter_silent_drop(repo_root: &Path) -> Result<Vec<String>> {
    let agents_dir = repo_root.join(".agents");
    if !crate::architecture_db_sync::classify_optional_path_stat(
        fs::metadata(&agents_dir).map(|m| m.is_dir()),
        &agents_dir,
        "a directory",
        "RULE_SILENT_DROP_SCAN_ERROR",
    )? {
        return Ok(Vec::new());
    }
    let rules_dir = agents_dir.join("rules");
    let entries = fs::read_dir(&rules_dir).with_context(|| {
        format!(
            "[RULE_SILENT_DROP_SCAN_ERROR] Governed `.agents` exists but `{}` is missing or unreadable",
            rules_dir.display()
        )
    })?;

    let mut md_paths = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "[RULE_SILENT_DROP_SCAN_ERROR] Failed iterating `{}`",
                rules_dir.display()
            )
        })?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        {
            md_paths.push(path);
        }
    }
    md_paths.sort();

    let mut violations = Vec::new();
    for path in md_paths {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let content = fs::read_to_string(&path).with_context(|| {
            format!(
                "[RULE_SILENT_DROP_SCAN_ERROR] Failed reading rule file `{}`",
                path.display()
            )
        })?;
        if let Err(msg) = validate_rule_frontmatter(&rel, &content) {
            violations.push(msg);
        }
    }
    Ok(violations)
}

/// Convenience wrapper reading `task_contract.json` (if present) and evaluating all Stage 1 Shift-Left gates.
pub(crate) fn evaluate_stage1_shift_left_from_repo(
    repo_root: &Path,
) -> Result<Option<(&'static str, Vec<String>)>> {
    let contract_path = repo_root.join("task_contract.json");
    let (contract_bytes_opt, contract_wt_id) = match fs::read_to_string(&contract_path) {
        Ok(raw) => {
            let val: serde_json::Value = serde_json::from_str(&raw)
                .context("[CONTRACT_SCHEMA_INVALID] task_contract.json is not valid JSON")?;
            // Always pass Some(wt_id) when task_contract.json exists so missing/blank IDs fail closed with STAGE1_INVALID_WT_ID.
            let wt_id = val
                .get("task_id")
                .or_else(|| val.get("work_package_id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            (Some(raw.len()), Some(wt_id))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(err) => {
            return Err(err).context("[CONTRACT_READ_ERROR] Failed to read task_contract.json");
        }
    };
    evaluate_stage1_shift_left_halt_details(
        repo_root,
        contract_bytes_opt,
        contract_wt_id.as_deref(),
    )
}

fn run_stage1_prod_diff_for_base(repo_root: &Path, base_oid: &str) -> Result<usize> {
    let diff_out = Command::new("git")
        .current_dir(repo_root)
        .args(["diff", base_oid, "--", "crates/", ":(exclude)**/tests/**"])
        .output()
        .with_context(|| {
            format!("[STAGE1_GIT_DIFF_FAILED] Failed spawning `git diff {base_oid}`")
        })?;
    if !diff_out.status.success() {
        anyhow::bail!(
            "[STAGE1_GIT_DIFF_FAILED] `git diff {base_oid}` exited non-zero: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        );
    }
    Ok(diff_out.stdout.len())
}

fn stage1_live_prod_diff_bytes(repo_root: &Path) -> Result<usize> {
    if let Some(oid) = crate::universal_gates::resolve_git_branch_base(repo_root) {
        return run_stage1_prod_diff_for_base(repo_root, &oid);
    }
    for base_ref in ["main", "master", "origin/main", "origin/master"] {
        let out = Command::new("git")
            .current_dir(repo_root)
            .args(["merge-base", base_ref, "HEAD"])
            .output()
            .context("[STAGE1_GIT_DIFF_FAILED] Failed spawning `git merge-base`")?;
        if out.status.success() {
            let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !oid.is_empty() {
                return run_stage1_prod_diff_for_base(repo_root, &oid);
            }
        }
    }
    anyhow::bail!(
        "[STAGE1_GIT_DIFF_FAILED] Unable to resolve git merge-base against main/master/origin/main/origin/master."
    )
}

/// Evaluates Stage 1 (`< 2s`) Shift-Left gates (`REQ-WT77B-01`, `REQ-WT77B-02`, `REQ-WT77B-07`).
pub(crate) fn evaluate_stage1_shift_left_halt_details(
    repo_root: &Path,
    contract_bytes_opt: Option<usize>,
    contract_wt_id: Option<&str>,
) -> Result<Option<(&'static str, Vec<String>)>> {
    if let Some(contract_bytes) = contract_bytes_opt
        && contract_bytes > STAGE1_TASK_CONTRACT_MAX_BYTES
    {
        return Ok(Some((
            "STAGE 1 - CONTRACT SIZE EXCEEDED",
            vec![format!(
                "[STAGE1_CONTRACT_SIZE_EXCEEDED] `task_contract.json` is {contract_bytes} bytes (limit: {STAGE1_TASK_CONTRACT_MAX_BYTES} bytes for C3 inline preservation). Compact `task_contract.json` before committing."
            )],
        )));
    }

    let fm_violations = audit_rules_frontmatter_silent_drop(repo_root)?;
    if !fm_violations.is_empty() {
        return Ok(Some((
            "STAGE 1 - RULE SILENT-DROP FRONTMATTER INVALID",
            fm_violations,
        )));
    }

    if let Some((manifest_path, manifest)) =
        crate::universal_gates::load_repo_invariant_manifest(repo_root)?
    {
        let rel_manifest = manifest_path
            .strip_prefix(repo_root)
            .unwrap_or(&manifest_path)
            .to_string_lossy()
            .replace('\\', "/");
        let mut inv_findings = Vec::new();
        crate::universal_gates::evaluate_invariant_manifest(
            repo_root,
            &rel_manifest,
            &manifest,
            &mut inv_findings,
        )?;
        let blocked_msgs: Vec<String> = inv_findings
            .into_iter()
            .filter(|f| f.severity == crate::universal_gates::FindingSeverity::Blocked)
            .map(|f| format!("[{}] {} ({})", f.rule_id, f.message, f.location))
            .collect();
        if !blocked_msgs.is_empty() {
            return Ok(Some((
                "STAGE 1 - HARNESS INVARIANT VIOLATION",
                blocked_msgs,
            )));
        }
    }

    if let Some(wt_id) = contract_wt_id {
        if !is_valid_stage1_wt_id(wt_id) {
            return Ok(Some((
                "STAGE 1 - INVALID WORKTREE CONTRACT ID",
                vec![format!(
                    "[STAGE1_INVALID_WT_ID] `task_contract.json` declares invalid worktree ID `{wt_id}` (expected `WT-<alnum>`)."
                )],
            )));
        }
        // Accept both primary repo `.git` directories and linked worktree `.git` files fail-closed.
        let git_entry = repo_root.join(".git");
        if crate::architecture_db_sync::classify_optional_path_stat(
            fs::metadata(&git_entry).map(|_| true),
            &git_entry,
            "a git directory or worktree file",
            "STAGE1_GIT_METADATA_ERROR",
        )? {
            match crate::c3_evaluator::build_clean_c3_context_bundle(repo_root, wt_id, None) {
                Ok(bundle) => {
                    if let Err(err) =
                        crate::telemetry_soak_gate::verify_c3_bundle_not_prod_truncated(
                            &bundle, wt_id,
                        )
                    {
                        return Ok(Some((
                            "STAGE 1 - C3 BUNDLE PROD TRUNCATED",
                            vec![err.to_string()],
                        )));
                    }
                    match stage1_live_prod_diff_bytes(repo_root) {
                        Ok(live_bytes)
                            if live_bytes > crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES =>
                        {
                            return Ok(Some((
                                "STAGE 1 - C3 BUNDLE PROD TRUNCATED",
                                vec![format!(
                                    "[C3_BUNDLE_PROD_TRUNCATED] Live working/staged production diff under `crates/` is {live_bytes} bytes (> {} byte C3 bundle cap) for `{wt_id}`. Split the WT before committing.",
                                    crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES
                                )],
                            )));
                        }
                        Ok(_) => {}
                        Err(err) => {
                            return Ok(Some((
                                "STAGE 1 - C3 BUNDLE PRECHECK FAILED",
                                vec![err.to_string()],
                            )));
                        }
                    }
                }
                Err(err) => {
                    return Ok(Some((
                        "STAGE 1 - C3 BUNDLE PRECHECK FAILED",
                        vec![format!(
                            "[C3_BUNDLE_PRECHECK_FAILED] Stage 1 C3 bundle budget check failed for `{wt_id}`: {err}"
                        )],
                    )));
                }
            }
        }
    }

    Ok(None)
}

fn is_valid_stage1_wt_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(rest) = trimmed
        .strip_prefix("WT-")
        .or_else(|| trimmed.strip_prefix("wt-"))
    else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 24
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Finalizes terminal verdict for `--audit-quality` (overriding to `PRE_C3_FAST_PASSED` / `BLOCKED`
/// when `pre_c3_fast == true` so `--pre-c3-fast` NEVER emits `ACCEPTED` or unlocks close/seal).
pub(crate) fn finalize_quality_audit_verdict(
    repo_root: &Path,
    wt_id: &str,
    pre_c3_fast: bool,
    report: &mut crate::universal_gates::AuditFindingsReport,
) -> Result<bool> {
    if pre_c3_fast {
        report.terminal_verdict = if report.blocked_count > 0
            || report.unverified_count > 0
            || report.verified_count == 0
        {
            "BLOCKED".to_string()
        } else {
            "PRE_C3_FAST_PASSED".to_string()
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
        fs::write(&target_file, serde_json::to_string_pretty(report)?)?;
        return Ok(report.terminal_verdict == "PRE_C3_FAST_PASSED");
    }
    Ok(matches!(
        report.terminal_verdict.as_str(),
        "ACCEPTED" | "ACCEPTED_WITH_DEFERRED_FINDINGS"
    ))
}

fn format_non_verified_finding_lines(
    findings: &[crate::universal_gates::AuditFinding],
) -> Vec<String> {
    findings
        .iter()
        .filter(|item| item.severity != crate::universal_gates::FindingSeverity::Verified)
        .map(|item| {
            format!(
                "    - [{:?}] {} ({}): {}",
                item.severity, item.rule_id, item.location, item.message
            )
        })
        .collect()
}

/// Finalizes terminal verdict and persists verified audit reuse when full audit passes cleanly.
pub(crate) fn finalize_quality_audit_and_reuse(
    repo_root: &Path,
    wt_id: &str,
    pre_c3_fast: bool,
    is_git_workspace: bool,
    required_test_names: &[String],
    verified_test_stdout_opt: Option<&str>,
    report: &mut crate::universal_gates::AuditFindingsReport,
) -> Result<bool> {
    let audit_pass = finalize_quality_audit_verdict(repo_root, wt_id, pre_c3_fast, report)?;
    let wt_lower = wt_id.to_ascii_lowercase().replace('-', "");
    println!(
        "  • Findings Ledger : docs/reports/audit_findings_{wt_lower}.json (VERIFIED={}, DEGRADED={}, UNVERIFIED={}, BLOCKED={})",
        report.verified_count, report.degraded_count, report.unverified_count, report.blocked_count
    );
    for line in format_non_verified_finding_lines(&report.findings) {
        println!("{line}");
    }
    if !pre_c3_fast
        && should_persist_audit_reuse_receipt(
            is_git_workspace,
            &report.terminal_verdict,
            report.blocked_count,
            report.unverified_count,
        )
        && let Some(stdout_text) = verified_test_stdout_opt
        && let Err(err) =
            save_verified_audit_reuse(repo_root, wt_id, required_test_names, stdout_text)
    {
        eprintln!("  ⚠️ [AUDIT_REUSE_SAVE_WARN] {err}");
    }
    let verdict_banner = if audit_pass {
        format!(
            "🎉 [QUALITY AUDIT VERDICT: {}] Worktree `{wt_id}` eligible to proceed.",
            report.terminal_verdict
        )
    } else {
        format!(
            "🚨 [QUALITY AUDIT VERDICT: BLOCKED] {} BLOCKED / {} UNVERIFIED — PASS forbidden!",
            report.blocked_count, report.unverified_count
        )
    };
    println!(
        "\n================================================================================\n{verdict_banner}\n================================================================================"
    );
    Ok(audit_pass)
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
            "wt77a_gw_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(77)
        ));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        for d in ["crates/demo/src", "docs/reports", "docs/traces", ".harness"] {
            fs::create_dir_all(root.join(d))?;
        }
        let wr = |p: &str, s: &str| fs::write(root.join(p), s);
        for a in [
            &["init", "-b", "main"][..],
            &["config", "user.email", "w@t"],
            &["config", "user.name", "W"],
        ] {
            git(&root, a)?;
        }
        wr(
            "crates/demo/src/lib.rs",
            "pub fn add(a: f64, b: f64) -> f64 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t_add() {\n        assert_eq!(add(1.0, 2.0), 3.0);\n    }\n}\n",
        )?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "init"])?;
        git(&root, &["checkout", "-b", "feat/wt77a-unit"])?;
        wr(
            "crates/demo/src/lib.rs",
            "pub fn add(a: f64, b: f64) -> f64 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t_add() {\n        assert!((add(1.0, 2.0) - 3.0).abs() < 1e-12);\n    }\n}\n",
        )?;
        wr("docs/traces/TRACE_WT77A.md", "# t\n")?;
        wr("task_contract.json", "{\"task_id\":\"WT-77A\"}\n")?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "test: pure"])?;
        wr(".harness/scratch.json", "{}\n")?;
        wr("docs/reports/audit_findings_wt77a.json", "{}\n")?;
        let z_ok = evaluate_repo_zero_prod_diff(&root)?;
        assert!(z_ok.is_zero_prod_diff, "expected zero-prod-diff: {z_ok:?}");
        assert_eq!(z_ok.inspected_rs_files, 1);

        fs::create_dir_all(root.join("tests"))?;
        wr("tests/int_test.rs", "#[test]\nfn t_int() {}\n")?;
        git(&root, &["add", "tests/int_test.rs"])?;
        git(&root, &["commit", "-m", "test: int"])?;
        let built_sha = current_head_sha(&root)?;
        let z_ok_with_tests = evaluate_repo_zero_prod_diff(&root)?;
        assert!(
            z_ok_with_tests.is_zero_prod_diff,
            "expected zero-prod-diff with tests/: {z_ok_with_tests:?}"
        );
        assert_eq!(z_ok_with_tests.inspected_rs_files, 2);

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
        wr("docs/reports/audit_findings_wt77a.json", "{\"x\":1}\n")?;
        wr(".harness/scratch.json", "{\"y\":2}\n")?;
        assert_eq!(
            digest_with_ephemeral,
            compute_non_attestation_audit_digest(&root, "WT-77A")?
        );

        let fake_stdout =
            "running 1 test\ntest t_add ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        let ac_rel = "docs/reports/ac_behavior_wt77a.log";
        let att_rel = "docs/reports/reviewer_attestation_wt77a.json";
        wr(ac_rel, fake_stdout)?;
        save_verified_audit_reuse(&root, "WT-77A", &["t_add".to_string()], fake_stdout)?;
        wr(att_rel, "{\"verdict\":\"APPROVED\"}\n")?;
        git(&root, &["add", att_rel])?;
        git(&root, &["commit", "-m", "chore: att"])?;
        assert!(is_graph_commit_topology_fresh(&root, built_sha.as_str()));
        let hit = try_load_verified_audit_reuse(&root, "WT-77A", &["t_add".to_string()]);
        assert!(
            hit.is_some(),
            "attestation-only commit must hit audit reuse"
        );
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

        let (rp, sp) = audit_reuse_state_paths(&root, "WT-77A")?;
        let orig_raw = fs::read_to_string(&rp)?;
        let orig: VerifiedAuditReuseReceipt = serde_json::from_str(&orig_raw)?;
        for m in [
            (|r: &mut VerifiedAuditReuseReceipt| r.schema_version = "old".into()) as fn(&mut _),
            |r| r.wt_id = "WT-99".into(),
            |r| r.clippy_strict_passed = false,
            |r| r.workspace_test_passed = false,
            |r| r.ac_behavior_log_sha256 = None,
        ] {
            let mut r = orig.clone();
            m(&mut r);
            fs::write(&rp, serde_json::to_string(&r)?)?;
            assert!(
                try_load_verified_audit_reuse(&root, "WT-77A", &["t_add".to_string()]).is_none()
            );
        }
        let fail_out = "test result: ok.\ntest result: FAILED.\n";
        fs::write(&sp, fail_out)?;
        let mut fr = orig.clone();
        fr.test_stdout_sha256 = sha256_hex(fail_out.as_bytes());
        fs::write(&rp, serde_json::to_string(&fr)?)?;
        assert!(try_load_verified_audit_reuse(&root, "WT-77A", &[]).is_none());
        wr(ac_rel, fail_out)?;
        let mut far = orig.clone();
        far.ac_behavior_log_sha256 = Some(sha256_hex(fail_out.as_bytes()));
        fs::write(&sp, fake_stdout)?;
        fs::write(&rp, serde_json::to_string(&far)?)?;
        assert!(try_load_verified_audit_reuse(&root, "WT-77A", &[]).is_none());
        wr(ac_rel, fake_stdout)?;
        fs::write(&rp, &orig_raw)?;

        // Ignored build-affecting file (`.cargo/config.toml`) must be hashed & invalidate reuse on 1-byte drift
        wr(".gitignore", ".cargo/\n")?;
        fs::create_dir_all(root.join(".cargo"))?;
        wr(".cargo/config.toml", "[build]\njobs = 1\n")?;
        git(&root, &["add", ".gitignore"])?;
        git(&root, &["commit", "-m", "ignore .cargo"])?;
        save_verified_audit_reuse(&root, "WT-77A", &["t_add".into()], fake_stdout)?;
        assert!(try_load_verified_audit_reuse(&root, "WT-77A", &["t_add".into()]).is_some());
        wr(".cargo/config.toml", "[build]\njobs = 2\n")?;
        assert!(try_load_verified_audit_reuse(&root, "WT-77A", &["t_add".into()]).is_none());
        wr(".cargo/config.toml", "[build]\njobs = 1\n")?;
        assert!(try_load_verified_audit_reuse(&root, "WT-77A", &["t_add".into()]).is_some());

        wr(
            "crates/demo/src/lib.rs",
            "pub fn add(a: f64, b: f64) -> f64 {\n    a + b + 0.0\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t_add() {\n        assert!((add(1.0, 2.0) - 3.0).abs() < 1e-12);\n    }\n}\n",
        )?;
        assert!(!is_graph_commit_topology_fresh(&root, built_sha.as_str()));
        assert!(
            try_load_verified_audit_reuse(&root, "WT-77A", &["t_add".into()]).is_none(),
            "single-byte code edit must immediately invalidate audit reuse"
        );
        let z_prod = evaluate_repo_zero_prod_diff(&root)?;
        assert!(!z_prod.is_zero_prod_diff);
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        Ok(())
    }

    #[test]
    fn test_wt77a_layer2_reuse_layer3_dedup_and_safety_branches() -> Result<()> {
        use crate::universal_gates::{AuditFinding, FindingSeverity};

        // 1. Pure safety-branch matrix for is_layer3_clippy_slice_clean & should_persist_audit_reuse_receipt
        assert!(should_persist_audit_reuse_receipt(true, "ACCEPTED", 0, 0));
        assert!(!should_persist_audit_reuse_receipt(false, "ACCEPTED", 0, 0));
        assert!(!should_persist_audit_reuse_receipt(true, "BLOCKED", 0, 0));
        assert!(!should_persist_audit_reuse_receipt(true, "VERIFIED", 0, 0));
        assert!(!should_persist_audit_reuse_receipt(
            true,
            "ACCEPTED_WITH_DEFERRED_FINDINGS",
            0,
            0
        ));
        assert!(!should_persist_audit_reuse_receipt(true, "ACCEPTED", 1, 0));
        assert!(!should_persist_audit_reuse_receipt(true, "ACCEPTED", 0, 1));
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

        let root = std::env::temp_dir().join(format!(
            "wt77a_l2_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(99)
        ));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        for d in [
            "crates/mini/src",
            "docs/reports",
            "docs/decisions",
            "docs/traces",
            ".agents",
        ] {
            fs::create_dir_all(root.join(d))?;
        }
        let wr = |p: &str, s: &str| fs::write(root.join(p), s);
        for a in [
            &["init", "-b", "main"][..],
            &["config", "user.email", "w@t"],
            &["config", "user.name", "W"],
        ] {
            git(&root, a)?;
        }
        wr(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/mini\"]\nresolver = \"2\"\n",
        )?;
        wr(
            "crates/mini/Cargo.toml",
            "[package]\nname = \"mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        wr(
            "crates/mini/src/lib.rs",
            "pub fn f() -> u32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_ok() {}\n}\n",
        )?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "init"])?;
        git(&root, &["checkout", "-b", "sib"])?;
        wr("docs/note.md", "s\n")?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "s"])?;
        let sibling_sha = current_head_sha(&root)?;
        git(&root, &["checkout", "-b", "feat/wt77a-l2", "main"])?;
        assert!(!is_graph_commit_topology_fresh(&root, sibling_sha.as_str()));

        wr(
            "crates/mini/src/lib.rs",
            "pub fn f() -> u32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_ok() { assert_eq!(1, 1); }\n}\n",
        )?;
        wr(".agents/harness_runtime_lock.json", "{}\n")?;
        let z_ephem = evaluate_repo_zero_prod_diff(&root)?;
        assert!(
            z_ephem.is_zero_prod_diff,
            "ephemeral lock ignored: {z_ephem:?}"
        );
        assert!(!is_zero_prod_diff_allowed_wt_metadata_path(
            "task_contract.json",
            None
        ));
        for p in [
            "task_contract.json",
            "docs/specs/SPEC_WT77A_F.md",
            "docs/specs/SPEC_WT77A.md",
            "docs/plans/PLAN_WT77A_F.md",
            "docs/plans/PLAN_WT77A.md",
            "docs/traces/TRACE_WT77A.md",
            "docs/reports/reviewer_attestation_wt77a.json",
        ] {
            assert!(is_zero_prod_diff_allowed_wt_metadata_path(p, Some("wt77a")));
        }
        for p in [
            "docs/specs/SPEC_WT99_X.md",
            "docs/specs/SPEC_WT77A/s.md",
            "docs/specs/SPEC_WT77A.rs",
            "docs/plans/PLAN_WT99.md",
            "docs/traces/TRACE_WT99.md",
            "docs/reports/reviewer_attestation_wt99.json",
            "docs/decisions/ADR_001.md",
            "docs/reports/x.json",
            "docs/foo.rs",
        ] {
            assert!(!is_zero_prod_diff_allowed_wt_metadata_path(
                p,
                Some("wt77a")
            ));
        }
        wr("task_contract.json", r#"{"task_id":"WT-77A"}"#)?;
        wr("docs/traces/TRACE_WT77A.md", "t\n")?;
        assert!(evaluate_repo_zero_prod_diff(&root)?.is_zero_prod_diff);
        wr("docs/decisions/ADR_001.md", "a\n")?;
        let z_prod = evaluate_repo_zero_prod_diff(&root)?;
        assert!(!z_prod.is_zero_prod_diff);
        fs::remove_file(root.join("docs/decisions/ADR_001.md"))?;
        wr("task_contract.json", "{}")?;
        let z_prod = evaluate_repo_zero_prod_diff(&root)?;
        assert!(!z_prod.is_zero_prod_diff);
        assert!(is_valid_wt_slug("wt1") && is_valid_wt_slug("wt77a"));
        for bad in ["", "wt", "ab77a", "wta7", "wt7/a", "bad"] {
            assert!(!is_valid_wt_slug(bad));
            assert!(!is_zero_prod_diff_allowed_wt_metadata_path(
                "task_contract.json",
                Some(bad)
            ));
        }
        for bad_contract in ["{", r#"{"task_id":"bad"}"#, r#"{"task_id":"WT-99"}"#] {
            wr("task_contract.json", bad_contract)?;
            assert!(!evaluate_repo_zero_prod_diff(&root)?.is_zero_prod_diff);
        }
        fs::remove_file(root.join("docs/traces/TRACE_WT77A.md"))?;
        fs::remove_file(root.join("task_contract.json"))?;

        let (rcpt_path, _) = audit_reuse_state_paths(&root, "WT-77A")?;
        save_verified_audit_reuse(
            &root,
            "WT-77A",
            &[],
            "test result: ok.\ntest result: FAILED.\n",
        )?;
        assert!(!rcpt_path.exists());
        save_verified_audit_reuse(&root, "WT-77A", &[], "no ok\n")?;
        assert!(!rcpt_path.exists());
        let good_log = "running 1 test\ntest t_ok ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        save_verified_audit_reuse(&root, "WT-77A", &["t_ok".into()], good_log)?;
        assert!(!rcpt_path.exists());
        wr(
            "docs/reports/ac_behavior_wt77a.log",
            "test result: ok.\ntest result: FAILED.\n",
        )?;
        save_verified_audit_reuse(&root, "WT-77A", &["t_ok".into()], good_log)?;
        assert!(!rcpt_path.exists());
        wr("docs/reports/ac_behavior_wt77a.log", good_log)?;
        save_verified_audit_reuse(&root, "WT-77A", &["t_ok".into(), "  ".into()], good_log)?;
        let saved: VerifiedAuditReuseReceipt =
            serde_json::from_str(&fs::read_to_string(&rcpt_path)?)?;
        assert!(saved.ac_behavior_log_sha256.is_some());
        assert_eq!(saved.required_test_names, vec!["t_ok".to_string()]);

        let ev = "docs/reports/ac_behavior_wt77a.log";
        let ws = "cargo test --workspace";
        let mk_c = |k: &str, id: &str, cmd: &str, p: &str| {
            format!(
                r#"{{"task_id":"WT-77A","{k}":[{{"ac_id":"{id}","verification_command":"{cmd}","evidence_path":"{p}"}}]}}"#
            )
        };
        wr(
            "task_contract.json",
            &mk_c("behavioral_acs", "AC-B1", ws, ev),
        )?;
        assert_eq!(
            resolve_reusable_layer2_workspace_test_stdout(&root, "WT-77A").as_deref(),
            Some(good_log)
        );
        wr(
            "task_contract.json",
            &mk_c("acceptance_criteria", "AC-BEHAVIOR-WT77A", ws, ev),
        )?;
        assert_eq!(
            resolve_reusable_layer2_workspace_test_stdout(&root, "WT-77A").as_deref(),
            Some(good_log)
        );
        for (k, id, cmd, p) in [
            ("acceptance_criteria", "AC-OTHER", ws, ev),
            ("behavioral_acs", "AC-B", "cargo check --workspace", ev),
            ("behavioral_acs", "AC-B", "cargo test", ev),
            ("behavioral_acs", "AC-B", ws, "   "),
        ] {
            let bad = mk_c(k, id, cmd, p);
            wr("task_contract.json", &bad)?;
            assert!(
                resolve_reusable_layer2_workspace_test_stdout(&root, "WT-77A").is_none(),
                "bad: {bad}"
            );
        }
        for fl in [
            "-p m",
            "--package m",
            "--bin m",
            "--test t",
            "--lib",
            "--doc",
        ] {
            wr(
                "task_contract.json",
                &mk_c("behavioral_acs", "AC-B", &format!("{ws} {fl}"), ev),
            )?;
            assert!(resolve_reusable_layer2_workspace_test_stdout(&root, "WT-77A").is_none());
        }
        wr(
            "task_contract.json",
            &mk_c("behavioral_acs", "AC-B1", ws, ev),
        )?;
        for bad_log in [
            "   \n",
            "no ok\n",
            "test result: ok.\ntest result: FAILED.\n",
        ] {
            wr(ev, bad_log)?;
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
            false,
            &mut l3_findings,
        )?;
        assert_eq!(cap.as_deref(), Some(good_log));
        assert!(
            l3_findings
                .iter()
                .any(|f| f.rule_id == "AUDIT_ATTESTATION_ONLY_REUSE_VERIFIED")
        );

        let mut fast_findings = Vec::new();
        let cap_fast = run_layer3_rust_checks_dedup(
            &root,
            "WT-77A",
            &["t_ok".into()],
            &std::collections::BTreeMap::new(),
            &BTreeSet::new(),
            true,
            Some(&hit),
            true,
            &mut fast_findings,
        )?;
        assert_eq!(cap_fast.as_deref(), Some(good_log));
        assert!(
            fast_findings
                .iter()
                .any(|f| f.rule_id == "MUTATION_DEFERRED_FOR_PRE_C3_FAST"),
            "skip_mutation_for_pre_c3=true must record MUTATION_DEFERRED_FOR_PRE_C3_FAST"
        );

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt77b_rule_frontmatter_silent_drop_gate() -> Result<()> {
        assert!(
            validate_rule_frontmatter(
                ".agents/rules/a.md",
                "\u{feff}---\r\ntrigger: always_on\r\n---\r\n# Rule\r\n"
            )
            .is_ok()
        );
        assert!(
            validate_rule_frontmatter(
                ".agents/rules/b.md",
                "---\ntrigger: model_decision\ndescription: \"When touching graphify\"\n---\n# Body\n"
            )
            .is_ok()
        );
        assert!(
            validate_rule_frontmatter(
                ".agents/rules/c.md",
                "---\ntrigger: glob\nglobs:\n\n  # keep list open\n  - \"crates/**/*.rs\"\n---\n# Body\n"
            )
            .is_ok()
        );
        assert!(
            validate_rule_frontmatter(
                ".agents/rules/c_tab.md",
                "---\ntrigger: glob\nglobs:\n\t- \"crates/**/*.rs\"\n---\n# Body\n"
            )
            .is_ok()
        );
        assert!(
            validate_rule_frontmatter(".agents/rules/d.md", "---\ntrigger: manual\n---\n").is_ok()
        );
        assert!(
            validate_rule_frontmatter(
                ".agents/rules/e.md",
                "---\ntrigger: model_decision\ndescription:\n  wrapped continuation line\n---\n"
            )
            .is_ok()
        );
        assert!(
            validate_rule_frontmatter(
                ".agents/rules/f.md",
                "---\ntrigger: glob\nglobs: ['crates/**/*.rs']\n---\n"
            )
            .is_ok()
        );
        assert!(
            validate_rule_frontmatter(
                ".agents/rules/g.md",
                "---\ntrigger: glob\nglobs: \"crates/**/*.rs\"\n---\n"
            )
            .is_ok()
        );

        for bad in [
            "",
            "# Missing frontmatter\n",
            "---\ntrigger: always_on\n# unclosed\n",
            "---\ndescription: no trigger\n---\n",
            "---\ntrigger: on_demand\n---\n",
            "---\ntrigger: always_on\ntrigger: manual\n---\n",
            "---\ntrigger: model_decision\n---\n",
            "---\ntrigger: glob\nglobs: []\n---\n",
            "---\ntrigger: glob\nglobs: [  ]\n---\n",
            "---\ntrigger: glob\ndescription: missing globs key\n  - \"crates/**/*.rs\"\n---\n",
            "---\ntrigger: always_on\nnot_valid_yaml_line\n---\n",
            "---\ntrigger: always_on\nunknown_key: [bad\n---\n",
            "---\ntrigger: always_on\n  indented_under_trigger\n---\n",
            "---\ntrigger: model_decision\ndescription: \"unclosed\n---\n",
            "---\ntrigger: model_decision\ndescription: 'unclosed\n---\n",
            "---\ntrigger: model_decision\ndescription: ok\ndescription: dup\n---\n",
            "---\ntrigger: model_decision\ndescription: {nested: map}\n---\n",
            "---\ntrigger: model_decision\ndescription: line1\n  bad: nested\n---\n",
            "---\ntrigger: glob\nglobs: [\"crates/**/*.rs\"\n---\n",
            "---\ntrigger: glob\nglobs: [\"unclosed]\n---\n",
            "---\ntrigger: glob\nglobs: \"unclosed\n---\n",
            "---\ntrigger: glob\nglobs: [\"a\"]\nglobs: [\"b\"]\n---\n",
            "---\ntrigger: glob\nglobs:\n  not_a_list_item\n---\n",
            "---\ntrigger: glob\nglobs:\n  -\n---\n",
            "---\ntrigger: glob\nglobs:\n  - \"unclosed\n---\n",
            "---\ntrigger: [always_on]\n---\n",
        ] {
            let err = validate_rule_frontmatter(".agents/rules/bad.md", bad)
                .expect_err("Expected invalid frontmatter to fail closed");
            assert!(
                err.contains("RULE_SILENT_DROP_FRONTMATTER_INVALID"),
                "{err}"
            );
        }

        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt77b_rule_fm_{ns}"));
        assert!(audit_rules_frontmatter_silent_drop(&tmp)?.is_empty());
        let file_collision = tmp.join("file_collision");
        fs::create_dir_all(file_collision.join(".agents"))?;
        let missing_rules_err = audit_rules_frontmatter_silent_drop(&file_collision)
            .expect_err("missing rules")
            .to_string();
        assert!(
            missing_rules_err.contains("RULE_SILENT_DROP_SCAN_ERROR"),
            "{missing_rules_err}"
        );
        let stage1_missing_err =
            evaluate_stage1_shift_left_halt_details(&file_collision, Some(128), None)
                .expect_err("stage1 missing rules")
                .to_string();
        assert!(
            stage1_missing_err.contains("RULE_SILENT_DROP_SCAN_ERROR"),
            "{stage1_missing_err}"
        );
        fs::write(file_collision.join(".agents/rules"), "not a directory")?;
        let agents_file = tmp.join("agents_file");
        fs::create_dir_all(&agents_file)?;
        fs::write(agents_file.join(".agents"), "not a dir")?;
        let af_err = audit_rules_frontmatter_silent_drop(&agents_file)
            .expect_err("agents file")
            .to_string();
        assert!(af_err.contains("RULE_SILENT_DROP_SCAN_ERROR"), "{af_err}");
        let scan_err = audit_rules_frontmatter_silent_drop(&file_collision)
            .expect_err("non-dir")
            .to_string();
        assert!(
            scan_err.contains("RULE_SILENT_DROP_SCAN_ERROR"),
            "{scan_err}"
        );

        let rules_dir = tmp.join(".agents/rules");
        fs::create_dir_all(&rules_dir)?;
        fs::write(
            rules_dir.join("ok.md"),
            "---\ntrigger: always_on\n---\n# Ok\n",
        )?;
        fs::write(rules_dir.join("ignore.txt"), "not markdown\n")?;
        assert!(audit_rules_frontmatter_silent_drop(&tmp)?.is_empty());

        fs::write(rules_dir.join("silent_drop.md"), "# No frontmatter\n")?;
        let errs = audit_rules_frontmatter_silent_drop(&tmp)?;
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("silent_drop.md"));
        if let Err(e) = fs::remove_dir_all(&tmp) {
            eprintln!("{e}");
        }
        Ok(())
    }

    #[test]
    fn test_wt77b_stage1_shift_left_and_pre_c3_fast_verdict() -> Result<()> {
        use crate::universal_gates::{
            AuditFinding, FindingSeverity as Sev, finalize_and_write_findings_report as mk_rep,
        };
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt77b_stage1_{ns}"));
        for d in [
            ".agents/rules",
            "configs/gates",
            "crates/demo/src",
            "docs/reports",
        ] {
            fs::create_dir_all(tmp.join(d))?;
        }
        let wr = |p: &str, b: &str| fs::write(tmp.join(p), b);
        let fnd = |sev, id: &str, loc: &str| AuditFinding {
            severity: sev,
            rule_id: id.into(),
            location: loc.into(),
            message: id.into(),
            waiver_ticket: None,
        };
        let eval = |sz, wt| evaluate_stage1_shift_left_halt_details(&tmp, sz, wt);

        assert_eq!(STAGE1_TASK_CONTRACT_MAX_BYTES, 6144);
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

        assert!(evaluate_stage1_shift_left_from_repo(&tmp)?.is_none());
        fs::create_dir_all(tmp.join("task_contract.json"))?;
        let dir_err = evaluate_stage1_shift_left_from_repo(&tmp)
            .expect_err("dir")
            .to_string();
        assert!(dir_err.contains("CONTRACT_READ_ERROR"), "{dir_err}");
        fs::remove_dir_all(tmp.join("task_contract.json"))?;
        wr("task_contract.json", r#"{"task_id": "   "}"#)?;
        assert!(evaluate_stage1_shift_left_from_repo(&tmp)?.is_some());
        wr("task_contract.json", r#"{}"#)?;
        let (blank_t, blank_m) = evaluate_stage1_shift_left_from_repo(&tmp)?.expect("missing_id");
        assert_eq!(blank_t, "STAGE 1 - INVALID WORKTREE CONTRACT ID");
        assert!(blank_m[0].contains("STAGE1_INVALID_WT_ID"));
        wr("task_contract.json", r#"{"work_package_id": "../evil"}"#)?;
        let (from_id_title, from_id_msgs) =
            evaluate_stage1_shift_left_from_repo(&tmp)?.expect("id");
        assert_eq!(from_id_title, "STAGE 1 - INVALID WORKTREE CONTRACT ID");
        assert!(from_id_msgs[0].contains("STAGE1_INVALID_WT_ID"));
        let pad_x = "x".repeat(STAGE1_TASK_CONTRACT_MAX_BYTES);
        wr(
            "task_contract.json",
            &format!(r#"{{"task_id":"WT-77B","pad":"{pad_x}"}}"#),
        )?;
        let (from_sz_title, from_sz_msgs) =
            evaluate_stage1_shift_left_from_repo(&tmp)?.expect("big");
        assert_eq!(from_sz_title, "STAGE 1 - CONTRACT SIZE EXCEEDED");
        assert!(from_sz_msgs[0].contains("STAGE1_CONTRACT_SIZE_EXCEEDED"));
        fs::remove_file(tmp.join("task_contract.json"))?;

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

        let mut ok_rep = mk_rep(
            &tmp,
            "WT-77B",
            vec![fnd(
                Sev::Verified,
                "MUTATION_DEFERRED_FOR_PRE_C3_FAST",
                "WT:WT-77B",
            )],
        )?;
        assert!(finalize_quality_audit_verdict(
            &tmp,
            "WT-77B",
            true,
            &mut ok_rep
        )?);
        assert_eq!(ok_rep.terminal_verdict, "PRE_C3_FAST_PASSED");
        assert!(!should_persist_audit_reuse_receipt(
            true,
            &ok_rep.terminal_verdict,
            ok_rep.blocked_count,
            ok_rep.unverified_count,
        ));
        let persisted = fs::read_to_string(tmp.join("docs/reports/audit_findings_wt77b.json"))?;
        assert!(persisted.contains("\"PRE_C3_FAST_PASSED\""));

        let mut blk_rep = mk_rep(
            &tmp,
            "WT-77B",
            vec![
                fnd(Sev::Verified, "OK_CHECK", "crates/demo/src/lib.rs"),
                fnd(Sev::Blocked, "SOME_ERR", "crates/demo/src/lib.rs"),
            ],
        )?;
        assert!(!finalize_quality_audit_verdict(
            &tmp,
            "WT-77B",
            true,
            &mut blk_rep
        )?);
        assert_eq!(blk_rep.terminal_verdict, "BLOCKED");
        assert!(!finalize_quality_audit_verdict(
            &tmp,
            "WT-77B",
            false,
            &mut blk_rep
        )?);
        let non_ver_lines = format_non_verified_finding_lines(&blk_rep.findings);
        assert_eq!(non_ver_lines.len(), 1);
        assert!(non_ver_lines[0].contains("SOME_ERR"));

        let mut unv_rep = mk_rep(
            &tmp,
            "WT-77B",
            vec![
                fnd(Sev::Verified, "OK_CHECK", "crates/demo/src/lib.rs"),
                fnd(Sev::Unverified, "UNV_ERR", "crates/demo/src/lib.rs"),
            ],
        )?;
        assert!(!finalize_quality_audit_verdict(
            &tmp,
            "WT-77B",
            true,
            &mut unv_rep
        )?);
        assert_eq!(unv_rep.terminal_verdict, "BLOCKED");

        let mut empty_rep = mk_rep(&tmp, "WT-77B", vec![])?;
        assert!(!finalize_quality_audit_verdict(
            &tmp,
            "WT-77B",
            true,
            &mut empty_rep
        )?);
        assert_eq!(empty_rep.terminal_verdict, "BLOCKED");

        assert!(is_valid_stage1_wt_id("WT-77B"));
        assert!(is_valid_stage1_wt_id("WT-77B-1"));
        assert!(is_valid_stage1_wt_id("WT-77B_1"));
        assert!(is_valid_stage1_wt_id("wt-77b"));
        assert!(!is_valid_stage1_wt_id("WT-"));
        assert!(!is_valid_stage1_wt_id("WT-77B/bad"));
        assert!(!is_valid_stage1_wt_id("WT-77B bad"));
        assert!(!is_valid_stage1_wt_id(&format!("WT-{}", "A".repeat(25))));
        assert!(!is_valid_stage1_wt_id("../evil"));
        let (title_id, msgs_id) = eval(Some(128), Some("../evil"))?.expect("id");
        assert_eq!(title_id, "STAGE 1 - INVALID WORKTREE CONTRACT ID");
        assert!(msgs_id[0].contains("STAGE1_INVALID_WT_ID"));
        assert!(eval(Some(128), Some("WT-77B"))?.is_none());

        for args in [
            &["init", "-b", "main"][..],
            &["config", "user.email", "t@e.com"],
            &["config", "user.name", "T"],
            &["add", "."],
            &["commit", "-m", "init"],
            &["checkout", "-b", "feat/wt77b-oversized"],
        ] {
            git(&tmp, args)?;
        }
        let good_log = "running 1 test\ntest t_ok ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        wr("docs/reports/ac_behavior_wt77b.log", good_log)?;
        let (reuse_path, _) = audit_reuse_state_paths(&tmp, "WT-77B")?;
        let mut reuse_rep_fast = mk_rep(
            &tmp,
            "WT-77B",
            vec![fnd(Sev::Verified, "OK_CHECK", "WT:WT-77B")],
        )?;
        assert!(finalize_quality_audit_and_reuse(
            &tmp,
            "WT-77B",
            true,
            true,
            &[],
            Some(good_log),
            &mut reuse_rep_fast,
        )?);
        assert!(!reuse_path.exists());
        let mut reuse_rep_full = mk_rep(
            &tmp,
            "WT-77B",
            vec![fnd(Sev::Verified, "OK_CHECK", "WT:WT-77B")],
        )?;
        assert!(finalize_quality_audit_and_reuse(
            &tmp,
            "WT-77B",
            false,
            true,
            &[],
            Some(good_log),
            &mut reuse_rep_full,
        )?);
        assert!(reuse_path.exists());

        let diff_args = ["diff", "main", "--", "crates/", ":(exclude)**/tests/**"];
        let probe_len = 122_000usize;
        wr(
            "crates/demo/src/lib.rs",
            &format!("// {}\n", "a".repeat(probe_len)),
        )?;
        git(&tmp, &["add", "crates/demo/src/lib.rs"])?;
        let probe_diff = Command::new("git")
            .current_dir(&tmp)
            .args(diff_args)
            .output()?;
        let pad = crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES - probe_diff.stdout.len();
        wr(
            "crates/demo/src/lib.rs",
            &format!("// {}\n", "a".repeat(probe_len + pad)),
        )?;
        git(&tmp, &["add", "crates/demo/src/lib.rs"])?;
        let exact_diff = Command::new("git")
            .current_dir(&tmp)
            .args(diff_args)
            .output()?;
        assert_eq!(
            exact_diff.stdout.len(),
            crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES
        );
        assert!(
            evaluate_stage1_shift_left_halt_details(&tmp, Some(128), Some("WT-77B"))?.is_none()
        );

        wr(
            "crates/demo/src/lib.rs",
            &format!("// {}\n", "a".repeat(probe_len + pad + 1)),
        )?;
        git(&tmp, &["add", "crates/demo/src/lib.rs"])?;
        let (title_c3, msgs_c3) = eval(Some(128), Some("WT-77B"))?.expect("c3");
        assert_eq!(title_c3, "STAGE 1 - C3 BUNDLE PROD TRUNCATED");
        assert!(msgs_c3[0].contains("C3_BUNDLE_PROD_TRUNCATED"));

        let linked_wt = std::env::temp_dir().join(format!("wt77b_linked_{ns}"));
        git(
            &tmp,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt77b-linked",
                &linked_wt.to_string_lossy(),
                "main",
            ],
        )?;
        assert!(linked_wt.join(".git").is_file());
        fs::create_dir_all(linked_wt.join(".agents/rules"))?;
        fs::write(
            linked_wt.join("crates/demo/src/lib.rs"),
            format!("// {}\n", "a".repeat(probe_len + pad + 1)),
        )?;
        git(&linked_wt, &["add", "crates/demo/src/lib.rs"])?;
        let (lw_title, lw_msgs) =
            evaluate_stage1_shift_left_halt_details(&linked_wt, Some(128), Some("WT-77B"))?
                .expect("linked c3");
        assert_eq!(lw_title, "STAGE 1 - C3 BUNDLE PROD TRUNCATED");
        assert!(lw_msgs[0].contains("C3_BUNDLE_PROD_TRUNCATED"));
        git(&linked_wt, &["commit", "-m", "oversized branch commit"])?;
        assert!(
            stage1_live_prod_diff_bytes(&linked_wt)?
                > crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES
        );
        let bad_diff_err =
            run_stage1_prod_diff_for_base(&tmp, "0000000000000000000000000000000000000000")
                .expect_err("invalid base oid must fail closed")
                .to_string();
        assert!(
            bad_diff_err.contains("STAGE1_GIT_DIFF_FAILED"),
            "{bad_diff_err}"
        );
        let orphan_repo = std::env::temp_dir().join(format!("wt77b_orphan_{ns}"));
        fs::create_dir_all(orphan_repo.join(".agents/rules"))?;
        fs::write(orphan_repo.join("README.md"), "orphan\n")?;
        for a in [
            &["init", "-b", "orphan_only"][..],
            &["config", "user.email", "t@e.com"],
            &["config", "user.name", "T"],
            &["add", "."],
            &["commit", "-m", "init"],
        ] {
            git(&orphan_repo, a)?;
        }
        let orphan_err = stage1_live_prod_diff_bytes(&orphan_repo)
            .expect_err("missing base ref must fail closed")
            .to_string();
        assert!(
            orphan_err.contains("STAGE1_GIT_DIFF_FAILED"),
            "{orphan_err}"
        );
        let (orp_title, orp_msgs) =
            evaluate_stage1_shift_left_halt_details(&orphan_repo, Some(128), Some("WT-77B"))?
                .expect("orphan repo must halt Stage 1 fail-closed");
        assert_eq!(orp_title, "STAGE 1 - C3 BUNDLE PRECHECK FAILED");
        assert!(orp_msgs[0].contains("STAGE1_GIT_DIFF_FAILED"));
        if let Err(e) = fs::remove_dir_all(&orphan_repo) {
            eprintln!("{e}");
        }
        if let Err(e) = fs::remove_dir_all(&linked_wt) {
            eprintln!("{e}");
        }

        if let Err(e) = fs::remove_dir_all(&tmp) {
            eprintln!("{e}");
        }
        Ok(())
    }
}
