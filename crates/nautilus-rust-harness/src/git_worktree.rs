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

/// Returns `true` when `rel` is either the expected C3 attestation receipt or one of the 8
/// pre-commit auto-generated Living Doct artifacts (`SPEC_WT64` R2 + `.githooks/pre-commit` parity).
pub fn is_permitted_attestation_commit_file(rel: &str, expected_attestation_rel: &str) -> bool {
    let norm = rel.trim().replace('\\', "/");
    let expected_norm = expected_attestation_rel.trim().replace('\\', "/");
    norm == expected_norm
        || matches!(
            norm.as_str(),
            "docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"
                | "docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md"
                | "docs/architecture/03_MASTER_PORTING_AND_OPTIMIZATION_SSOT.md"
                | "docs/architecture/living_atlas_status.json"
                | "docs/architecture/migration_ssot_registry.json"
                | "docs/reports/migration_audit_summary.json"
                | "docs/reports/living_architecture_interactive.html"
                | "docs/reports/living_architecture_snapshot_prev.json"
                | "docs/reports/defect_and_bug_registry.json"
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

pub(crate) fn load_active_wt_slug(repo_root: &Path) -> Option<String> {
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
/// Requires BOTH independent strict-clippy verification (`clippy_strict_verified`) AND verified workspace test evidence.
pub(crate) fn save_verified_audit_reuse(
    repo_root: &Path,
    wt_id: &str,
    required_test_names: &[String],
    verified_test_stdout: &str,
    clippy_strict_verified: bool,
) -> Result<()> {
    let stdout_verified = verified_test_stdout.contains("test result: ok.")
        && !verified_test_stdout.contains("test result: FAILED");
    if !clippy_strict_verified || !stdout_verified {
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
    let workspace_test_verified = stdout_verified
        && ac_txt.contains("test result: ok.")
        && !ac_txt.contains("test result: FAILED");
    if !workspace_test_verified {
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
        clippy_strict_passed: clippy_strict_verified,
        workspace_test_passed: workspace_test_verified,
    };
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt)?)?;
    Ok(())
}

const DISALLOWED_SCOPED_TEST_FLAGS: &[&str] =
    &[" -p ", "--package", "--bin", "--test ", "--lib", "--doc"];

fn is_layer3_clippy_slice_clean(slice: &[crate::universal_gates::AuditFinding]) -> bool {
    use crate::universal_gates::FindingSeverity;
    slice.iter().any(|f| {
        f.rule_id == "CLIPPY_JSON_AST_DEAD_CODE_CLEAN" && f.severity == FindingSeverity::Verified
    }) && !slice.iter().any(|f| f.severity == FindingSeverity::Blocked)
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

fn fm_err(rel: &str, m: &str) -> String {
    format!("[RULE_SILENT_DROP_FRONTMATTER_INVALID] `{rel}` {m}")
}

fn check_yaml_trailing(rel: &str, tail: &str) -> std::result::Result<(), String> {
    if tail.is_empty() || (tail.starts_with(' ') && tail.trim_start().starts_with('#')) {
        return Ok(());
    }
    Err(fm_err(rel, "trailing YAML tokens"))
}

fn parse_yaml_scalar<'a>(rel: &str, raw: &'a str) -> std::result::Result<&'a str, String> {
    let t = raw.trim();
    if t.is_empty() || t.starts_with('#') {
        return Ok("");
    }
    if let Some(rest) = t.strip_prefix('"') {
        let mut esc = false;
        for (i, ch) in rest.char_indices() {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                check_yaml_trailing(rel, &rest[i + 1..])?;
                return Ok(rest[..i].trim());
            }
        }
        return Err(fm_err(rel, "unclosed quote"));
    }
    if let Some(rest) = t.strip_prefix('\'') {
        let b = rest.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'\'' {
                if b.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                check_yaml_trailing(rel, &rest[i + 1..])?;
                return Ok(rest[..i].trim());
            }
            i += 1;
        }
        return Err(fm_err(rel, "unclosed quote"));
    }
    let mut end = t.len();
    let mut prev_ws = false;
    for (i, ch) in t.char_indices() {
        if ch == '#' && prev_ws {
            end = i;
            break;
        }
        prev_ws = ch == ' ';
    }
    let plain = t[..end].trim_end();
    if plain.starts_with(['{', '[', '&', '*', '!', '|', '>']) {
        return Err(fm_err(rel, "unsupported YAML"));
    }
    Ok(plain)
}

fn parse_yaml_flow_list<'a>(
    rel: &str,
    val_t: &'a str,
) -> std::result::Result<Vec<&'a str>, String> {
    let inner = &val_t[1..];
    let (mut items, mut start, mut quote, mut esc) = (Vec::new(), 0usize, None, false);
    for (i, ch) in inner.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == ',' {
            items.push(parse_yaml_scalar(rel, &inner[start..i])?);
            start = i + 1;
        } else if ch == ']' {
            check_yaml_trailing(rel, &inner[i + 1..])?;
            let tail = &inner[start..i];
            if !(items.is_empty() && tail.trim().is_empty()) {
                items.push(parse_yaml_scalar(rel, tail)?);
            }
            return Ok(items);
        }
    }
    Err(fm_err(rel, "unclosed `[` in `globs:`"))
}

/// Validates Antigravity YAML frontmatter subset on `.agents/rules/*.md` (`REQ-WT77B-07`).
pub fn validate_rule_frontmatter(rel_path: &str, content: &str) -> std::result::Result<(), String> {
    let mut lines = content.strip_prefix('\u{feff}').unwrap_or(content).lines();
    let fail = |m: &str| Err(fm_err(rel_path, m));
    let Some(first) = lines.next() else {
        return fail("empty; missing `---`.");
    };
    if first.trim_end_matches('\r') != "---" {
        return fail("must start with `---`.");
    }

    let (mut closed, mut seen_desc, mut desc_ok, mut seen_globs, mut globs_ok) =
        (false, false, false, false, false);
    let (mut trigger, mut active): (Option<String>, Option<&str>) = (None, None);

    for raw in lines {
        let line = raw.trim_end_matches('\r');
        if line == "---" {
            closed = true;
            break;
        }
        if line.contains('\t') {
            return fail("tab forbidden.");
        }
        let tr = line.trim();
        if tr.is_empty() || tr.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') {
            match active {
                Some("globs") => {
                    let Some(item) = tr.strip_prefix("- ") else {
                        return fail("bad `globs:` item.");
                    };
                    if parse_yaml_scalar(rel_path, item)?.is_empty() {
                        return fail("empty `globs:` item.");
                    }
                    globs_ok = true;
                }
                Some("description") => {
                    if tr.starts_with('-') || tr.contains(": ") {
                        return fail("bad `description:` indent.");
                    }
                    if !parse_yaml_scalar(rel_path, tr)?.is_empty() {
                        desc_ok = true;
                    }
                }
                _ => return fail("bad YAML indent."),
            }
            continue;
        }
        let Some((rk, rv)) = line.split_once(':') else {
            return fail("missing `:`.");
        };
        if !rv.is_empty() && !rv.starts_with(' ') {
            return fail("missing space after `:`.");
        }
        let (k, vt) = (rk.trim(), rv.trim());
        match k {
            "trigger" => {
                if trigger.is_some() {
                    return fail("dup `trigger:`.");
                }
                trigger = Some(parse_yaml_scalar(rel_path, vt)?.to_string());
                active = None;
            }
            "description" => {
                if seen_desc {
                    return fail("dup `description:`.");
                }
                seen_desc = true;
                if !parse_yaml_scalar(rel_path, vt)?.is_empty() {
                    desc_ok = true;
                }
                active = Some("description");
            }
            "globs" => {
                if seen_globs {
                    return fail("dup `globs:`.");
                }
                seen_globs = true;
                if vt.is_empty() || vt.starts_with('#') {
                    active = Some("globs");
                } else if vt.starts_with('[') {
                    let items = parse_yaml_flow_list(rel_path, vt)?;
                    if items.iter().any(|s| s.is_empty()) {
                        return fail("empty `globs:` item.");
                    }
                    globs_ok = !items.is_empty();
                    active = None;
                } else {
                    if !parse_yaml_scalar(rel_path, vt)?.is_empty() {
                        globs_ok = true;
                    }
                    active = None;
                }
            }
            other => return fail(&format!("unsupported key `{other}`.")),
        }
    }

    if !closed {
        return fail("missing closing `---`.");
    }
    let Some(trig) = trigger.filter(|t| !t.is_empty()) else {
        return fail("missing `trigger:`.");
    };
    match trig.as_str() {
        "always_on" | "manual" => Ok(()),
        "model_decision" if desc_ok => Ok(()),
        "model_decision" => fail("`model_decision` needs `description:`."),
        "glob" if globs_ok => Ok(()),
        "glob" => fail("`glob` needs `globs:`."),
        other => fail(&format!("unsupported `trigger: {other}`.")),
    }
}

/// Scans `.agents/rules/*.md` for Silent-Drop frontmatter violations (`REQ-WT77B-07`).
pub fn audit_rules_frontmatter_silent_drop(repo_root: &Path) -> Result<Vec<String>> {
    let ad = repo_root.join(".agents");
    if !crate::architecture_db_sync::classify_optional_path_stat(
        fs::metadata(&ad).map(|m| m.is_dir()),
        &ad,
        "a directory",
        "RULE_SILENT_DROP_SCAN_ERROR",
    )? {
        return Ok(Vec::new());
    }
    let rd = ad.join("rules");
    let e = |m: &str, p: &Path| format!("[RULE_SILENT_DROP_SCAN_ERROR] {m} `{}`", p.display());
    let mut ps: Vec<_> = fs::read_dir(&rd)
        .with_context(|| e("Unreadable", &rd))?
        .map(|r| Ok(r.with_context(|| e("Iter", &rd))?.path()))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| x.eq_ignore_ascii_case("md"))
        })
        .collect();
    ps.sort();
    let mut out = Vec::new();
    for p in ps {
        let rel = p
            .strip_prefix(repo_root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        if let Err(m) = validate_rule_frontmatter(
            &rel,
            &fs::read_to_string(&p).with_context(|| e("Read", &p))?,
        ) {
            out.push(m);
        }
    }
    Ok(out)
}

/// Reads `task_contract.json` (if present) and evaluates Stage 1 Shift-Left gates.
pub(crate) fn evaluate_stage1_shift_left_from_repo(
    repo_root: &Path,
) -> Result<Option<(&'static str, Vec<String>)>> {
    let (sz, wt) = match fs::read_to_string(repo_root.join("task_contract.json")) {
        Ok(raw) => {
            let v: serde_json::Value = serde_json::from_str(&raw)
                .context("[CONTRACT_SCHEMA_INVALID] bad task_contract.json")?;
            let id = v
                .get("task_id")
                .or_else(|| v.get("work_package_id"))
                .and_then(|x| x.as_str())
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            (Some(raw.len()), Some(id))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(e) => return Err(e).context("[CONTRACT_READ_ERROR] task_contract.json"),
    };
    if let Some(halt) = evaluate_stage1_shift_left_halt_details(repo_root, sz, wt.as_deref())? {
        return Ok(Some(halt));
    }
    if let Some(wt_id) = wt.as_deref() {
        let ev = crate::cia_gate::load_verified_cia_machine_evidence(
            repo_root,
            wt_id,
            &crate::config::resolve_vault_root_dir(),
        )?;
        if let Some(cia_err) = crate::cia_gate::evaluate_stage1_cia_gate_b(repo_root, wt_id, &ev)? {
            return Ok(Some((
                "STAGE 1 - AEROSPACE CIA CHECKLIST UNRESOLVED",
                vec![cia_err],
            )));
        }
    }
    Ok(None)
}

fn parse_diff_git_b_path(header_line: &str) -> Option<String> {
    let (_, b) = header_line
        .strip_prefix("diff --git ")?
        .rsplit_once(" b/")?;
    let t = b.trim().trim_matches('"');
    (!t.is_empty()).then(|| t.to_string())
}

/// Computes production-only diff bytes over `crates/` (`REQ-WT79A-05` / `RC-1`), stripping inline `#[cfg(test)]` hunks.
pub(crate) fn compute_live_prod_diff_bytes(repo_root: &Path, raw_diff: &str) -> Result<usize> {
    use crate::architecture_db_sync::{PathProbeKind, probe_path_kind};
    use crate::c3_evaluator::{find_inline_cfg_test_line, split_rust_diff_prod_and_inline_tests};
    if raw_diff.is_empty() {
        return Ok(0);
    }
    let mut chunks: Vec<(Option<String>, String)> = Vec::new();
    for line in raw_diff.split_inclusive('\n') {
        if line.starts_with("diff --git ") {
            chunks.push((parse_diff_git_b_path(line), line.into()));
        } else if let Some((_, buf)) = chunks.last_mut() {
            buf.push_str(line);
        } else {
            chunks.push((None, line.into()));
        }
    }
    let mut total: usize = 0;
    for (rel_opt, chunk) in chunks {
        let Some(rel) = rel_opt else {
            total = total.saturating_add(chunk.len());
            continue;
        };
        if rel.contains("/tests/") || rel.starts_with("tests/") {
            continue;
        }
        let add = if rel.ends_with(".rs") {
            let full = repo_root.join(&rel);
            let ln = if probe_path_kind(&full, "STAGE1_DIFF_STAT_FAILED")? == PathProbeKind::File {
                let src = fs::read_to_string(&full)
                    .with_context(|| format!("[STAGE1_DIFF_READ_FAILED] `{}`", full.display()))?;
                find_inline_cfg_test_line(&src)
            } else {
                None
            };
            split_rust_diff_prod_and_inline_tests(&chunk, ln).0.len()
        } else {
            chunk.len()
        };
        total = total.saturating_add(add);
    }
    Ok(total)
}

fn run_stage1_prod_diff_for_base(repo_root: &Path, base_oid: &str) -> Result<usize> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["diff", base_oid, "--", "crates/", ":(exclude)**/tests/**"])
        .output()
        .with_context(|| format!("[STAGE1_GIT_DIFF_FAILED] {base_oid}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "[STAGE1_GIT_DIFF_FAILED] {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let raw = String::from_utf8(out.stdout).context("[STAGE1_GIT_DIFF_UTF8_ERROR]")?;
    compute_live_prod_diff_bytes(repo_root, &raw)
}

fn stage1_live_prod_diff_bytes(repo_root: &Path) -> Result<usize> {
    if let Some(oid) = crate::universal_gates::resolve_git_branch_base(repo_root) {
        return run_stage1_prod_diff_for_base(repo_root, &oid);
    }
    for r in ["main", "master", "origin/main", "origin/master"] {
        let out = Command::new("git")
            .current_dir(repo_root)
            .args(["merge-base", r, "HEAD"])
            .output()
            .context("[STAGE1_GIT_DIFF_FAILED]")?;
        let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && !oid.is_empty() {
            return run_stage1_prod_diff_for_base(repo_root, &oid);
        }
    }
    anyhow::bail!("[STAGE1_GIT_DIFF_FAILED] no merge-base.")
}

/// Evaluates Stage 1 (`< 2s`) Shift-Left gates (`REQ-WT77B-01`, `REQ-WT77B-02`, `REQ-WT77B-07`).
pub(crate) fn evaluate_stage1_shift_left_halt_details(
    repo_root: &Path,
    contract_bytes_opt: Option<usize>,
    contract_wt_id: Option<&str>,
) -> Result<Option<(&'static str, Vec<String>)>> {
    use crate::universal_gates as ug;
    if let Some(b) = contract_bytes_opt
        && b > STAGE1_TASK_CONTRACT_MAX_BYTES
    {
        return Ok(Some((
            "STAGE 1 - CONTRACT SIZE EXCEEDED",
            vec![format!(
                "[STAGE1_CONTRACT_SIZE_EXCEEDED] `task_contract.json` {b}B > {STAGE1_TASK_CONTRACT_MAX_BYTES}B."
            )],
        )));
    }
    let fm = audit_rules_frontmatter_silent_drop(repo_root)?;
    if !fm.is_empty() {
        return Ok(Some(("STAGE 1 - RULE SILENT-DROP FRONTMATTER INVALID", fm)));
    }
    if let Some((mp, m)) = ug::load_repo_invariant_manifest(repo_root)? {
        let rel = mp
            .strip_prefix(repo_root)
            .unwrap_or(&mp)
            .to_string_lossy()
            .replace('\\', "/");
        let mut f = Vec::new();
        ug::evaluate_invariant_manifest(repo_root, &rel, &m, &mut f)?;
        let blocked: Vec<String> = f
            .into_iter()
            .filter(|x| x.severity == ug::FindingSeverity::Blocked)
            .map(|x| format!("[{}] {} ({})", x.rule_id, x.message, x.location))
            .collect();
        if !blocked.is_empty() {
            return Ok(Some(("STAGE 1 - HARNESS INVARIANT VIOLATION", blocked)));
        }
    }
    if let Some(wt_id) = contract_wt_id {
        if !is_valid_stage1_wt_id(wt_id) {
            return Ok(Some((
                "STAGE 1 - INVALID WORKTREE CONTRACT ID",
                vec![format!(
                    "[STAGE1_INVALID_WT_ID] Invalid `task_id` `{wt_id}`."
                )],
            )));
        }
        let ge = repo_root.join(".git");
        let git_kind =
            crate::architecture_db_sync::probe_path_kind(&ge, "STAGE1_GIT_METADATA_ERROR")?;
        if !matches!(
            git_kind,
            crate::architecture_db_sync::PathProbeKind::Dir
                | crate::architecture_db_sync::PathProbeKind::File
        ) {
            return Ok(Some((
                "STAGE 1 - C3 BUNDLE PRECHECK FAILED",
                vec![format!(
                    "[STAGE1_GIT_METADATA_MISSING] Missing `.git` metadata for `{wt_id}`."
                )],
            )));
        }
        if is_staged_commit_metadata_or_attestation_only(repo_root, wt_id)? {
            return Ok(None);
        }
        match crate::c3_evaluator::build_stage1_live_c3_context_bundle(repo_root, wt_id, None) {
            Ok(b) => {
                if let Err(err) =
                    crate::telemetry_soak_gate::verify_c3_bundle_not_prod_truncated(&b, wt_id)
                {
                    return Ok(Some((
                        "STAGE 1 - C3 BUNDLE PROD TRUNCATED",
                        vec![err.to_string()],
                    )));
                }
                let cap = crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES;
                match stage1_live_prod_diff_bytes(repo_root) {
                    Ok(n) if n > cap => {
                        return Ok(Some((
                            "STAGE 1 - C3 BUNDLE PROD TRUNCATED",
                            vec![format!(
                                "[C3_BUNDLE_PROD_TRUNCATED] Live `crates/` diff {n}B > {cap}B (`{wt_id}`)."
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
                    vec![format!("[C3_BUNDLE_PRECHECK_FAILED] `{wt_id}`: {err}")],
                )));
            }
        }
    }
    Ok(None)
}

/// Returns `true` when the staged diff vs `HEAD` is non-empty and strictly metadata/attestation-only for `wt_id` (`REQ-WT80B-04`).
pub fn is_staged_commit_metadata_or_attestation_only(
    repo_root: &Path,
    wt_id: &str,
) -> Result<bool> {
    let staged = collect_staged_paths_vs_head(repo_root)?;
    if staged.is_empty() {
        return Ok(false);
    }
    let slug = wt_id.trim().to_ascii_lowercase().replace('-', "");
    let expected_att = format!("docs/reports/reviewer_attestation_{slug}.json");
    Ok(staged.iter().all(|rel| {
        is_permitted_attestation_commit_file(rel, &expected_att)
            || crate::learning_release::is_release_metadata_only_path(rel)
            || is_ephemeral_harness_receipt_path(rel)
    }))
}

fn is_valid_stage1_wt_id(raw: &str) -> bool {
    let t = raw.trim();
    let Some(r) = t.strip_prefix("WT-").or_else(|| t.strip_prefix("wt-")) else {
        return false;
    };
    !r.is_empty()
        && r.len() <= 24
        && r.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Finalizes terminal verdict for `--audit-quality` (`PRE_C3_FAST_PASSED` / `BLOCKED` on `--pre-c3-fast`).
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
        let wl = wt_id.to_ascii_lowercase().replace('-', "");
        let target = if repo_root.join("docs/reports").exists() {
            repo_root.join(format!("docs/reports/audit_findings_{wl}.json"))
        } else {
            let d = repo_root.join("reports").join(wt_id);
            fs::create_dir_all(&d)?;
            d.join("audit_findings.json")
        };
        fs::write(&target, serde_json::to_string_pretty(report)?)?;
        return Ok(report.terminal_verdict == "PRE_C3_FAST_PASSED");
    }
    Ok(matches!(
        report.terminal_verdict.as_str(),
        "ACCEPTED" | "ACCEPTED_WITH_DEFERRED_FINDINGS"
    ))
}

fn format_non_verified_finding_lines(f: &[crate::universal_gates::AuditFinding]) -> Vec<String> {
    f.iter()
        .filter(|x| x.severity != crate::universal_gates::FindingSeverity::Verified)
        .map(|x| {
            format!(
                "    - [{:?}] {} ({}): {}",
                x.severity, x.rule_id, x.location, x.message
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
    let pass = finalize_quality_audit_verdict(repo_root, wt_id, pre_c3_fast, report)?;
    let wl = wt_id.to_ascii_lowercase().replace('-', "");
    println!(
        "  • Findings: docs/reports/audit_findings_{wl}.json (VERIFIED={}, DEGRADED={}, UNVERIFIED={}, BLOCKED={})",
        report.verified_count, report.degraded_count, report.unverified_count, report.blocked_count
    );
    for l in format_non_verified_finding_lines(&report.findings) {
        println!("{l}");
    }
    let clippy_strict_verified = is_layer3_clippy_slice_clean(&report.findings);
    if !pre_c3_fast
        && clippy_strict_verified
        && should_persist_audit_reuse_receipt(
            is_git_workspace,
            &report.terminal_verdict,
            report.blocked_count,
            report.unverified_count,
        )
        && let Some(out) = verified_test_stdout_opt
        && let Err(e) = save_verified_audit_reuse(
            repo_root,
            wt_id,
            required_test_names,
            out,
            clippy_strict_verified,
        )
    {
        eprintln!("  ⚠️ [AUDIT_REUSE_SAVE_WARN] {e}");
    }
    let b = if pass {
        format!(
            "🎉 [QUALITY AUDIT VERDICT: {}] `{wt_id}`.",
            report.terminal_verdict
        )
    } else {
        format!(
            "🚨 [QUALITY AUDIT VERDICT: BLOCKED] {}B/{}U.",
            report.blocked_count, report.unverified_count
        )
    };
    println!("\n====\n{b}\n====");
    Ok(pass)
}

/// Collects live working-tree + staged-index + untracked diff paths relative to `base_ref` (`REQ-WT78A-05`).
pub(crate) fn collect_live_working_diff_paths(
    wt_dir: &Path,
    base_ref: Option<&str>,
    head_sha: &str,
    predicate: fn(&str) -> bool,
) -> Result<Vec<String>> {
    let run_git = |args: &[&str]| -> Result<String> {
        let out = Command::new("git")
            .current_dir(wt_dir)
            .args(args)
            .output()?;
        anyhow::ensure!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let mut set = BTreeSet::new();
    let (wt_raw, staged_raw) = if let Some(base) = base_ref {
        (
            run_git(&["diff", "--name-only", base])?,
            run_git(&["diff", "--cached", "--name-only", base])?,
        )
    } else {
        (
            run_git(&[
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "-r",
                "--root",
                head_sha,
            ])?,
            String::new(),
        )
    };
    let untracked_raw = run_git(&["ls-files", "--others", "--exclude-standard"])?;
    for line in wt_raw
        .lines()
        .chain(staged_raw.lines())
        .chain(untracked_raw.lines())
    {
        let norm = line.trim().replace('\\', "/");
        if predicate(&norm) {
            set.insert(norm);
        }
    }
    Ok(set.into_iter().collect())
}

/// Returns the set of repo-relative paths currently staged differently from `HEAD` (`REQ-WT78A-05`, `L5_FAIL_CLOSED`).
pub(crate) fn collect_staged_paths_vs_head(wt_dir: &Path) -> Result<BTreeSet<String>> {
    let raw = run_git_text(wt_dir, &["diff", "--cached", "--name-only", "HEAD"])
        .context("Failed querying staged paths vs HEAD for Stage 1 C3 precheck")?;
    Ok(raw
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect())
}

/// Fetches unified diff chunk(s) + matching source text (committed, staged index blob, and/or working tree)
/// for C3 bundle construction (`REQ-WT78A-05`). In live mode, emits BOTH staged and working-tree chunks whenever
/// index and working tree diverge so neither state is omitted.
pub(crate) fn fetch_c3_diff_chunk_for_mode(
    wt_dir: &Path,
    base_ref: Option<&str>,
    head_sha: &str,
    rel: &str,
    live_working_tree: bool,
    staged_vs_head: &BTreeSet<String>,
) -> Result<Vec<(String, Option<String>)>> {
    let run_git = |args: &[&str]| -> Result<String> {
        let out = Command::new("git")
            .current_dir(wt_dir)
            .args(args)
            .output()?;
        anyhow::ensure!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let read_wt_src = |label: &str| -> Result<Option<String>> {
        if wt_dir.join(rel).is_file() {
            Ok(Some(fs::read_to_string(wt_dir.join(rel)).with_context(
                || format!("Failed reading {label} file `{rel}` for C3 bundle split"),
            )?))
        } else {
            Ok(None)
        }
    };
    if !live_working_tree {
        let chunk = if let Some(base) = base_ref {
            let range = format!("{base}...{head_sha}");
            run_git(&["diff", &range, "--", rel])
                .with_context(|| format!("Failed generating git diff for `{rel}`"))?
        } else {
            run_git(&["show", "--format=", head_sha, "--", rel])
                .with_context(|| format!("Failed generating git show diff for `{rel}`"))?
        };
        return Ok(vec![(chunk, read_wt_src("committed")?)]);
    }
    let wt_diff = if let Some(base) = base_ref {
        run_git(&["diff", base, "--", rel])
            .with_context(|| format!("Failed generating live git diff for `{rel}`"))?
    } else {
        run_git(&["show", "--format=", head_sha, "--", rel])
            .with_context(|| format!("Failed generating git show diff for `{rel}`"))?
    };
    let cached_diff = if staged_vs_head.contains(rel)
        && let Some(base) = base_ref
    {
        Some(
            run_git(&["diff", "--cached", base, "--", rel])
                .with_context(|| format!("Failed generating staged git diff for `{rel}`"))?,
        )
    } else {
        None
    };
    let mut chunks: Vec<(String, Option<String>)> = Vec::new();
    match cached_diff {
        Some(cd) if !cd.trim().is_empty() && cd == wt_diff => {
            let staged_src = read_staged_blob_for_c3(wt_dir, rel, &cd)?;
            chunks.push((cd, staged_src));
        }
        Some(cd) => {
            if !cd.trim().is_empty() {
                let staged_src = read_staged_blob_for_c3(wt_dir, rel, &cd)?;
                chunks.push((cd, staged_src));
            }
            if !wt_diff.trim().is_empty() {
                chunks.push((wt_diff, read_wt_src("live")?));
            }
        }
        None => {
            if !wt_diff.trim().is_empty() {
                chunks.push((wt_diff, read_wt_src("live")?));
            }
        }
    }
    if chunks.is_empty() && wt_dir.join(rel).is_file() {
        let raw_bytes = fs::read(wt_dir.join(rel)).with_context(|| {
            format!("Failed reading untracked live file `{rel}` for Stage 1 C3 precheck")
        })?;
        if raw_bytes.contains(&0) {
            anyhow::bail!(
                "[C3_UNTRACKED_BINARY_OR_NON_UTF8] Untracked file `{rel}` contains binary NUL bytes and cannot be audited in Stage 1."
            );
        }
        let body = String::from_utf8(raw_bytes).map_err(|_| {
            anyhow::anyhow!(
                "[C3_UNTRACKED_BINARY_OR_NON_UTF8] Untracked file `{rel}` is not valid UTF-8 and cannot be audited in Stage 1."
            )
        })?;
        if !body.is_empty() {
            let out = Command::new("git")
                .current_dir(wt_dir)
                .args([
                    "diff",
                    "--no-index",
                    "--no-ext-diff",
                    "--",
                    "/dev/null",
                    rel,
                ])
                .output()
                .with_context(|| {
                    format!("Failed executing git diff --no-index for untracked `{rel}`")
                })?;
            let code = out.status.code().unwrap_or(-1);
            anyhow::ensure!(
                code == 0 || code == 1,
                "git diff --no-index failed for `{rel}` (exit {code}): {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let git_diff = String::from_utf8(out.stdout).map_err(|_| {
                anyhow::anyhow!(
                    "[C3_UNTRACKED_BINARY_OR_NON_UTF8] Non-UTF-8 git diff output for untracked `{rel}`."
                )
            })?;
            if !git_diff.trim().is_empty() {
                chunks.push((git_diff, Some(body)));
            }
        }
    }
    Ok(chunks)
}

/// Reads the staged git index blob `:<rel>` for inline-test splitting (`REQ-WT78A-05`, `L5_FAIL_CLOSED`).
/// Returns `Ok(None)` only for pure staged deletions; propagates any `git show` failure as `Err`.
pub(crate) fn read_staged_blob_for_c3(
    wt_dir: &Path,
    rel: &str,
    live_diff: &str,
) -> Result<Option<String>> {
    if live_diff.contains("\ndeleted file mode ") {
        return Ok(None);
    }
    let staged_text = run_git_text(wt_dir, &["show", &format!(":{rel}")])
        .with_context(|| format!("Failed reading staged blob `:{rel}` for Stage 1 C3 precheck"))?;
    Ok(Some(staged_text))
}

/// Returns `true` ONLY when `raw_porcelain_line` refers to THIS active WT's own
/// `docs/reports/reviewer_attestation_<wt_slug>.json` (non-symlink) and it is untracked (`??`)
/// or tracked-modified (` M`/`M `/`MM`/`AM`/`A `) with a schema-valid non-`APPROVED` `ReviewerVerdict` (`REQ-WT78A-03`, `L5_FAIL_CLOSED`).
pub(crate) fn is_rerunnable_active_wt_attestation_dirty_entry(
    wt_dir: &Path,
    wt_slug: &str,
    raw_porcelain_line: &str,
) -> bool {
    if wt_slug.is_empty()
        || !wt_slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    let (status_raw, path_raw) = if raw_porcelain_line.len() >= 4
        && raw_porcelain_line.as_bytes().get(2) == Some(&b' ')
        && raw_porcelain_line.starts_with([' ', '?', 'M', 'A'])
    {
        (&raw_porcelain_line[..2], &raw_porcelain_line[3..])
    } else if let Some((s, p)) = raw_porcelain_line.trim().split_once(' ') {
        (s, p)
    } else {
        return false;
    };
    let status = status_raw.trim();
    let path_trimmed = path_raw.trim().trim_matches('"').replace('\\', "/");
    if path_trimmed.contains(" -> ") || path_trimmed.contains("..") {
        return false;
    }
    let expected_rel = format!("docs/reports/reviewer_attestation_{wt_slug}.json");
    if path_trimmed != expected_rel {
        return false;
    }
    let full_path = wt_dir.join(&expected_rel);
    let Ok(meta) = fs::symlink_metadata(&full_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    if !matches!(status, "??" | "M" | "MM" | "AM" | "A") {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&full_path) else {
        return false;
    };
    let Ok(receipt) =
        serde_json::from_str::<crate::c3_evaluator::ReviewerAttestationReceiptV2>(&raw)
    else {
        return false;
    };
    let receipt_wt_slug = receipt.wt_id.to_ascii_lowercase().replace('-', "");
    receipt.schema_version == crate::c3_evaluator::REVIEWER_ATTESTATION_V2_SCHEMA_VERSION
        && receipt.receipt_type == crate::c3_evaluator::REVIEWER_ATTESTATION_V2_RECEIPT_TYPE
        && receipt_wt_slug == wt_slug
        && receipt.reviewer_role == "C3_ARBITER"
        && !receipt.reviewed_head_sha.trim().is_empty()
        && !receipt.reviewed_tree_sha.trim().is_empty()
        && !receipt.reviewer_session_id.trim().is_empty()
        && !receipt.issued_at_utc.trim().is_empty()
        && receipt.harness_hmac_sha256.len() == 64
        && receipt
            .harness_hmac_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
        && receipt.verdict != crate::c3_evaluator::ReviewerVerdict::Approved
}

/// Inspects both working-tree (`git diff -U0 <base_ref>`) and staged (`git diff -U0 --cached <base_ref>`)
/// diffs strictly against `<base_ref>` so refactoring new tests added earlier in the same WT never triggers
/// false Red Line #2 blocks while 100% of mutations to `<base_ref>` assertions remain caught (`REQ-WT78A-06`, `L5_FAIL_CLOSED`).
pub(crate) fn find_red_line2_disallowed_mutations_against_base(
    repo_root: &Path,
    base_ref: &str,
    file: &str,
    is_test_path: bool,
    base_prod_lines: &BTreeSet<usize>,
    approved_ssot_version_bumps: &[harness_core_pure::halt_gate_rules::ApprovedSsotVersionBump],
) -> Result<Option<String>> {
    for diff_args in [
        vec!["diff", "-U0", base_ref, "--", file],
        vec!["diff", "-U0", "--cached", base_ref, "--", file],
    ] {
        let diff_text = run_git_text(repo_root, &diff_args).with_context(|| {
            format!(
                "Red Line #2 fail-closed: unable to compute git diff `{diff_args:?}` for `{file}`"
            )
        })?;
        let disallowed =
            harness_core_pure::halt_gate_rules::find_disallowed_test_assertion_mutations(
                &diff_text,
                is_test_path,
                base_prod_lines,
                approved_ssot_version_bumps,
            );
        if let Some(content) = disallowed.into_iter().next() {
            return Ok(Some(content));
        }
    }
    Ok(None)
}

pub(crate) fn run_git_text(git_dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .current_dir(git_dir)
        .args(args)
        .output()
        .with_context(|| format!("Failed executing git {:?} in {}", args, git_dir.display()))?;
    if !out.status.success() {
        let stderr = crate::error_sanitizer::sanitize_agent_error(
            &String::from_utf8_lossy(&out.stderr),
            crate::error_sanitizer::DEFAULT_AGENT_ERROR_MAX_CHARS,
        );
        anyhow::bail!(
            "git {:?} failed (exit {:?}): {}",
            args,
            out.status.code(),
            stderr
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub(crate) fn resolve_diff_base_for_commit(
    git_dir: &Path,
    target_sha: &str,
    allow_self_base: bool,
) -> Option<String> {
    for candidate in ["main", "origin/main", "master"] {
        if let Ok(base) = run_git_text(git_dir, &["merge-base", candidate, target_sha]) {
            let trimmed = base.trim();
            if !trimmed.is_empty()
                && (allow_self_base || !trimmed.eq_ignore_ascii_case(target_sha.trim()))
            {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub(crate) fn is_reviewable_bundle_diff_path(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    if norm.is_empty()
        || norm.starts_with(".harness/")
        || norm.starts_with(".cloud-harness/")
        || norm.starts_with("graphify-out/")
        || norm.starts_with(".codegraph/")
        || norm.starts_with("bin/releases/")
        || norm.to_ascii_lowercase().contains("transcript.jsonl")
    {
        return false;
    }
    true
}

pub(crate) fn collect_all_reviewable_diff_paths(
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
        if is_reviewable_bundle_diff_path(&norm) {
            set.insert(norm);
        }
    }
    Ok(set.into_iter().collect())
}

/// Resolves whether `--pre-c3-fast` should defer diff mutation (`REQ-WT78A-07`, `L5_FAIL_CLOSED`).
///
/// When `--pre-c3-fast` is requested on a verified `ZERO_PROD_DIFF` worktree, returns `false` so
/// `run_diff_mutation_gate` executes its `< 50ms` `ZERO_PROD_DIFF_MUTATION_SKIPPED` fast lane
/// and finalizes an immediately sealable `ACCEPTED` verdict instead of `PRE_C3_FAST_PASSED`.
/// Any production diff or classification error keeps `true` (fail-closed).
pub(crate) fn resolve_effective_pre_c3_fast(repo_root: &Path, requested_pre_c3_fast: bool) -> bool {
    if !requested_pre_c3_fast {
        return false;
    }
    !matches!(
        evaluate_repo_zero_prod_diff(repo_root),
        Ok(ref z) if z.is_zero_prod_diff
    )
}

pub(crate) fn git_stdout_checked(repo_root: &Path, args: &[&str], tag: &str) -> Result<String> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(args)
        .output()
        .with_context(|| format!("[{tag}] git {args:?}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "[{tag}] git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    String::from_utf8(out.stdout).with_context(|| format!("[{tag}] Non-UTF-8"))
}

/// Strict git merge-base ancestry probe returning `Err` on git invocation or repository failure (`L5_FAIL_CLOSED`).
pub fn is_rev_ancestor_strict(repo_root: &Path, ancestor: &str, descendant: &str) -> Result<bool> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .output()
        .with_context(|| format!("[GIT_ANCESTOR_SPAWN_FAILED] `{ancestor}`..`{descendant}`"))?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        code => anyhow::bail!(
            "[GIT_ANCESTOR_CHECK_FAILED] exit={code:?} {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

/// Lists any non-metadata files modified directly inside a merge commit relative to ALL parents (`git diff-tree --cc`).
pub fn list_evil_merge_non_metadata_files(
    repo_root: &Path,
    merge_sha: &str,
) -> Result<Vec<String>> {
    let args = [
        "diff-tree",
        "--cc",
        "--name-only",
        "--no-commit-id",
        "-r",
        merge_sha,
    ];
    let raw = git_stdout_checked(repo_root, &args, "PRE_RELEASE_GATE_3_MERGE_DIFF_ERROR")?;
    let mut out = Vec::new();
    for l in raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !crate::learning_release::is_release_metadata_only_path(l))
    {
        if !out.iter().any(|x| x == l) {
            out.push(l.to_string());
        }
    }
    Ok(out)
}

fn verify_diamond_merge_provenance_at(
    root: &Path,
    rev: &str,
    cards: &[crate::domain::WorktreeHarnessCardState],
    vk: &ed25519_dalek::VerifyingKey,
    depth: usize,
) -> Result<Option<crate::learning_release::ReleaseProvenanceVerdict>> {
    if depth > crate::escalation_gate::MAX_DIAMOND_RECURSION_DEPTH {
        return Ok(None);
    }
    let (mut cur, mut found) = (rev.to_string(), None);
    for _ in 0..crate::escalation_gate::MAX_DIAMOND_METADATA_WALK {
        let raw = git_stdout_checked(
            root,
            &["rev-list", "--parents", "-n", "1", &cur],
            "PRE_RELEASE_GATE_3_PARENTS_ERROR",
        )?;
        let mut it = raw.split_whitespace();
        let Some(sha) = it.next().map(str::to_string) else {
            anyhow::bail!("[PRE_RELEASE_GATE_3_PARENTS_ERROR]");
        };
        let parents: Vec<String> = it.map(str::to_string).collect();
        if parents.len() >= 2 {
            found = Some((sha, parents));
            break;
        }
        let Some(p) = parents.first() else {
            break;
        };
        if changed_files_between(root, p, &sha)?
            .iter()
            .any(|f| !crate::learning_release::is_release_metadata_only_path(f))
        {
            return Ok(None);
        }
        cur = p.clone();
    }
    let Some((merge_sha, parents)) = found else {
        return Ok(None);
    };
    let head_diff = changed_files_between(root, &merge_sha, rev)?;
    if head_diff
        .iter()
        .any(|f| !crate::learning_release::is_release_metadata_only_path(f))
    {
        return Ok(None);
    }
    let evil = list_evil_merge_non_metadata_files(root, &merge_sha)?;
    if !evil.is_empty() {
        anyhow::bail!(
            "🛑 [PRE_RELEASE_GATE_3_FAILED: EVIL_MERGE_NON_METADATA_EDIT] `{merge_sha}`: `{}`",
            evil.join(", ")
        );
    }
    let mut wts = Vec::new();
    for p in &parents {
        let lbl = if let Some(c) =
            crate::learning_release::find_covering_verified_card_for_rev(root, p, cards, vk)?
        {
            c.wt_id.clone()
        } else if let Some(n) = verify_diamond_merge_provenance_at(root, p, cards, vk, depth + 1)? {
            n.sealed_wt_id
        } else {
            anyhow::bail!(
                "🛑 [PRE_RELEASE_GATE_3_FAILED: DIAMOND_MERGE_UNSIGNED_PARENT] `{merge_sha}` parent `{p}` unsigned."
            );
        };
        for w in lbl.split('+').filter(|w| !w.is_empty()) {
            if !wts.iter().any(|x| x == w) {
                wts.push(w.to_string());
            }
        }
    }
    Ok(Some(crate::learning_release::ReleaseProvenanceVerdict {
        sealed_wt_id: wts.join("+"),
        sealed_head_sha: merge_sha.clone(),
        signed_tree_digest: commit_tree_digest(root, &merge_sha)?.as_str().to_string(),
        metadata_only_diff_files: head_diff,
    }))
}

/// Verifies diamond-merge multi-parent Ed25519 provenance (`RC-6`): accepts ONLY when every parent is covered by a verified sealed card and the merge introduces zero non-metadata edits.
pub fn verify_diamond_merge_provenance(
    harness_root: &Path,
    cards: &[crate::domain::WorktreeHarnessCardState],
    vk: &ed25519_dalek::VerifyingKey,
) -> Result<Option<crate::learning_release::ReleaseProvenanceVerdict>> {
    verify_diamond_merge_provenance_at(harness_root, "HEAD", cards, vk, 0)
}

/// Splits a `cargo test` token list into `(build_tokens_with_no_run_json, direct_test_binary_args)` (`RC-4`).
pub fn build_cargo_test_split_plan(tokens: &[String]) -> Option<(Vec<String>, Vec<String>)> {
    if !crate::pg_store::should_apply_workspace_test_threads(tokens) {
        return None;
    }
    let dd = tokens
        .iter()
        .position(|t| t == "--")
        .unwrap_or(tokens.len());
    let before = &tokens[..dd];
    let after = if dd < tokens.len() {
        &tokens[dd + 1..]
    } else {
        &[]
    };
    if before.iter().any(|t| {
        matches!(t.as_str(), "--no-run" | "--doc" | "--list")
            || t == "--message-format"
            || t.starts_with("--message-format=")
    }) {
        return None;
    }
    let mut build = vec![before[0].clone(), before[1].clone()];
    let mut bin_args = Vec::new();
    let mut i = 2usize;
    while i < before.len() {
        let tok = &before[i];
        let takes_val = matches!(
            tok.as_str(),
            "-p" | "--package"
                | "--manifest-path"
                | "--bin"
                | "--test"
                | "--bench"
                | "--example"
                | "--features"
                | "--target"
                | "--target-dir"
                | "-j"
                | "--jobs"
                | "--profile"
                | "--color"
        );
        if takes_val {
            build.push(tok.clone());
            if let Some(val) = before.get(i + 1) {
                build.push(val.clone());
                i += 2;
                continue;
            }
        } else if tok.starts_with('-') {
            build.push(tok.clone());
        } else {
            bin_args.push(tok.clone());
        }
        i += 1;
    }
    build.push("--no-run".into());
    build.push("--message-format=json-render-diagnostics".into());
    bin_args.extend(after.iter().cloned());
    Some((build, bin_args))
}

/// Extracts compiled `(test_executable, manifest_dir)` pairs from `cargo test --no-run --message-format=json-render-diagnostics` stdout.
pub fn parse_cargo_test_executables_from_json(
    stdout: &str,
    fallback_dir: &Path,
) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for line in stdout.lines().map(str::trim).filter(|l| l.starts_with('{')) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("reason").and_then(|x| x.as_str()) != Some("compiler-artifact") {
            continue;
        }
        if v.pointer("/profile/test").and_then(|x| x.as_bool()) != Some(true) {
            continue;
        }
        let Some(exe) = v
            .get("executable")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if out.iter().any(|(e, _)| e == exe) {
            continue;
        }
        let work_dir = match v
            .get("manifest_path")
            .and_then(|x| x.as_str())
            .and_then(|p| Path::new(p).parent())
            .filter(|p| !p.as_os_str().is_empty())
        {
            Some(p) => p.to_path_buf(),
            None => fallback_dir.to_path_buf(),
        };
        out.push((exe.to_string(), work_dir));
    }
    out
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
    fn test_attestation_commit_allows_precommit_living_doct_markdown() -> Result<()> {
        let expected = "docs/reports/reviewer_attestation_wt71.json";
        for ok_md in [
            "docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md",
            "docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md",
            "docs/architecture/03_MASTER_PORTING_AND_OPTIMIZATION_SSOT.md",
        ] {
            assert!(
                is_permitted_attestation_commit_file(ok_md, expected),
                "expected allowed pre-commit Living Doct markdown path: {ok_md}"
            );
        }
        assert!(
            !is_permitted_attestation_commit_file(
                "docs/architecture/06_UI_FEATURE_MAP.md",
                expected
            ),
            "hand-authored architecture docs must remain rejected in attestation commits"
        );

        let root = std::env::temp_dir().join(format!(
            "harness_wt79_att_md_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(79)
        ));
        fs::create_dir_all(root.join("docs/architecture"))?;
        fs::create_dir_all(root.join("docs/reports"))?;
        git(&root, &["init", "-b", "main"])?;
        git(&root, &["config", "user.email", "wt79@test"])?;
        git(&root, &["config", "user.name", "WT79"])?;
        fs::write(root.join("README.md"), "base\n")?;
        fs::write(
            root.join("docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"),
            "| **Commit Binding (`HEAD`)** | `base0000` |\n",
        )?;
        git(&root, &["add", "."])?;
        git(&root, &["commit", "-m", "init"])?;
        let reviewed = current_head_sha(&root)?;
        let fp_before = compute_non_attestation_audit_digest(&root, "WT-71")?;

        // Case 1: Attestation receipt + pre-commit Living Doct Markdown updates -> PASS + reuse fingerprint unchanged
        fs::write(root.join(expected), "{\"verdict\":\"APPROVED\"}\n")?;
        fs::write(
            root.join("docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"),
            "| **Commit Binding (`HEAD`)** | `reviewed1` |\n",
        )?;
        fs::write(
            root.join("docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md"),
            "# Parity Map\n",
        )?;
        fs::write(
            root.join("docs/architecture/03_MASTER_PORTING_AND_OPTIMIZATION_SSOT.md"),
            "# Porting SSOT\n",
        )?;
        git(&root, &["add", "."])?;
        git(
            &root,
            &["commit", "-m", "chore: commit attestation + living doct md"],
        )?;
        assert!(verify_reviewer_head_binding(&root, reviewed.as_str(), expected).is_ok());
        let fp_after = compute_non_attestation_audit_digest(&root, "WT-71")?;
        assert_eq!(
            fp_before, fp_after,
            "audit reuse fingerprint must remain identical across permitted attestation + Living Doct MD updates"
        );

        // Case 2: Atlas-only commit missing expected attestation receipt -> FAIL
        let reviewed2 = current_head_sha(&root)?;
        fs::write(
            root.join("docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"),
            "| **Commit Binding (`HEAD`)** | `reviewed2` |\n",
        )?;
        git(&root, &["add", "."])?;
        git(
            &root,
            &["commit", "-m", "chore: atlas only without receipt"],
        )?;
        let err_missing = verify_reviewer_head_binding(&root, reviewed2.as_str(), expected)
            .expect_err("atlas-only commit without receipt must fail closed");
        assert!(err_missing.contains("REVIEWER_ATTESTATION_STALE_HEAD"));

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
        save_verified_audit_reuse(&root, "WT-77A", &["t_add".to_string()], fake_stdout, true)?;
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
        save_verified_audit_reuse(&root, "WT-77A", &["t_add".into()], fake_stdout, true)?;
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
            true,
        )?;
        assert!(!rcpt_path.exists());
        save_verified_audit_reuse(&root, "WT-77A", &[], "no ok\n", true)?;
        assert!(!rcpt_path.exists());
        let good_log = "running 1 test\ntest t_ok ... ok\n\ntest result: ok. 1 passed; 0 failed;\n";
        save_verified_audit_reuse(&root, "WT-77A", &["t_ok".into()], good_log, true)?;
        assert!(!rcpt_path.exists());
        wr(
            "docs/reports/ac_behavior_wt77a.log",
            "test result: ok.\ntest result: FAILED.\n",
        )?;
        save_verified_audit_reuse(&root, "WT-77A", &["t_ok".into()], good_log, true)?;
        assert!(!rcpt_path.exists());
        wr("docs/reports/ac_behavior_wt77a.log", good_log)?;
        save_verified_audit_reuse(
            &root,
            "WT-77A",
            &["t_ok".into(), "  ".into()],
            good_log,
            true,
        )?;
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
            .is_err()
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
        let fm = |b: &str| format!("---\n{b}\n---\n");
        for ok_yaml in [
            "trigger: always_on # inline comment",
            "trigger: \"always_on\" # quoted comment",
            "trigger: 'always_on' # single-quoted",
            "trigger: model_decision\ndescription: \"escaped \\\"q\\\"\" # ok",
            "trigger: model_decision\ndescription: ''''",
            "trigger: glob\nglobs: # block comment\n  - \"crates/**/*.rs\" # item",
            "trigger: glob\nglobs: ['a,b', \"c]d\", 'e''f', \"g\\\"h\"] # list",
        ] {
            assert!(
                validate_rule_frontmatter(".agents/rules/ok.md", &fm(ok_yaml)).is_ok(),
                "{ok_yaml}"
            );
        }

        for bad in [
            "",
            "# Missing frontmatter\n",
            "---\ntrigger: always_on\n# unclosed\n",
        ] {
            let err = validate_rule_frontmatter(".agents/rules/bad.md", bad).expect_err("bad");
            assert!(
                err.contains("RULE_SILENT_DROP_FRONTMATTER_INVALID"),
                "{err}"
            );
        }
        for bad_b in [
            "description: no trigger",
            "trigger: on_demand",
            "trigger: always_on\ntrigger: manual",
            "trigger: model_decision",
            "trigger: glob\nglobs: []",
            "trigger: glob\nglobs: [  ]",
            "trigger: glob\ndescription: missing globs\n  - \"crates/**/*.rs\"",
            "trigger: always_on\nnot_valid_yaml_line",
            "trigger: always_on\nunknown_key: [bad",
            "trigger: always_on\n  indented_under_trigger",
            "trigger: model_decision\ndescription: \"unclosed",
            "trigger: model_decision\ndescription: 'unclosed",
            "trigger: model_decision\ndescription: ok\ndescription: dup",
            "trigger: model_decision\ndescription: {nested: map}",
            "trigger: model_decision\ndescription: line1\n  bad: nested",
            "trigger: glob\nglobs: [\"crates/**/*.rs\"",
            "trigger: glob\nglobs: [\"unclosed]",
            "trigger: glob\nglobs: \"unclosed",
            "trigger: glob\nglobs: [\"a\"]\nglobs: [\"b\"]",
            "trigger: glob\nglobs:\n  not_a_list_item",
            "trigger: glob\nglobs:\n  -",
            "trigger: glob\nglobs:\n  - \"\"",
            "trigger: glob\nglobs:\n  -\"crates/**/*.rs\"",
            "trigger: glob\nglobs:\n  \t- \"crates/**/*.rs\"",
            "trigger:always_on",
            "trigger: glob\nglobs:\n  - \"unclosed",
            "trigger: [always_on]",
            "trigger: \"always_on\" trailing",
            "trigger: \"always_on\"#no-space",
            "trigger: always_on#no-space",
            "trigger: ''",
            "trigger: 'always_on' trailing",
            "trigger: |",
            "trigger: &anchor",
            "trigger: glob\nglobs: ['a', ]",
            "trigger: glob\nglobs: ['a'] trailing",
            "trigger: model_decision\ndescription: # empty only",
            "trigger: \"always_on\"\t# tab comment",
            "\t# tab comment",
        ] {
            let err =
                validate_rule_frontmatter(".agents/rules/bad.md", &fm(bad_b)).expect_err("bad");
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
        fs::write(rules_dir.join("ok.md"), "---\ntrigger: always_on\n---\n")?;
        fs::write(rules_dir.join("ignore.txt"), "x\n")?;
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
        assert!(eval(Some(128), Some("WT-77B"))?.is_some());
        let (title_ng, msgs_ng) = eval(Some(128), Some("WT-77B"))?.expect("no_git");
        assert_eq!(title_ng, "STAGE 1 - C3 BUNDLE PRECHECK FAILED");
        assert!(msgs_ng[0].contains("STAGE1_GIT_METADATA_MISSING"));

        let init_git = |p: &Path, br: &str| -> Result<()> {
            for a in [
                &["init", "-b", br][..],
                &["config", "user.email", "t@e.com"],
                &["config", "user.name", "T"],
                &["add", "."],
                &["commit", "-m", "init"],
            ] {
                git(p, a)?;
            }
            Ok(())
        };
        init_git(&tmp, "main")?;
        git(&tmp, &["checkout", "-b", "feat/wt77b-oversized"])?;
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
        let mut reuse_rep_no_clippy = mk_rep(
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
            &mut reuse_rep_no_clippy,
        )?);
        assert!(!reuse_path.exists());
        let mut reuse_rep_full = mk_rep(
            &tmp,
            "WT-77B",
            vec![fnd(
                Sev::Verified,
                "CLIPPY_JSON_AST_DEAD_CODE_CLEAN",
                "WT:WT-77B",
            )],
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

        let wr_diff = |n: usize| -> Result<std::process::Output> {
            wr("crates/demo/src/lib.rs", &format!("// {}\n", "a".repeat(n)))?;
            git(&tmp, &["add", "crates/demo/src/lib.rs"])?;
            Ok(Command::new("git")
                .current_dir(&tmp)
                .args(["diff", "main", "--", "crates/", ":(exclude)**/tests/**"])
                .output()?)
        };
        let probe_len = 122_000usize;
        let pad = crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES - wr_diff(probe_len)?.stdout.len();
        let exact_diff = wr_diff(probe_len + pad)?;
        assert_eq!(
            exact_diff.stdout.len(),
            crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES
        );
        assert_eq!(
            stage1_live_prod_diff_bytes(&tmp)?,
            crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES
        );
        let (exact_title, exact_msgs) =
            evaluate_stage1_shift_left_halt_details(&tmp, Some(128), Some("WT-77B"))?
                .expect("128KB raw diff plus fixed C3 prompt exceeds 128KB bundle");
        assert_eq!(exact_title, "STAGE 1 - C3 BUNDLE PROD TRUNCATED");
        assert!(exact_msgs[0].contains("C3_BUNDLE_PROD_TRUNCATED"));
        let fit_diff = wr_diff(64_000)?;
        assert!(fit_diff.stdout.len() < crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES);
        assert!(
            evaluate_stage1_shift_left_halt_details(&tmp, Some(128), Some("WT-77B"))?.is_none()
        );

        wr_diff(probe_len + pad + 1)?;
        let (title_c3, msgs_c3) = eval(Some(128), Some("WT-77B"))?.expect("c3");
        assert_eq!(title_c3, "STAGE 1 - C3 BUNDLE PROD TRUNCATED");
        assert!(msgs_c3[0].contains("C3_BUNDLE_PROD_TRUNCATED"));

        let linked_wt = std::env::temp_dir().join(format!("wt77b_lw_{ns}"));
        git(
            &tmp,
            &[
                "worktree",
                "add",
                "-b",
                "feat/lw",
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
                .expect("lw");
        assert_eq!(lw_title, "STAGE 1 - C3 BUNDLE PROD TRUNCATED");
        assert!(lw_msgs[0].contains("C3_BUNDLE_PROD_TRUNCATED"));
        git(&linked_wt, &["commit", "-m", "big"])?;
        assert!(
            stage1_live_prod_diff_bytes(&linked_wt)?
                > crate::c3_evaluator::C3_CLEAN_BUNDLE_MAX_BYTES
        );
        let bad_diff_err =
            run_stage1_prod_diff_for_base(&tmp, "0000000000000000000000000000000000000000")
                .expect_err("bad oid")
                .to_string();
        assert!(
            bad_diff_err.contains("STAGE1_GIT_DIFF_FAILED"),
            "{bad_diff_err}"
        );
        let orphan_repo = std::env::temp_dir().join(format!("wt77b_orp_{ns}"));
        fs::create_dir_all(orphan_repo.join(".agents/rules"))?;
        fs::write(orphan_repo.join("README.md"), "orphan\n")?;
        init_git(&orphan_repo, "orphan_only")?;
        let orphan_err = stage1_live_prod_diff_bytes(&orphan_repo)
            .expect_err("no base")
            .to_string();
        assert!(
            orphan_err.contains("STAGE1_GIT_DIFF_FAILED"),
            "{orphan_err}"
        );
        let (orp_title, orp_msgs) =
            evaluate_stage1_shift_left_halt_details(&orphan_repo, Some(128), Some("WT-77B"))?
                .expect("orp");
        assert_eq!(orp_title, "STAGE 1 - C3 BUNDLE PRECHECK FAILED");
        assert!(orp_msgs[0].contains("STAGE1_GIT_DIFF_FAILED"));

        // RC-1: +50 KB inline #[cfg(test)] with tiny prod edit MUST stay under 120 KB prod diff cap
        let test_only_src = format!(
            "pub fn prod_ok() -> usize {{ 1 }}\n#[cfg(test)]\nmod tests {{\n    // {}\n}}\n",
            "x".repeat(55_000)
        );
        fs::write(linked_wt.join("crates/demo/src/lib.rs"), &test_only_src)?;
        let prod_bytes = stage1_live_prod_diff_bytes(&linked_wt)?;
        assert!(
            prod_bytes < 4_096,
            "RC-1: inline #[cfg(test)] must be excluded from prod diff cap, got {prod_bytes}B"
        );
        assert!(
            evaluate_stage1_shift_left_halt_details(&linked_wt, Some(128), Some("WT-79A"))?
                .is_none(),
            "RC-1: +55KB inline #[cfg(test)] must NOT halt Stage 1"
        );
        // Gate B via evaluate_stage1_shift_left_from_repo MUST fail closed on missing checklist
        fs::write(
            linked_wt.join("task_contract.json"),
            r#"{"task_id":"WT-79A","allowed_paths":["crates/**"]}"#,
        )?;
        let (cia_t, cia_m) = evaluate_stage1_shift_left_from_repo(&linked_wt)?
            .expect("active worktree without CIA checklist must halt Stage 1");
        assert_eq!(cia_t, "STAGE 1 - AEROSPACE CIA CHECKLIST UNRESOLVED");
        assert!(cia_m[0].contains("[CIA_CHECKLIST_MISSING]"), "{cia_m:?}");
        fs::remove_file(linked_wt.join("task_contract.json"))?;

        for p in [&orphan_repo, &linked_wt, &tmp] {
            if let Err(e) = fs::remove_dir_all(p) {
                eprintln!("{e}");
            }
        }
        Ok(())
    }

    #[test]
    fn test_wt78a_stage1_live_c3_no_deadlock_and_pre_c3_zero_prod_diff_fast_lane() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let repo = std::env::temp_dir().join(format!("wt78a_f5b_f7_{ns}"));
        let git = |dir: &Path, args: &[&str]| -> Result<()> {
            let o = Command::new("git").current_dir(dir).args(args).output()?;
            anyhow::ensure!(
                o.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&o.stderr)
            );
            Ok(())
        };
        fs::create_dir_all(repo.join("crates/demo/src"))?;
        fs::create_dir_all(repo.join(".agents/rules"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/demo\"]\nresolver = \"2\"\n",
        )?;
        fs::write(
            repo.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            "pub fn ok() -> usize { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert_eq!(super::ok(), 1); }\n}\n",
        )?;
        git(&repo, &["init", "-b", "main"])?;
        git(&repo, &["config", "user.email", "t@e.com"])?;
        git(&repo, &["config", "user.name", "T"])?;
        git(&repo, &["add", "."])?;
        git(&repo, &["commit", "-m", "init"])?;
        git(&repo, &["checkout", "-b", "feat/wt78a-demo"])?;

        // 1. REQ-WT78A-05 (F5b): Historical oversized commit must NOT deadlock Stage 1 once working tree is compacted
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            format!(
                "pub fn ok() -> usize {{ 1 }}\n// {}\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn t() {{ assert_eq!(super::ok(), 1); }}\n}}\n",
                "x".repeat(130_000)
            ),
        )?;
        git(&repo, &["add", "."])?;
        git(&repo, &["commit", "-m", "oversized"])?;
        let blk = evaluate_stage1_shift_left_halt_details(&repo, Some(128), Some("WT-78A"))?;
        assert!(
            blk.as_ref()
                .is_some_and(|(t, _)| *t == "STAGE 1 - C3 BUNDLE PROD TRUNCATED"),
            "expected oversized commit to block: {blk:?}"
        );

        // Compact back in working tree (before commit): Stage 1 must now pass so compaction commit is unblocked
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            "pub fn ok() -> usize { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert_eq!(super::ok(), 1); }\n    #[test]\n    fn t2() { assert_eq!(super::ok(), 1); }\n}\n",
        )?;
        let unblocked = evaluate_stage1_shift_left_halt_details(&repo, Some(128), Some("WT-78A"))?;
        assert!(
            unblocked.is_none(),
            "compacted live working tree must NOT deadlock Stage 1: {unblocked:?}"
        );

        // 1b. REQ-WT78A-05 (F5b) security negative: staging oversized blob then shrinking working tree MUST still block
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            format!(
                "pub fn ok() -> usize {{ 1 }}\n// {}\n#[cfg(test)]\nmod tests {{\n    #[test]\n    fn t() {{ assert_eq!(super::ok(), 1); }}\n}}\n",
                "y".repeat(130_000)
            ),
        )?;
        git(&repo, &["add", "crates/demo/src/lib.rs"])?;
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            "pub fn ok() -> usize { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert_eq!(super::ok(), 1); }\n    #[test]\n    fn t2() { assert_eq!(super::ok(), 1); }\n}\n",
        )?;
        let smuggle_blk =
            evaluate_stage1_shift_left_halt_details(&repo, Some(128), Some("WT-78A"))?;
        assert!(
            smuggle_blk
                .as_ref()
                .is_some_and(|(t, _)| *t == "STAGE 1 - C3 BUNDLE PROD TRUNCATED"),
            "staged oversized blob must NOT bypass Stage 1 via smaller working tree: {smuggle_blk:?}"
        );

        // 2. REQ-WT78A-07 (F7): --pre-c3-fast on ZERO_PROD_DIFF resolves effective_pre_c3_fast=false -> fast-lane ZERO_PROD_DIFF_MUTATION_SKIPPED
        git(&repo, &["add", "."])?;
        git(&repo, &["commit", "-m", "compact test-only"])?;
        assert!(
            !resolve_effective_pre_c3_fast(&repo, true),
            "ZERO_PROD_DIFF worktree must bypass pre-C3 mutation deferral"
        );
        assert!(
            !resolve_effective_pre_c3_fast(&repo, false),
            "requested_pre_c3_fast=false must stay false"
        );
        let mut findings_z = Vec::new();
        crate::mutation_freeze_gate::run_diff_mutation_gate(&repo, "WT-78A", &mut findings_z)?;
        assert!(
            findings_z
                .iter()
                .any(|f| f.rule_id == "ZERO_PROD_DIFF_MUTATION_SKIPPED"),
            "expected ZERO_PROD_DIFF_MUTATION_SKIPPED fast lane, got: {findings_z:?}"
        );

        // 3. REQ-WT78A-07 (F7) negative: prod edit MUST keep effective_pre_c3_fast=true (mutation deferred)
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            "pub fn ok() -> usize { 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert_eq!(super::ok(), 2); }\n}\n",
        )?;
        git(&repo, &["add", "."])?;
        git(&repo, &["commit", "-m", "prod change"])?;
        assert!(
            resolve_effective_pre_c3_fast(&repo, true),
            "prod-diff worktree must keep effective_pre_c3_fast=true"
        );

        // 4. REQ-WT78A-05 fail-closed: read_staged_blob_for_c3 propagates git show failure and handles pure deletion
        let missing_staged = read_staged_blob_for_c3(
            &repo,
            "crates/demo/src/nonexistent_staged.rs",
            "+fn f(){}\n",
        );
        assert!(
            missing_staged.is_err(),
            "missing staged blob must propagate Err instead of silently returning None: {missing_staged:?}"
        );
        let deleted_staged = read_staged_blob_for_c3(
            &repo,
            "crates/demo/src/deleted.rs",
            "diff --git a/x b/x\ndeleted file mode 100644\n",
        )?;
        assert!(deleted_staged.is_none());

        // 5. REQ-WT78A-05: distinct staged + unstaged prod edits on the SAME file are BOTH represented in Stage 1 bundle
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            "pub fn ok() -> usize { 2 }\npub fn staged_only_marker() -> usize { 11 }\n",
        )?;
        git(&repo, &["add", "crates/demo/src/lib.rs"])?;
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            "pub fn ok() -> usize { 2 }\npub fn unstaged_only_marker() -> usize { 22 }\n",
        )?;
        let combined_bundle =
            crate::c3_evaluator::build_stage1_live_c3_context_bundle(&repo, "WT-78A", None)?;
        assert!(
            combined_bundle.payload.contains("staged_only_marker")
                && combined_bundle.payload.contains("unstaged_only_marker"),
            "Stage 1 bundle must preserve BOTH distinct staged and unstaged prod hunks"
        );
        // Combined staged (~70KB) + unstaged (~70KB) > 120KB triggers truncation even though each state alone is < 120KB
        let pad_staged = "s".repeat(70_000);
        let pad_unstaged = "u".repeat(70_000);
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            format!("pub fn ok() -> usize {{ 2 }}\npub const S: &str = \"{pad_staged}\";\n"),
        )?;
        git(&repo, &["add", "crates/demo/src/lib.rs"])?;
        let single_state_ok =
            evaluate_stage1_shift_left_halt_details(&repo, Some(128), Some("WT-78A"))?;
        assert!(
            single_state_ok.is_none(),
            "identical staged+working 70KB diff must NOT double-count over 120KB: {single_state_ok:?}"
        );
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            format!("pub fn ok() -> usize {{ 2 }}\npub const U: &str = \"{pad_unstaged}\";\n"),
        )?;
        let both_states_blk =
            evaluate_stage1_shift_left_halt_details(&repo, Some(128), Some("WT-78A"))?;
        assert!(
            both_states_blk
                .as_ref()
                .is_some_and(|(t, _)| *t == "STAGE 1 - C3 BUNDLE PROD TRUNCATED"),
            "distinct 70KB staged + 70KB unstaged prod changes must exceed 120KB cap together: {both_states_blk:?}"
        );

        // 6. REQ-WT78A-05: untracked UTF-8 file uses real Git diff; untracked binary/invalid UTF-8 fails closed
        git(&repo, &["checkout", "--", "crates/demo/src/lib.rs"])?;
        git(&repo, &["reset", "HEAD", "crates/demo/src/lib.rs"])?;
        let untracked_ok = repo.join("crates/demo/src/extra_ok.rs");
        fs::write(&untracked_ok, "pub fn untracked_fn() -> u32 { 7 }\n")?;
        let untracked_bundle =
            crate::c3_evaluator::build_stage1_live_c3_context_bundle(&repo, "WT-78A", None)?;
        assert!(
            untracked_bundle.payload.contains("untracked_fn")
                && untracked_bundle.payload.contains("new file mode"),
            "untracked UTF-8 file must produce real Git diff in Stage 1 bundle"
        );
        fs::remove_file(&untracked_ok)?;
        let untracked_bin = repo.join("crates/demo/src/corrupt_bin.rs");
        fs::write(&untracked_bin, [0xFFu8, 0xFE, 0x00, b'x'])?;
        let bin_err =
            crate::c3_evaluator::build_stage1_live_c3_context_bundle(&repo, "WT-78A", None)
                .unwrap_err()
                .to_string();
        assert!(
            bin_err.contains("C3_UNTRACKED_BINARY_OR_NON_UTF8"),
            "binary/invalid UTF-8 untracked file must fail closed: {bin_err}"
        );
        fs::remove_file(&untracked_bin)?;

        if let Err(e) = fs::remove_dir_all(&repo) {
            eprintln!("{e}");
        }
        Ok(())
    }

    #[test]
    fn test_wt78b_attestation_commit_allows_defect_registry_rejects_other_reports() {
        let expected = "docs/reports/reviewer_attestation_wt78b.json";
        assert!(is_permitted_attestation_commit_file(
            "docs/reports/defect_and_bug_registry.json",
            expected
        ));
        assert!(!is_permitted_attestation_commit_file(
            "docs/reports/other_arbitrary_report.json",
            expected
        ));
        assert!(!is_permitted_attestation_commit_file(
            "crates/nautilus-rust-harness/src/git_worktree.rs",
            expected
        ));
    }

    #[test]
    fn test_wt80_stage1_live_c3_base_and_release_binary_exclusion() -> Result<()> {
        // 1. Reviewable bundle path excludes compiled bin/releases/ payloads but keeps source files
        assert!(!is_reviewable_bundle_diff_path(
            "bin/releases/NRH-2.0.13/nautilus-rust-harness.exe"
        ));
        assert!(!is_reviewable_bundle_diff_path(
            "./bin/releases/NRH-2.0.13/runtime_manifest.json"
        ));
        assert!(is_reviewable_bundle_diff_path("crates/demo/src/lib.rs"));

        // 2. Repo whose latest `main` commit adds a non-UTF-8 binary under `bin/releases/`
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let repo = std::env::temp_dir().join(format!("wt80_stage1_release_head_{ns}"));
        let git = |dir: &Path, args: &[&str]| -> Result<()> {
            let out = Command::new("git").current_dir(dir).args(args).output()?;
            anyhow::ensure!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(())
        };
        fs::create_dir_all(repo.join("crates/demo/src"))?;
        fs::create_dir_all(repo.join("bin/releases/NRH-9.9.9"))?;
        fs::write(
            repo.join("Cargo.toml"),
            "[workspace]\nmembers=[\"crates/demo\"]\n",
        )?;
        fs::write(
            repo.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            "pub fn ok() -> usize { 1 }\n",
        )?;
        fs::write(
            repo.join("bin/releases/NRH-9.9.9/nautilus-rust-harness.exe"),
            [0x4Du8, 0x5A, 0xFF, 0xFE, 0x00, 0x01],
        )?;
        git(&repo, &["init", "-b", "main"])?;
        git(&repo, &["config", "user.email", "t@e.com"])?;
        git(&repo, &["config", "user.name", "T"])?;
        git(&repo, &["add", "."])?;
        git(&repo, &["commit", "-m", "release(NRH-9.9.9): binary"])?;
        let head_sha = current_head_sha(&repo)?.as_str().to_string();

        // Single-commit main: allow_self_base=false -> None; allow_self_base=true -> Some(head_sha)
        assert_eq!(resolve_diff_base_for_commit(&repo, &head_sha, false), None);
        assert_eq!(
            resolve_diff_base_for_commit(&repo, &head_sha, true).as_deref(),
            Some(head_sha.as_str())
        );

        // Committed diff collectors (`allow_self_base=false`) still inspect commit files while skipping `bin/releases/`
        let required = crate::c3_evaluator::collect_required_c3_diff_paths(&repo, &head_sha)?;
        assert!(required.iter().any(|p| p == "crates/demo/src/lib.rs"));
        let reviewable = collect_all_reviewable_diff_paths(&repo, &head_sha)?;
        assert!(reviewable.iter().any(|p| p == "crates/demo/src/lib.rs"));
        assert!(!reviewable.iter().any(|p| p.starts_with("bin/releases/")));

        // 3. New feature branch at HEAD == main (before first commit): staged prod edit succeeds & is included
        git(&repo, &["checkout", "-b", "feat/wt80-demo"])?;
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            "pub fn ok() -> usize { 1 }\npub fn wt80_first_commit_marker() -> usize { 42 }\n",
        )?;
        git(&repo, &["add", "crates/demo/src/lib.rs"])?;
        let bundle =
            crate::c3_evaluator::build_stage1_live_c3_context_bundle(&repo, "WT-80", None)?;
        assert!(
            bundle.payload.contains("wt80_first_commit_marker"),
            "Stage 1 live bundle on first commit (HEAD == main) must include staged edit"
        );
        assert!(
            !bundle.payload.contains("bin/releases/NRH-9.9.9"),
            "Stage 1 live bundle must NOT pull main's release binary commit"
        );
        let ok_precheck = evaluate_stage1_shift_left_halt_details(&repo, Some(128), Some("WT-80"))?;
        assert!(
            ok_precheck.is_none(),
            "Normal first commit above binary release must pass Stage 1: {ok_precheck:?}"
        );

        // 4. Fail-closed parity: oversized (>120KB) staged prod edit on first commit (HEAD == main) MUST still block
        let pad = "z".repeat(130_000);
        fs::write(
            repo.join("crates/demo/src/lib.rs"),
            format!("pub fn ok() -> usize {{ 1 }}\npub const BIG: &str = \"{pad}\";\n"),
        )?;
        git(&repo, &["add", "crates/demo/src/lib.rs"])?;
        let blk = evaluate_stage1_shift_left_halt_details(&repo, Some(128), Some("WT-80"))?;
        assert!(
            blk.as_ref()
                .is_some_and(|(t, _)| *t == "STAGE 1 - C3 BUNDLE PROD TRUNCATED"),
            "Oversized first commit at HEAD == main must still block Stage 1: {blk:?}"
        );

        if let Err(e) = fs::remove_dir_all(&repo) {
            eprintln!("{e}");
        }
        Ok(())
    }

    #[test]
    #[rustfmt::skip]
    fn test_wt79a_compute_live_prod_diff_bytes_skips_root_and_nested_tests() -> Result<()> {
        let tmp = std::env::temp_dir();
        assert_eq!(compute_live_prod_diff_bytes(&tmp, "diff --git a/tests/it.rs b/tests/it.rs\n+++ b/tests/it.rs\n+fn x() {}\n")?, 0);
        assert_eq!(compute_live_prod_diff_bytes(&tmp, "diff --git a/crates/a/tests/it.rs b/crates/a/tests/it.rs\n+++ b/crates/a/tests/it.rs\n+fn y() {}\n")?, 0);
        Ok(())
    }
}
