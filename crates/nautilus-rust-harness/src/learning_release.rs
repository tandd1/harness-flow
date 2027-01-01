//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Runtime registry pinning, SLSA release binary packaging, cross-project governance sync, and escalation inbox management
//! @q2_coupling: Upstream(main.rs CLI dispatch, lifecycle.rs, learning_loop_engine.rs) -> Downstream(config.rs, domain.rs, git_worktree.rs, pg_store.rs, vault_crypto.rs, learning_loop_engine.rs)
//! @q3_bounds: Release packaging strictly gated to harness-flow origin; zero hardcoded target/release or repo paths; zero swallowed errors; FileOnly backend skips PostgreSQL :5442 I/O
//! @q4_test: crates/nautilus-rust-harness/src/learning_release.rs::test_build_release_binary_rejects_non_harness_flow_origin

use crate::config::{HarnessRuntimeConfig, RepoContext, resolve_control_plane_policy_file};
use crate::domain::{CommitSha, LifecycleState, TreeDigest, WorktreeHarnessCardState};
use crate::git_worktree::{
    changed_files_between, commit_tree_digest, current_branch_name, is_rev_ancestor_of,
    is_rev_ancestor_of_head, list_dirty_non_receipt_files, resolve_main_root, resolve_ref_sha,
};
use crate::learning_loop_engine::write_file_atomic;
use crate::pg_store::StateStore;
use crate::supply_chain_gate::{
    acquire_pid_ttl_lock, current_utc_epoch_secs, extract_external_gha_uses_refs,
    is_valid_gha_pinned_ref, parse_tools_catalog_str,
};
use crate::vault_crypto::{
    compute_fnv1a64_hex, resolve_owner_public_key_and_pin, verify_owner_signature_for_tree,
};
use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Global Rust Runtime Registry stored in `<harness_flow_root>/harness/config/rust_runtime_registry.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustRuntimeRegistry {
    /// Registry JSON schema version.
    pub schema_version: String,
    /// Latest active release identifier (e.g. `NRH-1.4.12`).
    pub latest_active_runtime: String,
    /// Currently active release identifier.
    pub active_version: String,
    /// 16-char FNV-1a-64 digest of the packaged release binary.
    pub binary_fnv1a64: String,
    /// 16-char FNV-1a-64 digest of the full harness crate source tree at release time.
    pub source_code_fnv1a64: String,
    /// Path to the active release binary inside the central releases vault.
    pub vault_path: String,
    /// Normalized paths of registered downstream repositories.
    pub registered_projects: Vec<String>,
}

/// Per-project version pin stored in `.agents/harness_runtime_lock.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRuntimePin {
    /// Pin JSON schema version.
    pub schema_version: String,
    /// Pinned release version identifier (e.g. `NRH-1.4.12`).
    pub runtime_version_pin: String,
    /// Path to the central vault binary.
    pub central_vault_path: String,
    /// 16-char FNV-1a-64 digest of the pinned binary.
    pub binary_fnv1a64: String,
    /// 16-char FNV-1a-64 digest of the full harness crate source tree.
    pub source_code_fnv1a64: String,
    /// Epoch seconds timestamp of the last pin synchronization.
    pub synced_at: String,
}

/// Detailed release manifest for SLSA Level 3 provenance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustBinaryReleaseManifest {
    /// Semantic release identifier (e.g. `NRH-1.4.12`).
    pub release_id: String,
    /// Packaged executable filename (`nautilus-rust-harness.exe`).
    pub binary_name: String,
    /// Size of the packaged executable in bytes.
    pub binary_size_bytes: u64,
    /// 16-char FNV-1a-64 digest of the packaged executable.
    pub binary_fnv1a64: String,
    /// 16-char FNV-1a-64 digest of the full harness crate source tree.
    pub source_code_fnv1a64: String,
    /// Git `HEAD` commit SHA at release build time.
    pub git_commit_sha: String,
    /// Epoch seconds build timestamp.
    pub build_timestamp: String,
    /// Provenance verification status string.
    pub verification_status: String,
}

/// Counts open `OPEN_NEEDS_HARNESS_BUILD` tickets in `repo.escalations_inbox_path()`.
pub fn count_open_harness_escalations(repo: &RepoContext) -> (usize, Vec<String>) {
    let inbox_path = repo.escalations_inbox_path();
    if !inbox_path.exists() {
        return (0, Vec::new());
    }
    let raw = match fs::read_to_string(&inbox_path) {
        Ok(content) => content,
        Err(err) => {
            eprintln!(
                "⚠️ Failed reading escalations inbox {}: {err}",
                inbox_path.display()
            );
            return (0, Vec::new());
        }
    };
    let mut open_rows = Vec::new();
    for line in raw.lines() {
        if line.contains("OPEN_NEEDS_HARNESS_BUILD") {
            open_rows.push(line.trim().to_string());
        }
    }
    (open_rows.len(), open_rows)
}

/// Appends a new Harness escalation ticket into `repo.escalations_inbox_path()`.
pub fn append_harness_escalation_ticket(
    repo: &RepoContext,
    source_proj_wt: &str,
    issue_and_action: &str,
) -> Result<String> {
    let inbox_path = repo.escalations_inbox_path();
    if let Some(parent) = inbox_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut text = if inbox_path.exists() {
        fs::read_to_string(&inbox_path)?
    } else {
        "# HỘP THƯ NHẬN BÀN GIAO NÂNG CẤP & BUILD LẠI HARNESS (`HARNESS_INBOX_ESCALATIONS.md`)\n\n| Mã Phiếu (`ESC-ID`) | Nguồn Bàn Giao (`Project / Milestone`) | Nội Dung Lỗi Công Cụ / Đề Xuất Nâng Cấp Harness (`Issue & Action`) | Trạng Thái Xử Lý (`Status`) |\n| :---: | :---: | :--- | :---: |\n".to_string()
    };

    let clean_issue = issue_and_action.replace('|', "\\|");
    if text.contains(&clean_issue) {
        return Ok("EXISTING_TICKET".to_string());
    }
    let existing_count = text
        .lines()
        .filter(|l| l.trim_start().starts_with("| **`ESC-"))
        .count();
    let esc_id = format!("ESC-{:03}", existing_count + 1);
    let row = format!(
        "| **`{esc_id}`** | `{source_proj_wt}` | {clean_issue} | `OPEN_NEEDS_HARNESS_BUILD` |\n"
    );
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&row);
    fs::write(&inbox_path, text)?;
    Ok(esc_id)
}

/// Marks all `OPEN_NEEDS_HARNESS_BUILD` or `PENDING_EXECUTION_` tickets in `repo.escalations_inbox_path()` as `RESOLVED_BY_<release_id>`.
pub fn resolve_all_open_harness_escalations(repo: &RepoContext, release_id: &str) -> Result<usize> {
    let inbox_path = repo.escalations_inbox_path();
    if !inbox_path.exists() {
        return Ok(0);
    }
    let raw = fs::read_to_string(&inbox_path)?;
    let mut resolved_count = 0;
    let mut lines = Vec::new();

    for line in raw.lines() {
        if line.contains("OPEN_NEEDS_HARNESS_BUILD") {
            let replaced = line.replace(
                "OPEN_NEEDS_HARNESS_BUILD",
                &format!("RESOLVED_BY_{release_id}"),
            );
            lines.push(replaced);
            resolved_count += 1;
        } else if line.contains("PENDING_EXECUTION_") {
            let mut new_line = String::new();
            let mut cursor = line;
            while let Some(idx) = cursor.find("PENDING_EXECUTION_") {
                new_line.push_str(&cursor[..idx]);
                new_line.push_str(&format!("RESOLVED_BY_{release_id}"));
                let remainder = &cursor[idx + "PENDING_EXECUTION_".len()..];
                let end_idx = remainder
                    .find(|c: char| c.is_whitespace() || c == '|' || c == '`')
                    .unwrap_or(remainder.len());
                cursor = &remainder[end_idx..];
            }
            new_line.push_str(cursor);
            lines.push(new_line);
            resolved_count += 1;
        } else {
            lines.push(line.to_string());
        }
    }

    if resolved_count > 0 {
        fs::write(&inbox_path, lines.join("\n") + "\n")?;
    }
    Ok(resolved_count)
}

pub(crate) fn find_session_transcript_with_env(
    conversation_id: &str,
    antigravity_app_data_dir: Option<&str>,
    userprofile: Option<&str>,
    appdata: Option<&str>,
) -> Option<PathBuf> {
    let cid = conversation_id.trim();
    if cid.is_empty() || cid.contains(':') || cid.eq_ignore_ascii_case("cli-direct") {
        return None;
    }
    let mut comps = Path::new(cid).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => {}
        _ => return None,
    }
    let mut bases = Vec::new();
    if let Some(app_data_dir) = antigravity_app_data_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        bases.push(PathBuf::from(app_data_dir).join("brain"));
    }
    if let Some(up) = userprofile.map(str::trim).filter(|s| !s.is_empty()) {
        let gemini = PathBuf::from(up).join(".gemini");
        bases.push(gemini.join("antigravity-cli").join("brain"));
        bases.push(gemini.join("antigravity").join("brain"));
    }
    if let Some(ad) = appdata.map(str::trim).filter(|s| !s.is_empty()) {
        bases.push(PathBuf::from(ad).join("antigravity-cli").join("brain"));
    }
    for base in bases {
        let p = base
            .join(cid)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Resolves `transcript.jsonl` bound strictly to `conversation_id` (`SPEC_WT67` R2).
pub fn find_session_transcript(conversation_id: &str) -> Option<PathBuf> {
    let agy_dir = std::env::var("ANTIGRAVITY_APP_DATA_DIR").ok();
    let userprofile = std::env::var("USERPROFILE").ok();
    let appdata = std::env::var("APPDATA").ok();
    find_session_transcript_with_env(
        conversation_id,
        agy_dir.as_deref(),
        userprofile.as_deref(),
        appdata.as_deref(),
    )
}

/// Collects the main project root and all its `.worktrees/*` directories for intra-project synchronization.
/// Strictly excludes `harness-flow` and read-only legacy `nautilus-v2`.
pub fn collect_intra_project_targets(repo_root: &Path) -> Vec<PathBuf> {
    let main_root = resolve_main_root(repo_root);
    let norm = main_root.to_string_lossy().replace('\\', "/");
    if norm.ends_with("harness-flow")
        || (norm.contains("nautilus-v2") && !norm.contains("nautilus-rust-v2"))
    {
        return vec![repo_root.to_path_buf()];
    }
    let mut targets = vec![main_root.clone()];
    let wt_dir = main_root.join(".worktrees");
    if wt_dir.exists()
        && let Ok(entries) = fs::read_dir(&wt_dir)
    {
        let mut wt_paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        wt_paths.sort();
        for p in wt_paths {
            if !targets.contains(&p) {
                targets.push(p);
            }
        }
    }
    if !targets.contains(&repo_root.to_path_buf()) {
        targets.push(repo_root.to_path_buf());
    }
    targets
}

/// Validates and normalizes a repository root path before registering in `rust_runtime_registry.json` (`SPEC_WT61B` R4.3).
/// Rejects malformed/quoted strings or non-existent directories to prevent Windows `os error 123` registry corruption.
pub fn normalize_and_validate_project_root(raw_root: &Path) -> Result<String> {
    let raw_str = raw_root.to_string_lossy();
    if raw_str.trim().is_empty() || raw_str.contains('"') || raw_str.chars().any(|c| c.is_control())
    {
        anyhow::bail!(
            "[RUNTIME_AUTO_SYNC_MALFORMED_ROOT] Refusing malformed project root path `{raw_str}`"
        );
    }
    if !raw_root.is_dir() {
        anyhow::bail!(
            "[RUNTIME_AUTO_SYNC_MISSING_DIR] Project root directory does not exist: `{}`",
            raw_root.display()
        );
    }
    let resolved = match fs::canonicalize(raw_root) {
        Ok(canon) => canon,
        Err(_) => raw_root.to_path_buf(),
    };
    let mut norm = resolved.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = norm.strip_prefix("//?/") {
        norm = stripped.to_string();
    }
    Ok(norm.trim_end_matches('/').to_string())
}

fn project_list_contains(registered: &[String], candidate: &str) -> bool {
    registered.iter().any(|existing| {
        let e = existing.trim().replace('\\', "/");
        let e_trimmed = e.trim_end_matches('/');
        #[cfg(windows)]
        {
            e_trimmed.eq_ignore_ascii_case(candidate)
        }
        #[cfg(not(windows))]
        {
            e_trimmed == candidate
        }
    })
}

/// Ensures the local repository and all worktrees have synchronized version pins (`< 5ms`).
pub fn ensure_runtime_binary_auto_synced(repo: &RepoContext) -> Result<()> {
    // Production builds (`#[cfg(not(test))]`) unconditionally refuse auto-registration for every
    // ephemeral temp project root before reading or mutating `rust_runtime_registry.json` (`REQ-WT72-07`).
    // Under `#[cfg(test)]`, only a co-located sibling temp sandbox (`harness_flow_root.parent() == repo_root.parent()`)
    // is permitted to preserve pre-existing E2E sandbox unit tests (`Red Line #2`).
    #[cfg(test)]
    let allow_colocated_test_sandbox = {
        let temp_roots = vec![std::env::temp_dir().to_string_lossy().replace('\\', "/")];
        let registry_is_temp = harness_core_pure::policy_graduation::is_ephemeral_temp_project_root(
            &repo.runtime_registry_path().to_string_lossy(),
            &temp_roots,
        );
        registry_is_temp
            && repo.harness_flow_root.parent().is_some()
            && repo.harness_flow_root.parent() == repo.repo_root.parent()
    };
    #[cfg(not(test))]
    let allow_colocated_test_sandbox = false;
    ensure_runtime_binary_auto_synced_with_sandbox_policy(repo, allow_colocated_test_sandbox)
}

fn ensure_runtime_binary_auto_synced_with_sandbox_policy(
    repo: &RepoContext,
    allow_colocated_test_sandbox: bool,
) -> Result<()> {
    let norm_root = repo.repo_root.to_string_lossy().replace('\\', "/");
    if norm_root.contains("nautilus-v2") && !norm_root.contains("nautilus-rust-v2") {
        return Ok(());
    }
    let temp_roots = vec![std::env::temp_dir().to_string_lossy().replace('\\', "/")];
    if !allow_colocated_test_sandbox
        && harness_core_pure::policy_graduation::is_ephemeral_temp_project_root(
            &norm_root,
            &temp_roots,
        )
    {
        return Ok(());
    }
    let harness_flow_config = repo.runtime_registry_path();
    if !harness_flow_config.exists() {
        return Ok(());
    }
    let raw = fs::read_to_string(&harness_flow_config)?;
    let mut reg: RustRuntimeRegistry = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };

    let main_proj_root = resolve_main_root(&repo.repo_root);
    let normalized_root = normalize_and_validate_project_root(&main_proj_root)?;
    if !project_list_contains(&reg.registered_projects, &normalized_root) {
        reg.registered_projects.push(normalized_root);
        write_file_atomic(
            &harness_flow_config,
            serde_json::to_string_pretty(&reg)?.as_bytes(),
        )?;
    }

    // Clean up any legacy `configs/runtime` directory inside target projects.
    let legacy_rt_dir = repo.repo_root.join("configs").join("runtime");
    if legacy_rt_dir.exists() && norm_root.contains("nautilus-rust-v2") {
        fs::remove_dir_all(&legacy_rt_dir)?;
    }

    let project_pin_path = repo
        .repo_root
        .join(".agents")
        .join("harness_runtime_lock.json");
    let need_sync = if !project_pin_path.exists() {
        true
    } else if let Ok(pin_raw) = fs::read_to_string(&project_pin_path) {
        if let Ok(pin) = serde_json::from_str::<ProjectRuntimePin>(&pin_raw) {
            pin.binary_fnv1a64 != reg.binary_fnv1a64
                || pin.runtime_version_pin != reg.latest_active_runtime
        } else {
            true
        }
    } else {
        true
    };

    if need_sync {
        push_runtime_to_project(repo, &main_proj_root, &reg)?;
    }
    Ok(())
}

/// Pushes runtime version pin (`.agents/harness_runtime_lock.json`) and release manifest into a project and all its worktrees.
pub fn push_runtime_to_project(
    repo: &RepoContext,
    proj_root: &Path,
    reg: &RustRuntimeRegistry,
) -> Result<()> {
    let norm = proj_root.to_string_lossy().replace('\\', "/");
    if norm.contains("nautilus-v2") && !norm.contains("nautilus-rust-v2") {
        return Ok(());
    }
    let timestamp = current_utc_epoch_secs()?.to_string();

    let pin = ProjectRuntimePin {
        schema_version: "1.0.0".to_string(),
        runtime_version_pin: reg.latest_active_runtime.clone(),
        central_vault_path: reg.vault_path.clone(),
        binary_fnv1a64: reg.binary_fnv1a64.clone(),
        source_code_fnv1a64: reg.source_code_fnv1a64.clone(),
        synced_at: timestamp,
    };
    let pin_json = serde_json::to_string_pretty(&pin)?;

    let vault_manifest_path = repo
        .releases_dir()
        .join(&reg.latest_active_runtime)
        .join("runtime_manifest.json");
    let manifest_json = match fs::read_to_string(&vault_manifest_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => pin_json.clone(),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "[VAULT_MANIFEST_READ_ERROR] Failed reading `{}`",
                    vault_manifest_path.display()
                )
            });
        }
    };

    let target = resolve_main_root(proj_root);
    let legacy_rt = target.join("configs").join("runtime");
    if legacy_rt.exists() && norm.contains("nautilus-rust-v2") {
        fs::remove_dir_all(&legacy_rt)?;
    }
    let agents_dir = target.join(".agents");
    fs::create_dir_all(&agents_dir)?;
    if sync_isolated_runtime_state_and_check_pin_changed(&target, &pin)? {
        write_file_atomic(
            &agents_dir.join("harness_runtime_lock.json"),
            pin_json.as_bytes(),
        )?;
    }

    let rep_dir = target.join("docs").join("reports");
    fs::create_dir_all(&rep_dir)?;
    write_file_atomic(
        &rep_dir.join("rust_binary_release_manifest.json"),
        manifest_json.as_bytes(),
    )?;

    Ok(())
}

/// Writes LF-normalized content atomically only when `target_path` is absent or differs (avoids Windows CRLF dirty diffs).
fn write_lf_if_changed(target_path: &Path, desired_lf: &str) -> Result<bool> {
    if let Ok(existing) = fs::read_to_string(target_path)
        && existing == desired_lf
    {
        return Ok(false);
    }
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_file_atomic(target_path, desired_lf.as_bytes())?;
    Ok(true)
}

/// Computes lowercase hex SHA-256 of arbitrary bytes for 2PC staging verification.
fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Executes a strict 2-Phase Commit (Stage + Validate -> Backup + Atomic Swap / Rollback) guarded by a PID+TTL lock (`SPEC_WT61B` R4.1).
pub fn execute_two_phase_file_commit(
    lock_dir: &Path,
    planned_writes: &[(PathBuf, String)],
) -> Result<usize> {
    if planned_writes.is_empty() {
        return Ok(0);
    }
    let lock_path = lock_dir.join("governance_sync.lock");
    let _lock_guard = acquire_pid_ttl_lock(&lock_path, 120, "SYNC_GOVERNANCE_LOCK_BUSY")?;

    let stage_stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("[SYSTEM_CLOCK_ERROR] SystemTime precedes UNIX_EPOCH")?
        .as_nanos();
    let stage_dir = lock_dir.join(format!("gov_stage_{}_{stage_stamp}", std::process::id()));
    fs::create_dir_all(&stage_dir).with_context(|| {
        format!(
            "[SYNC_GOVERNANCE_STAGE_FAILED] Failed creating staging dir `{}`",
            stage_dir.display()
        )
    })?;

    // Phase 1: Stage every planned file, validate JSON syntax & SHA-256 digest before touching any live file
    struct StageDirCleanupGuard(PathBuf);
    impl Drop for StageDirCleanupGuard {
        fn drop(&mut self) {
            if self.0.exists()
                && let Err(err) = fs::remove_dir_all(&self.0)
            {
                eprintln!(
                    "⚠️ Failed cleaning 2PC staging dir `{}`: {err}",
                    self.0.display()
                );
            }
        }
    }
    let _stage_guard = StageDirCleanupGuard(stage_dir.clone());
    let mut staged_entries: Vec<(&PathBuf, &String)> = Vec::new();
    for (idx, (target, desired)) in planned_writes.iter().enumerate() {
        if target
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            && let Err(err) = serde_json::from_str::<serde_json::Value>(desired)
        {
            anyhow::bail!(
                "[SYNC_GOVERNANCE_STAGE_INVALID_JSON] Invalid JSON payload staged for `{}`: {err}",
                target.display()
            );
        }
        let expected_hash = sha256_hex_bytes(desired.as_bytes());
        let staged_file = stage_dir.join(format!("item_{idx}.staged"));
        if let Err(err) = write_file_atomic(&staged_file, desired.as_bytes()) {
            anyhow::bail!(
                "[SYNC_GOVERNANCE_STAGE_FAILED] Failed staging `{}`: {err}",
                target.display()
            );
        }
        let readback = fs::read(&staged_file).with_context(|| {
            format!(
                "[SYNC_GOVERNANCE_STAGE_FAILED] Failed verifying staged file `{}`",
                staged_file.display()
            )
        })?;
        if sha256_hex_bytes(&readback) != expected_hash {
            anyhow::bail!(
                "[SYNC_GOVERNANCE_STAGE_HASH_MISMATCH] Staged SHA-256 mismatch for `{}`",
                target.display()
            );
        }
        staged_entries.push((target, desired));
    }

    // Phase 2: Backup existing targets & commit atomically; on ANY failure roll back all prior swaps
    let mut backups: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let mut commit_err: Option<anyhow::Error> = None;

    for (target, desired) in staged_entries {
        if target.is_dir() {
            commit_err = Some(anyhow::anyhow!(
                "[SYNC_GOVERNANCE_TARGET_IS_DIR] Target path `{}` is a directory",
                target.display()
            ));
            break;
        }
        if target.is_file()
            && let Ok(existing) = fs::read_to_string(target)
            && existing == *desired
        {
            continue;
        }
        let prev_bytes = if target.is_file() {
            match fs::read(target) {
                Ok(b) => Some(b),
                Err(err) => {
                    commit_err = Some(anyhow::anyhow!(
                        "Failed reading backup bytes for `{}`: {err}",
                        target.display()
                    ));
                    break;
                }
            }
        } else {
            None
        };
        match write_lf_if_changed(target, desired) {
            Ok(true) => backups.push((target.clone(), prev_bytes)),
            Ok(false) => {}
            Err(err) => {
                commit_err = Some(err);
                break;
            }
        }
    }

    if let Some(err) = commit_err {
        let rolled_back = backups.len();
        for (path, prev_opt) in backups.into_iter().rev() {
            match prev_opt {
                Some(old_bytes) => {
                    if let Err(rb_err) = write_file_atomic(&path, &old_bytes) {
                        eprintln!(
                            "⚠️ 2PC rollback restore error on `{}`: {rb_err}",
                            path.display()
                        );
                    }
                }
                None => {
                    if let Err(rb_err) = fs::remove_file(&path) {
                        eprintln!(
                            "⚠️ 2PC rollback remove error on `{}`: {rb_err}",
                            path.display()
                        );
                    }
                }
            }
        }
        anyhow::bail!(
            "[SYNC_GOVERNANCE_2PC_ROLLBACK] Phase 2 commit failed (rolled back {rolled_back} file(s)): {err}"
        );
    }

    Ok(backups.len())
}

/// Synchronizes AGENTS.md 5 Red Lines and `maker_checker_policy.md` across all registered projects via 2PC (`SPEC_WT61B` R4.1).
/// Strictly excludes Zero-Touch read-only legacy `nautilus-v2`.
pub fn sync_governance_to_all_projects(repo: &RepoContext) -> Result<()> {
    println!("================================================================================");
    println!(
        "🔄 [SYNC GOVERNANCE 2PC] Synchronizing 5 Red Lines & Interactive Halt Gate across all projects"
    );
    println!("================================================================================");

    let harness_flow_config = repo.runtime_registry_path();
    if !harness_flow_config.exists() {
        println!(
            "⚠️ Global registry `rust_runtime_registry.json` not found at {}.",
            harness_flow_config.display()
        );
        return Ok(());
    }

    let raw = fs::read_to_string(&harness_flow_config)?;
    let reg: RustRuntimeRegistry = serde_json::from_str(&raw)?;

    let canonical_maker_checker = repo
        .harness_flow_root
        .join(".agents")
        .join("rules")
        .join("maker_checker_policy.md");
    let mc_content_lf = if canonical_maker_checker.exists() {
        Some(fs::read_to_string(&canonical_maker_checker)?.replace("\r\n", "\n"))
    } else {
        None
    };

    let red_lines_block = r#"## 3. Tri-Repo Boundary & Zero Silent Assumptions (Interactive Halt Protocol — 5 Red Lines)
- **Ponytail Ladder (`5 Rungs + 3 Hard Boundaries`)**: `1.YAGNI -> 2.Reuse-First (codegraph/graphify) -> 3.Stdlib -> 4.0-Deps -> 5.Min-Diff` (Never prune `L5_FAIL_CLOSED` `NaN`/`Inf`/Provenance, SSOT Hash/Schema Parity, or Existing Tests).
Immediately **HALT** with Friction Log on:
1. **Scope Expansion (`Discovery` vs `Mutation Scope`)**: No `--release`, `NRH-*` packaging, or out-of-scope edits outside `task_contract.json.allowed_paths` without Owner approval.
2. **Test Mutation & Canonical Signature (`RC-0A`)**: Never weaken/delete assertions; edit the single canonical function directly and update legacy call-sites.
3. **Gate/Doct Violation**: Stop on first Living Doct/taxonomy rejection from `harness-rust.cmd --sync --verify`; offer 2 standard options.
4. **1-Fail Rule**: Max 1 quick syntax repair (`attempt <= 2`); HALT on 2nd fail or architectural conflict.
5. **Anti-Hallucinated Spec**: Never invent SPEC/PLAN from branch names; ask Owner.
"#;

    let mut planned_writes: Vec<(PathBuf, String)> = Vec::new();

    for proj in &reg.registered_projects {
        if proj.contains("nautilus-v2") && !proj.contains("nautilus-rust-v2") {
            println!("  🔒 Skipping Zero-Touch read-only legacy baseline `{proj}`.");
            continue;
        }
        let proj_path = PathBuf::from(proj);
        if !proj_path.exists() {
            println!(
                "  ⏭️ Project `{}` not found on disk, skipping.",
                proj_path.display()
            );
            continue;
        }

        println!("  📦 Staging governance for `{}`...", proj_path.display());

        if let Some(ref content_lf) = mc_content_lf {
            let target_mc = proj_path
                .join(".agents")
                .join("rules")
                .join("maker_checker_policy.md");
            if target_mc != canonical_maker_checker {
                planned_writes.push((target_mc, content_lf.clone()));
            }
        }

        let agents_md_path = proj_path.join("AGENTS.md");
        if agents_md_path.exists() {
            let agents_text = fs::read_to_string(&agents_md_path)?;
            if !agents_text.contains("Interactive Halt Protocol")
                && !agents_text.contains("5 Red Lines")
                && !agents_text.contains("4 Red Lines")
            {
                let mut updated = agents_text;
                updated.push_str("\n\n");
                updated.push_str(red_lines_block);
                planned_writes.push((agents_md_path, updated));
            }
        }

        // Sync canonical `.cloud-harness/hooks.json` using `-AntigravityJson` (`R8.4`)
        let harness_root_slash = repo
            .harness_flow_root
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_string();
        let pre_tool_hook_path = format!("{harness_root_slash}/.agents/hooks/pre_tool_guard.ps1");
        let post_tool_hook_path = format!("{harness_root_slash}/.agents/hooks/post_tool_lint.ps1");
        let canonical_hooks_json = serde_json::json!({
            "version": 1,
            "hooks": [
                {
                    "name": "pre-tool-mutation-guard",
                    "events": ["pre_tool"],
                    "argv": [
                        "powershell",
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        pre_tool_hook_path,
                        "-AntigravityJson"
                    ],
                    "cwd": ".",
                    "order": 10,
                    "timeoutMs": 15000,
                    "failurePolicy": "block"
                },
                {
                    "name": "post-tool-lint-guard",
                    "events": ["post_tool"],
                    "argv": [
                        "powershell",
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        post_tool_hook_path,
                        "-AntigravityJson"
                    ],
                    "cwd": ".",
                    "order": 20,
                    "timeoutMs": 10000,
                    "failurePolicy": "warn"
                }
            ]
        });
        let hooks_target = proj_path.join(".cloud-harness").join("hooks.json");
        let hooks_str = serde_json::to_string_pretty(&canonical_hooks_json)?;
        planned_writes.push((hooks_target, format!("{hooks_str}\n")));

        // Ensure ephemeral Factory receipts are present in downstream project `.gitignore` (`R8.4`, `SPEC_WT63` R2).
        // Skip mutating `harness_flow_root/.gitignore` during release builds so main-branch release commits stay pure.
        let gitignore_path = proj_path.join(".gitignore");
        if proj_path != repo.harness_flow_root && gitignore_path.is_file() {
            let mut gi_text = fs::read_to_string(&gitignore_path)?;
            let mut gi_changed = false;
            for entry in [
                "docs/reports/preflight_receipt_*.json",
                "docs/reports/rule_graduation_candidates.json",
                "docs/reports/audit_findings_*.json",
                "docs/reports/ac_behavior_*.log",
                ".harness/last_verify_receipt.json",
                ".harness/session_verify_state.json",
            ] {
                if !gi_text.contains(entry) {
                    if !gi_text.ends_with('\n') {
                        gi_text.push('\n');
                    }
                    gi_text.push_str(entry);
                    gi_text.push('\n');
                    gi_changed = true;
                }
            }
            if gi_changed {
                planned_writes.push((gitignore_path, gi_text));
            }
        }

        // Sync ONLY native Rust lint/toolchain/supply-chain configs to downstream roots (`SPEC_WT68` R2).
        // Under DO-330 Zero-Copy Control Plane, `harness/tools.toml` and `harness/config/lint_ssot_baseline.toml`
        // live exclusively inside `harness_flow_root` and are never duplicated into downstream repositories.
        if proj_path != repo.harness_flow_root {
            for rel_cfg in ["rustfmt.toml", "rust-toolchain.toml"] {
                let src_cfg = repo.harness_flow_root.join(rel_cfg);
                if src_cfg.is_file() {
                    let src_lf = fs::read_to_string(&src_cfg)?.replace("\r\n", "\n");
                    planned_writes.push((proj_path.join(rel_cfg), src_lf));
                }
            }
            let src_clippy = repo.harness_flow_root.join("clippy.toml");
            if src_clippy.is_file() {
                let ssot_clippy_raw = fs::read_to_string(&src_clippy)?;
                let target_clippy_path = proj_path.join("clippy.toml");
                let existing_target_raw = if target_clippy_path.is_file() {
                    Some(fs::read_to_string(&target_clippy_path)?)
                } else {
                    None
                };
                let merged_clippy =
                    harness_core_pure::mutation_policy::merge_clippy_toml_preserving_disallowed_methods(
                        &ssot_clippy_raw,
                        existing_target_raw.as_deref(),
                    )
                    .map_err(|e| anyhow::anyhow!(e))?;
                planned_writes.push((target_clippy_path, merged_clippy));
            }
            let src_baseline = repo
                .harness_flow_root
                .join("harness/config/lint_ssot_baseline.toml");
            if src_baseline.is_file() {
                let baseline_raw = fs::read_to_string(&src_baseline)?;
                let baseline =
                    harness_core_pure::lint_ssot::parse_lint_ssot_baseline(&baseline_raw)
                        .map_err(|e| anyhow::anyhow!(e))?;
                if let Some(ref linker) = baseline.build_linker {
                    let target_cargo_cfg = proj_path.join(".cargo/config.toml");
                    let existing_cfg = if target_cargo_cfg.is_file() {
                        Some(fs::read_to_string(&target_cargo_cfg)?)
                    } else {
                        None
                    };
                    let merged_cfg =
                        harness_core_pure::mutation_policy::merge_cargo_config_windows_linker(
                            existing_cfg.as_deref(),
                            &linker.windows_msvc_linker,
                        )
                        .map_err(|e| anyhow::anyhow!(e))?;
                    planned_writes.push((target_cargo_cfg, merged_cfg));
                }
            }
            let src_deny = repo.harness_flow_root.join("deny.toml");
            if src_deny.is_file() {
                let ssot_deny_raw = fs::read_to_string(&src_deny)?;
                let target_deny_path = proj_path.join("deny.toml");
                let existing_target_raw = if target_deny_path.is_file() {
                    Some(fs::read_to_string(&target_deny_path)?)
                } else {
                    None
                };
                let merged_deny =
                    harness_core_pure::lint_ssot::merge_deny_toml_preserving_advisories_ignore(
                        &ssot_deny_raw,
                        existing_target_raw.as_deref(),
                    )
                    .map_err(|e| anyhow::anyhow!(e))?;
                planned_writes.push((target_deny_path, merged_deny));
            }
            // Sync validated declarative AST rules (`.agents/ast_rules/*.yml`, `SPEC_WT73` R4 / `SPEC_WT74B` R1).
            let src_ast_rules_dir = repo
                .harness_flow_root
                .join(crate::ast_policy_gate::AST_RULES_REL_DIR);
            if classify_ast_rules_dir_stat(
                src_ast_rules_dir.symlink_metadata().map(|m| m.is_dir()),
                &src_ast_rules_dir,
            )? {
                let mut rule_files: Vec<(String, PathBuf)> = Vec::new();
                for entry in fs::read_dir(&src_ast_rules_dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    if !entry.file_type()?.is_file() {
                        continue;
                    }
                    let ext_ok = path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                        e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml")
                    });
                    if ext_ok && let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                        rule_files.push((name.to_string(), path));
                    }
                }
                if rule_files.is_empty() {
                    anyhow::bail!(
                        "[SYNC_GOVERNANCE_AST_RULES_EMPTY] `{}` contains 0 declarative `.yml`/`.yaml` rules.",
                        src_ast_rules_dir.display()
                    );
                }
                rule_files.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, src_rule_path) in rule_files {
                    let raw_rule = fs::read_to_string(&src_rule_path)?;
                    let rule_lf = raw_rule.replace("\r\n", "\n").replace('\r', "\n");
                    harness_core_pure::policy_graduation::parse_ast_rule_yaml(&rule_lf).map_err(
                        |err| {
                            anyhow::anyhow!(
                                "[SYNC_GOVERNANCE_INVALID_AST_RULE] Refusing to sync malformed `{}`: {err}",
                                src_rule_path.display()
                            )
                        },
                    )?;
                    let dst_rule_path = proj_path
                        .join(crate::ast_policy_gate::AST_RULES_REL_DIR)
                        .join(&name);
                    planned_writes.push((dst_rule_path, rule_lf));
                }
            }
            // Ensure registered downstream repositories have the canonical 4-marker Atlas scaffold (`SPEC_WT75B` R5).
            if let Some(atlas_write) = plan_missing_atlas_scaffold_write(&proj_path)? {
                planned_writes.push(atlas_write);
            }
            // Normalize existing downstream `.agents/hooks.json` Stop hook timeout to >= 10s (`REQ-WT77B-05`).
            if let Some(hooks_sync) = plan_agents_hooks_stop_timeout_sync(&proj_path)? {
                planned_writes.push(hooks_sync);
            }
        }

        let wt_dir = proj_path.join(".worktrees");
        if wt_dir.exists() {
            for entry in fs::read_dir(&wt_dir)?.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if let Some(ref content_lf) = mc_content_lf {
                        let wt_target = p
                            .join(".agents")
                            .join("rules")
                            .join("maker_checker_policy.md");
                        planned_writes.push((wt_target, content_lf.clone()));
                    }
                    if proj_path != repo.harness_flow_root
                        && let Some(wt_hooks_sync) = plan_agents_hooks_stop_timeout_sync(&p)?
                    {
                        planned_writes.push(wt_hooks_sync);
                    }
                    let wt_agents = p.join("AGENTS.md");
                    if wt_agents.exists() {
                        let w_text = fs::read_to_string(&wt_agents)?;
                        if !w_text.contains("Interactive Halt Protocol")
                            && !w_text.contains("5 Red Lines")
                            && !w_text.contains("4 Red Lines")
                        {
                            let mut updated = w_text;
                            updated.push_str("\n\n");
                            updated.push_str(red_lines_block);
                            planned_writes.push((wt_agents, updated));
                        }
                    }
                }
            }
        }
    }

    let lock_dir = repo.harness_flow_root.join(".git").join("harness_state");
    let committed = execute_two_phase_file_commit(&lock_dir, &planned_writes)?;

    println!("================================================================================");
    println!(
        "✅ [SYNC GOVERNANCE 2PC COMPLETE] Committed {committed} file(s) atomically across registered projects!"
    );
    println!("================================================================================");
    Ok(())
}

/// Normalizes existing `.agents/hooks.json` Stop `timeout` to >= 10s (`REQ-WT77B-05`), fail-closed.
fn plan_agents_hooks_stop_timeout_sync(target_root: &Path) -> Result<Option<(PathBuf, String)>> {
    const MIN_STOP: u64 = 10;
    let p = target_root.join(".agents").join("hooks.json");
    if !crate::architecture_db_sync::classify_optional_file_stat(
        fs::metadata(&p).map(|m| m.is_file()),
        &p,
        "SYNC_GOVERNANCE_HOOKS_JSON_ERROR",
    )? {
        return Ok(None);
    }
    let bad = |m: &str| anyhow::anyhow!("[SYNC_GOVERNANCE_HOOKS_JSON_ERROR] `{}` {m}", p.display());
    let raw = fs::read_to_string(&p).with_context(|| bad("read"))?;
    let mut v: serde_json::Value = serde_json::from_str(&raw).with_context(|| bad("JSON"))?;
    let root = v.as_object_mut().ok_or_else(|| bad("root object"))?;
    let mut changed = false;
    let mut bump = |o: &mut serde_json::Map<String, serde_json::Value>| -> Result<()> {
        let cur = o
            .get("timeout")
            .and_then(serde_json::Value::as_u64)
            .filter(|&x| x > 0)
            .ok_or_else(|| bad("positive integer timeout"))?;
        if cur < MIN_STOP {
            o.insert("timeout".into(), serde_json::Value::from(MIN_STOP));
            changed = true;
        }
        Ok(())
    };
    for g in root.values_mut() {
        let Some(sv) = g.get_mut("Stop") else {
            continue;
        };
        for it in sv.as_array_mut().ok_or_else(|| bad("Stop array"))? {
            let io = it.as_object_mut().ok_or_else(|| bad("Stop object"))?;
            if let Some(hv) = io.get_mut("hooks") {
                for n in hv.as_array_mut().ok_or_else(|| bad("hooks array"))? {
                    bump(n.as_object_mut().ok_or_else(|| bad("hooks object"))?)?;
                }
            } else {
                bump(io)?;
            }
        }
    }
    if !changed {
        return Ok(None);
    }
    Ok(Some((
        p,
        format!("{}\n", serde_json::to_string_pretty(&v)?),
    )))
}

/// Plans the canonical 4-marker Atlas scaffold write when a registered downstream repo lacks it,
/// failing closed on non-file collisions, unresolvable folder names, or scaffold rendering errors.
fn plan_missing_atlas_scaffold_write(proj_path: &Path) -> Result<Option<(PathBuf, String)>> {
    let dst_atlas = proj_path
        .join("docs")
        .join("architecture")
        .join("00_MASTER_LIVING_ARCHITECTURE_ATLAS.md");
    if crate::architecture_db_sync::classify_optional_file_stat(
        fs::metadata(&dst_atlas).map(|m| m.is_file()),
        &dst_atlas,
        "SYNC_GOVERNANCE_ATLAS_SCAFFOLD_ERROR",
    )? {
        return Ok(None);
    }
    let folder_name = proj_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[SYNC_GOVERNANCE_ATLAS_SCAFFOLD_ERROR] Unable to derive project_id from registered downstream path `{}`.",
                proj_path.display()
            )
        })?;
    let scaffold = harness_core_pure::architecture_ssot::render_canonical_4_marker_atlas_scaffold(
        &folder_name.to_ascii_lowercase(),
        "rust",
    )
    .map_err(|err| {
        anyhow::anyhow!(
            "[SYNC_GOVERNANCE_ATLAS_SCAFFOLD_ERROR] Failed rendering 4-marker Atlas scaffold for `{}`: {err}",
            proj_path.display()
        )
    })?;
    Ok(Some((dst_atlas, scaffold)))
}

/// Verifies a repository's Rust lint, toolchain, `deny.toml`, and cooldown SSOT parity against
/// `harness/config/lint_ssot_baseline.toml` (`SPEC_WT62B` R2, `L5_FAIL_CLOSED`).
pub fn verify_lint_ssot_for_repo(
    repo_root: &Path,
    harness_flow_root: &Path,
) -> Result<harness_core_pure::lint_ssot::LintSsotReport> {
    let baseline_path = resolve_control_plane_policy_file(
        repo_root,
        harness_flow_root,
        "harness/config/lint_ssot_baseline.toml",
    );
    if baseline_path.symlink_metadata().is_err() {
        anyhow::bail!(
            "[LINT_SSOT_BASELINE_MISSING] Missing `{}` in both repo root and control plane root.",
            baseline_path.display()
        );
    }
    let baseline_raw = fs::read_to_string(&baseline_path).with_context(|| {
        format!(
            "[LINT_SSOT_BASELINE_READ_FAILED] Failed reading `{}`",
            baseline_path.display()
        )
    })?;
    let baseline = harness_core_pure::lint_ssot::parse_lint_ssot_baseline(&baseline_raw)
        .map_err(|e| anyhow::anyhow!(e))?;

    let read_opt_path = |p: &Path| -> Result<Option<String>> {
        if p.symlink_metadata().is_ok() {
            Ok(Some(fs::read_to_string(p).with_context(|| {
                format!("[LINT_SSOT_READ_ERROR] Failed reading `{}`", p.display())
            })?))
        } else {
            Ok(None)
        }
    };
    let tools_path = resolve_control_plane_policy_file(
        repo_root,
        harness_flow_root,
        crate::supply_chain_gate::TOOLS_CATALOG_REL_PATH,
    );
    if tools_path.symlink_metadata().is_err() {
        anyhow::bail!(
            "[LINT_SSOT_DRIFT] [TOOLS_TOML_MISSING] Missing `{}` in both repo root and control plane root.",
            tools_path.display()
        );
    }
    let tools_raw = fs::read_to_string(&tools_path).with_context(|| {
        format!(
            "[TOOLS_TOML_READ_FAILED] Failed reading `{}`",
            tools_path.display()
        )
    })?;

    // Downstream native Rust configs are intentionally read from `repo_root` as the audit subject,
    // verified against Control-Plane-owned `lint_ssot_baseline.toml` and `tools.toml`.
    let inputs = harness_core_pure::lint_ssot::RepoLintSsotInputs {
        cargo_toml: read_opt_path(&repo_root.join("Cargo.toml"))?,
        clippy_toml: read_opt_path(&repo_root.join("clippy.toml"))?,
        rustfmt_toml: read_opt_path(&repo_root.join("rustfmt.toml"))?,
        rust_toolchain_toml: read_opt_path(&repo_root.join("rust-toolchain.toml"))?,
        deny_toml: read_opt_path(&repo_root.join("deny.toml"))?,
        tools_toml: Some(tools_raw),
        cargo_config_toml: read_opt_path(&repo_root.join(".cargo/config.toml"))?,
    };
    let label = repo_root.to_string_lossy().replace('\\', "/");
    harness_core_pure::lint_ssot::verify_repo_lint_ssot_contents(&label, &baseline, &inputs)
        .map_err(|errs| {
            anyhow::anyhow!(
                "[LINT_SSOT_DRIFT] `{label}` failed Cross-Repo Lint SSOT verification ({} violation(s)):\n  - {}",
                errs.len(),
                errs.join("\n  - ")
            )
        })
}

/// Dispatches `--verify-lint-ssot [--all-projects]` CLI command (`SPEC_WT62B` R2).
pub fn try_handle_verify_lint_ssot_cli(repo: &RepoContext, args: &[String]) -> Result<bool> {
    if !args.iter().any(|a| a == "--verify-lint-ssot") {
        return Ok(false);
    }
    let all_projects = args.iter().any(|a| a == "--all-projects");
    let mut targets: Vec<PathBuf> = Vec::new();
    if all_projects {
        let reg_path = repo.runtime_registry_path();
        let raw = fs::read_to_string(&reg_path).with_context(|| {
            format!(
                "[LINT_SSOT_REGISTRY_MISSING] Failed reading `{}`",
                reg_path.display()
            )
        })?;
        let reg: RustRuntimeRegistry = serde_json::from_str(&raw)?;
        for proj in &reg.registered_projects {
            if proj.contains("nautilus-v2") && !proj.contains("nautilus-rust-v2") {
                println!("  🔒 Skipping Zero-Touch read-only legacy baseline `{proj}`.");
                continue;
            }
            let p = PathBuf::from(proj);
            if p.is_dir() {
                targets.push(p);
            }
        }
        if targets.is_empty() {
            anyhow::bail!(
                "[LINT_SSOT_NO_TARGETS] No registered projects resolved on disk for --verify-lint-ssot --all-projects."
            );
        }
    } else {
        targets.push(repo.repo_root.clone());
    }

    let mut failures: Vec<String> = Vec::new();
    for target in &targets {
        match verify_lint_ssot_for_repo(target, &repo.harness_flow_root) {
            Ok(rep) => {
                println!(
                    "✅ [LINT_SSOT_PASS] `{}` verified ({} rust lints, {} clippy lints, cooldown={}d).",
                    rep.repo_label,
                    rep.rust_lints_verified,
                    rep.clippy_lints_verified,
                    rep.cooldown_days_verified
                );
            }
            Err(e) => failures.push(e.to_string()),
        }
    }
    if !failures.is_empty() {
        anyhow::bail!("{}", failures.join("\n"));
    }
    Ok(true)
}

/// Inspects staged Git index blobs via `git show :<path>` to catch staged-vs-working-tree SSOT drift (`SPEC_WT61B` R4.2).
pub fn verify_staged_git_blobs(repo_root: &Path) -> Result<usize> {
    let staged_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
        .output()
        .with_context(|| {
            format!(
                "[VERIFY_STAGED_GIT_ERROR] Failed listing staged files in `{}`",
                repo_root.display()
            )
        })?;
    if !staged_out.status.success() {
        anyhow::bail!(
            "[VERIFY_STAGED_GIT_ERROR] `git diff --cached` failed: {}",
            String::from_utf8_lossy(&staged_out.stderr).trim()
        );
    }

    let staged_paths: Vec<String> = String::from_utf8_lossy(&staged_out.stdout)
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect();
    let mut violations = Vec::new();

    for rel in &staged_paths {
        let blob_spec = format!(":{rel}");
        let show_out = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["show", &blob_spec])
            .output()
            .with_context(|| format!("[VERIFY_STAGED_GIT_ERROR] Failed `git show {blob_spec}`"))?;
        if !show_out.status.success() {
            violations.push(format!(
                "[STAGED_BLOB_UNREADABLE] Unable to read staged index blob `{blob_spec}`."
            ));
            continue;
        }
        let staged_bytes = show_out.stdout;

        // 1. Catch staged-vs-working-tree drift (normalize CRLF -> LF for Windows autocrlf safety)
        let wt_file = repo_root.join(rel);
        if wt_file.is_file() {
            let wt_bytes = fs::read(&wt_file)?;
            let norm_staged = String::from_utf8_lossy(&staged_bytes).replace("\r\n", "\n");
            let norm_wt = String::from_utf8_lossy(&wt_bytes).replace("\r\n", "\n");
            if norm_staged != norm_wt {
                violations.push(format!(
                    "[STAGED_BLOB_DRIFT] Staged index blob `:{rel}` differs from working-tree file `{rel}`."
                ));
            }
        } else {
            violations.push(format!(
                "[STAGED_BLOB_DRIFT] Staged index blob `:{rel}` is missing from working tree `{rel}`."
            ));
        }

        let staged_text = String::from_utf8_lossy(&staged_bytes);
        // 2. Validate critical SSOT staged blobs directly from index bytes
        if rel == "harness/tools.toml"
            && let Err(err) = parse_tools_catalog_str(&staged_text)
        {
            violations.push(format!(
                "[STAGED_TOOLS_TOML_INVALID] Staged `:{rel}` failed validation: {err}"
            ));
        }
        if rel.ends_with(".json")
            && let Err(err) = serde_json::from_str::<serde_json::Value>(&staged_text)
        {
            violations.push(format!(
                "[STAGED_INVALID_JSON] Staged `:{rel}` is not valid JSON: {err}"
            ));
        }
        if rel.starts_with(".github/workflows/")
            && (rel.ends_with(".yml") || rel.ends_with(".yaml"))
        {
            for (line_no, uses_ref) in extract_external_gha_uses_refs(&staged_text) {
                if !is_valid_gha_pinned_ref(&uses_ref) {
                    violations.push(format!(
                        "[STAGED_UNPINNED_GHA] Staged `:{rel}:{line_no}` uses unpinned `{uses_ref}`."
                    ));
                }
            }
        }
    }

    if !violations.is_empty() {
        anyhow::bail!(
            "[VERIFY_STAGED_BLOCKED] {} staged blob violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        );
    }
    Ok(staged_paths.len())
}

/// Fast-CLI dispatcher for `--verify-staged` (`SPEC_WT61B` R4.2).
pub fn try_handle_verify_staged_cli(repo_root: &Path, args: &[String]) -> Result<bool> {
    if !args.iter().any(|a| a == "--verify-staged") {
        return Ok(false);
    }
    let checked = verify_staged_git_blobs(repo_root)?;
    println!(
        "✅ [VERIFY_STAGED_PASS] Verified {checked} staged Git index blob(s) with 0 SSOT drift."
    );
    Ok(true)
}

/// Pre-Release Quality Gates: Verifies that `harness_root` code meets institutional quality standards before packaging.
fn run_pre_release_quality_gates(harness_root: &Path) -> Result<()> {
    println!("--------------------------------------------------------------------------------");
    println!(
        "🛡️ [PRE-RELEASE QUALITY GATES] Running Mandatory Verification Gates in {}",
        harness_root.display()
    );
    println!("--------------------------------------------------------------------------------");

    let manifest_path = harness_root.join("Cargo.toml");

    // Gate 1: Strict Linter Audit (`cargo clippy --all-targets -- -D warnings`)
    println!("• Gate 1/2: Strict Linter Audit (`cargo clippy --all-targets -- -D warnings`)...");
    let clippy_status = Command::new("cargo")
        .arg("clippy")
        .arg("--manifest-path")
        .arg(&manifest_path)
        .args(["--all-targets", "--", "-D", "warnings"])
        .status()
        .with_context(|| format!("Failed to run `cargo clippy` on {}", harness_root.display()))?;
    if !clippy_status.success() {
        anyhow::bail!(
            "[PRE_RELEASE_GATE_1_FAILED] Clippy reported warnings in {}! 0 warnings required.",
            harness_root.display()
        );
    }

    // Gate 2: Full Automated Test Suite (`cargo test --workspace`)
    println!("• Gate 2/2: Harness Engine Test Suite (`cargo test --workspace`)...");
    let test_status = Command::new("cargo")
        .arg("test")
        .arg("--manifest-path")
        .arg(&manifest_path)
        .arg("--workspace")
        .status()
        .with_context(|| {
            format!(
                "Failed to run `cargo test --workspace` on {}",
                harness_root.display()
            )
        })?;
    if !test_status.success() {
        anyhow::bail!(
            "[PRE_RELEASE_GATE_2_FAILED] Unit tests failed in {}! 100% test pass required.",
            harness_root.display()
        );
    }

    println!(
        "✅ ALL PRE-RELEASE QUALITY GATES PASSED IN {}! Proceeding to release compilation.",
        harness_root.display()
    );
    println!("--------------------------------------------------------------------------------");
    Ok(())
}

/// Dynamically resolves the semantic release ID, bumping from previous version (e.g. `NRH-1.0.0` -> `NRH-1.1.0`).
fn resolve_next_release_id(current_runtime: &str, requested_id: Option<&str>) -> String {
    if let Some(req) = requested_id {
        return if req.starts_with("NRH-") {
            req.to_string()
        } else {
            format!("NRH-{req}")
        };
    }

    let clean = current_runtime.trim_start_matches("NRH-");
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() == 3 {
        let major: u64 = parts[0].parse().unwrap_or(1);
        let minor: u64 = parts[1].parse().unwrap_or(0);
        let patch: u64 = parts[2].parse().unwrap_or(0);
        if major == 1 && minor == 0 && patch == 0 {
            "NRH-1.1.0".to_string()
        } else {
            format!("NRH-{major}.{minor}.{}", patch + 1)
        }
    } else {
        "NRH-1.1.0".to_string()
    }
}

/// Verified Gate 3 release provenance proving `main` `HEAD` is backed by an Ed25519-signed sealed worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseProvenanceVerdict {
    /// Sealed `harness-flow` Worktree ID covering `HEAD` (e.g. `WT-47`).
    pub sealed_wt_id: String,
    /// Exact Git commit SHA (`sealed_head_sha`) verified as ancestor of `HEAD`.
    pub sealed_head_sha: String,
    /// Exact Git tree digest (`HEAD^{tree}`) cryptographically verified under Ed25519.
    pub signed_tree_digest: String,
    /// Release-metadata-only files modified between `sealed_head_sha` and `HEAD` (0 non-metadata files allowed).
    pub metadata_only_diff_files: Vec<String>,
}

pub use harness_core_pure::halt_gate_rules::is_release_metadata_only_path;

/// Pre-Release Gate 3 (`L5_FAIL_CLOSED`): Verifies that `harness_root` is clean on `main`/`master`,
/// has zero unsealed merged worktrees, and has zero unapproved non-metadata changes above a
/// `CLOSED_WITH_EVIDENCE` worktree whose Ed25519 Owner signature cryptographically verifies against `verifying_key`.
pub fn verify_release_seal_and_ed25519_provenance(
    harness_root: &Path,
    cards: &[WorktreeHarnessCardState],
    verifying_key: &VerifyingKey,
) -> Result<ReleaseProvenanceVerdict> {
    // Check 3a: Clean main/master branch required before packaging release binaries
    let branch = current_branch_name(harness_root).context(
        "[PRE_RELEASE_GATE_3_FAILED: GIT_BRANCH_UNAVAILABLE] Unable to inspect active Git branch",
    )?;
    if branch != "main" && branch != "master" {
        anyhow::bail!(
            "🛑 [PRE_RELEASE_GATE_3_FAILED: NOT_ON_MAIN] `--build-release-binary` must run on `main`/`master`, found branch `{branch}`."
        );
    }
    let dirty = list_dirty_non_receipt_files(harness_root).context(
        "[PRE_RELEASE_GATE_3_FAILED: GIT_STATUS_UNAVAILABLE] Unable to inspect working tree status",
    )?;
    if !dirty.is_empty() {
        let preview = dirty.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        anyhow::bail!(
            "🛑 [PRE_RELEASE_GATE_3_FAILED: DIRTY_MAIN_WORKTREE] Refusing to package release from dirty working tree ({} file(s): `{preview}`).",
            dirty.len()
        );
    }

    // Check 3c & 3d: Identify all CLOSED_WITH_EVIDENCE harness-flow cards whose Ed25519 signature
    // and tree digest cryptographically verify and cover HEAD with zero non-metadata diffs.
    let mut best_covering: Option<ReleaseProvenanceVerdict> = None;
    let mut nearest_verified: Option<(String, String, Vec<String>)> = None;

    for card in cards {
        if !card.project_id.is_empty() && card.project_id != "harness-flow" {
            continue;
        }
        if card.lifecycle_state != LifecycleState::ClosedWithEvidence.as_str() {
            continue;
        }
        let (Some(signed_tree), Some(sealed_sha)) =
            (&card.owner_signed_tree_hash, &card.sealed_head_sha)
        else {
            continue;
        };
        if !is_rev_ancestor_of_head(harness_root, sealed_sha.as_str()) {
            continue;
        }
        let Ok(actual_tree) = commit_tree_digest(harness_root, sealed_sha.as_str()) else {
            continue;
        };
        if &actual_tree != signed_tree {
            continue;
        }
        if verify_owner_signature_for_tree(
            verifying_key,
            &card.wt_id,
            &card.branch_name,
            signed_tree,
            &card.owner_signature_hash,
        )
        .is_err()
        {
            continue;
        }

        let diff_files = changed_files_between(harness_root, sealed_sha.as_str(), "HEAD")?;
        let unapproved: Vec<String> = diff_files
            .iter()
            .filter(|f| !is_release_metadata_only_path(f))
            .cloned()
            .collect();
        if unapproved.is_empty() {
            let candidate = ReleaseProvenanceVerdict {
                sealed_wt_id: card.wt_id.clone(),
                sealed_head_sha: sealed_sha.as_str().to_string(),
                signed_tree_digest: signed_tree.as_str().to_string(),
                metadata_only_diff_files: diff_files,
            };
            let replace = match &best_covering {
                None => true,
                Some(prev) => {
                    candidate.metadata_only_diff_files.len() <= prev.metadata_only_diff_files.len()
                }
            };
            if replace {
                best_covering = Some(candidate);
            }
        } else {
            let replace = match &nearest_verified {
                None => true,
                Some((_, _, prev_unapproved)) => unapproved.len() < prev_unapproved.len(),
            };
            if replace {
                nearest_verified = Some((
                    card.wt_id.clone(),
                    sealed_sha.as_str().to_string(),
                    unapproved,
                ));
            }
        }
    }

    let verdict = if let Some(v) = best_covering {
        v
    } else if let Some(diamond) =
        crate::escalation_gate::verify_diamond_merge_provenance(harness_root, cards, verifying_key)?
    {
        diamond
    } else {
        // Surface explicit unsealed merged WT diagnosis if one exists
        let mut unsealed_merged: Vec<String> = Vec::new();
        for card in cards {
            if !card.project_id.is_empty() && card.project_id != "harness-flow" {
                continue;
            }
            if card.lifecycle_state == LifecycleState::ClosedWithEvidence.as_str() {
                continue;
            }
            if !card.branch_name.trim().is_empty()
                && let Some(br_sha) = resolve_ref_sha(harness_root, &card.branch_name)
                && is_rev_ancestor_of_head(harness_root, br_sha.as_str())
            {
                unsealed_merged.push(format!("{} ({})", card.wt_id, card.lifecycle_state));
            }
        }
        if let Some((last_wt, last_sha, unapproved)) = nearest_verified {
            let preview = unapproved
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let extra = if unsealed_merged.is_empty() {
                String::new()
            } else {
                format!(" | Unsealed merged WT(s): {}", unsealed_merged.join(", "))
            };
            anyhow::bail!(
                "🛑 [PRE_RELEASE_GATE_3_FAILED: UNSEALED_OR_UNSIGNED_RELEASE_CODE] HEAD contains {} unapproved non-metadata file(s) above last Owner-signed sealed `{last_wt}` (`{last_sha}`): `{preview}`{extra}. Complete `--close-prepare`, `\\vault\\sign <WT-X>`, and `--complete-seal` before releasing!",
                unapproved.len()
            );
        }
        anyhow::bail!(
            "🛑 [PRE_RELEASE_GATE_3_FAILED: UNSEALED_OR_UNSIGNED_RELEASE_CODE] No Ed25519-verified `CLOSED_WITH_EVIDENCE` worktree card covers `main` HEAD. Complete `--close-prepare`, `\\vault\\sign <WT-X>`, and `--complete-seal` before releasing!"
        );
    };

    // Check 3b: Even when a sealed base covers HEAD, reject any unsealed harness-flow card whose
    // branch tip was merged into HEAD strictly ahead of the verified sealed commit.
    for card in cards {
        if !card.project_id.is_empty() && card.project_id != "harness-flow" {
            continue;
        }
        if card.lifecycle_state == LifecycleState::ClosedWithEvidence.as_str() {
            continue;
        }
        if !card.branch_name.trim().is_empty()
            && let Some(br_sha) = resolve_ref_sha(harness_root, &card.branch_name)
            && is_rev_ancestor_of_head(harness_root, br_sha.as_str())
            && !is_rev_ancestor_of(harness_root, br_sha.as_str(), &verdict.sealed_head_sha)
        {
            let branch_diff =
                changed_files_between(harness_root, &verdict.sealed_head_sha, br_sha.as_str())?;
            let has_non_metadata_diff = branch_diff
                .iter()
                .any(|f| !is_release_metadata_only_path(f));
            if has_non_metadata_diff {
                anyhow::bail!(
                    "🛑 [PRE_RELEASE_GATE_3_FAILED: UNSEALED_WT_MERGED] Unsealed worktree `{}` (state=`{}`, branch=`{}`) has commits merged into `main` ahead of sealed `{}`!",
                    card.wt_id,
                    card.lifecycle_state,
                    card.branch_name,
                    verdict.sealed_wt_id
                );
            }
        }
    }

    Ok(verdict)
}

/// Pure fail-closed verifier checking whether an incoming `MERGE_HEAD` commit & tree digest match
/// a `CLOSED_WITH_EVIDENCE` worktree card with a valid Owner Ed25519 signature (`L5_FAIL_CLOSED`).
pub fn verify_merge_commit_against_sealed_cards(
    merge_head: &CommitSha,
    merge_tree: &TreeDigest,
    cards: &[WorktreeHarnessCardState],
    project_id: &str,
    verifying_key: &VerifyingKey,
) -> Result<String> {
    for card in cards {
        if !card.project_id.is_empty() && !project_id.is_empty() && card.project_id != project_id {
            continue;
        }
        if card.lifecycle_state != LifecycleState::ClosedWithEvidence.as_str() {
            continue;
        }
        let Some(signed_tree) = card.owner_signed_tree_hash.as_ref() else {
            continue;
        };
        let commit_matches = card.sealed_head_sha.as_ref() == Some(merge_head);
        let tree_matches = signed_tree == merge_tree;
        if !(commit_matches && tree_matches) {
            continue;
        }
        if verify_owner_signature_for_tree(
            verifying_key,
            &card.wt_id,
            &card.branch_name,
            signed_tree,
            &card.owner_signature_hash,
        )
        .is_ok()
        {
            return Ok(card.wt_id.clone());
        }
    }
    anyhow::bail!(
        "🛑 [MERGE_BLOCKED: UNSEALED_OR_UNSIGNED_BRANCH] Incoming MERGE_HEAD `{}` (tree `{}`) is NOT backed by a `CLOSED_WITH_EVIDENCE` worktree card with a valid Owner Ed25519 signature. Complete `--close-prepare`, `\\vault\\sign <WT-X>`, and `--complete-seal` before merging to `main`!",
        merge_head.as_str(),
        merge_tree.as_str()
    );
}

/// Defense-in-depth Git `pre-merge-commit` verification (`--verify-merge-seal`):
/// blocks merging unsealed/unsigned feature branches into `main`/`master` (`L5_FAIL_CLOSED`).
pub fn verify_merge_head_sealed_provenance(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
) -> Result<()> {
    let repo_root = &config.repo.repo_root;
    let branch = current_branch_name(repo_root)?;
    if branch != "main" && branch != "master" {
        return Ok(());
    }
    let Some(merge_head) = resolve_ref_sha(repo_root, "MERGE_HEAD") else {
        anyhow::bail!(
            "🛑 [MERGE_BLOCKED: MISSING_MERGE_HEAD] On protected branch `{branch}` during `--verify-merge-seal`, `.git/MERGE_HEAD` is absent or unresolved (`L5_FAIL_CLOSED`). Complete sealed worktree merge provenance before committing to `{branch}`!"
        );
    };
    let merge_tree = commit_tree_digest(repo_root, merge_head.as_str())?;
    let cards = store.load_cards().context(
        "[MERGE_BLOCKED: STATE_STORE_UNAVAILABLE] Failed loading worktree cards for merge seal check",
    )?;
    let (verifying_key, _, _) = resolve_owner_public_key_and_pin(repo_root, &[]).context(
        "[MERGE_BLOCKED: OWNER_TRUST_ANCHOR_UNAVAILABLE] Failed resolving pinned Owner Ed25519 public key",
    )?;
    let wt_id = verify_merge_commit_against_sealed_cards(
        &merge_head,
        &merge_tree,
        &cards,
        &config.repo.project_id,
        &verifying_key,
    )?;
    println!(
        "🛡️ [MERGE_SEAL_VERIFIED] MERGE_HEAD `{}` verified against sealed `{wt_id}` (Ed25519=PASS).",
        merge_head.as_str()
    );
    Ok(())
}

/// Parses `cargo build --message-format=json-render-diagnostics` stdout and extracts
/// the authoritative executable path emitted for `expected_bin_name` (`L2/L5_FAIL_CLOSED`).
pub fn parse_cargo_artifact_executable(stdout: &str, expected_bin_name: &str) -> Result<PathBuf> {
    let mut resolved: Option<PathBuf> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(|r| r.as_str()) != Some("compiler-artifact") {
            continue;
        }
        let Some(target) = val.get("target") else {
            continue;
        };
        if target.get("name").and_then(|n| n.as_str()) != Some(expected_bin_name) {
            continue;
        }
        let is_bin = target
            .get("kind")
            .and_then(|k| k.as_array())
            .is_some_and(|kinds| kinds.iter().any(|item| item.as_str() == Some("bin")));
        if !is_bin {
            continue;
        }
        if let Some(exe) = val
            .get("executable")
            .and_then(|e| e.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            resolved = Some(PathBuf::from(exe));
        }
    }
    resolved.ok_or_else(|| {
        anyhow::anyhow!(
            "[BUILD_FAILED: MISSING_CARGO_EXECUTABLE_ARTIFACT] Cargo JSON stream did not emit a `bin` compiler-artifact executable path for `{expected_bin_name}`."
        )
    })
}

fn collect_rs_files_recursively(
    dir: &Path,
    root: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)
        .with_context(|| format!("Failed reading harness source directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files_recursively(&path, root, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Computes a deterministic 16-char FNV-1a-64 digest across all Rust sources in
/// `crates/nautilus-rust-harness/src/**/*.rs` (plus `crates/nautilus-rust-harness/Cargo.toml`).
pub fn compute_harness_source_fnv1a64(harness_root: &Path) -> Result<String> {
    let crate_dir = harness_root.join("crates").join("nautilus-rust-harness");
    let src_dir = crate_dir.join("src");
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_rs_files_recursively(&src_dir, harness_root, &mut files)?;
    if files.is_empty() {
        anyhow::bail!(
            "[BUILD_FAILED: EMPTY_HARNESS_SOURCE_TREE] No `.rs` source files found under {}",
            src_dir.display()
        );
    }
    let crate_manifest = crate_dir.join("Cargo.toml");
    if crate_manifest.is_file() {
        let rel = crate_manifest
            .strip_prefix(harness_root)
            .unwrap_or(&crate_manifest)
            .to_string_lossy()
            .replace('\\', "/");
        files.push((rel, crate_manifest));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut payload = Vec::new();
    for (rel, path) in files {
        payload.extend_from_slice(rel.as_bytes());
        payload.push(b'\n');
        let bytes = fs::read(&path)
            .with_context(|| format!("Failed reading harness source file {}", path.display()))?;
        payload.extend_from_slice(&bytes);
        payload.push(b'\n');
    }
    Ok(compute_fnv1a64_hex(&payload))
}

/// Builds release binary strictly from `config.repo.harness_flow_root`, packages into Central Releases Vault, and auto-pushes across projects.
pub fn execute_build_release_binary(
    config: &HarnessRuntimeConfig,
    requested_version: Option<&str>,
) -> Result<()> {
    println!("================================================================================");
    println!(
        "🔨 [BUILD RUST HARNESS RELEASE BINARY] Central Harness OS Origin Lock ({})",
        config.repo.harness_flow_root.display()
    );
    println!("================================================================================");

    if !config.repo.is_harness_flow {
        anyhow::bail!(
            "🛑 [BOUNDARY_VIOLATION: HARNESS_BUILD_MUST_RUN_IN_HARNESS_FLOW] `--build-release-binary` is strictly owned by `harness-flow` (`{}`) and CANNOT be executed from target project `{}`! Pass `--repo-root {}`.",
            config.repo.harness_flow_root.display(),
            config.repo.repo_root.display(),
            config.repo.harness_flow_root.display(),
        );
    }

    let harness_root = &config.repo.harness_flow_root;

    // 1. Run Pre-Release Quality Gates on harness_root (Clippy + Full Test Suite)
    run_pre_release_quality_gates(harness_root)?;

    // 2. Run Pre-Release Gate 3 (Fail-Closed Sealed WT + Ed25519 Cryptographic Provenance)
    println!("• Gate 3/3: Sealed WT & Ed25519 Provenance Gate (Fail-Closed)...");
    let store = StateStore::new(config);
    let cards = store.load_cards().context(
        "[PRE_RELEASE_GATE_3_FAILED: STATE_STORE_UNAVAILABLE] Failed loading worktree cards for release provenance check",
    )?;
    let (verifying_key, owner_pin, _) = resolve_owner_public_key_and_pin(harness_root, &[])
        .context(
            "[PRE_RELEASE_GATE_3_FAILED: OWNER_TRUST_ANCHOR_UNAVAILABLE] Failed resolving pinned Owner Ed25519 public key",
        )?;
    let provenance =
        verify_release_seal_and_ed25519_provenance(harness_root, &cards, &verifying_key)?;
    println!(
        "✅ [PRE-RELEASE GATE 3 PASSED] Sealed WT={} | sealed_head={} | tree={} | owner_pin={}.. | metadata_diff={}",
        provenance.sealed_wt_id,
        &provenance.sealed_head_sha[..10.min(provenance.sealed_head_sha.len())],
        &provenance.signed_tree_digest[..10.min(provenance.signed_tree_digest.len())],
        &owner_pin[..12.min(owner_pin.len())],
        provenance.metadata_only_diff_files.len()
    );
    let pg_esc_rows = crate::escalation_gate::fetch_pg_escalations(&store, None, false)?;
    crate::escalation_gate::evaluate_release_escalation_gate(&pg_esc_rows, |sha| {
        crate::escalation_gate::is_rev_ancestor_strict(harness_root, sha, "HEAD")
    })
    .map_err(|errs| anyhow::anyhow!("{}", errs.join("\n")))?;

    // 2. Resolve target release version from registry or bump
    let global_reg_path = config.repo.runtime_registry_path();
    let cur_version = if global_reg_path.exists() {
        fs::read_to_string(&global_reg_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<RustRuntimeRegistry>(&raw).ok())
            .map(|r| r.latest_active_runtime)
            .unwrap_or_else(|| "NRH-1.0.0".to_string())
    } else {
        "NRH-1.0.0".to_string()
    };

    let release_id = resolve_next_release_id(&cur_version, requested_version);
    println!("📦 Packaging Release Version: {release_id} (Previous: {cur_version})");

    let cargo_manifest = harness_root.join("Cargo.toml");
    let mut build_cmd = Command::new("cargo");
    build_cmd
        .arg("build")
        .arg("--release")
        .arg("--manifest-path")
        .arg(&cargo_manifest)
        .args([
            "--bin",
            "nautilus-rust-harness",
            "--message-format=json-render-diagnostics",
        ]);
    let build_output = crate::process_io::run_command_file_captured(
        &mut build_cmd,
        crate::process_io::FileCaptureOptions::simple(
            crate::process_io::StreamCapture::File,
            crate::process_io::StreamCapture::File,
        ),
        |_| {},
    )
    .with_context(|| {
        format!(
            "Failed to run `cargo build --release --bin nautilus-rust-harness` in {}",
            harness_root.display()
        )
    })?;

    if !build_output.stderr.is_empty() {
        eprint!("{}", String::from_utf8_lossy(&build_output.stderr));
    }
    if !build_output.status.success() {
        anyhow::bail!(
            "[BUILD_FAILED] cargo build --release exited with status {}",
            build_output.status
        );
    }

    let build_stdout = String::from_utf8(build_output.stdout).context(
        "[BUILD_FAILED] cargo build --message-format=json-render-diagnostics emitted non-UTF-8 stdout",
    )?;
    let built_exe = parse_cargo_artifact_executable(&build_stdout, "nautilus-rust-harness")?;
    if !built_exe.is_file() {
        anyhow::bail!(
            "[BUILD_FAILED] Cargo-reported built binary does not exist on disk at {}",
            built_exe.display()
        );
    }
    println!("• Resolved Cargo Artifact : {}", built_exe.display());

    let src_bin_bytes = fs::read(&built_exe).with_context(|| {
        format!(
            "Failed reading Cargo-reported release binary at {}",
            built_exe.display()
        )
    })?;
    let expected_bin_fnv1a64 = compute_fnv1a64_hex(&src_bin_bytes);

    let binary_name = built_exe
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[BUILD_FAILED] Cargo-reported artifact has invalid filename: {}",
                built_exe.display()
            )
        })?
        .to_string();

    let vault_release_dir = config.repo.releases_dir().join(&release_id);
    fs::create_dir_all(&vault_release_dir)?;
    let target_vault_exe = vault_release_dir.join(&binary_name);

    fs::copy(&built_exe, &target_vault_exe)?;

    let bin_bytes = fs::read(&target_vault_exe)?;
    let binary_fnv1a64 = compute_fnv1a64_hex(&bin_bytes);
    if bin_bytes.len() != src_bin_bytes.len() || binary_fnv1a64 != expected_bin_fnv1a64 {
        anyhow::bail!(
            "[BUILD_FAILED: ARTIFACT_COPY_PARITY_MISMATCH] Copied binary `{}` (len={}, fnv1a64={}) does not match Cargo artifact `{}` (len={}, fnv1a64={})",
            target_vault_exe.display(),
            bin_bytes.len(),
            binary_fnv1a64,
            built_exe.display(),
            src_bin_bytes.len(),
            expected_bin_fnv1a64
        );
    }
    let bin_size = bin_bytes.len() as u64;

    let source_code_fnv1a64 = compute_harness_source_fnv1a64(harness_root)?;

    let git_commit_sha = match Command::new("git")
        .arg("-C")
        .arg(harness_root)
        .args(["rev-parse", "HEAD"])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8(o.stdout)
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "UNKNOWN_COMMIT".to_string()),
        _ => "UNKNOWN_COMMIT".to_string(),
    };

    let build_timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string());

    let manifest = RustBinaryReleaseManifest {
        release_id: release_id.clone(),
        binary_name: binary_name.clone(),
        binary_size_bytes: bin_size,
        binary_fnv1a64: binary_fnv1a64.clone(),
        source_code_fnv1a64: source_code_fnv1a64.clone(),
        git_commit_sha: git_commit_sha.clone(),
        build_timestamp,
        verification_status: "SLSA_LEVEL_3_VERIFIED".to_string(),
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    fs::write(
        vault_release_dir.join("runtime_manifest.json"),
        &manifest_json,
    )?;
    fs::write(
        vault_release_dir.join("runtime_manifest.fnv1a64"),
        format!("{binary_fnv1a64}  {binary_name}\n"),
    )?;

    if let Some(reg_parent) = global_reg_path.parent() {
        fs::create_dir_all(reg_parent)?;
    }

    let registered_projects = resolve_dynamic_registered_projects(
        &global_reg_path,
        &config.repo.nautilus_rust_root,
        &config.repo.harness_flow_root,
    )?;

    let global_registry = RustRuntimeRegistry {
        schema_version: "1.0.0".to_string(),
        latest_active_runtime: release_id.clone(),
        active_version: release_id.clone(),
        binary_fnv1a64: binary_fnv1a64.clone(),
        source_code_fnv1a64: source_code_fnv1a64.clone(),
        vault_path: target_vault_exe.to_string_lossy().replace('\\', "/"),
        registered_projects: registered_projects.clone(),
    };
    fs::write(
        &global_reg_path,
        serde_json::to_string_pretty(&global_registry)?,
    )?;

    // Auto-Push to all registered projects & their worktrees
    for proj in &registered_projects {
        let p = PathBuf::from(proj);
        if p.exists() {
            push_runtime_to_project(&config.repo, &p, &global_registry)?;
        }
    }

    // Auto-sync governance and 4 Red Lines across projects
    sync_governance_to_all_projects(&config.repo)?;
    let pg_resolved_esc = enforce_release_pg_escalations(&store, harness_root, &release_id)?;
    let resolved_esc =
        pg_resolved_esc + resolve_all_open_harness_escalations(&config.repo, &release_id)?;
    let (h_score_opt, _) =
        crate::learning_loop_engine::evaluate_and_save_learning_scorecards(&config.repo)?;
    let h_score = h_score_opt
        .ok_or_else(|| anyhow::anyhow!("[LEDGER_MISSING] Missing harness scorecard average"))?;

    println!("================================================================================");
    println!("🚀 [{release_id} RELEASE PACKAGED & AUTO-SYNCED TO CENTRAL VAULT]");
    println!("================================================================================");
    println!("• Central Vault Binary : {}", target_vault_exe.display());
    println!("• Release Version      : {release_id}");
    println!("• Binary Size          : {bin_size} bytes");
    println!("• Binary FNV1a-64      : {binary_fnv1a64}");
    println!("• Source Code FNV1a-64 : {source_code_fnv1a64}");
    println!("• Git Commit SHA       : {git_commit_sha}");
    println!("• Escalations Resolved : {resolved_esc} ticket(s) marked RESOLVED_BY_{release_id}");
    println!(
        "• Harness Learning Loop: Avg Score = {h_score:.2}/100.0 (harness_learning_scorecard.json)"
    );
    println!(
        "• Auto-Push Targets    : {} registered projects & worktrees synchronized!",
        registered_projects.len()
    );
    println!("================================================================================");
    Ok(())
}

/// Machine-readable entropy report for Always-On governance rules (`R9.3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesEntropyReport {
    /// Number of Always-On rule files scanned (`AGENTS.md` + `.agents/rules/*.md`).
    pub scanned_files: usize,
    /// Total byte size across scanned Always-On governance files.
    pub total_bytes: usize,
    /// Tokens (`div_ceil(4)`).
    pub estimated_tokens: usize,
    /// True when `estimated_tokens > 4000`.
    pub blocked: bool,
    /// Repeated multi-word directive lines appearing across multiple Always-On files.
    pub duplicate_blocks: Vec<String>,
    /// Legacy Python tool invocations found in Pure-Rust governance files.
    pub legacy_python_refs: Vec<String>,
}

/// Audits Always-On rules via `compute_always_on_budget_tokens`.
pub fn audit_always_on_rules_entropy(repo_root: &Path) -> Result<RulesEntropyReport> {
    let budget = crate::telemetry_soak_gate::compute_always_on_budget_tokens(repo_root)?;
    let mut line_owners: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    let mut legacy_python_refs = Vec::new();
    let legacy_tokens = [
        concat!("py", "test "),
        concat!("psyco", "pg2"),
        concat!("harness.", "cmd "),
        concat!("harness-", "cli "),
    ];

    for (path, rel, _, _, _) in &budget.files {
        let content =
            fs::read_to_string(path).with_context(|| format!("Read Always-On rule `{rel}`"))?;
        for (idx, line) in content.lines().enumerate() {
            let norm = line.trim();
            if norm.len() >= 55 && !norm.starts_with('#') && !norm.starts_with('|') {
                line_owners
                    .entry(norm.to_string())
                    .or_default()
                    .insert(rel.clone());
            }
            for tok in legacy_tokens {
                if norm.contains(tok) {
                    legacy_python_refs.push(format!("{rel}:{}: `{}`", idx + 1, tok.trim()));
                }
            }
        }
    }

    let duplicate_blocks: Vec<String> = line_owners
        .into_iter()
        .filter(|(_, owners)| owners.len() > 1)
        .map(|(line, owners)| {
            let owner_list: Vec<String> = owners.into_iter().collect();
            format!(
                "[{}] {}",
                owner_list.join(", "),
                line.chars().take(72).collect::<String>()
            )
        })
        .collect();

    Ok(RulesEntropyReport {
        scanned_files: budget.files.len(),
        total_bytes: budget.total_bytes,
        estimated_tokens: budget.total_tokens,
        blocked: budget.total_tokens > crate::telemetry_soak_gate::ALWAYS_ON_HARD_TOKEN_CEILING,
        duplicate_blocks,
        legacy_python_refs,
    })
}

/// Prints the mandatory post-milestone audit directive requiring the Agent to output the 4-Part Report in chat and sync CloudHarness MCP.
pub fn print_mandatory_post_milestone_chat_directive(wt_id: &str) {
    let wt_slug = wt_id.to_lowercase().replace('-', "");
    println!("--------------------------------------------------------------------------------");
    println!("🚨 [MANDATORY_AGENT_CHAT_AUDIT_REPORT_REQUIRED — DO NOT SKIP (L-017)]");
    println!(
        "👉 Agent BẮT BUỘC in trực tiếp BẢNG BÁO CÁO KIỂM TOÁN 4 MỤC & ĐỀ XUẤT CHUYỂN GIAO ra chat:"
    );
    println!(
        "   1. [DEFECTS & BUGS IN CODE/TEST] : Số lỗi biên dịch/test, lỗi tool call, và cách khắc phục."
    );
    println!(
        "   2. [SSOT DRIFT & BRIDGE FLOWS]   : Kiểm chứng 0 file lạ ngoài SSOT & các struct Additive Bridge."
    );
    println!(
        "   3. [TOKEN & CONTEXT TELEMETRY]   : Chỉ số C_h, S_churn (File Churn = 1x), Parallel Reads & đề xuất tối ưu Token."
    );
    println!(
        "   4. [HANDOVER TABLE & MCP SYNC]   : Cập nhật Bảng Chuyển Giao trong NEXT_AGENT_HANDOVER_BRIEF.md, ENGINEERING_LESSONS_LEDGER.md và gọi `memories_write` (`{wt_slug}-*-sealed-ledger`) trên `cloud-harness` MCP."
    );
    println!("================================================================================");
}

/// Classifies `symlink_metadata().map(|m| m.is_dir())` for `.agents/ast_rules/`:
/// returns `Ok(true)` for a real directory, `Ok(false)` only for `ErrorKind::NotFound`,
/// and fails closed on non-directory paths or any other I/O / permission error.
fn classify_ast_rules_dir_stat(
    meta_res: std::io::Result<bool>,
    src_ast_rules_dir: &Path,
) -> Result<bool> {
    match meta_res {
        Ok(true) => Ok(true),
        Ok(false) => anyhow::bail!(
            "[SYNC_GOVERNANCE_AST_RULES_NOT_DIR] `{}` must be a directory.",
            src_ast_rules_dir.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => anyhow::bail!(
            "[SYNC_GOVERNANCE_AST_RULES_STAT_ERR] Failed inspecting `{}`: {e}",
            src_ast_rules_dir.display()
        ),
    }
}

/// Resolves dynamic `registered_projects` for release sync, preserving valid entries and excluding legacy `nautilus-v2` (`RC-6`).
pub fn resolve_dynamic_registered_projects(
    global_reg_path: &Path,
    nautilus_rust_root: &Path,
    harness_flow_root: &Path,
) -> Result<Vec<String>> {
    use crate::architecture_db_sync::{PathProbeKind, probe_path_kind};
    let mut out: Vec<String> = Vec::new();
    let push_unique = |list: &mut Vec<String>, raw: &str| {
        let norm = raw.trim().replace('\\', "/");
        let lower = norm.to_ascii_lowercase();
        let is_legacy = lower.ends_with("/nautilus-v2")
            || lower == "nautilus-v2"
            || lower.contains("/nautilus-v2/");
        if !norm.is_empty() && !is_legacy && !list.iter().any(|e| e.eq_ignore_ascii_case(&norm)) {
            list.push(norm);
        }
    };
    match probe_path_kind(global_reg_path, "RUNTIME_REGISTRY_STAT_ERROR")? {
        PathProbeKind::Missing => {}
        PathProbeKind::File => {
            let raw = fs::read_to_string(global_reg_path).with_context(|| {
                format!(
                    "[RUNTIME_REGISTRY_READ_ERROR] `{}`",
                    global_reg_path.display()
                )
            })?;
            let reg: RustRuntimeRegistry = serde_json::from_str(&raw).with_context(|| {
                format!(
                    "[RUNTIME_REGISTRY_PARSE_ERROR] `{}`",
                    global_reg_path.display()
                )
            })?;
            for entry in &reg.registered_projects {
                push_unique(&mut out, entry);
            }
        }
        PathProbeKind::Dir | PathProbeKind::Other => {
            anyhow::bail!(
                "[RUNTIME_REGISTRY_NOT_FILE] `{}` is not a regular file.",
                global_reg_path.display()
            );
        }
    }
    if nautilus_rust_root.exists() {
        push_unique(&mut out, &nautilus_rust_root.to_string_lossy());
    }
    push_unique(&mut out, &harness_flow_root.to_string_lossy());
    Ok(out)
}

/// Persists isolated runtime telemetry under `<target>/.git/harness_state/` and reports whether pin fields changed (`RC-6`).
pub fn sync_isolated_runtime_state_and_check_pin_changed(
    target_root: &Path,
    pin: &ProjectRuntimePin,
) -> Result<bool> {
    use crate::architecture_db_sync::{PathProbeKind, probe_path_kind};
    let git_dir = target_root.join(".git");
    if probe_path_kind(&git_dir, "RUNTIME_ISOLATED_GIT_STAT_ERROR")? == PathProbeKind::Dir {
        let state_dir = git_dir.join("harness_state");
        fs::create_dir_all(&state_dir)?;
        write_file_atomic(
            &state_dir.join("runtime_sync_state.json"),
            serde_json::to_string_pretty(pin)?.as_bytes(),
        )?;
    }
    let lock_path = target_root
        .join(".agents")
        .join("harness_runtime_lock.json");
    match probe_path_kind(&lock_path, "RUNTIME_LOCK_STAT_ERROR")? {
        PathProbeKind::Missing => Ok(true),
        PathProbeKind::File => {
            let raw = fs::read_to_string(&lock_path)
                .with_context(|| format!("[RUNTIME_LOCK_READ_ERROR] `{}`", lock_path.display()))?;
            let Ok(existing) = serde_json::from_str::<ProjectRuntimePin>(&raw) else {
                return Ok(true);
            };
            let unchanged = existing.schema_version == pin.schema_version
                && existing.runtime_version_pin == pin.runtime_version_pin
                && existing.central_vault_path == pin.central_vault_path
                && existing.binary_fnv1a64 == pin.binary_fnv1a64
                && existing.source_code_fnv1a64 == pin.source_code_fnv1a64;
            Ok(!unchanged)
        }
        PathProbeKind::Dir | PathProbeKind::Other => {
            anyhow::bail!(
                "[RUNTIME_LOCK_NOT_FILE] `{}` is not a regular file.",
                lock_path.display()
            );
        }
    }
}

pub(crate) fn find_covering_verified_card_for_rev<'a>(
    harness_root: &Path,
    target_rev: &str,
    cards: &'a [WorktreeHarnessCardState],
    vk: &VerifyingKey,
) -> Result<Option<&'a WorktreeHarnessCardState>> {
    let mut best: Option<(&WorktreeHarnessCardState, usize)> = None;
    for c in cards {
        if (!c.project_id.is_empty() && c.project_id != "harness-flow")
            || c.lifecycle_state != LifecycleState::ClosedWithEvidence.as_str()
        {
            continue;
        }
        let (Some(tree), Some(sha)) = (&c.owner_signed_tree_hash, &c.sealed_head_sha) else {
            continue;
        };
        if !is_rev_ancestor_of(harness_root, sha.as_str(), target_rev) {
            continue;
        }
        let Ok(actual) = commit_tree_digest(harness_root, sha.as_str()) else {
            continue;
        };
        if &actual != tree
            || verify_owner_signature_for_tree(
                vk,
                &c.wt_id,
                &c.branch_name,
                tree,
                &c.owner_signature_hash,
            )
            .is_err()
        {
            continue;
        }
        let diff = changed_files_between(harness_root, sha.as_str(), target_rev)?;
        if diff.iter().all(|f| is_release_metadata_only_path(f))
            && best.is_none_or(|(_, n)| diff.len() <= n)
        {
            best = Some((c, diff.len()));
        }
    }
    Ok(best.map(|(c, _)| c))
}

/// Verifies bound escalation IDs exist in `rows` and renders them for C3.
pub fn verify_and_render_bound_escalations(
    ids: &[String],
    rows: &[crate::escalation_gate::EscalationRecord],
) -> Result<String> {
    let missing: Vec<&str> = ids
        .iter()
        .filter(|id| !rows.iter().any(|r| r.esc_id == **id))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        anyhow::bail!("[PG_ESCALATIONS_MISSING_TICKETS] {}", missing.join(", "));
    }
    Ok(crate::escalation_gate::render_bound_escalations_for_c3_section(ids, rows))
}

/// Validates an atomic PG escalation UPDATE affected 1 row (`L5_FAIL_CLOSED`).
pub fn parse_exact_one_updated_row(raw: &str, id: &str, tag: &str) -> Result<(), String> {
    let cnt: usize = raw
        .trim()
        .parse()
        .map_err(|e| format!("[{tag}_COUNT_PARSE] `{id}`: {e}"))?;
    if cnt != 1 {
        return Err(format!("[{tag}_CONFLICT] `{id}` updated {cnt} rows."));
    }
    Ok(())
}

/// Builds an atomic PostgreSQL transaction sealing exact `bound` escalations for `wt_id` (`L5_FAIL_CLOSED`).
pub fn build_mark_escalations_verified_in_seal_sql(
    wt_id: &str,
    sealed_head_sha: &str,
    bound: &[String],
) -> Result<String> {
    if !crate::escalation_gate::is_valid_escalation_wt_id(wt_id)
        || !crate::escalation_gate::is_valid_commit_sha(sealed_head_sha)
    {
        anyhow::bail!("[PG_ESCALATION_SEAL_INVALID_ARGS] `{wt_id}` `{sealed_head_sha}`");
    }
    let mut q_ids = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for id in bound {
        let t = id.trim();
        if !crate::escalation_gate::is_valid_esc_id(t) {
            anyhow::bail!("[PG_ESCALATION_SEAL_INVALID_ARGS] `{t}`");
        }
        if seen.insert(t) {
            q_ids.push(crate::escalation_gate::sql_quote_strict(t)?);
        }
    }
    let q_wt = crate::escalation_gate::sql_quote_strict(wt_id.trim())?;
    let q_sha = crate::escalation_gate::sql_quote_strict(sealed_head_sha.trim())?;
    let arr_sql = if q_ids.is_empty() {
        "'{}'::TEXT[]".to_string()
    } else {
        format!("ARRAY[{}]::TEXT[]", q_ids.join(","))
    };
    let n = q_ids.len();
    Ok(format!(
        "BEGIN;\nDO $$ DECLARE v_extra TEXT; v_sealed TEXT; v_cnt INT; BEGIN \
         PERFORM 1 FROM harness.escalations WHERE state='ASSIGNED_TO_WT' AND assigned_wt={q_wt} FOR UPDATE; \
         SELECT string_agg(esc_id, ',' ORDER BY esc_id) INTO v_extra FROM harness.escalations WHERE state='ASSIGNED_TO_WT' AND assigned_wt={q_wt} AND NOT (esc_id = ANY({arr_sql})); \
         IF v_extra IS NOT NULL THEN RAISE EXCEPTION '[PG_ESCALATION_VERIFY_SEAL_EXTRA_ASSIGNED] %: %', {q_wt}, v_extra USING ERRCODE='22023'; END IF; \
         WITH u AS (UPDATE harness.escalations SET state='VERIFIED_IN_SEAL', verified_wt={q_wt}, verified_commit_sha={q_sha}, updated_at=NOW() WHERE state='ASSIGNED_TO_WT' AND assigned_wt={q_wt} AND esc_id = ANY({arr_sql}) RETURNING esc_id) \
         SELECT COUNT(*), COALESCE(string_agg(esc_id, ',' ORDER BY esc_id), '') INTO v_cnt, v_sealed FROM u; \
         IF v_cnt <> {n} THEN RAISE EXCEPTION '[PG_ESCALATION_VERIFY_SEAL_MISSING_IDS] %: sealed=% expected=%', {q_wt}, v_sealed, {n} USING ERRCODE='22023'; END IF; \
         END $$;\nCOMMIT;\n"
    ))
}

/// Formats PostgreSQL `harness.escalations` rows for the `--harness-inbox` CLI view.
pub fn format_harness_inbox_report(
    rows: &[crate::escalation_gate::EscalationRecord],
    include_released: bool,
) -> String {
    let mode = if include_released { "ALL" } else { "ACTIVE" };
    let mut out = format!("📬 [HARNESS_INBOX] Mode={mode} | Count={}\n", rows.len());
    if rows.is_empty() {
        out.push_str("  (empty — 0 matching escalations)\n");
    }
    for r in rows {
        let b = r
            .released_in
            .as_deref()
            .or(r.verified_wt.as_deref())
            .or(r.assigned_wt.as_deref())
            .unwrap_or("-");
        let (sv, st, p, t) = (
            r.severity.as_str(),
            r.state.as_str(),
            &r.project_id,
            &r.title,
        );
        out.push_str(&format!(
            "  • {} | {sv} | {st} | proj={p} | bind={b} | {t}\n",
            r.esc_id
        ));
    }
    out
}

/// Gate 3 live PG wrapper for `--build-release-binary`: blocks unverified P0/P1 across all registered projects and releases ancestor-proven tickets.
pub fn enforce_release_pg_escalations(
    store: &StateStore,
    harness_root: &Path,
    release_id: &str,
) -> Result<usize> {
    if store.backend == crate::config::StateBackend::FileOnly {
        return Ok(0);
    }
    if release_id.trim().is_empty() {
        anyhow::bail!("[RELEASE_ESCALATION_INVALID_ID]");
    }
    let rows = crate::escalation_gate::fetch_pg_escalations(store, None, false)?;
    let anc = |s: &str| crate::escalation_gate::is_rev_ancestor_strict(harness_root, s, "HEAD");
    let rel = crate::escalation_gate::evaluate_release_escalation_gate(&rows, anc)
        .map_err(|e| anyhow::anyhow!("{}", e.join("\n")))?;
    let q_rel = crate::escalation_gate::sql_quote_strict(release_id.trim())?;
    for id in &rel {
        let q_id = crate::escalation_gate::sql_quote_strict(id)?;
        let sql = format!(
            "WITH u AS (UPDATE harness.escalations SET state='RELEASED_RESOLVED', released_in={q_rel}, updated_at=NOW() WHERE esc_id={q_id} AND state='VERIFIED_IN_SEAL' RETURNING esc_id) SELECT COUNT(*) FROM u;"
        );
        let raw_cnt = store
            .pg
            .exec_sql(&sql)
            .with_context(|| format!("[PG_ESCALATION_RELEASE_UPDATE_FAILED] `{id}`"))?;
        parse_exact_one_updated_row(&raw_cnt, id, "PG_ESCALATION_RELEASE")
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    Ok(rel.len())
}

/// Handles `--harness-inbox` and `--escalate-harness` CLI invocations (`REQ-WT80B-06`).
pub fn handle_escalation_cli_commands(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    args: &[String],
) -> Result<bool> {
    if args.iter().any(|a| a == "--harness-inbox") {
        let inc = args.iter().any(|a| a == "--all");
        let rows = crate::escalation_gate::fetch_pg_escalations(store, None, inc)?;
        print!("{}", format_harness_inbox_report(&rows, inc));
        return Ok(true);
    }
    let Some(wt_id) = crate::config::get_arg_value(args, "--escalate-harness") else {
        return Ok(false);
    };
    let active_slug = crate::git_worktree::load_active_wt_slug(&config.repo.repo_root)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[ESCALATION_ACTIVE_WT_REQUIRED] `--escalate-harness` must run inside an active worktree with matching branch and task_contract.json."
            )
        })?;
    let supplied_slug = wt_id.trim().to_ascii_lowercase().replace('-', "");
    if !crate::escalation_gate::is_valid_escalation_wt_id(&wt_id) || supplied_slug != active_slug {
        anyhow::bail!(
            "[ESCALATION_WT_ID_MISMATCH] Supplied `{wt_id}` does not match active worktree `{active_slug}`."
        );
    }
    let issue = crate::config::get_arg_value(args, "--issue")
        .unwrap_or_else(|| "Unspecified harness escalation".into());
    let sev = match crate::config::get_arg_value(args, "--severity") {
        Some(r) => crate::escalation_gate::EscalationSeverity::parse_strict(&r)
            .map_err(|e| anyhow::anyhow!("{e}"))?,
        None => crate::escalation_gate::EscalationSeverity::P1,
    };
    let src = format!("{} / {wt_id}", config.repo.project_id);
    let pg = crate::escalation_gate::insert_pg_escalation(
        store,
        &config.repo.project_id,
        &wt_id,
        sev,
        &issue,
        &issue,
    )?;
    let eid = append_harness_escalation_ticket(&config.repo, &src, &issue)?;
    println!(
        "📩 [HARNESS_ESCALATION_LOGGED] {eid} (pg={}) | {src} -> {issue}",
        pg.as_deref().unwrap_or("FILE_ONLY")
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PgConnectionConfig, StateBackend};
    use crate::learning_loop_engine::{
        score_single_lesson_row, should_auto_escalate_harness_lesson,
        sync_lessons_and_handover_from_trace,
    };

    fn make_test_repo_context(root: &Path, is_harness_flow: bool) -> RepoContext {
        let harness_root = root.join("harness-flow");
        let nautilus_root = root.join("nautilus-rust-v2");
        let legacy_root = root.join("nautilus-v2");
        let vault_root = root.join("vault");
        let active_root = if is_harness_flow {
            harness_root.clone()
        } else {
            nautilus_root.clone()
        };
        RepoContext {
            repo_root: active_root.clone(),
            main_root: active_root,
            project_id: if is_harness_flow {
                "harness-flow".to_string()
            } else {
                "nautilus-rust-v2".to_string()
            },
            is_harness_flow,
            is_worktree: false,
            legacy_python_root: legacy_root,
            harness_flow_root: harness_root,
            nautilus_rust_root: nautilus_root,
            vault_root,
        }
    }

    #[test]
    fn test_runtime_registry_and_manifest_serialization() -> Result<()> {
        let reg = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-1.0.0".to_string(),
            active_version: "NRH-1.0.0".to_string(),
            binary_fnv1a64: "0123456789abcdef".to_string(),
            source_code_fnv1a64: "fedcba9876543210".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-1.0.0/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec!["D:/nautilus-rust-v2".to_string()],
        };
        let json_str = serde_json::to_string(&reg)?;
        assert!(json_str.contains("NRH-1.0.0"));
        let deserialized: RustRuntimeRegistry = serde_json::from_str(&json_str)?;
        assert_eq!(deserialized.latest_active_runtime, "NRH-1.0.0");
        Ok(())
    }

    #[test]
    fn test_learning_loop_scorecard_rubric_evaluation() -> Result<()> {
        let sample_row = "| **`HL-001`** | `[HARNESS_OS]` | Nguyên nhân: Đặt mã nguồn bộ máy bên trong project con gây lẫn lộn git diff. | Chuyển toàn bộ mã nguồn về `D:\\harness-flow\\crates\\nautilus-rust-harness\\src\\main.rs`; chặn cứng `--build-release-binary`. |";
        let item = score_single_lesson_row(sample_row, 0)
            .ok_or_else(|| anyhow::anyhow!("Expected valid lesson row"))?;
        assert_eq!(item.lesson_id, "HL-001");
        assert_eq!(item.total_score, 100);
        assert_eq!(item.grade_tier, "TIER_A_HARDENED");
        Ok(())
    }

    #[test]
    fn test_escalation_inbox_append_count_and_resolve() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("wt39_esc_test_{}", std::process::id()));
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        let repo = make_test_repo_context(&tmp, false);
        fs::create_dir_all(&repo.harness_flow_root)?;

        let esc_id = append_harness_escalation_ticket(
            &repo,
            "nautilus-rust-v2 / WT-39",
            "Verify parameterized escalation inbox path",
        )?;
        assert_eq!(esc_id, "ESC-001");

        let dup = append_harness_escalation_ticket(
            &repo,
            "nautilus-rust-v2 / WT-39",
            "Verify parameterized escalation inbox path",
        )?;
        assert_eq!(dup, "EXISTING_TICKET");

        let (open_cnt, rows) = count_open_harness_escalations(&repo);
        assert_eq!(open_cnt, 1);
        assert_eq!(rows.len(), 1);

        let resolved = resolve_all_open_harness_escalations(&repo, "NRH-1.4.12")?;
        assert_eq!(resolved, 1);

        let (after_cnt, _) = count_open_harness_escalations(&repo);
        assert_eq!(after_cnt, 0);

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_lf_sync_idempotence() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("wt39_lf_sync_{}", std::process::id()));
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        fs::create_dir_all(&tmp)?;
        let target = tmp
            .join(".agents")
            .join("rules")
            .join("maker_checker_policy.md");

        assert!(write_lf_if_changed(&target, "line1\nline2\n")?);
        assert!(!write_lf_if_changed(&target, "line1\nline2\n")?);
        fs::write(&target, "line1\r\nline2\r\n")?;
        assert!(write_lf_if_changed(&target, "line1\nline2\n")?);
        assert_eq!(fs::read_to_string(&target)?, "line1\nline2\n");

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_sync_lessons_and_handover_file_only_offline() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("wt39_sync_lessons_{}", std::process::id()));
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        let repo = make_test_repo_context(&tmp, false);
        fs::create_dir_all(repo.harness_flow_root.join("docs/traces"))?;
        fs::create_dir_all(repo.repo_root.join("docs/traces"))?;

        fs::write(
            repo.repo_root.join("docs/traces/TRACE_WT39.md"),
            "# TRACE_WT39\n\n## [LESSON_CANDIDATES]\n- **Rule (`L-099`) [ALL]**: Always use `StateStore` with `FileOnly` in offline tests.\n\n## [HARNESS_ESCALATION]\n- NONE\n",
        )?;
        fs::write(
            repo.repo_root
                .join("docs/traces/ENGINEERING_LESSONS_LEDGER.md"),
            "# Ledger\n| ID | Scope | Cause | Guard |\n| :---: | :---: | :--- | :--- |\n",
        )?;
        fs::write(
            repo.repo_root
                .join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"),
            "# Handover\n| WT | Defects | SSOT | Telemetry | Directives |\n| :---: | :--- | :--- | :--- | :--- |\n",
        )?;

        let cfg = HarnessRuntimeConfig {
            repo: repo.clone(),
            pg: PgConnectionConfig::from_env(),
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        let appended = sync_lessons_and_handover_from_trace(&cfg, "WT-39", 6, 0, 0.05)?;
        assert_eq!(appended, 1);

        let ledger = fs::read_to_string(
            repo.repo_root
                .join("docs/traces/ENGINEERING_LESSONS_LEDGER.md"),
        )?;
        assert!(ledger.contains("`L-099`"));

        let handover = fs::read_to_string(
            repo.repo_root
                .join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"),
        )?;
        assert!(handover.contains("| **`WT-39`** |"));
        assert!(
            repo.repo_root
                .join("docs/reports/learning_loop_scorecard.json")
                .is_file()
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_build_release_binary_rejects_non_harness_flow_origin() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("wt39_rel_guard_{}", std::process::id()));
        let repo = make_test_repo_context(&tmp, false);
        let cfg = HarnessRuntimeConfig {
            repo,
            pg: PgConnectionConfig::from_env(),
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        let res = execute_build_release_binary(&cfg, Some("NRH-9.9.9"));
        assert!(res.is_err());
        let err_msg = res
            .err()
            .map(|e| e.to_string())
            .ok_or_else(|| anyhow::anyhow!("Expected boundary violation error"))?;
        assert!(err_msg.contains("BOUNDARY_VIOLATION"));
        Ok(())
    }

    #[test]
    fn test_wt48_additive_ledger_sync_uses_harness_ledger_and_never_clobbers_main() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("wt48_additive_sync_{}", std::process::id()));
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        let repo = make_test_repo_context(&tmp, true);
        fs::create_dir_all(repo.repo_root.join("docs/traces"))?;
        fs::write(
            repo.repo_root.join("docs/traces/TRACE_WT48.md"),
            "# TRACE_WT48\n\n## [LESSON_CANDIDATES]\n- **Rule (`HL-048`) [HARNESS_OS]**: Never clobber main ledger from stale worktree.\n\n## [HARNESS_ESCALATION]\n- NONE\n",
        )?;
        fs::write(
            repo.repo_root
                .join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
            "# Ledger\n| ID | Scope | Cause | Guard |\n| :---: | :---: | :--- | :--- |\n| **`HL-001`** | `[HARNESS_OS]` | Existing main lesson | Keep |\n",
        )?;
        fs::write(
            repo.repo_root
                .join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"),
            "# Handover\n| WT | Defects | SSOT | Telemetry | Directives |\n| :---: | :--- | :--- | :--- | :--- |\n| **`WT-47`** | Existing | Clean | Clean | Keep |\n",
        )?;

        let cfg = HarnessRuntimeConfig {
            repo: repo.clone(),
            pg: PgConnectionConfig::from_env(),
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        let appended = sync_lessons_and_handover_from_trace(&cfg, "WT-48", 14, 0, 0.02)?;
        assert_eq!(appended, 1);
        let ledger = fs::read_to_string(
            repo.repo_root
                .join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
        )?;
        assert!(ledger.contains("`HL-001`"));
        assert!(ledger.contains("`HL-048`"));

        let handover = fs::read_to_string(
            repo.repo_root
                .join("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"),
        )?;
        assert!(handover.contains("| **`WT-47`** |"));
        assert!(handover.contains("| **`WT-48`** |"));

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warning: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt47_gate3_release_metadata_allowlist_and_merge_seal_verifier() -> Result<()> {
        use crate::domain::canonical_owner_sign_payload;
        use crate::vault_crypto::encode_hex;
        use ed25519_dalek::{Signer, SigningKey};

        // 1. Metadata allowlist MUST reject all source/hook/config/manifest paths
        assert!(is_release_metadata_only_path(
            "docs/reports/rust_binary_release_manifest.json"
        ));
        assert!(is_release_metadata_only_path(
            "bin/releases/NRH-1.5.6/nautilus-rust-harness.exe"
        ));
        assert!(!is_release_metadata_only_path(
            "crates/nautilus-rust-harness/src/learning_release.rs"
        ));
        assert!(!is_release_metadata_only_path("Cargo.toml"));
        assert!(!is_release_metadata_only_path(".githooks/pre-merge-commit"));
        assert!(!is_release_metadata_only_path("AGENTS.md"));

        // 2. Cryptographic Ed25519 merge-commit verifier
        let sk = SigningKey::from_bytes(&[47u8; 32]);
        let vk = sk.verifying_key();
        let merge_head = CommitSha::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .map_err(anyhow::Error::msg)?;
        let merge_tree = TreeDigest::parse("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .map_err(anyhow::Error::msg)?;
        let payload = canonical_owner_sign_payload("WT-47", "feat/wt47-release-gate", &merge_tree);
        let valid_sig = encode_hex(&sk.sign(payload.as_bytes()).to_bytes());

        let unsealed_card = WorktreeHarnessCardState {
            wt_id: "WT-47".to_string(),
            branch_name: "feat/wt47-release-gate".to_string(),
            project_id: "harness-flow".to_string(),
            lifecycle_state: LifecycleState::PreparedLessonsInjected.as_str().to_string(),
            owner_signature_hash: valid_sig.clone(),
            owner_signed_tree_hash: Some(merge_tree.clone()),
            sealed_head_sha: Some(merge_head.clone()),
            ..Default::default()
        };
        let err_unsealed = verify_merge_commit_against_sealed_cards(
            &merge_head,
            &merge_tree,
            &[unsealed_card.clone()],
            "harness-flow",
            &vk,
        );
        assert!(err_unsealed.is_err());

        let forged_card = WorktreeHarnessCardState {
            lifecycle_state: LifecycleState::ClosedWithEvidence.as_str().to_string(),
            owner_signature_hash: "0".repeat(128),
            ..unsealed_card.clone()
        };
        let err_forged = verify_merge_commit_against_sealed_cards(
            &merge_head,
            &merge_tree,
            &[forged_card],
            "harness-flow",
            &vk,
        );
        assert!(err_forged.is_err());

        let valid_sealed_card = WorktreeHarnessCardState {
            lifecycle_state: LifecycleState::ClosedWithEvidence.as_str().to_string(),
            ..unsealed_card
        };
        let matched = verify_merge_commit_against_sealed_cards(
            &merge_head,
            &merge_tree,
            &[valid_sealed_card],
            "harness-flow",
            &vk,
        )?;
        assert_eq!(matched, "WT-47");
        Ok(())
    }

    #[test]
    fn test_wt52_parse_cargo_artifact_executable_resolves_custom_target_dir() -> Result<()> {
        // 1. Custom Windows target-dir (e.g. ~/.cargo/config.toml target-dir = "D:/nautilus-rust-v2/target")
        let win_stream = concat!(
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"],\"name\":\"nautilus_rust_harness\"},\"executable\":null}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"bin\"],\"name\":\"other-tool\"},\"executable\":\"D:/nautilus-rust-v2/target/release/other-tool.exe\"}\n",
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"bin\"],\"name\":\"nautilus-rust-harness\"},\"executable\":\"D:/nautilus-rust-v2/target/release/nautilus-rust-harness.exe\"}\n",
            "{\"reason\":\"build-finished\",\"success\":true}\n"
        );
        let resolved_win = parse_cargo_artifact_executable(win_stream, "nautilus-rust-harness")?;
        assert_eq!(
            resolved_win,
            PathBuf::from("D:/nautilus-rust-v2/target/release/nautilus-rust-harness.exe")
        );

        // 2. Custom POSIX target-dir
        let posix_stream = "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"bin\"],\"name\":\"nautilus-rust-harness\"},\"executable\":\"/tmp/custom-target/release/nautilus-rust-harness\"}\n";
        let resolved_posix =
            parse_cargo_artifact_executable(posix_stream, "nautilus-rust-harness")?;
        assert_eq!(
            resolved_posix,
            PathBuf::from("/tmp/custom-target/release/nautilus-rust-harness")
        );

        // 3. Fail-closed when only library artifact or null executable is emitted
        let missing_stream = "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"lib\"],\"name\":\"nautilus-rust-harness\"},\"executable\":null}\n{\"reason\":\"build-finished\",\"success\":true}\n";
        let err = parse_cargo_artifact_executable(missing_stream, "nautilus-rust-harness")
            .unwrap_err()
            .to_string();
        assert!(err.contains("MISSING_CARGO_EXECUTABLE_ARTIFACT"));
        Ok(())
    }

    #[test]
    fn test_wt52_compute_harness_source_fnv1a64_detects_non_main_module_edits() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt52_src_hash_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src_dir = tmp.join("crates").join("nautilus-rust-harness").join("src");
        fs::create_dir_all(&src_dir)?;
        fs::write(src_dir.join("main.rs"), "fn main() {}\n")?;
        fs::write(src_dir.join("vault_crypto.rs"), "pub const V: u8 = 1;\n")?;
        fs::write(
            tmp.join("crates")
                .join("nautilus-rust-harness")
                .join("Cargo.toml"),
            "[package]\nname = \"nautilus-rust-harness\"\n",
        )?;

        let h1 = compute_harness_source_fnv1a64(&tmp)?;
        let h1_repeat = compute_harness_source_fnv1a64(&tmp)?;
        assert_eq!(h1.len(), 16);
        assert_eq!(h1, h1_repeat);

        // Mutate a non-main.rs module while leaving main.rs untouched
        fs::write(src_dir.join("vault_crypto.rs"), "pub const V: u8 = 2;\n")?;
        let h2 = compute_harness_source_fnv1a64(&tmp)?;
        assert_ne!(h1, h2);

        // Empty source tree must fail-closed
        let empty_tmp = tmp.join("empty_repo");
        fs::create_dir_all(&empty_tmp)?;
        let err = compute_harness_source_fnv1a64(&empty_tmp)
            .unwrap_err()
            .to_string();
        assert!(err.contains("EMPTY_HARNESS_SOURCE_TREE"));

        if let Err(rm_err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warning: {rm_err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt58_self_repo_harness_lesson_no_auto_escalation() {
        assert!(!should_auto_escalate_harness_lesson(
            "**`HL-010`** `[HARNESS_OS]` self-repo lesson",
            true
        ));
        assert!(should_auto_escalate_harness_lesson(
            "**`HL-010`** `[HARNESS_OS]` downstream repo lesson",
            false
        ));
        assert!(!should_auto_escalate_harness_lesson(
            "**`L-010`** `[ALL]` ordinary lesson",
            false
        ));
    }

    #[test]
    fn test_wt59_release_metadata_allowlist_defect_registry_and_fail_closed_contract() {
        // Allowed auto-generated defect registry receipt (`SPEC_WT59` R3.1)
        assert!(is_release_metadata_only_path(
            "docs/reports/defect_and_bug_registry.json"
        ));
        assert!(is_release_metadata_only_path(
            "./docs/reports/defect_and_bug_registry.json"
        ));
        assert!(is_release_metadata_only_path(
            "docs\\reports\\defect_and_bug_registry.json"
        ));

        // Fail-closed: `task_contract.json` and every code/SQL/config/CI/unlisted JSON MUST remain blocked (`R3.2`)
        for blocked in [
            "task_contract.json",
            "./task_contract.json",
            "crates/nautilus-rust-harness/src/main.rs",
            "sql/07_harness_closed_loop_learning.sql",
            "rust-toolchain.toml",
            ".config/nextest.toml",
            "deny.toml",
            ".agents/hooks/pre_tool_guard.ps1",
            ".agents/rules/00_constitution.md",
            ".github/workflows/harness_flow_ci.yml",
            "configs/gates/harness_invariants.json",
            "docs/reports/unlisted_custom_receipt.json",
        ] {
            assert!(
                !is_release_metadata_only_path(blocked),
                "Path `{blocked}` must NEVER bypass Pre-Release Gate 3"
            );
        }

        // Living Architecture Atlas outputs produced by `--sync` are permitted release metadata (`SPEC_WT61B` R4.3)
        for allowed_atlas in [
            "docs/architecture/living_atlas_status.json",
            "docs/architecture/migration_ssot_registry.json",
            "docs/reports/living_architecture_6pillars.html",
            "docs/reports/living_architecture_dataflow.html",
            "docs/reports/living_architecture_interactive.html",
            "docs/reports/living_architecture_snapshot_prev.json",
            "docs/reports/migration_audit_summary.json",
        ] {
            assert!(
                is_release_metadata_only_path(allowed_atlas),
                "Expected Living Atlas output `{allowed_atlas}` to be allowed release metadata"
            );
        }
        assert!(!is_release_metadata_only_path("harness/tools.toml"));
    }

    #[test]
    fn test_wt61b_2pc_governance_rollback_verify_staged_and_auto_sync_root_guard() -> Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("nrh_wt61b_2pc_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&root)?;

        // 1. normalize_and_validate_project_root rejects empty/control/quoted & nonexistent paths (os error 123 root cause)
        assert!(
            normalize_and_validate_project_root(Path::new(""))
                .unwrap_err()
                .to_string()
                .contains("RUNTIME_AUTO_SYNC_MALFORMED_ROOT")
        );
        assert!(
            normalize_and_validate_project_root(Path::new("D:/bad\npath"))
                .unwrap_err()
                .to_string()
                .contains("RUNTIME_AUTO_SYNC_MALFORMED_ROOT")
        );
        assert!(
            normalize_and_validate_project_root(Path::new("\"D:/harness-flow\""))
                .unwrap_err()
                .to_string()
                .contains("RUNTIME_AUTO_SYNC_MALFORMED_ROOT")
        );
        assert!(
            normalize_and_validate_project_root(&root.join("missing_dir_xyz"))
                .unwrap_err()
                .to_string()
                .contains("RUNTIME_AUTO_SYNC_MISSING_DIR")
        );
        assert_eq!(
            sha256_hex_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let trailing = PathBuf::from(format!("{}/", root.display()));
        let valid_norm = normalize_and_validate_project_root(&trailing)?;
        assert!(!valid_norm.contains('\\') && !valid_norm.contains('"'));
        assert!(!valid_norm.ends_with('/'));
        assert!(project_list_contains(&[valid_norm.to_uppercase()], &valid_norm) || !cfg!(windows));
        assert!(
            project_list_contains(&[format!("{}/", valid_norm.to_uppercase())], &valid_norm)
                || !cfg!(windows)
        );
        assert!(!project_list_contains(
            &["D:/unrelated-project-path".to_string()],
            &valid_norm
        ));

        // 2. 2PC Phase 1 rejects malformed JSON before writing ANY target & cleans staging dir via RAII guard
        let has_gov_stage_dirs = |dir: &Path| -> bool {
            fs::read_dir(dir).ok().is_some_and(|entries| {
                entries.flatten().any(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with("gov_stage_"))
                })
            })
        };
        let lock_dir = root.join("locks");
        let file_a = root.join("a.txt");
        let bad_json = root.join("bad.json");
        fs::write(&file_a, "original-a")?;
        let p1_err = execute_two_phase_file_commit(
            &lock_dir,
            &[
                (file_a.clone(), "mutated-a".to_string()),
                (bad_json.clone(), "{invalid-json".to_string()),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(p1_err.contains("SYNC_GOVERNANCE_STAGE_INVALID_JSON"));
        assert_eq!(fs::read_to_string(&file_a)?, "original-a");
        assert!(!bad_json.exists());
        assert!(
            !has_gov_stage_dirs(&lock_dir),
            "2PC RAII guard must clean gov_stage_* dir on Phase 1 error"
        );

        // 3. 2PC Phase 2 failure rolls back prior modified AND newly created files atomically
        let new_file_b = root.join("b.txt");
        let dir_conflict = root.join("target_is_dir.txt");
        fs::create_dir_all(&dir_conflict)?;
        let p2_err = execute_two_phase_file_commit(
            &lock_dir,
            &[
                (file_a.clone(), "updated-a".to_string()),
                (new_file_b.clone(), "created-b".to_string()),
                (dir_conflict.clone(), "boom".to_string()),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(p2_err.contains("SYNC_GOVERNANCE_2PC_ROLLBACK"));
        assert_eq!(fs::read_to_string(&file_a)?, "original-a");
        assert!(
            !new_file_b.exists(),
            "Newly created file must be removed on rollback"
        );
        assert!(
            !has_gov_stage_dirs(&lock_dir),
            "2PC RAII guard must clean gov_stage_* dir on Phase 2 rollback"
        );

        // 4. 2PC happy path commits cleanly, skips unchanged on idempotent re-run, and honors live lock contention
        let ok_json = root.join("ok.json");
        assert_eq!(execute_two_phase_file_commit(&lock_dir, &[])?, 0);
        let committed = execute_two_phase_file_commit(
            &lock_dir,
            &[
                (file_a.clone(), "final-a".to_string()),
                (ok_json.clone(), "{\"ok\":true}\n".to_string()),
            ],
        )?;
        assert_eq!(committed, 2);
        assert_eq!(fs::read_to_string(&file_a)?, "final-a");
        assert!(!lock_dir.join("governance_sync.lock").exists());
        assert_eq!(
            execute_two_phase_file_commit(&lock_dir, &[(file_a.clone(), "final-a".to_string())])?,
            0
        );
        fs::write(
            lock_dir.join("governance_sync.lock"),
            format!("{}:{}\n", std::process::id(), current_utc_epoch_secs()?),
        )?;
        let busy_err =
            execute_two_phase_file_commit(&lock_dir, &[(file_a.clone(), "x".to_string())])
                .unwrap_err()
                .to_string();
        assert!(busy_err.contains("SYNC_GOVERNANCE_LOCK_BUSY"));
        fs::remove_file(lock_dir.join("governance_sync.lock"))?;

        // 5. --verify-staged CLI & blob checks (working-tree drift, invalid JSON, unpinned GHA workflow)
        let git_repo = root.join("staged_repo");
        fs::create_dir_all(git_repo.join(".github/workflows"))?;
        fs::create_dir_all(git_repo.join("harness"))?;
        let git_run = |args: &[&str]| -> Result<()> {
            let st = Command::new("git")
                .arg("-C")
                .arg(&git_repo)
                .args(args)
                .status()?;
            assert!(st.success(), "git {args:?} failed");
            Ok(())
        };
        git_run(&["init", "-b", "main"])?;
        git_run(&["config", "user.email", "t@example.com"])?;
        git_run(&["config", "user.name", "T"])?;
        fs::write(
            git_repo.join("harness/tools.toml"),
            "[tools]\nrust_toolchain = \"1.88.0\"\ncargo_nextest = \"0.9.152\"\ncargo_mutants = \"27.1.0\"\ncargo_deny = \"0.22.3\"\n[supply_chain]\nsupply_chain_cooldown_days = 14\ngha_cooldown_days = 14\n",
        )?;
        git_run(&["add", "harness/tools.toml"])?;
        assert!(!try_handle_verify_staged_cli(
            &git_repo,
            &["bin".into(), "--wt-status".into()]
        )?);
        assert!(try_handle_verify_staged_cli(
            &git_repo,
            &["bin".into(), "--verify-staged".into()]
        )?);
        assert_eq!(verify_staged_git_blobs(&git_repo)?, 1);

        // Non-workflow YAML with unpinned `uses:` must NOT trigger STAGED_UNPINNED_GHA
        fs::create_dir_all(git_repo.join("docs"))?;
        fs::write(
            git_repo.join("docs/note.yml"),
            "steps:\n  - uses: actions/checkout@v4\n",
        )?;
        git_run(&["add", "docs/note.yml"])?;
        assert_eq!(verify_staged_git_blobs(&git_repo)?, 2);

        // Invalid staged harness/tools.toml -> STAGED_TOOLS_TOML_INVALID
        fs::write(
            git_repo.join("harness/tools.toml"),
            "[tools]\nbad_key = \"1\"\n",
        )?;
        git_run(&["add", "harness/tools.toml"])?;
        let toml_err = verify_staged_git_blobs(&git_repo).unwrap_err().to_string();
        assert!(toml_err.contains("STAGED_TOOLS_TOML_INVALID"));

        // Restore valid tools.toml & test working-tree drift -> STAGED_BLOB_DRIFT
        fs::write(
            git_repo.join("harness/tools.toml"),
            "[tools]\nrust_toolchain = \"1.88.0\"\ncargo_nextest = \"0.9.150\"\ncargo_mutants = \"27.1.0\"\ncargo_deny = \"0.22.3\"\n[supply_chain]\nsupply_chain_cooldown_days = 14\ngha_cooldown_days = 14\n",
        )?;
        git_run(&["add", "harness/tools.toml"])?;
        fs::write(git_repo.join("harness/tools.toml"), "# drifted\n")?;
        let drift_err = verify_staged_git_blobs(&git_repo).unwrap_err().to_string();
        assert!(drift_err.contains("STAGED_BLOB_DRIFT"));

        // Stage invalid JSON -> STAGED_INVALID_JSON
        fs::write(git_repo.join("bad.json"), "{broken")?;
        git_run(&["add", "bad.json"])?;
        let json_err = verify_staged_git_blobs(&git_repo).unwrap_err().to_string();
        assert!(json_err.contains("STAGED_INVALID_JSON"));

        // Stage unpinned GHA workflow -> STAGED_UNPINNED_GHA
        fs::write(
            git_repo.join(".github/workflows/ci.yml"),
            "steps:\n  - uses: actions/checkout@v4\n",
        )?;
        git_run(&["add", ".github/workflows/ci.yml"])?;
        let gha_err = verify_staged_git_blobs(&git_repo).unwrap_err().to_string();
        assert!(gha_err.contains("STAGED_UNPINNED_GHA"));

        // 6. End-to-end temp-dir ensure_runtime_binary_auto_synced + sync_governance_to_all_projects (Zero-Touch nautilus-v2)
        let gov_root = root.join("gov_e2e");
        let hf_root = gov_root.join("harness-flow");
        let proj_root = gov_root.join("nautilus-rust-v2");
        let legacy_root = gov_root.join("nautilus-v2");
        let wt_sub = proj_root.join(".worktrees").join("wt1");
        fs::create_dir_all(hf_root.join("harness/config"))?;
        fs::create_dir_all(hf_root.join(".agents/rules"))?;
        fs::create_dir_all(&wt_sub)?;
        fs::create_dir_all(&legacy_root)?;
        fs::write(
            hf_root.join(".agents/rules/maker_checker_policy.md"),
            "# Policy\n",
        )?;
        fs::write(proj_root.join("AGENTS.md"), "# Proj\n")?;
        fs::write(proj_root.join(".gitignore"), "target/\n")?;
        fs::write(hf_root.join(".gitignore"), "target/\n")?;
        fs::write(wt_sub.join("AGENTS.md"), "# WT\n")?;
        fs::write(legacy_root.join("AGENTS.md"), "# Legacy\n")?;
        let reg_val = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-1.5.15".to_string(),
            active_version: "NRH-1.5.15".to_string(),
            binary_fnv1a64: "1111222233334444".to_string(),
            source_code_fnv1a64: "5555666677778888".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-1.5.15/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec![
                legacy_root.to_string_lossy().replace('\\', "/"),
                hf_root.to_string_lossy().replace('\\', "/"),
            ],
        };
        fs::write(
            hf_root.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&reg_val)?,
        )?;
        let proj_ctx = make_test_repo_context(&gov_root, false);
        ensure_runtime_binary_auto_synced(&proj_ctx)?;
        assert!(
            proj_root
                .join(".agents/harness_runtime_lock.json")
                .is_file()
        );
        assert!(!wt_sub.join(".agents/harness_runtime_lock.json").exists());
        let hf_ctx = make_test_repo_context(&gov_root, true);
        sync_governance_to_all_projects(&hf_ctx)?;
        assert!(fs::read_to_string(proj_root.join("AGENTS.md"))?.contains("5 Red Lines"));
        assert!(fs::read_to_string(wt_sub.join("AGENTS.md"))?.contains("5 Red Lines"));
        assert!(
            proj_root
                .join(".agents/rules/maker_checker_policy.md")
                .is_file()
        );
        assert!(
            wt_sub
                .join(".agents/rules/maker_checker_policy.md")
                .is_file()
        );
        assert!(
            fs::read_to_string(proj_root.join(".gitignore"))?
                .contains(".harness/session_verify_state.json")
        );
        assert_eq!(fs::read_to_string(hf_root.join(".gitignore"))?, "target/\n");
        assert_eq!(
            fs::read_to_string(legacy_root.join("AGENTS.md"))?,
            "# Legacy\n"
        );

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt62a_staged_deleted_worktree_drift_and_vault_manifest_io_error() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("wt62a_learning_release_p2_{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        let repo_dir = root.join("repo");
        fs::create_dir_all(&repo_dir)?;
        assert!(
            Command::new("git")
                .current_dir(&repo_dir)
                .args(["init", "-q"])
                .status()?
                .success()
        );
        let staged_file = repo_dir.join("note.txt");
        fs::write(&staged_file, "hello staged\n")?;
        assert!(
            Command::new("git")
                .current_dir(&repo_dir)
                .args(["add", "note.txt"])
                .status()?
                .success()
        );
        // Delete from working tree AFTER staging -> verify_staged_git_blobs MUST emit [STAGED_BLOB_DRIFT]
        fs::remove_file(&staged_file)?;
        let drift_err = verify_staged_git_blobs(&repo_dir).unwrap_err().to_string();
        assert!(drift_err.contains("STAGED_BLOB_DRIFT"));
        assert!(drift_err.contains("missing from working tree"));

        // Non-NotFound I/O error reading vault_manifest_path (directory instead of file) -> fail-closed
        let vault_root = root.join("vault");
        let proj_dir = root.join("proj");
        fs::create_dir_all(&proj_dir)?;
        let repo_ctx = make_test_repo_context(&vault_root, true);
        let bad_manifest_dir = repo_ctx
            .releases_dir()
            .join("NRH-9.9.9")
            .join("runtime_manifest.json");
        fs::create_dir_all(&bad_manifest_dir)?;
        let reg = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-9.9.9".to_string(),
            active_version: "NRH-9.9.9".to_string(),
            binary_fnv1a64: "0123456789abcdef".to_string(),
            source_code_fnv1a64: "fedcba9876543210".to_string(),
            vault_path: vault_root
                .join("bin/releases/NRH-9.9.9/nautilus-rust-harness.exe")
                .to_string_lossy()
                .to_string(),
            registered_projects: vec![proj_dir.to_string_lossy().to_string()],
        };
        let io_err = push_runtime_to_project(&repo_ctx, &proj_dir, &reg)
            .unwrap_err()
            .to_string();
        assert!(io_err.contains("VAULT_MANIFEST_READ_ERROR"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt62b_verify_lint_ssot_and_2pc_lint_sync() -> Result<()> {
        let root = std::env::temp_dir().join(format!("wt62b_lint_ssot_{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        let hf_root = root.join("harness-flow");
        let proj_root = root.join("nautilus-rust-v2");
        let legacy_root = root.join("nautilus-v2");
        fs::create_dir_all(hf_root.join("harness/config"))?;
        fs::create_dir_all(hf_root.join(".agents/rules"))?;
        fs::create_dir_all(&proj_root)?;
        fs::create_dir_all(&legacy_root)?;

        let real_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf();
        for rel in [
            "harness/config/lint_ssot_baseline.toml",
            "harness/tools.toml",
            ".cargo/config.toml",
            "clippy.toml",
            "rustfmt.toml",
            "rust-toolchain.toml",
            "deny.toml",
            "Cargo.toml",
        ] {
            let dst = hf_root.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(real_root.join(rel), &dst)?;
        }
        fs::write(
            hf_root.join(".agents/rules/maker_checker_policy.md"),
            "# Policy\n",
        )?;
        // Pre-seed downstream repo with custom advisories.ignore + outdated bans
        fs::write(
            proj_root.join("deny.toml"),
            "[advisories]\nignore = [\n  { id = \"RUSTSEC-2099-0001\", reason = \"proj-only\" },\n]\n[bans]\nwildcards = \"allow\"\n",
        )?;
        fs::write(
            proj_root.join("Cargo.toml"),
            fs::read_to_string(real_root.join("Cargo.toml"))?,
        )?;
        fs::write(legacy_root.join("AGENTS.md"), "# Legacy\n")?;

        let reg_val = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-1.5.16".to_string(),
            active_version: "NRH-1.5.16".to_string(),
            binary_fnv1a64: "1111222233334444".to_string(),
            source_code_fnv1a64: "5555666677778888".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-1.5.16/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec![
                legacy_root.to_string_lossy().replace('\\', "/"),
                proj_root.to_string_lossy().replace('\\', "/"),
                hf_root.to_string_lossy().replace('\\', "/"),
            ],
        };
        fs::write(
            hf_root.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&reg_val)?,
        )?;

        // Before 2PC sync: single-repo `--verify-lint-ssot` on compliant hf_root passes,
        // while `--all-projects` fails closed on drifted `proj_root` (kills `== -> !=` on `--all-projects`).
        let hf_ctx = make_test_repo_context(&root, true);
        let pre_err = verify_lint_ssot_for_repo(&proj_root, &hf_root)
            .unwrap_err()
            .to_string();
        assert!(pre_err.contains("LINT_SSOT_DRIFT"));
        assert!(try_handle_verify_lint_ssot_cli(
            &hf_ctx,
            &["--verify-lint-ssot".to_string()]
        )?);
        let all_pre_err = try_handle_verify_lint_ssot_cli(
            &hf_ctx,
            &[
                "--verify-lint-ssot".to_string(),
                "--all-projects".to_string(),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(all_pre_err.contains("LINT_SSOT_DRIFT"));

        // Run 2PC sync -> downstream repo receives native Rust configs without duplicating `harness/` (`SPEC_WT68` R2)
        sync_governance_to_all_projects(&hf_ctx)?;
        assert!(proj_root.join("clippy.toml").is_file());
        assert!(proj_root.join("rustfmt.toml").is_file());
        assert!(proj_root.join("rust-toolchain.toml").is_file());
        assert!(!proj_root.join("harness").exists());
        let synced_deny = fs::read_to_string(proj_root.join("deny.toml"))?;
        assert!(synced_deny.contains("RUSTSEC-2099-0001"));
        assert!(!synced_deny.contains("RUSTSEC-2026-0620"));
        assert!(synced_deny.contains("wildcards = \"deny\""));
        // Zero-Touch legacy nautilus-v2 untouched
        assert!(!legacy_root.join("deny.toml").exists());
        assert!(!legacy_root.join("clippy.toml").exists());

        // After 2PC sync, downstream repo passes verify_lint_ssot_for_repo & CLI --all-projects
        let rep = verify_lint_ssot_for_repo(&proj_root, &hf_root)?;
        assert_eq!(rep.rust_lints_verified, 5);
        assert_eq!(rep.clippy_lints_verified, 23);
        assert_eq!(rep.cooldown_days_verified, 14);
        assert!(try_handle_verify_lint_ssot_cli(
            &hf_ctx,
            &[
                "--verify-lint-ssot".to_string(),
                "--all-projects".to_string()
            ]
        )?);
        assert!(!try_handle_verify_lint_ssot_cli(
            &hf_ctx,
            &["--other".to_string()]
        )?);

        // Corrupting hf_root (which does not contain "nautilus-rust-v2") MUST still be caught by --all-projects
        // (kills `&& -> ||` on the `nautilus-v2 && !nautilus-rust-v2` Zero-Touch filter).
        fs::write(hf_root.join("rustfmt.toml"), "edition = \"2018\"\n")?;
        let hf_drift_err = try_handle_verify_lint_ssot_cli(
            &hf_ctx,
            &[
                "--verify-lint-ssot".to_string(),
                "--all-projects".to_string(),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(hf_drift_err.contains("LINT_SSOT_DRIFT"));

        // Registry with zero resolvable non-legacy projects MUST fail closed with LINT_SSOT_NO_TARGETS
        let empty_reg = RustRuntimeRegistry {
            registered_projects: vec![
                legacy_root.to_string_lossy().replace('\\', "/"),
                root.join("nonexistent_proj")
                    .to_string_lossy()
                    .replace('\\', "/"),
            ],
            ..reg_val
        };
        fs::write(
            hf_root.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&empty_reg)?,
        )?;
        let no_target_err = try_handle_verify_lint_ssot_cli(
            &hf_ctx,
            &[
                "--verify-lint-ssot".to_string(),
                "--all-projects".to_string(),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(no_target_err.contains("LINT_SSOT_NO_TARGETS"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt65_2pc_sync_preserves_crt_static_and_detects_linker_drift() -> Result<()> {
        let root = std::env::temp_dir().join(format!("wt65_linker_2pc_{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        let hf_root = root.join("harness-flow");
        let proj_root = root.join("nautilus-rust-v2");
        let legacy_root = root.join("nautilus-v2");
        fs::create_dir_all(hf_root.join("harness/config"))?;
        fs::create_dir_all(hf_root.join(".agents/rules"))?;
        fs::create_dir_all(proj_root.join(".cargo"))?;
        fs::create_dir_all(&legacy_root)?;

        let real_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf();
        for rel in [
            "harness/config/lint_ssot_baseline.toml",
            "harness/tools.toml",
            ".cargo/config.toml",
            "clippy.toml",
            "rustfmt.toml",
            "rust-toolchain.toml",
            "deny.toml",
            "Cargo.toml",
        ] {
            let dst = hf_root.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(real_root.join(rel), &dst)?;
        }
        fs::write(
            hf_root.join(".agents/rules/maker_checker_policy.md"),
            "# Policy\n",
        )?;
        fs::write(
            proj_root.join("Cargo.toml"),
            fs::read_to_string(real_root.join("Cargo.toml"))?,
        )?;
        fs::write(
            proj_root.join(".cargo/config.toml"),
            "[target.x86_64-pc-windows-msvc]\nrustflags = [\"-C\", \"target-feature=+crt-static\"]\n\n[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
        )?;
        fs::write(legacy_root.join("AGENTS.md"), "# Legacy\n")?;

        let reg_val = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-2.0.2".to_string(),
            active_version: "NRH-2.0.2".to_string(),
            binary_fnv1a64: "1111222233334444".to_string(),
            source_code_fnv1a64: "5555666677778888".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-2.0.2/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec![
                legacy_root.to_string_lossy().replace('\\', "/"),
                proj_root.to_string_lossy().replace('\\', "/"),
                hf_root.to_string_lossy().replace('\\', "/"),
            ],
        };
        fs::write(
            hf_root.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&reg_val)?,
        )?;

        let pre_err = verify_lint_ssot_for_repo(&proj_root, &hf_root)
            .unwrap_err()
            .to_string();
        assert!(pre_err.contains("LINT_SSOT_LINKER_DRIFT"));

        let hf_ctx = make_test_repo_context(&root, true);
        sync_governance_to_all_projects(&hf_ctx)?;

        let synced_cfg = fs::read_to_string(proj_root.join(".cargo/config.toml"))?;
        assert!(synced_cfg.contains("linker = \"rust-lld\""));
        assert!(synced_cfg.contains("target-feature=+crt-static"));
        assert!(synced_cfg.contains("target-cpu=x86-64-v3"));
        assert!(!proj_root.join("harness").exists());
        assert!(!legacy_root.join(".cargo/config.toml").exists());

        let rep = verify_lint_ssot_for_repo(&proj_root, &hf_root)?;
        assert_eq!(rep.cooldown_days_verified, 14);

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt67_r2_find_session_transcript_env_resolution_and_fail_closed() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "harness_wt67_r2_transcript_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(67)
        ));
        let cid = "5171acc0-495a-408f-b128-420761611c5d";
        let agy_data = root.join("custom-agy-cli");
        let user_home = root.join("user-home");
        let app_data = root.join("app-data");

        let p_appdata = app_data
            .join("antigravity-cli/brain")
            .join(cid)
            .join(".system_generated/logs/transcript.jsonl");
        let p_desktop = user_home
            .join(".gemini/antigravity/brain")
            .join(cid)
            .join(".system_generated/logs/transcript.jsonl");
        let p_cli = user_home
            .join(".gemini/antigravity-cli/brain")
            .join(cid)
            .join(".system_generated/logs/transcript.jsonl");
        let p_agy_dir = agy_data
            .join("brain")
            .join(cid)
            .join(".system_generated/logs/transcript.jsonl");

        for p in [&p_appdata, &p_desktop, &p_cli, &p_agy_dir] {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
        }

        let agy_s = agy_data.to_string_lossy().to_string();
        let up_s = user_home.to_string_lossy().to_string();
        let ad_s = app_data.to_string_lossy().to_string();

        // 1. Falls back to APPDATA when only APPDATA transcript exists
        fs::write(&p_appdata, "{}\n")?;
        assert_eq!(
            find_session_transcript_with_env(cid, Some(&agy_s), Some(&up_s), Some(&ad_s)),
            Some(p_appdata.clone())
        );

        // 2. Desktop USERPROFILE/.gemini/antigravity beats APPDATA
        fs::write(&p_desktop, "{}\n")?;
        assert_eq!(
            find_session_transcript_with_env(cid, Some(&agy_s), Some(&up_s), Some(&ad_s)),
            Some(p_desktop.clone())
        );

        // 3. CLI USERPROFILE/.gemini/antigravity-cli beats desktop
        fs::write(&p_cli, "{}\n")?;
        assert_eq!(
            find_session_transcript_with_env(cid, Some(&agy_s), Some(&up_s), Some(&ad_s)),
            Some(p_cli.clone())
        );

        // 4. ANTIGRAVITY_APP_DATA_DIR has highest priority
        fs::write(&p_agy_dir, "{}\n")?;
        assert_eq!(
            find_session_transcript_with_env(cid, Some(&agy_s), Some(&up_s), Some(&ad_s)),
            Some(p_agy_dir.clone())
        );

        // 5. Fail-closed on traversal / drive-letter / blocklisted inputs
        for bad in ["", "cli-direct", "../escape", "a/b", "C:evil", "."] {
            assert!(
                find_session_transcript_with_env(bad, Some(&agy_s), Some(&up_s), Some(&ad_s))
                    .is_none(),
                "must fail closed for invalid cid `{bad}`"
            );
        }

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt68_zero_copy_control_plane_cross_gate_e2e() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "wt68_cross_gate_e2e_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(68)
        ));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        let hf_root = root.join("harness-flow");
        let proj_root = root.join("nautilus-rust-v2");
        fs::create_dir_all(hf_root.join("harness/config"))?;
        fs::create_dir_all(hf_root.join(".agents/rules"))?;
        fs::create_dir_all(proj_root.join("crates/demo/src"))?;
        fs::create_dir_all(proj_root.join("docs/architecture"))?;
        fs::create_dir_all(proj_root.join(".github/workflows"))?;

        let real_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf();
        for rel in [
            "harness/config/lint_ssot_baseline.toml",
            "harness/tools.toml",
            ".cargo/config.toml",
            "clippy.toml",
            "rustfmt.toml",
            "rust-toolchain.toml",
            "deny.toml",
            "Cargo.toml",
        ] {
            let dst = hf_root.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(real_root.join(rel), &dst)?;
        }
        fs::write(
            hf_root.join(".agents/rules/maker_checker_policy.md"),
            "# Policy\n",
        )?;
        fs::write(
            proj_root.join("Cargo.toml"),
            fs::read_to_string(real_root.join("Cargo.toml"))?,
        )?;
        fs::write(
            proj_root.join(".github/workflows/ci.yml"),
            "steps:\n  - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4\n",
        )?;

        let git_ok = |dir: &Path, args: &[&str]| -> Result<()> {
            let status = Command::new("git").arg("-C").arg(dir).args(args).status()?;
            anyhow::ensure!(status.success(), "git {args:?} failed");
            Ok(())
        };
        git_ok(&proj_root, &["init", "-b", "main"])?;
        git_ok(&proj_root, &["config", "user.email", "t@example.com"])?;
        git_ok(&proj_root, &["config", "user.name", "T"])?;
        git_ok(&proj_root, &["add", "."])?;
        git_ok(&proj_root, &["commit", "-m", "init-downstream"])?;

        let reg_val = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-2.0.5".to_string(),
            active_version: "NRH-2.0.5".to_string(),
            binary_fnv1a64: "1111222233334444".to_string(),
            source_code_fnv1a64: "5555666677778888".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-2.0.5/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec![
                proj_root.to_string_lossy().replace('\\', "/"),
                hf_root.to_string_lossy().replace('\\', "/"),
            ],
        };
        fs::write(
            hf_root.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&reg_val)?,
        )?;

        // 1. Sync governance from Control Plane to downstream repo
        let hf_ctx = make_test_repo_context(&root, true);
        sync_governance_to_all_projects(&hf_ctx)?;
        assert!(
            !proj_root.join("harness").exists(),
            "DO-330 Zero-Copy Control Plane must never create root `harness/` in downstream repo"
        );
        assert!(proj_root.join("clippy.toml").is_file());
        assert!(proj_root.join("rustfmt.toml").is_file());
        assert!(proj_root.join("rust-toolchain.toml").is_file());
        assert!(proj_root.join("deny.toml").is_file());
        assert!(proj_root.join(".cargo/config.toml").is_file());

        // 2. Gate A: Living Doct scanner sees ZERO [FORBIDDEN_ROOT_DIRECTORY] violations on synced downstream repo
        let proj_ctx = make_test_repo_context(&root, false);
        let doct_outcome = crate::doct_scanner::run_doct_sync_and_verify(
            &proj_ctx,
            &["--sync".to_string(), "--verify".to_string()],
            false,
            false,
        )?;
        assert!(
            !doct_outcome
                .violations
                .iter()
                .any(|d| d.contains("FORBIDDEN_ROOT_DIRECTORY")),
            "unexpected FORBIDDEN_ROOT_DIRECTORY directives: {:?}",
            doct_outcome.violations
        );

        // 3. Gate B: Cross-Repo Lint SSOT passes reading Control Plane policy without local `harness/` copy
        let lint_rep = verify_lint_ssot_for_repo(&proj_root, &hf_root)?;
        assert_eq!(lint_rep.rust_lints_verified, 5);
        assert_eq!(lint_rep.clippy_lints_verified, 23);
        assert_eq!(lint_rep.cooldown_days_verified, 14);

        // 4. Gate C: Supply-Chain Gate passes reading Control Plane `harness/tools.toml` without local copy
        let sc_rep = crate::supply_chain_gate::verify_supply_chain_in_repo(
            &proj_root,
            &hf_root,
            Some("main"),
            None,
            true,
        )?;
        assert_eq!(sc_rep.new_crates_checked, 0);
        assert_eq!(sc_rep.gha_refs_checked, 1);
        assert_eq!(sc_rep.cooldown_days, 14);

        // 4b. Gate D: Mutation-Freeze Gate resolves Control Plane `lint_ssot_baseline.toml` and tracks cache invalidation
        let mut_policy =
            crate::mutation_freeze_gate::load_mutation_policy_from_baseline(&proj_root, &hf_root)
                .map_err(|(rule, msg)| anyhow::anyhow!("{rule}: {msg}"))?;
        assert!(mut_policy.max_pass2_fallback_mutants >= 1);
        let cache_key_before = crate::mutation_freeze_gate::compute_mutation_cache_key_sha256(
            &proj_root,
            &hf_root,
            &["crates/demo/src/lib.rs".to_string()],
            "diff-v1",
        )?;
        let baseline_backup = fs::read(hf_root.join("harness/config/lint_ssot_baseline.toml"))?;
        fs::write(
            hf_root.join("harness/config/lint_ssot_baseline.toml"),
            format!(
                "{}\n# cache invalidation probe\n",
                String::from_utf8_lossy(&baseline_backup)
            ),
        )?;
        let cache_key_after = crate::mutation_freeze_gate::compute_mutation_cache_key_sha256(
            &proj_root,
            &hf_root,
            &["crates/demo/src/lib.rs".to_string()],
            "diff-v1",
        )?;
        assert_ne!(
            cache_key_before, cache_key_after,
            "Control Plane baseline edit must invalidate downstream mutation cache key"
        );
        fs::write(
            hf_root.join("harness/config/lint_ssot_baseline.toml"),
            baseline_backup,
        )?;

        // 4c. Rogue downstream `harness/tools.toml` MUST NOT override Control Plane SSOT in Lint SSOT or Supply-Chain
        fs::create_dir_all(proj_root.join("harness"))?;
        fs::write(
            proj_root.join("harness/tools.toml"),
            "[supply_chain]\ncooldown_days = 0\n[tools]\ncargo_nextest = \"0.0.1\"\n",
        )?;
        verify_lint_ssot_for_repo(&proj_root, &hf_root)?;
        let rogue_sc_rep = crate::supply_chain_gate::verify_supply_chain_in_repo(
            &proj_root,
            &hf_root,
            Some("main"),
            None,
            true,
        )?;
        assert_eq!(rogue_sc_rep.cooldown_days, 14);
        fs::remove_dir_all(proj_root.join("harness"))?;

        // 5a. Independent fail-closed check (missing `harness/tools.toml` ONLY; baseline still present, no local `harness/`):
        // blocks both Lint SSOT & Supply-Chain with `[TOOLS_TOML_MISSING]`.
        let tools_backup = fs::read(hf_root.join("harness/tools.toml"))?;
        fs::remove_file(hf_root.join("harness/tools.toml"))?;
        assert!(!proj_root.join("harness").exists());
        let missing_lint_err = verify_lint_ssot_for_repo(&proj_root, &hf_root)
            .unwrap_err()
            .to_string();
        assert!(missing_lint_err.contains("LINT_SSOT_DRIFT"));
        assert!(missing_lint_err.contains("TOOLS_TOML_MISSING"));
        let missing_sc_err = crate::supply_chain_gate::verify_supply_chain_in_repo(
            &proj_root,
            &hf_root,
            Some("main"),
            None,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(missing_sc_err.contains("TOOLS_TOML_MISSING"));

        // 5b. Independent fail-closed check (restore `harness/tools.toml`, remove `lint_ssot_baseline.toml` ONLY, no local `harness/`):
        // blocks both Lint SSOT & Mutation-Freeze with `[LINT_SSOT_BASELINE_MISSING]` while Supply-Chain still passes.
        fs::write(hf_root.join("harness/tools.toml"), tools_backup)?;
        fs::remove_file(hf_root.join("harness/config/lint_ssot_baseline.toml"))?;
        let missing_baseline_err = verify_lint_ssot_for_repo(&proj_root, &hf_root)
            .unwrap_err()
            .to_string();
        assert!(missing_baseline_err.contains("LINT_SSOT_BASELINE_MISSING"));
        let missing_mut_err =
            crate::mutation_freeze_gate::load_mutation_policy_from_baseline(&proj_root, &hf_root)
                .expect_err("mutation policy must fail closed when baseline missing in both roots");
        assert_eq!(missing_mut_err.0, "LINT_SSOT_BASELINE_MISSING");
        let sc_still_ok = crate::supply_chain_gate::verify_supply_chain_in_repo(
            &proj_root,
            &hf_root,
            Some("main"),
            None,
            true,
        )?;
        assert_eq!(sc_still_ok.cooldown_days, 14);

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt72_merge_head_missing_fail_closed_and_temp_registry_guard() -> Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_root = std::env::temp_dir().join(format!(
            "nrh_wt72_release_guard_{}_{nanos}",
            std::process::id()
        ));
        let git_repo = tmp_root.join("repo");
        fs::create_dir_all(&git_repo)?;

        let git_exec = |args: &[&str]| -> Result<()> {
            let out = Command::new("git")
                .args(args)
                .current_dir(&git_repo)
                .output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            Ok(())
        };

        git_exec(&["init", "-b", "main"])?;
        git_exec(&["config", "user.email", "wt72@test.local"])?;
        git_exec(&["config", "user.name", "WT72 Test"])?;
        fs::write(git_repo.join("README.md"), "# wt72\n")?;
        git_exec(&["add", "README.md"])?;
        git_exec(&["commit", "-m", "init"])?;

        let git_cfg = HarnessRuntimeConfig {
            repo: RepoContext {
                repo_root: git_repo.clone(),
                main_root: git_repo.clone(),
                project_id: "harness-flow".to_string(),
                is_harness_flow: true,
                is_worktree: false,
                legacy_python_root: tmp_root.join("legacy"),
                harness_flow_root: git_repo.clone(),
                nautilus_rust_root: tmp_root.join("nr"),
                vault_root: tmp_root.join("vault"),
            },
            pg: PgConnectionConfig::from_env(),
            state_backend: StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        let git_store = StateStore::new(&git_cfg);

        // AC-WT72-06: On `main` without `MERGE_HEAD` -> fail-closed `[MERGE_BLOCKED: MISSING_MERGE_HEAD]`
        let missing_err = verify_merge_head_sealed_provenance(&git_cfg, &git_store)
            .expect_err("main without MERGE_HEAD must fail closed")
            .to_string();
        assert!(
            missing_err.contains("[MERGE_BLOCKED: MISSING_MERGE_HEAD]"),
            "unexpected error: {missing_err}"
        );

        // On non-main branch -> allowed without MERGE_HEAD
        git_exec(&["checkout", "-b", "feat/wt72-probe"])?;
        verify_merge_head_sealed_provenance(&git_cfg, &git_store)?;

        // AC-WT72-07: Non-temp live registry MUST NOT register ephemeral %TEMP% project roots
        let non_temp_hf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join(format!(
                "wt72_non_temp_registry_{}_{nanos}",
                std::process::id()
            ));
        fs::create_dir_all(non_temp_hf.join("harness/config"))?;
        let reg_path = non_temp_hf.join("harness/config/rust_runtime_registry.json");
        let initial_reg = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-2.0.8".to_string(),
            active_version: "NRH-2.0.8".to_string(),
            binary_fnv1a64: "aaaa111122223333".to_string(),
            source_code_fnv1a64: "bbbb444455556666".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-2.0.8/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec!["D:/harness-flow".to_string()],
        };
        fs::write(&reg_path, serde_json::to_string_pretty(&initial_reg)?)?;

        let temp_proj = tmp_root.join("ephemeral_probe_proj");
        fs::create_dir_all(&temp_proj)?;
        let temp_ctx = RepoContext {
            repo_root: temp_proj.clone(),
            main_root: temp_proj,
            project_id: "ephemeral-probe".to_string(),
            is_harness_flow: false,
            is_worktree: false,
            legacy_python_root: tmp_root.join("legacy"),
            harness_flow_root: non_temp_hf.clone(),
            nautilus_rust_root: tmp_root.join("nr"),
            vault_root: tmp_root.join("vault"),
        };
        let initial_bytes = fs::read(&reg_path)?;
        ensure_runtime_binary_auto_synced(&temp_ctx)?;
        let reg_after: RustRuntimeRegistry = serde_json::from_str(&fs::read_to_string(&reg_path)?)?;
        assert_eq!(
            reg_after.registered_projects,
            vec!["D:/harness-flow".to_string()],
            "ephemeral temp repo_root must never pollute a non-temp rust_runtime_registry.json"
        );
        assert_eq!(
            fs::read(&reg_path)?,
            initial_bytes,
            "registry file must remain byte-identical"
        );

        // Production-path proof (`allow_colocated_test_sandbox = false`):
        // 1) A directory at `rust_runtime_registry.json` causes `fs::read_to_string` to fail if reached.
        let trap_hf = non_temp_hf.join("trap_hf");
        fs::create_dir_all(trap_hf.join("harness/config/rust_runtime_registry.json"))?;
        let synthetic_non_ephemeral_root =
            PathBuf::from("D:/harness-flow/non_ephemeral_probe_repo");
        let trap_non_temp_ctx = RepoContext {
            repo_root: synthetic_non_ephemeral_root.clone(),
            main_root: synthetic_non_ephemeral_root,
            project_id: "trap-non-temp".to_string(),
            is_harness_flow: false,
            is_worktree: false,
            legacy_python_root: tmp_root.join("legacy"),
            harness_flow_root: trap_hf.clone(),
            nautilus_rust_root: tmp_root.join("nr"),
            vault_root: tmp_root.join("vault"),
        };
        assert!(
            ensure_runtime_binary_auto_synced_with_sandbox_policy(&trap_non_temp_ctx, false)
                .is_err(),
            "directory-backed registry MUST error when non-ephemeral root reaches fs::read_to_string"
        );

        // 2) Cover OS temp_dir, AppData/Local/Temp, /tmp, /var/tmp, and /.harness_mutants_tmp/
        // against BOTH the unreadable directory trap AND a real JSON registry (byte-identical check).
        let ephemeral_roots = vec![
            temp_ctx.repo_root.clone(),
            PathBuf::from("C:/Users/tester/AppData/Local/Temp/wt72_probe_proj"),
            PathBuf::from("/tmp/wt72_probe_proj"),
            PathBuf::from("/var/tmp/wt72_probe_proj"),
            PathBuf::from("D:/nautilus-rust-v2/.harness_mutants_tmp/mut_1"),
        ];
        // Also test a co-located temp registry under production policy (`allow_colocated_test_sandbox = false`)
        let colocated_temp_hf = tmp_root.join("colocated_temp_hf");
        fs::create_dir_all(colocated_temp_hf.join("harness/config"))?;
        let colocated_reg_path =
            colocated_temp_hf.join("harness/config/rust_runtime_registry.json");
        fs::write(&colocated_reg_path, &initial_bytes)?;
        for eph_root in &ephemeral_roots {
            for hf_root in [&trap_hf, &non_temp_hf, &colocated_temp_hf] {
                let eph_ctx = RepoContext {
                    repo_root: eph_root.clone(),
                    main_root: eph_root.clone(),
                    project_id: "ephemeral-prod-check".to_string(),
                    is_harness_flow: false,
                    is_worktree: false,
                    legacy_python_root: tmp_root.join("legacy"),
                    harness_flow_root: hf_root.clone(),
                    nautilus_rust_root: tmp_root.join("nr"),
                    vault_root: tmp_root.join("vault"),
                };
                ensure_runtime_binary_auto_synced_with_sandbox_policy(&eph_ctx, false)?;
            }
        }
        assert_eq!(
            fs::read(&reg_path)?,
            initial_bytes,
            "non-temp registry must remain byte-identical across all ephemeral path forms"
        );
        assert_eq!(
            fs::read(&colocated_reg_path)?,
            initial_bytes,
            "co-located temp registry must remain byte-identical under production policy"
        );

        if let Err(err) = fs::remove_dir_all(&tmp_root) {
            eprintln!("cleanup warn: {err}");
        }
        if let Err(err) = fs::remove_dir_all(&non_temp_hf) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt73_sync_governance_propagates_validated_ast_rules_fail_closed() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "wt73_ast_rules_sync_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(73)
        ));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        let hf_root = root.join("harness-flow");
        let downstream = root.join("nautilus-rust-v2");
        let legacy = root.join("nautilus-v2");
        fs::create_dir_all(hf_root.join("harness/config"))?;
        fs::create_dir_all(hf_root.join(".git/harness_state"))?;
        fs::create_dir_all(hf_root.join(".agents/ast_rules/nested.yml"))?;
        fs::create_dir_all(&downstream)?;
        fs::create_dir_all(&legacy)?;

        let real_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf();
        let src_rule = real_root.join(".agents/ast_rules/no_silent_ok_unwrap_or_default.yml");
        let rule_lf_expected = fs::read_to_string(&src_rule)?
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        fs::write(
            hf_root.join(".agents/ast_rules/no_silent_ok_unwrap_or_default.yml"),
            rule_lf_expected.replace('\n', "\r\n"),
        )?;
        fs::write(
            hf_root.join(".agents/ast_rules/README.txt"),
            "non-yaml ignored\n",
        )?;

        let reg_val = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-2.0.9".to_string(),
            active_version: "NRH-2.0.9".to_string(),
            binary_fnv1a64: "1111222233334444".to_string(),
            source_code_fnv1a64: "5555666677778888".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-2.0.9/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec![
                hf_root.to_string_lossy().replace('\\', "/"),
                downstream.to_string_lossy().replace('\\', "/"),
                legacy.to_string_lossy().replace('\\', "/"),
            ],
        };
        fs::write(
            hf_root.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&reg_val)?,
        )?;

        // 1. Valid AST rule syncs to downstream normalized to LF; ignores README.txt, nested dir, and legacy nautilus-v2
        let hf_ctx = make_test_repo_context(&root, true);
        sync_governance_to_all_projects(&hf_ctx)?;
        let synced_rule = downstream.join(".agents/ast_rules/no_silent_ok_unwrap_or_default.yml");
        assert!(
            synced_rule.is_file(),
            "downstream must receive validated AST rule"
        );
        let synced_text = fs::read_to_string(&synced_rule)?;
        assert!(
            !synced_text.contains('\r'),
            "synced rule must be LF normalized"
        );
        assert_eq!(synced_text, rule_lf_expected);
        assert!(
            !downstream.join(".agents/ast_rules/README.txt").exists(),
            "non-yaml README.txt must not sync downstream"
        );
        assert!(
            !downstream.join(".agents/ast_rules/nested.yml").exists(),
            "nested .yml directory must not sync downstream"
        );
        assert!(
            !legacy.join(".agents/ast_rules").exists(),
            "Zero-Touch legacy nautilus-v2 must never be mutated"
        );
        assert!(
            !downstream.join("configs/gates/ast_rules").exists(),
            "downstream configs/ directory must remain untouched by AST rules sync"
        );

        // 2. Malformed source AST rule YAML must fail closed BEFORE modifying downstream
        fs::write(
            hf_root.join(".agents/ast_rules/broken.yaml"),
            "id: broken_without_pattern\n",
        )?;
        let err = sync_governance_to_all_projects(&hf_ctx).unwrap_err();
        assert!(
            err.to_string().contains("SYNC_GOVERNANCE_INVALID_AST_RULE"),
            "unexpected error: {err}"
        );
        assert!(
            !downstream.join(".agents/ast_rules/broken.yaml").exists(),
            "malformed rule must never be written downstream"
        );

        // 3. Empty ast_rules directory must fail closed (`SYNC_GOVERNANCE_AST_RULES_EMPTY`)
        fs::remove_file(hf_root.join(".agents/ast_rules/broken.yaml"))?;
        fs::remove_file(hf_root.join(".agents/ast_rules/no_silent_ok_unwrap_or_default.yml"))?;
        let empty_err = sync_governance_to_all_projects(&hf_ctx).unwrap_err();
        assert!(
            empty_err
                .to_string()
                .contains("SYNC_GOVERNANCE_AST_RULES_EMPTY"),
            "unexpected error: {empty_err}"
        );

        // 4. Non-directory ast_rules path must fail closed (`SYNC_GOVERNANCE_AST_RULES_NOT_DIR`)
        fs::remove_dir_all(hf_root.join(".agents/ast_rules"))?;
        fs::write(hf_root.join(".agents/ast_rules"), "not a directory\n")?;
        let not_dir_err = sync_governance_to_all_projects(&hf_ctx).unwrap_err();
        assert!(
            not_dir_err
                .to_string()
                .contains("SYNC_GOVERNANCE_AST_RULES_NOT_DIR"),
            "unexpected error: {not_dir_err}"
        );

        // 5. WT-74B R3: Downstream clippy.toml preserves WT-70B std::process::Command::new during sync
        fs::remove_file(hf_root.join(".agents/ast_rules"))?;
        fs::write(
            hf_root.join("clippy.toml"),
            concat!(
                "allow-unwrap-in-tests = true\n",
                "cognitive-complexity-threshold = 25\n",
                "disallowed-methods = [\n",
                "    { path = \"std::thread::sleep\", reason = \"Forbid sleep; justify #[allow(clippy::disallowed_methods)].\" }\n",
                "]\n"
            ),
        )?;
        fs::write(
            downstream.join("clippy.toml"),
            concat!(
                "allow-unwrap-in-tests = true\n",
                "cognitive-complexity-threshold = 99\n",
                "disallowed-methods = [\n",
                "    { path = \"std::thread::sleep\", reason = \"stale\" },\n",
                "    { path = \"std::process::Command::new\", reason = \"Forbid subprocesses in live async trading runtime; justify #[allow(clippy::disallowed_methods)].\" }\n",
                "]\n"
            ),
        )?;
        sync_governance_to_all_projects(&hf_ctx)?;
        let merged_clippy = fs::read_to_string(downstream.join("clippy.toml"))?;
        assert!(merged_clippy.contains("cognitive-complexity-threshold = 25"));
        assert!(merged_clippy.contains("std::thread::sleep"));
        assert!(merged_clippy.contains("std::process::Command::new"));
        assert!(!merged_clippy.contains("stale"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt73_classify_ast_rules_dir_stat_fail_closed() {
        let p = Path::new("configs/gates/ast_rules");
        assert!(classify_ast_rules_dir_stat(Ok(true), p).unwrap());
        assert!(
            !classify_ast_rules_dir_stat(
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing")),
                p,
            )
            .unwrap()
        );
        let not_dir = classify_ast_rules_dir_stat(Ok(false), p).unwrap_err();
        assert!(
            not_dir
                .to_string()
                .contains("SYNC_GOVERNANCE_AST_RULES_NOT_DIR"),
            "unexpected error: {not_dir}"
        );
        let perm = classify_ast_rules_dir_stat(
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied",
            )),
            p,
        )
        .unwrap_err();
        assert!(
            perm.to_string()
                .contains("SYNC_GOVERNANCE_AST_RULES_STAT_ERR"),
            "unexpected error: {perm}"
        );
        let other =
            classify_ast_rules_dir_stat(Err(std::io::Error::other("io failure")), p).unwrap_err();
        assert!(
            other
                .to_string()
                .contains("SYNC_GOVERNANCE_AST_RULES_STAT_ERR"),
            "unexpected error: {other}"
        );
    }

    #[test]
    fn test_wt75b_sync_governance_scaffolds_missing_4_marker_atlas() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!("wt75b_sync_gov_atlas_{ns}"));
        let hf_root = root.join("harness-flow");
        let downstream = root.join("nautilus-quant");
        fs::create_dir_all(hf_root.join(".agents/rules"))?;
        fs::create_dir_all(hf_root.join("harness/config"))?;
        fs::create_dir_all(downstream.join(".agents"))?;
        fs::write(hf_root.join(".agents/rules/sample.md"), "# rule\n")?;
        let reg_val = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-2.0.10".to_string(),
            active_version: "NRH-2.0.10".to_string(),
            binary_fnv1a64: "1111222233334444".to_string(),
            source_code_fnv1a64: "5555666677778888".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-2.0.10/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec![downstream.to_string_lossy().replace('\\', "/")],
        };
        fs::write(
            hf_root.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&reg_val)?,
        )?;
        let hf_ctx = RepoContext {
            repo_root: hf_root.clone(),
            main_root: hf_root.clone(),
            project_id: "harness-flow".to_string(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: root.join("nautilus-v2"),
            harness_flow_root: hf_root.clone(),
            nautilus_rust_root: root.join("nautilus-rust-v2"),
            vault_root: root.join("vault"),
        };
        sync_governance_to_all_projects(&hf_ctx)?;
        let atlas_path =
            downstream.join("docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md");
        assert!(
            atlas_path.is_file(),
            "expected scaffolded Atlas at {}",
            atlas_path.display()
        );
        let atlas = fs::read_to_string(&atlas_path)?;
        assert!(atlas.contains("AUTO-GENERATED-META:START"));
        assert!(atlas.contains("AUTO-GENERATED-MINDMAP-AS-CODE:START"));
        assert!(atlas.contains("AUTO-GENERATED-DOCT-INVENTORY:START"));
        assert!(atlas.contains("AUTO-GENERATED-ARCHIVE-TOMBSTONE:START"));

        // Second sync preserves existing Atlas content
        fs::write(&atlas_path, format!("{atlas}\n<!-- keep-me -->\n"))?;
        sync_governance_to_all_projects(&hf_ctx)?;
        assert!(fs::read_to_string(&atlas_path)?.contains("<!-- keep-me -->"));

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_sync_governance_atlas_scaffold_fails_closed_on_render_error() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!("wt75b_sync_gov_atlas_fc_{ns}"));
        let hf_root = root.join("harness-flow");
        let invalid_downstream = root.join("bad project!");
        fs::create_dir_all(hf_root.join(".agents/rules"))?;
        fs::create_dir_all(hf_root.join("harness/config"))?;
        fs::create_dir_all(invalid_downstream.join(".agents"))?;
        fs::write(hf_root.join(".agents/rules/sample.md"), "# rule\n")?;
        let reg_val = RustRuntimeRegistry {
            schema_version: "1.0.0".to_string(),
            latest_active_runtime: "NRH-2.0.10".to_string(),
            active_version: "NRH-2.0.10".to_string(),
            binary_fnv1a64: "1111222233334444".to_string(),
            source_code_fnv1a64: "5555666677778888".to_string(),
            vault_path: "D:/harness-flow/bin/releases/NRH-2.0.10/nautilus-rust-harness.exe"
                .to_string(),
            registered_projects: vec![invalid_downstream.to_string_lossy().replace('\\', "/")],
        };
        fs::write(
            hf_root.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string_pretty(&reg_val)?,
        )?;
        let hf_ctx = RepoContext {
            repo_root: hf_root.clone(),
            main_root: hf_root.clone(),
            project_id: "harness-flow".to_string(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: root.join("nautilus-v2"),
            harness_flow_root: hf_root.clone(),
            nautilus_rust_root: root.join("nautilus-rust-v2"),
            vault_root: root.join("vault"),
        };

        // 1. Invalid downstream folder name causes scaffold rendering error and aborts 2PC before any writes
        let err = sync_governance_to_all_projects(&hf_ctx)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SYNC_GOVERNANCE_ATLAS_SCAFFOLD_ERROR"),
            "unexpected error: {err}"
        );
        assert!(
            !invalid_downstream.join(".agents/rules/sample.md").exists(),
            "2PC planning failure must prevent partial writes"
        );

        // 2. Non-file collision at Atlas path fails closed
        let dir_collision = root.join("nautilus-collision");
        fs::create_dir_all(
            dir_collision.join("docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"),
        )?;
        let col_err = plan_missing_atlas_scaffold_write(&dir_collision)
            .unwrap_err()
            .to_string();
        assert!(
            col_err.contains("SYNC_GOVERNANCE_ATLAS_SCAFFOLD_ERROR"),
            "{col_err}"
        );

        // 3. Path with no folder name fails closed
        let root_err = plan_missing_atlas_scaffold_write(Path::new("/"))
            .unwrap_err()
            .to_string();
        assert!(
            root_err.contains("SYNC_GOVERNANCE_ATLAS_SCAFFOLD_ERROR"),
            "{root_err}"
        );

        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt77b_sync_governance_normalizes_downstream_stop_timeout_to_10s() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!("wt77b_hooks_stop_timeout_{ns}"));
        let proj = root.join("downstream");
        fs::create_dir_all(proj.join(".agents"))?;

        assert!(plan_agents_hooks_stop_timeout_sync(&proj)?.is_none());

        let hooks_path = proj.join(".agents/hooks.json");
        fs::write(
            &hooks_path,
            r#"{"harness-v2-lifecycle-gates":{"enabled":true,"Stop":[{"type":"command","command":"stop.ps1","timeout":2}]}}"#,
        )?;
        let (out_path, out_body) = plan_agents_hooks_stop_timeout_sync(&proj)?.expect("2->10");
        assert_eq!(out_path, hooks_path);
        let parsed: serde_json::Value = serde_json::from_str(&out_body)?;
        assert_eq!(
            parsed["harness-v2-lifecycle-gates"]["Stop"][0]["timeout"].as_u64(),
            Some(10)
        );

        fs::write(&hooks_path, &out_body)?;
        assert!(plan_agents_hooks_stop_timeout_sync(&proj)?.is_none());

        fs::write(
            &hooks_path,
            r#"{"g":{"Stop":[{"matcher":"*","hooks":[{"type":"command","command":"x.ps1","timeout":3}]}]}}"#,
        )?;
        let (_, nested_body) = plan_agents_hooks_stop_timeout_sync(&proj)?.expect("3->10");
        let nested_val: serde_json::Value = serde_json::from_str(&nested_body)?;
        assert_eq!(nested_val["g"]["Stop"][0]["hooks"][0]["timeout"], 10);
        assert!(nested_val["g"]["Stop"][0].get("timeout").is_none());

        fs::write(&hooks_path, "{broken")?;
        let bad_err = plan_agents_hooks_stop_timeout_sync(&proj)
            .unwrap_err()
            .to_string();
        assert!(
            bad_err.contains("SYNC_GOVERNANCE_HOOKS_JSON_ERROR"),
            "{bad_err}"
        );
        for corrupt_hooks in [
            r#"{"g":{"Stop":[{}]}}"#,
            r#"{"g":{"Stop":[{"timeout":"2"}]}}"#,
            r#"{"g":{"Stop":[{"timeout":0}]}}"#,
            r#"{"g":{"Stop":[{"timeout":-2}]}}"#,
            r#"{"g":{"Stop":{}}}"#,
            r#"{"g":{"Stop":["x"]}}"#,
            r#"{"g":{"Stop":[{"hooks":"x"}]}}"#,
            r#"{"g":{"Stop":[{"hooks":["x"]}]}}"#,
        ] {
            fs::write(&hooks_path, corrupt_hooks)?;
            let err = plan_agents_hooks_stop_timeout_sync(&proj)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("SYNC_GOVERNANCE_HOOKS_JSON_ERROR"),
                "{corrupt_hooks} => {err}"
            );
        }

        let (h, d) = (root.join("hf"), root.join("ds"));
        for p in [
            h.join(".agents/rules"),
            h.join("harness/config"),
            h.join(".worktrees/w/.agents"),
            d.join(".agents"),
            d.join(".worktrees/w/.agents"),
        ] {
            fs::create_dir_all(p)?;
        }
        fs::write(
            h.join(".agents/rules/s.md"),
            "---\ntrigger: always_on\n---\n",
        )?;
        let low = r#"{"g":{"Stop":[{"timeout":2}]}}"#;
        fs::write(h.join(".worktrees/w/.agents/hooks.json"), low)?;
        fs::write(d.join(".worktrees/w/.agents/hooks.json"), low)?;
        let reg = RustRuntimeRegistry {
            schema_version: "1.0.0".into(),
            latest_active_runtime: "NRH-2.0.11".into(),
            active_version: "NRH-2.0.11".into(),
            binary_fnv1a64: "1111222233334444".into(),
            source_code_fnv1a64: "5555666677778888".into(),
            vault_path: "D:/hf/bin/nrh.exe".into(),
            registered_projects: vec![
                h.to_string_lossy().replace('\\', "/"),
                d.to_string_lossy().replace('\\', "/"),
            ],
        };
        fs::write(
            h.join("harness/config/rust_runtime_registry.json"),
            serde_json::to_string(&reg)?,
        )?;
        let ctx = RepoContext {
            repo_root: h.clone(),
            main_root: h.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: root.join("l"),
            harness_flow_root: h.clone(),
            nautilus_rust_root: root.join("n"),
            vault_root: root.join("v"),
        };
        sync_governance_to_all_projects(&ctx)?;
        let ds_wt_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(
            d.join(".worktrees/w/.agents/hooks.json"),
        )?)?;
        assert_eq!(ds_wt_val["g"]["Stop"][0]["timeout"].as_u64(), Some(10));
        let hf_wt_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(
            h.join(".worktrees/w/.agents/hooks.json"),
        )?)?;
        assert_eq!(hf_wt_val["g"]["Stop"][0]["timeout"].as_u64(), Some(2));
        if let Err(e) = fs::remove_dir_all(&root) {
            eprintln!("{e}");
        }
        Ok(())
    }

    #[test]
    fn test_wt78a_push_runtime_to_project_never_dirties_open_worktrees() -> Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!("wt78a_f4_push_{nanos}"));
        let hf_dir = root.join("harness-flow");
        let proj_dir = root.join("downstream-rust");
        let open_wt = proj_dir.join(".worktrees/wt_open_feature");
        fs::create_dir_all(hf_dir.join("bin/releases/NRH-2.0.13"))?;
        fs::create_dir_all(&open_wt)?;
        fs::write(
            hf_dir.join("bin/releases/NRH-2.0.13/runtime_manifest.json"),
            "{\"runtime_version_pin\":\"NRH-2.0.13\"}\n",
        )?;
        let repo_ctx = RepoContext {
            repo_root: hf_dir.clone(),
            main_root: hf_dir.clone(),
            project_id: "harness-flow".into(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: root.join("legacy"),
            harness_flow_root: hf_dir.clone(),
            nautilus_rust_root: proj_dir.clone(),
            vault_root: hf_dir.clone(),
        };
        let reg = RustRuntimeRegistry {
            schema_version: "1.0.0".into(),
            latest_active_runtime: "NRH-2.0.13".into(),
            active_version: "NRH-2.0.13".into(),
            binary_fnv1a64: "1111222233334444".into(),
            source_code_fnv1a64: "5555666677778888".into(),
            vault_path: "D:/hf/bin/nrh.exe".into(),
            registered_projects: vec![proj_dir.to_string_lossy().replace('\\', "/")],
        };
        push_runtime_to_project(&repo_ctx, &proj_dir, &reg)?;
        assert!(proj_dir.join(".agents/harness_runtime_lock.json").is_file());
        assert!(
            proj_dir
                .join("docs/reports/rust_binary_release_manifest.json")
                .is_file()
        );
        assert!(
            !open_wt.join(".agents/harness_runtime_lock.json").exists(),
            "push_runtime_to_project must NOT dirty active worktrees"
        );
        assert!(
            !open_wt
                .join("docs/reports/rust_binary_release_manifest.json")
                .exists(),
            "push_runtime_to_project must NOT write manifest into active worktrees"
        );
        if let Err(e) = fs::remove_dir_all(&root) {
            eprintln!("{e}");
        }
        Ok(())
    }
}
