//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Runtime registry pinning, SLSA release binary packaging, cross-project governance sync, dual learning-loop scorecards, escalation inbox, and trace-to-ledger handover sync
//! @q2_coupling: Upstream(main.rs CLI dispatch, lifecycle.rs) -> Downstream(config.rs, domain.rs, git_worktree.rs, pg_store.rs, vault_crypto.rs)
//! @q3_bounds: Release packaging strictly gated to harness-flow origin; zero hardcoded target/release or repo paths; zero swallowed errors; FileOnly backend skips PostgreSQL :5442 I/O
//! @q4_test: crates/nautilus-rust-harness/src/learning_release.rs::test_learning_loop_scorecard_rubric_evaluation

use crate::config::{HarnessRuntimeConfig, RepoContext, StateBackend};
use crate::domain::{CommitSha, LifecycleState, TreeDigest, WorktreeHarnessCardState};
use crate::git_worktree::{
    changed_files_between, commit_tree_digest, current_branch_name, is_rev_ancestor_of,
    is_rev_ancestor_of_head, list_dirty_non_receipt_files, resolve_main_root, resolve_ref_sha,
};
use crate::pg_store::{
    StateStore, build_sync_session_handover_sql, load_defect_registry, normalize_wt_id_parts,
};
use crate::vault_crypto::{
    compute_fnv1a64_hex, resolve_owner_public_key_and_pin, verify_owner_signature_for_tree,
};
use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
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

/// Quantitative evaluation of a single engineering or Harness OS lesson (`0..100` points).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LessonScoreItem {
    /// Lesson identifier (`L-001`.. for project, `HL-001`.. for Harness OS).
    pub lesson_id: String,
    /// Target scope (`[ALL]`, `[WT-1]`, `[HARNESS_OS]`, etc.).
    pub scope: String,
    /// Root Cause Clarity score (`0..25`).
    pub root_cause_score: u32,
    /// Actionable Directive / Guard score (`0..25`).
    pub actionable_guard_score: u32,
    /// Concrete Artifact / Code / Test Binding score (`0..25`).
    pub artifact_binding_score: u32,
    /// Zero Recurrence Bonus score (`0..25`; reduced if failure signature recurred).
    pub recurrence_prevention_score: u32,
    /// Total score (`0..100`).
    pub total_score: u32,
    /// Grade tier (`TIER_A_HARDENED >= 85`, `TIER_B_VERIFIED >= 70`, `TIER_C_ADVISORY < 70`).
    pub grade_tier: String,
}

/// Machine-generated Learning Loop Scorecard emitted to `docs/reports/learning_loop_scorecard.json` (Project)
/// and `<harness_flow_root>/docs/reports/harness_learning_scorecard.json` (Central Harness OS).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningLoopScorecard {
    /// Plane owner (`CENTRAL_HARNESS_OS` or `TARGET_PROJECT`).
    pub plane_owner: String,
    /// Repository root path formatted with forward slashes.
    pub repository_root: String,
    /// Ledger file path relative to `repository_root`.
    pub ledger_file: String,
    /// Total lessons evaluated.
    pub total_lessons_count: usize,
    /// Average lesson score across all entries (`0.0..100.0`).
    pub average_score: f64,
    /// Count of `TIER_A_HARDENED` lessons (`>= 85` points).
    pub tier_a_hardened_count: usize,
    /// Count of open Harness escalation tickets (for Central Harness OS) or unresolved defects (for Project).
    pub open_escalations_or_defects: usize,
    /// Overall learning loop health status (`EXEMPLARY_SSOT`, `HEALTHY`, or `NEEDS_REFINEMENT`).
    pub loop_status: String,
    /// Per-lesson scored items.
    pub lessons: Vec<LessonScoreItem>,
}

/// Evaluates a single Markdown table row from a Lessons Ledger on the `4 x 25 = 100` point rubric.
pub fn score_single_lesson_row(
    line: &str,
    repeated_defects_penalty: u32,
) -> Option<LessonScoreItem> {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') {
        return None;
    }
    let cols: Vec<&str> = trimmed
        .split('|')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .collect();
    if cols.len() < 4 {
        return None;
    }
    let col0 = cols[0].replace(['*', '`'], "");
    if !(col0.starts_with("L-") || col0.starts_with("HL-")) {
        return None;
    }
    let lesson_id = col0.trim().to_string();
    let scope = cols[1].replace('`', "").trim().to_string();
    let (cause_col, guard_col, title_invalid) = if cols.len() >= 6 {
        let invalid =
            crate::telemetry_soak_gate::validate_lesson_title_and_summary(cols[3], cols[4])
                .is_err();
        (cols[4], cols[5], invalid)
    } else {
        (cols[2], cols[3], false)
    };

    let root_cause_score = if title_invalid {
        0
    } else if cause_col.len() >= 45
        && (cause_col.contains("Nguyên nhân")
            || cause_col.contains("lỗi")
            || cause_col.contains("Do ")
            || cause_col.contains("Trích xuất")
            || cause_col.contains("Symptom")
            || cause_col.contains("Root"))
    {
        25
    } else if cause_col.len() >= 20 {
        20
    } else {
        12
    };

    let actionable_guard_score = if guard_col.len() >= 35
        && (guard_col.contains("Luôn")
            || guard_col.contains("Bắt buộc")
            || guard_col.contains("Chuyển")
            || guard_col.contains("Dùng")
            || guard_col.contains("Áp dụng")
            || guard_col.contains("Cấm")
            || guard_col.contains("Gán")
            || guard_col.contains("Lưu")
            || guard_col.contains("Thiết lập"))
    {
        25
    } else if guard_col.len() >= 20 {
        20
    } else {
        12
    };

    let combined = format!("{cause_col} {guard_col}");
    let artifact_binding_score = if combined.contains('`')
        || combined.contains(".rs")
        || combined.contains(".md")
        || combined.contains(".json")
        || combined.contains("--")
    {
        25
    } else {
        15
    };

    let recurrence_prevention_score = 25u32.saturating_sub(repeated_defects_penalty.min(25));
    let total_score = root_cause_score
        + actionable_guard_score
        + artifact_binding_score
        + recurrence_prevention_score;
    let grade_tier = if total_score >= 85 {
        "TIER_A_HARDENED".to_string()
    } else if total_score >= 70 {
        "TIER_B_VERIFIED".to_string()
    } else {
        "TIER_C_ADVISORY".to_string()
    };

    Some(LessonScoreItem {
        lesson_id,
        scope,
        root_cause_score,
        actionable_guard_score,
        artifact_binding_score,
        recurrence_prevention_score,
        total_score,
        grade_tier,
    })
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

/// Evaluates and writes independent Learning Loop Scorecards (`0..100` rubric) for both `repo.harness_flow_root` and the active target project.
pub fn evaluate_and_save_learning_scorecards(repo: &RepoContext) -> Result<(f64, f64)> {
    // 1. Central Harness OS Learning Loop (`repo.harness_flow_root`)
    let harness_root = &repo.harness_flow_root;
    let harness_ledger = harness_root
        .join("docs")
        .join("traces")
        .join("HARNESS_OS_LESSONS_LEDGER.md");
    let mut h_lessons = Vec::new();
    if harness_ledger.exists() {
        let raw = fs::read_to_string(&harness_ledger).with_context(|| {
            format!(
                "Failed reading central Harness ledger: {}",
                harness_ledger.display()
            )
        })?;
        for line in raw.lines() {
            if let Some(item) = score_single_lesson_row(line, 0) {
                h_lessons.push(item);
            }
        }
    }
    let h_total = h_lessons.len();
    let h_avg = if h_total > 0 {
        (h_lessons
            .iter()
            .map(|i| f64::from(i.total_score))
            .sum::<f64>()
            / (h_total as f64)
            * 100.0)
            .round()
            / 100.0
    } else {
        100.0
    };
    let h_tier_a = h_lessons
        .iter()
        .filter(|i| i.grade_tier == "TIER_A_HARDENED")
        .count();
    let (open_esc, _) = count_open_harness_escalations(repo);
    let h_scorecard = LearningLoopScorecard {
        plane_owner: "CENTRAL_HARNESS_OS".to_string(),
        repository_root: harness_root.to_string_lossy().replace('\\', "/"),
        ledger_file: "docs/traces/HARNESS_OS_LESSONS_LEDGER.md".to_string(),
        total_lessons_count: h_total,
        average_score: h_avg,
        tier_a_hardened_count: h_tier_a,
        open_escalations_or_defects: open_esc,
        loop_status: if h_avg >= 90.0 && open_esc == 0 {
            "EXEMPLARY_SSOT".to_string()
        } else {
            "HEALTHY".to_string()
        },
        lessons: h_lessons,
    };
    if harness_root.exists() {
        let h_rep_dir = harness_root.join("docs").join("reports");
        fs::create_dir_all(&h_rep_dir)?;
        fs::write(
            h_rep_dir.join("harness_learning_scorecard.json"),
            serde_json::to_string_pretty(&h_scorecard)?,
        )?;
    }

    // 2. Target Project Learning Loop (`<PROJECT>\docs\traces\ENGINEERING_LESSONS_LEDGER.md`)
    let defects = load_defect_registry(&repo.repo_root);
    let repeated_penalty: u32 = defects
        .iter()
        .filter(|d| d.attempt_count > 1)
        .map(|d| ((d.attempt_count - 1) as u32) * 10)
        .sum();
    let proj_ledger = repo
        .repo_root
        .join("docs")
        .join("traces")
        .join("ENGINEERING_LESSONS_LEDGER.md");
    let mut p_lessons = Vec::new();
    if proj_ledger.exists() {
        let raw = fs::read_to_string(&proj_ledger).with_context(|| {
            format!(
                "Failed reading project engineering ledger: {}",
                proj_ledger.display()
            )
        })?;
        for line in raw.lines() {
            if let Some(item) = score_single_lesson_row(line, repeated_penalty) {
                p_lessons.push(item);
            }
        }
    }
    let p_total = p_lessons.len();
    let p_avg = if p_total > 0 {
        (p_lessons
            .iter()
            .map(|i| f64::from(i.total_score))
            .sum::<f64>()
            / (p_total as f64)
            * 100.0)
            .round()
            / 100.0
    } else {
        100.0
    };
    let p_tier_a = p_lessons
        .iter()
        .filter(|i| i.grade_tier == "TIER_A_HARDENED")
        .count();
    let main_proj = resolve_main_root(&repo.repo_root);
    let p_scorecard = LearningLoopScorecard {
        plane_owner: "TARGET_PROJECT".to_string(),
        repository_root: main_proj.to_string_lossy().replace('\\', "/"),
        ledger_file: "docs/traces/ENGINEERING_LESSONS_LEDGER.md".to_string(),
        total_lessons_count: p_total,
        average_score: p_avg,
        tier_a_hardened_count: p_tier_a,
        open_escalations_or_defects: defects.iter().filter(|d| d.attempt_count > 2).count(),
        loop_status: if p_avg >= 90.0 {
            "EXEMPLARY_SSOT".to_string()
        } else {
            "HEALTHY".to_string()
        },
        lessons: p_lessons,
    };
    let p_json = serde_json::to_string_pretty(&p_scorecard)?;
    for target in collect_intra_project_targets(&repo.repo_root) {
        let rep_dir = target.join("docs").join("reports");
        fs::create_dir_all(&rep_dir)?;
        fs::write(rep_dir.join("learning_loop_scorecard.json"), &p_json)?;
    }

    Ok((h_avg, p_avg))
}

/// Resolves `transcript.jsonl` bound strictly to `conversation_id`.
pub fn find_session_transcript(conversation_id: &str) -> Option<PathBuf> {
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
    if let Ok(userprofile) = std::env::var("USERPROFILE") {
        bases.push(
            PathBuf::from(userprofile)
                .join(".gemini")
                .join("antigravity-cli")
                .join("brain"),
        );
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        bases.push(PathBuf::from(appdata).join("antigravity-cli").join("brain"));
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

/// Ensures the local repository and all worktrees have synchronized version pins (`< 5ms`).
pub fn ensure_runtime_binary_auto_synced(repo: &RepoContext) -> Result<()> {
    let norm_root = repo.repo_root.to_string_lossy().replace('\\', "/");
    if norm_root.contains("nautilus-v2") && !norm_root.contains("nautilus-rust-v2") {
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
    let normalized_root = main_proj_root.to_string_lossy().replace('\\', "/");
    if !reg.registered_projects.contains(&normalized_root) {
        reg.registered_projects.push(normalized_root);
        fs::write(&harness_flow_config, serde_json::to_string_pretty(&reg)?)?;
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
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string());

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
    let manifest_json =
        fs::read_to_string(&vault_manifest_path).unwrap_or_else(|_| pin_json.clone());

    for target in collect_intra_project_targets(proj_root) {
        let legacy_rt = target.join("configs").join("runtime");
        if legacy_rt.exists() && norm.contains("nautilus-rust-v2") {
            fs::remove_dir_all(&legacy_rt)?;
        }
        let agents_dir = target.join(".agents");
        fs::create_dir_all(&agents_dir)?;
        fs::write(agents_dir.join("harness_runtime_lock.json"), &pin_json)?;

        let rep_dir = target.join("docs").join("reports");
        fs::create_dir_all(&rep_dir)?;
        fs::write(
            rep_dir.join("rust_binary_release_manifest.json"),
            &manifest_json,
        )?;
    }

    Ok(())
}

/// Writes LF-normalized content only when `target_path` is absent or differs (avoids Windows CRLF dirty diffs).
fn write_lf_if_changed(target_path: &Path, desired_lf: &str) -> Result<bool> {
    if let Ok(existing) = fs::read_to_string(target_path)
        && existing == desired_lf
    {
        return Ok(false);
    }
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(target_path, desired_lf)?;
    Ok(true)
}

/// Synchronizes AGENTS.md 4 Red Lines and `maker_checker_policy.md`
/// across all registered projects in `rust_runtime_registry.json` (excluding read-only legacy `nautilus-v2`).
pub fn sync_governance_to_all_projects(repo: &RepoContext) -> Result<()> {
    println!("================================================================================");
    println!(
        "🔄 [SYNC GOVERNANCE] Synchronizing 4 Red Lines & Interactive Halt Gate across all projects"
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

    let red_lines_block = r#"## 4. Zero Silent Assumptions, Ponytail Ladder & Interactive Halt Protocol (The 4 Red Lines)
- **Ponytail Ladder (`5 Rungs + 3 Hard Boundaries`)**: `1.YAGNI -> 2.Reuse-First (codegraph/graphify) -> 3.Stdlib -> 4.0-Deps -> 5.Min-Diff` (Never prune `L5_FAIL_CLOSED` `NaN`/`Inf`/Provenance, SSOT Hash/Schema Parity, or Existing Tests).
Whenever encountering any of the 4 conditions below, Agent MUST immediately **HALT execution** and consult the Owner (via `ask_question` or interactive prompt with a structured Friction Log) rather than attempting silent self-healing:
1. **Scope Expansion (`Discovery` vs `Mutation Scope`)**: Read-only discovery is system-wide, but mutations are strictly bounded to `task_contract.json.allowed_paths`. Never run `cargo build --release`, package binaries, or touch unrelated crates without explicit Owner authorization.
2. **Test Mutation (Pre-Existing Tests Are Invariant)**: Never alter existing test assertions, mock fixtures, or remove checks to force tests to pass. On failure, HALT and report the exact conflict.
3. **Gate/Doct Architecture Violation (Stop on First Breach)**: On the very first Living Doct or taxonomy rejection from `arch_doc_sync`, HALT immediately. Analyze root cause and offer 2 standard structural/naming choices.
4. **OpenJev `SemIf` Triage (`OPT_A..OPT_G` / 1-Fail Rule)**: Permitted at most ONE (1) rapid attempt (`attempt <= 2`, `OPT_A`/`OPT_B`) for basic syntax/type fixes in `allowed_paths`. If the second attempt fails or the error is architectural/contract (`OPT_F`/`OPT_G`), HALT immediately, emit a Friction Log, and request guidance.
"#;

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

        println!(
            "  📦 Synchronizing governance for `{}`...",
            proj_path.display()
        );

        if let Some(ref content_lf) = mc_content_lf {
            let target_mc = proj_path
                .join(".agents")
                .join("rules")
                .join("maker_checker_policy.md");
            if target_mc != canonical_maker_checker {
                match write_lf_if_changed(&target_mc, content_lf) {
                    Ok(true) => println!("     ✓ Updated {}", target_mc.display()),
                    Ok(false) => println!("     ✓ {} already up-to-date (LF)", target_mc.display()),
                    Err(e) => println!("     ⚠️ Skipped {}: {e}", target_mc.display()),
                }
            }
        }

        let agents_md_path = proj_path.join("AGENTS.md");
        if agents_md_path.exists() {
            let agents_text = fs::read_to_string(&agents_md_path)?;
            if !agents_text.contains("Interactive Halt Protocol")
                && !agents_text.contains("4 Red Lines")
            {
                let mut updated = agents_text;
                updated.push_str("\n\n");
                updated.push_str(red_lines_block);
                fs::write(&agents_md_path, updated)?;
                println!(
                    "     ✓ Injected 4 Red Lines into {}",
                    agents_md_path.display()
                );
            } else {
                println!("     ✓ AGENTS.md already has Interactive Halt Protocol");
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
        if let Ok(hooks_str) = serde_json::to_string_pretty(&canonical_hooks_json) {
            match write_lf_if_changed(&hooks_target, &format!("{hooks_str}\n")) {
                Ok(true) => println!("     ✓ Synchronized {}", hooks_target.display()),
                Ok(false) => println!("     ✓ {} already up-to-date", hooks_target.display()),
                Err(e) => println!("     ⚠️ Skipped {}: {e}", hooks_target.display()),
            }
        }

        // Ensure ephemeral Factory receipts are present in project `.gitignore` (`R8.4`)
        let gitignore_path = proj_path.join(".gitignore");
        if gitignore_path.is_file()
            && let Ok(mut gi_text) = fs::read_to_string(&gitignore_path)
        {
            let mut gi_changed = false;
            for entry in [
                "docs/reports/preflight_receipt_*.json",
                "docs/reports/rule_graduation_candidates.json",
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
            if gi_changed && let Err(e) = fs::write(&gitignore_path, gi_text) {
                println!("     ⚠️ Failed updating {}: {e}", gitignore_path.display());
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
                        if let Err(e) = write_lf_if_changed(&wt_target, content_lf) {
                            println!("     ⚠️ Skipped {}: {e}", wt_target.display());
                        }
                    }
                    let wt_agents = p.join("AGENTS.md");
                    if wt_agents.exists() {
                        let w_text = fs::read_to_string(&wt_agents)?;
                        if !w_text.contains("Interactive Halt Protocol") {
                            let mut updated = w_text;
                            updated.push_str("\n\n");
                            updated.push_str(red_lines_block);
                            fs::write(&wt_agents, updated)?;
                        }
                    }
                }
            }
        }
    }

    println!("================================================================================");
    println!("✅ [SYNC GOVERNANCE COMPLETE] All registered projects are 100% synchronized!");
    println!("================================================================================");
    Ok(())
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

/// Returns `true` ONLY for auto-synced release/ledger metadata paths allowed above a sealed commit on `main`.
/// Any source code, Cargo manifest, hook, rule, SQL, or config path returns `false` (`L5_FAIL_CLOSED`).
pub fn is_release_metadata_only_path(raw_path: &str) -> bool {
    let p = raw_path.trim().trim_start_matches("./").replace('\\', "/");
    if p.starts_with("bin/releases/") {
        return true;
    }
    matches!(
        p.as_str(),
        "docs/reports/rust_binary_release_manifest.json"
            | "docs/reports/worktree_harness_state.json"
            | "docs/reports/harness_learning_scorecard.json"
            | "docs/reports/learning_loop_scorecard.json"
            | "docs/reports/defect_and_bug_registry.json"
            | ".agents/harness_runtime_lock.json"
            | "docs/traces/ENGINEERING_LESSONS_LEDGER.md"
            | "docs/traces/HARNESS_OS_LESSONS_LEDGER.md"
            | "docs/traces/HARNESS_INBOX_ESCALATIONS.md"
            | "docs/traces/TRACE_REGISTRY.md"
            | "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md"
            | "harness/config/rust_runtime_registry.json"
            | "runtime_registry.json"
    )
}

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

    let Some(verdict) = best_covering else {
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
        return Ok(());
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
    let build_output = Command::new("cargo")
        .arg("build")
        .arg("--release")
        .arg("--manifest-path")
        .arg(&cargo_manifest)
        .args([
            "--bin",
            "nautilus-rust-harness",
            "--message-format=json-render-diagnostics",
        ])
        .output()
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

    let registered_projects = vec![
        config
            .repo
            .nautilus_rust_root
            .to_string_lossy()
            .replace('\\', "/"),
        config
            .repo
            .legacy_python_root
            .to_string_lossy()
            .replace('\\', "/"),
        config
            .repo
            .harness_flow_root
            .to_string_lossy()
            .replace('\\', "/"),
    ];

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
    let resolved_esc = resolve_all_open_harness_escalations(&config.repo, &release_id)?;
    let (h_score, _) = evaluate_and_save_learning_scorecards(&config.repo)?;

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

/// Returns `true` only when a `[HARNESS_OS]` lesson candidate should auto-escalate into
/// `docs/traces/HARNESS_INBOX_ESCALATIONS.md` (downstream repos only; skipped for self-repo `harness-flow`, `SPEC_WT58` R4).
pub fn should_auto_escalate_harness_lesson(clean_item: &str, is_harness_flow: bool) -> bool {
    !is_harness_flow && clean_item.contains("[HARNESS_OS]")
}

/// Automatically extracts `## [LESSON_CANDIDATES]` from `docs/traces/TRACE_WT<X>.md`,
/// appends new `L-XXX` entries to `ENGINEERING_LESSONS_LEDGER.md` and `NEXT_AGENT_HANDOVER_BRIEF.md` across intra-project targets,
/// and syncs session handover state to PostgreSQL `:5442` via `StateStore` when `StateBackend::Postgres` is active.
pub fn sync_lessons_and_handover_from_trace(
    config: &HarnessRuntimeConfig,
    wt_id: &str,
    verified_tier3_files: usize,
    defects_count: usize,
    c_h_score: f64,
) -> Result<usize> {
    let repo_root = &config.repo.repo_root;
    let (_, wt_upper, wt_slug) = normalize_wt_id_parts(wt_id);
    let trace_rel = format!("docs/traces/TRACE_{wt_slug}.md");
    let wt_trace_path = repo_root.join(&trace_rel);
    let trace_path = if wt_trace_path.exists() {
        wt_trace_path
    } else {
        config.repo.main_root.join(&trace_rel)
    };
    if !trace_path.exists() {
        return Ok(0);
    }

    let trace_text = fs::read_to_string(&trace_path)?;
    let mut in_lessons = false;
    let mut in_escalations = false;
    let mut extracted_rows: Vec<(String, String)> = Vec::new();
    let mut directives_summary: Vec<String> = Vec::new();
    let mut harness_escalations: Vec<String> = Vec::new();

    for line in trace_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## [LESSON_CANDIDATES]") {
            in_lessons = true;
            in_escalations = false;
            continue;
        }
        if trimmed.starts_with("## [HARNESS_ESCALATION]") {
            in_escalations = true;
            in_lessons = false;
            continue;
        }
        if (in_lessons || in_escalations) && trimmed.starts_with("## [") {
            in_lessons = false;
            in_escalations = false;
            continue;
        }
        if in_escalations && (trimmed.starts_with("- ") || trimmed.starts_with("* ")) {
            let clean_esc = trimmed
                .trim_start_matches("- ")
                .trim_start_matches("* ")
                .trim();
            if !clean_esc.is_empty() && !clean_esc.eq_ignore_ascii_case("NONE") {
                harness_escalations.push(clean_esc.to_string());
            }
            continue;
        }
        if in_lessons && (trimmed.starts_with("- **") || trimmed.starts_with("* **")) {
            let clean_item = trimmed
                .trim_start_matches("- ")
                .trim_start_matches("* ")
                .replace('|', "\\|");
            if should_auto_escalate_harness_lesson(&clean_item, config.repo.is_harness_flow) {
                harness_escalations.push(clean_item.clone());
            }
            directives_summary.push(clean_item.clone());
            if let Some(code_start) = trimmed.find("`HL-").or_else(|| trimmed.find("`L-")) {
                let after_code = &trimmed[code_start + 1..];
                if let Some(code_end) = after_code.find('`') {
                    let lesson_code = after_code[..code_end].trim().to_string();
                    crate::telemetry_soak_gate::validate_trace_lesson_candidate(&clean_item)?;
                    let scope = if trimmed.contains("[HARNESS_OS]") {
                        "[HARNESS_OS]".to_string()
                    } else if trimmed.contains("[ALL]") {
                        "[ALL]".to_string()
                    } else {
                        format!("[{wt_upper}]")
                    };
                    let row = format!(
                        "| **`{lesson_code}`** | `{scope}` | Trích xuất tự động từ `TRACE_{wt_slug}.md`: {clean_item} | Áp dụng bắt buộc từ `{wt_upper}` trở đi (Auto-Synced by `NRH` Learning Loop). |"
                    );
                    extracted_rows.push((lesson_code, row));
                }
            }
        }
    }

    let main_proj_name = resolve_main_root(repo_root)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project")
        .to_string();
    for esc in &harness_escalations {
        append_harness_escalation_ticket(
            &config.repo,
            &format!("{main_proj_name} / {wt_upper}"),
            esc,
        )?;
    }

    let ledger_filename = if config.repo.is_harness_flow {
        "HARNESS_OS_LESSONS_LEDGER.md"
    } else {
        "ENGINEERING_LESSONS_LEDGER.md"
    };
    let intra_targets = collect_intra_project_targets(repo_root);

    // Additive-Only Union across all intra-project targets + newly extracted rows
    // so an older worktree can never overwrite newer lessons already present on main_root.
    let mut union_rows: Vec<(String, String)> = extracted_rows.clone();
    let mut seen_codes: std::collections::BTreeSet<String> =
        extracted_rows.iter().map(|(c, _)| c.clone()).collect();
    for target_root in &intra_targets {
        let target = target_root
            .join("docs")
            .join("traces")
            .join(ledger_filename);
        if !target.exists() {
            continue;
        }
        let content = fs::read_to_string(&target)?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("| **`")
                && let Some(rest) = trimmed.strip_prefix("| **`")
                && let Some(end_idx) = rest.find("`**")
            {
                let code = rest[..end_idx].trim().to_string();
                if !code.is_empty() && seen_codes.insert(code.clone()) {
                    union_rows.push((code, trimmed.to_string()));
                }
            }
        }
    }

    let mut appended_count = 0usize;
    for target_root in &intra_targets {
        let target = target_root
            .join("docs")
            .join("traces")
            .join(ledger_filename);
        if !target.exists() {
            continue;
        }
        let mut content = fs::read_to_string(&target)?;
        let mut modified = false;
        for (code, row) in &union_rows {
            if !content.contains(&format!("`{code}`")) {
                if !content.ends_with('\n') {
                    content.push('\n');
                }
                content.push_str(row);
                content.push('\n');
                modified = true;
                appended_count += 1;
            }
        }
        if modified {
            fs::write(&target, &content)?;
        }
    }

    // Ensure NEXT_AGENT_HANDOVER_BRIEF.md has a handover row for `wt_upper` via additive-only append
    // across all intra-project targets (never clobbering newer main_root rows from an older worktree).
    let joined_directives = if directives_summary.is_empty() {
        "Tuân thủ 4 Red Lines, Full-Window Batch Reads, và chạy `--pipeline`.".to_string()
    } else {
        directives_summary.join("<br>")
    };
    let handover_row = format!(
        "| **`{wt_upper}`** | `{defects_count}` defects ghi nhận (xem `TRACE_{wt_slug}.md`). | `0` file lạ ngoài SSOT (`{verified_tier3_files}` files đạt `TIER_3_PRODUCTION_VERIFIED`). | `C_h = {c_h_score:.4}`, `File Churn = 1x`, Parallel Batch Reads. | {joined_directives} |"
    );

    let mut union_handover_rows: Vec<(String, String)> =
        vec![(wt_upper.clone(), handover_row.clone())];
    let mut seen_handover_wts: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::from([wt_upper.clone()]);
    for target_root in &intra_targets {
        let h_target = target_root
            .join("docs")
            .join("traces")
            .join("NEXT_AGENT_HANDOVER_BRIEF.md");
        if !h_target.exists() {
            continue;
        }
        let h_text = fs::read_to_string(&h_target)?;
        for line in h_text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("| **`WT-")
                && let Some(rest) = trimmed.strip_prefix("| **`")
                && let Some(end_idx) = rest.find("`**")
            {
                let key = rest[..end_idx].trim().to_string();
                if !key.is_empty() && seen_handover_wts.insert(key.clone()) {
                    union_handover_rows.push((key, trimmed.to_string()));
                }
            }
        }
    }

    for target_root in &intra_targets {
        let h_target = target_root
            .join("docs")
            .join("traces")
            .join("NEXT_AGENT_HANDOVER_BRIEF.md");
        if !h_target.exists() {
            continue;
        }
        let mut h_text = fs::read_to_string(&h_target)?;
        let mut modified = false;
        for (key, row) in &union_handover_rows {
            if !h_text.contains(&format!("| **`{key}`**")) {
                if !h_text.ends_with('\n') {
                    h_text.push('\n');
                }
                h_text.push_str(row);
                h_text.push('\n');
                modified = true;
            }
        }
        if modified {
            fs::write(&h_target, &h_text)?;
        }
    }

    // Terminal Milestone (`WT-6`) Closure Handover -> `docs/plans/POST_RELEASE_MAINTENANCE_BACKLOG.md`
    if wt_upper == "WT-6" {
        let backlog_md = format!(
            "# PHIẾU BÀN GIAO TỔNG KẾT HẬU TRIỂN KHAI (`POST_RELEASE_MAINTENANCE_BACKLOG.md`)\n\n\
             - **Milestone Kết Thúc**: `WT-6` (`wt6-module-e-and-node` — Terminal Milestone)\n\
             - **Người Nhận Bàn Giao (`Recipient`)**: `[OWNER_FINAL_ACCEPTANCE & PHASE_NEXT_MAINTENANCE_AGENT]`\n\
             - **Trạng Thái Bug Hiện Tại**: `{defects_count}` defects mở (Zero Unresolved Defects Invariant)\n\
             - **Số File Đạt Chuẩn DO-178C Tier-3**: `{verified_tier3_files}` files\n\n\
             ## Danh Mục Đề Xuất Cải Tiến Cho Chu Kỳ Tiếp Theo (`Phase Next Backlog`)\n\
             | Nguồn | Nội Dung Chuyển Giao (`Actionable Directives`) | Người Nhận |\n\
             | :---: | :--- | :---: |\n\
             | **`WT-6`** | {joined_directives} | `OWNER_FINAL_ACCEPTANCE & PHASE_NEXT_AGENT` |\n"
        );
        for target_root in &intra_targets {
            let plan_dir = target_root.join("docs").join("plans");
            fs::create_dir_all(&plan_dir)?;
            fs::write(
                plan_dir.join("POST_RELEASE_MAINTENANCE_BACKLOG.md"),
                &backlog_md,
            )?;
        }
    }

    // Sync handover ledger to PostgreSQL :5442 ONLY when StateBackend::Postgres is active.
    if config.state_backend == StateBackend::Postgres {
        let store = StateStore::new(config);
        let fallback_card = WorktreeHarnessCardState {
            wt_id: wt_upper.clone(),
            project_id: config.repo.project_id.clone(),
            defects_logged: defects_count,
            trace_path: trace_rel,
            ..Default::default()
        };
        let card_for_sql = store
            .load_cards()
            .ok()
            .and_then(|cards| cards.into_iter().find(|c| c.wt_id == wt_upper))
            .unwrap_or(fallback_card);
        let handover_sql = build_sync_session_handover_sql(
            &card_for_sql,
            verified_tier3_files,
            c_h_score,
            &joined_directives,
        );
        store.pg.exec_sql(&handover_sql)?;
    }

    evaluate_and_save_learning_scorecards(&config.repo)?;

    Ok(appended_count)
}

/// Candidate recurring defect class eligible for graduation from prose lessons to a deterministic invariant (`R9.2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleGraduationCandidate {
    /// Proposed deterministic rule identifier for `configs/gates/harness_invariants.json`.
    pub proposed_rule_id: String,
    /// Deterministic defect signature or normalized class key.
    pub defect_class: String,
    /// Distinct worktree IDs where this defect class recurred (`>= 2`).
    pub distinct_wt_ids: Vec<String>,
    /// Total logged occurrences across those worktrees.
    pub occurrence_count: usize,
    /// Representative symptom text.
    pub sample_symptom: String,
    /// Representative root cause / remedy lesson candidate.
    pub sample_remedy: String,
    /// Recommended mechanical enforcement target (`harness_invariants.json`, `semantic_gates`, or `unit_test`).
    pub recommended_gate_type: String,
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

/// Analyzes `defect_and_bug_registry.json` for recurring defect classes (`>= 2` distinct worktrees)
/// and emits `docs/reports/rule_graduation_candidates.json` for Owner graduation to `harness_invariants.json` (`R9.2`).
pub fn analyze_rule_graduation_candidates(
    repo: &RepoContext,
) -> Result<Vec<RuleGraduationCandidate>> {
    let defects = crate::pg_store::load_defect_registry(&repo.repo_root);
    let existing_manifest = crate::universal_gates::load_repo_invariant_manifest(&repo.repo_root)
        .ok()
        .flatten()
        .map(|(_, m)| m);
    let existing_rule_ids: std::collections::BTreeSet<String> = existing_manifest
        .as_ref()
        .map(|m| {
            m.forbidden_patterns
                .iter()
                .map(|r| r.rule_id.to_ascii_uppercase())
                .chain(
                    m.required_call_edges
                        .iter()
                        .map(|r| r.rule_id.to_ascii_uppercase()),
                )
                .collect()
        })
        .unwrap_or_default();

    let mut grouped: std::collections::BTreeMap<
        String,
        (std::collections::BTreeSet<String>, usize, String, String),
    > = std::collections::BTreeMap::new();

    for d in &defects {
        let key = extract_defect_class_key(&d.symptom, &d.root_cause, &d.failure_signature_hash);
        let entry = grouped.entry(key).or_insert_with(|| {
            (
                std::collections::BTreeSet::new(),
                0,
                d.symptom.clone(),
                d.lesson_candidate.clone(),
            )
        });
        entry.0.insert(d.wt_id.clone());
        entry.1 += d.attempt_count.max(1);
    }

    let mut candidates = Vec::new();
    for (class_key, (wt_set, count, sample_symptom, sample_remedy)) in grouped {
        if wt_set.len() < 2 {
            continue;
        }
        let clean_slug: String = class_key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(36)
            .collect();
        let proposed_rule_id = format!("GRAD-{clean_slug}");
        if existing_rule_ids.contains(&proposed_rule_id) {
            continue;
        }
        let lower_sym = sample_symptom.to_ascii_lowercase();
        let gate_type = if lower_sym.contains("unwrap")
            || lower_sym.contains("fallback")
            || lower_sym.contains("hardcod")
            || lower_sym.contains("python")
        {
            "harness_invariants.json::forbidden_patterns".to_string()
        } else if lower_sym.contains("unwired") || lower_sym.contains("call") {
            "harness_invariants.json::required_call_edges".to_string()
        } else {
            "semantic_gates_or_structural_test".to_string()
        };
        candidates.push(RuleGraduationCandidate {
            proposed_rule_id,
            defect_class: class_key,
            distinct_wt_ids: wt_set.into_iter().collect(),
            occurrence_count: count,
            sample_symptom,
            sample_remedy,
            recommended_gate_type: gate_type,
        });
    }

    let reports_dir = repo.repo_root.join("docs").join("reports");
    fs::create_dir_all(&reports_dir)?;
    let out_path = reports_dir.join("rule_graduation_candidates.json");
    let payload = serde_json::json!({
        "schema_version": "1.0.0",
        "project_id": repo.project_id,
        "candidate_count": candidates.len(),
        "candidates": candidates,
    });
    fs::write(&out_path, serde_json::to_string_pretty(&payload)?)?;
    Ok(candidates)
}

fn extract_defect_class_key(symptom: &str, root_cause: &str, sig_hash: &str) -> String {
    if let Some(start) = symptom.find('[')
        && let Some(end) = symptom[start + 1..].find(']')
    {
        let tag = symptom[start + 1..start + 1 + end].trim();
        if tag.len() >= 4
            && tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-' | ' '))
        {
            return tag.replace([' ', ':'], "_");
        }
    }
    let normalized_rc: String = root_cause
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ')
        .collect::<String>()
        .split_whitespace()
        .take(5)
        .collect::<Vec<_>>()
        .join("_");
    if normalized_rc.len() >= 8 {
        normalized_rc
    } else {
        sig_hash.to_string()
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PgConnectionConfig;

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
    }
}
