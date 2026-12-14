//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Canonical single-path Harness lifecycle engine unifying --prepare-wt, --close-prepare, --owner-sign, --cicd-verify, --complete-seal, --pipeline, and --reconcile-main
//! @q2_coupling: Upstream(main.rs CLI dispatcher) -> Downstream(domain.rs, git_worktree.rs, pg_store.rs, vault_crypto.rs, doct_scanner.rs, quality_audit.rs, runtime_gates.rs, learning_release.rs)
//! @q3_bounds: Clean non-main worktree with HEAD != main required before all sign/audit/CI/seal gates; cryptographic Ed25519 re-verification over HEAD^{tree} enforced at seal time; zero shadow worktree state JSON
//! @q4_test: crates/nautilus-rust-harness/src/lifecycle.rs::test_lifecycle_prefix_matching_and_metrics_extraction

use crate::config::{HarnessRuntimeConfig, get_arg_value};
use crate::doct_scanner::{DoctScanOutcome, RustFileDoctRecord};
use crate::domain::{
    CiVerdict, DefectRegistryEntry, LifecycleState, WorktreeHarnessCardState,
    canonical_owner_sign_payload, evaluate_owner_sign, evaluate_pre_sign, evaluate_seal,
    is_placeholder_merged_sha,
};
use crate::git_worktree::{
    assert_worktree_ready_for_gate, resolve_merge_commit_on_main, resolve_worktree_git_dir,
};
use crate::learning_release::{
    analyze_rule_graduation_candidates, append_harness_escalation_ticket,
    audit_always_on_rules_entropy, count_open_harness_escalations,
    evaluate_and_save_learning_scorecards, execute_build_release_binary,
    print_mandatory_post_milestone_chat_directive, sync_governance_to_all_projects,
    sync_lessons_and_handover_from_trace, verify_merge_head_sealed_provenance,
};
use crate::pg_store::{
    StateStore, build_sync_defect_registry_sql, discover_and_create_worktree_card,
    ensure_or_create_trace_template, extract_yaml_target_files_from_spec, find_spec_and_plan_paths,
    normalize_wt_id_parts, provision_worktree_contract_and_git_dir, save_defect_registry,
    try_load_defect_registry,
};
use crate::quality_audit::{
    DefectAuditScope, FileMaturityProjection, SettledStateCard, audit_reviewer_attestation_gate,
    audit_worktree_maturity_and_trace, execute_quality_audit_with_scope, execute_watchdog_check,
    print_wt_defect_lines, sync_audit_defects_to_registry, verify_candidate_diff_and_halt_gates,
};
use crate::runtime_gates::{
    CiCdAttestationReceipt, bounded_runtime_probe_to_finding, execute_bounded_runtime_verification,
    execute_cicd_verification, execute_dbtest_verification, probe_bounded_runtime_status,
};
use crate::semantic_gates::{
    any_high_risk_path, audit_global_ssot_symbol_uniqueness, normalize_risk_lane,
};
use crate::universal_gates;
use crate::vault_crypto::{
    compute_fnv1a64_hex, resolve_or_create_owner_signature, resolve_owner_public_key_and_pin,
    verify_owner_signature_for_tree,
};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

/// Canonical exit code signalling interactive halt awaiting Owner decision (`EXIT_AWAITING_OWNER_INPUT`).
pub const EXIT_AWAITING_OWNER_INPUT: i32 = 2;

/// Matches a repository-relative path against a comma-delimited `allowed_crate_prefix` pattern.
pub fn matches_allowed_prefix(rel_path: &str, raw_prefix: &str) -> bool {
    let p = raw_prefix.trim().replace('\\', "/");
    let r = rel_path.replace('\\', "/");
    if p.is_empty() {
        return false;
    }
    if let Some(stem) = p.strip_suffix("/**") {
        let dir = stem.trim_end_matches('/');
        r == dir || r.starts_with(&format!("{dir}/"))
    } else if let Some(stem) = p.strip_suffix("/*") {
        let dir = stem.trim_end_matches('/');
        r == dir || r.starts_with(&format!("{dir}/"))
    } else if p.ends_with('/') {
        r.starts_with(&p)
    } else {
        r == p || r.starts_with(&format!("{p}/"))
    }
}

/// Computes the real count of Tier-3 verified Rust files within a card's `allowed_crate_prefix`
/// and the live `c_h_score` from the persisted watchdog report (falling back to `doct_outcome.c_h_score`).
pub fn compute_real_closure_metrics(
    repo_root: &Path,
    wt_id: &str,
    allowed_crate_prefix: &str,
    doct_outcome: &DoctScanOutcome,
) -> (usize, f64) {
    let crate_prefixes: Vec<&str> = allowed_crate_prefix.split(',').collect();
    let verified_tier3_files = doct_outcome
        .records
        .iter()
        .filter(|r| {
            crate_prefixes
                .iter()
                .any(|p| matches_allowed_prefix(&r.rel_path, p))
                && !r.rel_path.ends_with("/lib.rs")
                && !r.rel_path.ends_with("/build.rs")
                && !r.rel_path.ends_with("arch_doc_sync.rs")
                && r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED"
        })
        .count();

    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    let watchdog_c_h = fs::read_to_string(
        repo_root
            .join("docs")
            .join("reports")
            .join(format!("watchdog_cognitive_report_{wt_slug}.json")),
    )
    .ok()
    .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
    .and_then(|v| v.get("c_h_score").and_then(|s| s.as_f64()))
    .filter(|v| v.is_finite());

    let c_h_score = watchdog_c_h
        .unwrap_or(doct_outcome.c_h_score)
        .clamp(0.0, 100.0);
    (verified_tier3_files, c_h_score)
}

/// Stage 1: Provisions the isolated worktree card, `task_contract.json`, `TRACE_WT*.md`, and injects JIT lessons.
pub fn run_prepare_wt(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    args: &[String],
) -> Result<WorktreeHarnessCardState> {
    let force_contract = args.iter().any(|a| a == "--force-contract");
    let no_db_flag = args.iter().any(|a| a == "--no-db-test");
    let risk_lane_arg = get_arg_value(args, "--risk-lane");
    let deps_arg: Vec<String> = get_arg_value(args, "--deps")
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut cards = store.load_cards()?;
    let idx = if let Some(existing) = cards.iter().position(|c| c.wt_id == wt_id) {
        existing
    } else {
        let mut new_card = discover_and_create_worktree_card(&config.repo.repo_root, wt_id)?;
        if no_db_flag {
            new_card.requires_db_test = false;
        }
        cards.push(new_card);
        println!(
            "✨ [DYNAMIC ONBOARDING] Registered new card `{wt_id}` in StateStore (`{}`).",
            config.repo.project_id
        );
        cards.len() - 1
    };

    if no_db_flag {
        cards[idx].requires_db_test = false;
    }

    let wt_dir_candidate =
        resolve_worktree_git_dir(&config.repo.repo_root, &cards[idx].worktree_dir_name);
    let resolve_wt_first = |rel: &str| -> Option<std::path::PathBuf> {
        let trimmed = rel.trim();
        if trimmed.is_empty() {
            return None;
        }
        let in_wt = wt_dir_candidate.join(trimmed);
        if in_wt.is_file() {
            return Some(in_wt);
        }
        let in_main = config.repo.main_root.join(trimmed);
        in_main.is_file().then_some(in_main)
    };
    let (discovered_spec, discovered_plan) = find_spec_and_plan_paths(&wt_dir_candidate, wt_id);
    let spec_path_opt = resolve_wt_first(&cards[idx].spec_path).or(discovered_spec);
    let plan_path_opt = resolve_wt_first(&cards[idx].plan_path).or(discovered_plan);
    let risk_lane_raw = risk_lane_arg.as_deref().unwrap_or("standard");
    let risk_lane_str = normalize_risk_lane(risk_lane_raw).map_err(|e| anyhow::anyhow!("{e}"))?;
    let provisioned = provision_worktree_contract_and_git_dir(
        &config.repo.repo_root,
        &cards[idx],
        risk_lane_str,
        &deps_arg,
        spec_path_opt.as_deref(),
        plan_path_opt.as_deref(),
        force_contract,
    )?;
    let wt_dir = resolve_worktree_git_dir(&config.repo.repo_root, &cards[idx].worktree_dir_name);
    let (contract_path, contract_created) = match provisioned {
        Some((path, _, _)) => (path, true),
        None => (wt_dir.join("task_contract.json"), false),
    };

    if let Err(err) = ensure_or_create_trace_template(
        &config.repo.repo_root,
        wt_id,
        Some(&cards[idx].worktree_dir_name),
    ) {
        eprintln!("⚠️ [PREPARE_WT] Unable to create trace template for `{wt_id}`: {err}");
    }

    let parsed_state = cards[idx].parsed_lifecycle_state().map_err(|e| {
        anyhow::anyhow!("[CORRUPT_LIFECYCLE_STATE] `{wt_id}` has invalid lifecycle_state: {e}")
    })?;
    if parsed_state == LifecycleState::Uninitialized {
        cards[idx].lifecycle_state = LifecycleState::PreparedLessonsInjected.as_str().to_string();
    }
    cards[idx].refresh_derived_booleans(None);
    store.upsert_card(&cards[idx])?;

    println!("================================================================================");
    println!(
        "🚀 [WORKTREE PREPARED] {wt_id} -> {}",
        cards[idx].lifecycle_state
    );
    println!("• Worktree Directory   : {}", wt_dir.display());
    println!("• Git Branch           : {}", cards[idx].branch_name);
    println!(
        "• Allowed Crate Prefix : {}",
        cards[idx].allowed_crate_prefix
    );
    println!(
        "• Task Contract        : {} ({})",
        contract_path.display(),
        if contract_created {
            "CREATED"
        } else {
            "PRESERVED"
        }
    );
    println!(
        "• Requires DBTest      : {}{}",
        cards[idx].requires_db_test,
        if cards[idx].requires_db_test {
            " (BẮT BUỘC chạy `--dbtest-verify` trên DBTest trước khi đóng gói!)"
        } else {
            ""
        }
    );

    let jit_lessons =
        store.fetch_jit_lessons(&config.repo.project_id, &cards[idx].allowed_crate_prefix, 5);
    if !jit_lessons.is_empty() {
        println!("📚 [JIT LESSONS FROM SSOT]:");
        for (lid, ctx, rule) in &jit_lessons {
            println!("   • [{lid}] ({ctx}): {rule}");
        }
    }

    let ledger_path = config
        .repo
        .main_root
        .join("docs")
        .join("traces")
        .join("ENGINEERING_LESSONS_LEDGER.md");
    if let Ok(ledger) = fs::read_to_string(&ledger_path) {
        let matched: Vec<&str> = ledger
            .lines()
            .filter(|line| line.contains("[ALL]") || line.contains(&format!("[{wt_id}]")))
            .take(12)
            .collect();
        if !matched.is_empty() {
            println!("📖 [LOCAL LESSONS LEDGER HIGHLIGHTS]:");
            for line in matched {
                println!("   {line}");
            }
        }
    }

    let brief_path = config
        .repo
        .main_root
        .join("docs")
        .join("traces")
        .join("NEXT_AGENT_HANDOVER_BRIEF.md");
    if let Ok(brief) = fs::read_to_string(&brief_path) {
        let rows: Vec<&str> = brief
            .lines()
            .filter(|l| l.starts_with("| **"))
            .take(8)
            .collect();
        if !rows.is_empty() {
            println!("🤝 [NEXT AGENT HANDOVER BRIEF]:");
            for row in rows {
                println!("   {row}");
            }
        }
    }

    let (open_esc_cnt, open_esc_rows) = count_open_harness_escalations(&config.repo);
    if open_esc_cnt > 0 {
        println!(
            "🚨 [OPEN_HARNESS_ESCALATION_DETECTED]: {open_esc_cnt} open ticket(s) in `{}`:",
            config.repo.escalations_inbox_path().display()
        );
        for row in &open_esc_rows {
            println!("   {row}");
        }
    }

    match evaluate_and_save_learning_scorecards(&config.repo) {
        Ok((h_avg, p_avg)) => {
            println!(
                "📈 [DUAL LEARNING LOOP SCORECARDS] Harness OS: {h_avg:.2}/100.0 | Project: {p_avg:.2}/100.0"
            );
        }
        Err(err) => {
            eprintln!("⚠️ [SCORECARD_WARN] Unable to evaluate learning scorecards: {err}");
        }
    }
    println!("================================================================================");
    Ok(cards[idx].clone())
}

/// Stage 1.5 (Factory Pre-Flight Gate): Executes deterministic 6-point Pre-Flight checklist before `G-4 IMPLEMENT` (`R1`).
pub fn run_preflight_wt(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    doct_outcome: &DoctScanOutcome,
) -> Result<()> {
    let mut cards = store.load_cards()?;
    let card_idx = cards
        .iter()
        .position(|c| c.wt_id == wt_id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[PREFLIGHT_BLOCKED: WORKTREE_NOT_PREPARED] Unknown `{wt_id}`; run `--prepare-wt {wt_id}` first."
            )
        })?;
    let wt_dir =
        resolve_worktree_git_dir(&config.repo.repo_root, &cards[card_idx].worktree_dir_name);
    let (_, wt_upper, wt_slug) = normalize_wt_id_parts(wt_id);
    let wt_lower = wt_slug.to_ascii_lowercase();

    let mut failures: Vec<String> = Vec::new();
    let mut clarification_questions: Vec<String> = Vec::new();

    // (1) Symmetric 1:1 SPEC <-> PLAN (worktree-first then main_root), YAML target_files, Impact Analysis (>7 .rs)
    let (spec_opt, plan_opt) = find_spec_and_plan_paths(&wt_dir, wt_id);
    let mut spec_digest_src = String::new();
    let mut spec_targets: Vec<String> = Vec::new();
    match (&spec_opt, &plan_opt) {
        (Some(sp), Some(pp)) => {
            spec_targets = extract_yaml_target_files_from_spec(sp);
            if spec_targets.is_empty() {
                failures.push(format!(
                    "[PREFLIGHT_SPEC_TARGETS_EMPTY] `{}` lacks YAML `target_files`.",
                    sp.display()
                ));
                clarification_questions.push(format!(
                    "Please specify exact YAML `target_files` in `{}` before coding.",
                    sp.display()
                ));
            }
            let rs_target_count = spec_targets.iter().filter(|t| t.ends_with(".rs")).count();
            let plan_text = fs::read_to_string(pp).unwrap_or_default();
            if rs_target_count > 7 && !plan_text.contains("## Impact Analysis") {
                failures.push(format!(
                    "[PREFLIGHT_IMPACT_ANALYSIS_MISSING] `{}` touches {rs_target_count} `.rs` files (> 7) without `## Impact Analysis`.",
                    pp.display()
                ));
                clarification_questions.push(format!(
                    "Add `## Impact Analysis` (blast radius, rollback, line budget) to `{}`.",
                    pp.display()
                ));
            }
            if let Ok(sp_raw) = fs::read_to_string(sp) {
                spec_digest_src.push_str(&sp_raw);
            }
            spec_digest_src.push_str(&plan_text);
        }
        _ => {
            failures.push(format!(
                "[PREFLIGHT_MISSING_SPEC_OR_PLAN] Symmetric 1:1 SPEC_WT<X>_<TOPIC>.md & PLAN_WT<X>_<TOPIC>.md missing for `{wt_upper}`."
            ));
            clarification_questions.push(format!(
                "Confirm the canonical SPEC and PLAN files for `{wt_upper}` before starting implementation."
            ));
        }
    }

    // (2) Worktree-safe Graphify & CodeGraph readiness
    let (graph_fresh, graph_msg) = universal_gates::inspect_graph_index_freshness(&wt_dir);
    if !graph_fresh {
        failures.push(format!("[PREFLIGHT_GRAPH_STALE] {graph_msg}"));
        clarification_questions.push(format!(
            "Should Graphify/CodeGraph be refreshed before `{wt_upper}` begins? ({graph_msg})"
        ));
    }

    // (3) Global SSOT symbol uniqueness baseline
    let manifest_opt = universal_gates::load_repo_invariant_manifest(&wt_dir)?.map(|(_, m)| m);
    let dup_findings =
        audit_global_ssot_symbol_uniqueness(&doct_outcome.records, manifest_opt.as_ref());
    for df in &dup_findings {
        failures.push(df.message.clone());
    }

    // (4) task_contract.json validation (risk_lane, auto-escalation, behavioral_acs, repo command parity)
    let tc_path = wt_dir.join("task_contract.json");
    if !tc_path.is_file() {
        failures.push(format!(
            "[PREFLIGHT_MISSING_CONTRACT] `{}` not found; run `--prepare-wt {wt_upper} --force-contract`.",
            tc_path.display()
        ));
    } else if let Ok(raw_tc) = fs::read_to_string(&tc_path)
        && let Ok(tc_val) = serde_json::from_str::<serde_json::Value>(&raw_tc)
    {
        spec_digest_src.push_str(&raw_tc);
        let lane_raw = tc_val
            .get("risk_lane")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        match normalize_risk_lane(lane_raw) {
            Err(err) => failures.push(err),
            Ok(norm_lane) => {
                let allowed_arr: Vec<&str> = tc_val
                    .get("allowed_paths")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                let must_be_high = cards[card_idx].requires_db_test
                    || any_high_risk_path(spec_targets.iter().map(String::as_str))
                    || any_high_risk_path(allowed_arr.iter().copied());
                if must_be_high && norm_lane != "high_risk" {
                    failures.push(format!(
                        "[PREFLIGHT_RISK_LANE_UNDERCLASSIFIED] `{wt_upper}` touches high-risk paths or DB but `task_contract.json.risk_lane` is `{norm_lane}` (expected `high_risk`)."
                    ));
                    clarification_questions.push(format!(
                        "Approve escalating `{wt_upper}` to `high_risk` (with independent C3 Arbiter attestation)?"
                    ));
                }
            }
        }
        if let Some(b_acs) = tc_val.get("behavioral_acs").and_then(|v| v.as_array()) {
            for ac in b_acs {
                let cmd = ac
                    .get("verification_command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let valid_verifier = [
                    "cargo test",
                    "pytest",
                    "psql",
                    "curl",
                    "harness-rust",
                    "arch_doc_sync",
                ]
                .iter()
                .any(|p| cmd.contains(p));
                if !valid_verifier {
                    failures.push(format!(
                        "[PREFLIGHT_WEAK_BEHAVIORAL_AC] Behavioral AC `{}` uses non-verifier command `{cmd}`.",
                        ac.get("ac_id").and_then(|v| v.as_str()).unwrap_or("UNKNOWN")
                    ));
                }
            }
        }
        if config.repo.is_harness_flow
            && let Some(acs) = tc_val.get("acceptance_criteria").and_then(|v| v.as_array())
        {
            for ac in acs {
                let cmd = ac
                    .get("verification_command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if cmd.contains("arch_doc_sync") {
                    failures.push(format!(
                        "[PREFLIGHT_CROSS_REPO_AC_DRIFT] `harness-flow` contract AC `{}` references `nautilus-rust-v2` binary `arch_doc_sync`.",
                        ac.get("ac_id").and_then(|v| v.as_str()).unwrap_or("UNKNOWN")
                    ));
                }
            }
        }
    } else {
        failures.push(format!(
            "[PREFLIGHT_CORRUPT_CONTRACT] Unable to parse `{}`.",
            tc_path.display()
        ));
    }

    // (5) Open Harness escalations check
    let (open_esc_cnt, open_esc_rows) = count_open_harness_escalations(&config.repo);
    if open_esc_cnt > 0 {
        failures.push(format!(
            "[PREFLIGHT_OPEN_ESCALATIONS] {open_esc_cnt} unresolved escalation(s) in HARNESS_INBOX_ESCALATIONS.md: {}",
            open_esc_rows.join(" | ")
        ));
        clarification_questions.push(
            "Resolve or explicitly waive open HARNESS_INBOX_ESCALATIONS tickets before proceeding."
                .to_string(),
        );
    }

    // (6) Emit machine-readable preflight receipt (gitignored) & persist spec digest to card
    let status_label = if failures.is_empty() {
        "PASS"
    } else {
        "HALT_OWNER_CLARIFICATION_REQUIRED"
    };
    let spec_hash = compute_fnv1a64_hex(spec_digest_src.as_bytes());
    let receipt_json = serde_json::json!({
        "receipt_type": "PREFLIGHT_RECEIPT",
        "wt_id": wt_upper,
        "status": status_label,
        "spec_hash": spec_hash,
        "graph_status": graph_msg,
        "duplicate_ssot_symbols": dup_findings.len(),
        "open_escalations": open_esc_cnt,
        "failures": failures,
        "clarification_questions": clarification_questions,
    });
    let reports_dir = wt_dir.join("docs").join("reports");
    fs::create_dir_all(&reports_dir)?;
    let receipt_path = reports_dir.join(format!("preflight_receipt_{wt_lower}.json"));
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt_json)?)?;

    println!("================================================================================");
    println!("🛫 [PRE-FLIGHT GATE] `{wt_upper}` -> {status_label}");
    println!("• Receipt Path : {}", receipt_path.display());
    println!("• Spec Hash    : {spec_hash}");
    println!("• Graph Check  : {graph_msg}");
    println!("• SSOT Symbols : {} duplicate(s)", dup_findings.len());
    if !failures.is_empty() {
        eprintln!(
            "🛑 [HALT_OWNER_CLARIFICATION_REQUIRED] Pre-Flight failed with {} issue(s):",
            failures.len()
        );
        for f in &failures {
            eprintln!("  • {f}");
        }
        if !clarification_questions.is_empty() {
            eprintln!("❓ [MANDATORY OWNER CLARIFICATION QUESTIONS]:");
            for q in &clarification_questions {
                eprintln!("  - {q}");
            }
        }
        println!(
            "================================================================================"
        );
        std::process::exit(EXIT_AWAITING_OWNER_INPUT);
    }

    cards[card_idx].preflight_spec_hash = Some(spec_hash);
    store.upsert_card(&cards[card_idx])?;
    println!(
        "✅ [PREFLIGHT_PASS] `{wt_upper}` cleared all 6 Pre-Flight checks; G-4 IMPLEMENT unlocked."
    );
    println!("================================================================================");
    Ok(())
}

/// Stage 2 (Canonical Pass 1): Single Pre-Sign Audit path shared identically by `--close-prepare` AND `--pipeline` Pass 1.
pub fn run_pre_sign_audit(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    doct_outcome: &DoctScanOutcome,
) -> Result<()> {
    let mut cards = store.load_cards()?;
    let card_idx = cards
        .iter()
        .position(|c| c.wt_id == wt_id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "[AUDIT_FAIL: WORKTREE_NOT_PREPARED] Unknown `{wt_id}`; run `--prepare-wt {wt_id}` first."
            )
        })?;

    let target_git_dir =
        resolve_worktree_git_dir(&config.repo.repo_root, &cards[card_idx].worktree_dir_name);
    let (_head_sha, tree_digest) = assert_worktree_ready_for_gate(&target_git_dir, wt_id)?;

    let mut audit_errors = Vec::new();
    if let Err(pre_errs) = evaluate_pre_sign(&cards[card_idx], &tree_digest) {
        audit_errors.extend(pre_errs);
    }

    // Mechanical Pre-Flight verification (`R1.2`, FM-6 closed) when a full contract exists
    let wt_slug_pf = wt_id.to_ascii_lowercase().replace('-', "");
    let pf_receipt_path = target_git_dir
        .join("docs")
        .join("reports")
        .join(format!("preflight_receipt_{wt_slug_pf}.json"));
    let pf_receipt_exists = pf_receipt_path.is_file();
    let pf_receipt_pass = fs::read_to_string(&pf_receipt_path)
        .ok()
        .and_then(|r| serde_json::from_str::<serde_json::Value>(&r).ok())
        .is_some_and(|v| {
            v.get("status").and_then(|s| s.as_str()) == Some("PASS")
                && v.get("wt_id")
                    .and_then(|w| w.as_str())
                    .is_some_and(|w| w.eq_ignore_ascii_case(wt_id))
        });
    if pf_receipt_exists && !pf_receipt_pass {
        audit_errors.push(format!(
            "[PREFLIGHT_FAILED_OR_INCOMPLETE] `{}` exists but status != PASS for `{wt_id}`; resolve Pre-Flight failures before `--close-prepare`.",
            pf_receipt_path.display()
        ));
    } else if target_git_dir.join("task_contract.json").is_file()
        && !pf_receipt_pass
        && cards[card_idx].preflight_spec_hash.is_none()
    {
        audit_errors.push(format!(
            "[PREFLIGHT_REQUIRED] `{wt_id}` has not passed `--preflight-wt {wt_id}`; run Pre-Flight before `--close-prepare`."
        ));
    }

    let wt_records_raw: Vec<&RustFileDoctRecord> = doct_outcome
        .records
        .iter()
        .filter(|r| {
            cards[card_idx]
                .allowed_crate_prefix
                .split(',')
                .any(|p| matches_allowed_prefix(&r.rel_path, p))
                && !r.rel_path.ends_with("/lib.rs")
                && !r.rel_path.ends_with("/build.rs")
                && !r.rel_path.ends_with("arch_doc_sync.rs")
        })
        .collect();

    let tier3_cnt = wt_records_raw
        .iter()
        .filter(|r| r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED")
        .count();

    println!("▶️ Executing Contamination Watchdog & Cognitive Check ...");
    let watchdog_rep = execute_watchdog_check(&target_git_dir, wt_id, tier3_cnt)?;

    let maturity_projections: Vec<FileMaturityProjection> = wt_records_raw
        .iter()
        .map(|r| FileMaturityProjection {
            rel_path: r.rel_path.clone(),
            maturity_tier: r.maturity_tier.clone(),
            executable_code_lines: r.executable_code_lines,
            safety_guard_count: r.safety_guard_count,
            test_assertion_count: r.test_assertion_count,
        })
        .collect();
    audit_worktree_maturity_and_trace(
        &target_git_dir,
        wt_id,
        &maturity_projections,
        &mut audit_errors,
    )?;

    if !doct_outcome.overall_pass {
        audit_errors.push(format!(
            "[AUDIT_FAIL: LIVING_DOCT_FAILED] `{wt_id}` has {} failing Living Doct directive(s); run `--sync --verify` and resolve before signing.",
            doct_outcome.violations.len()
        ));
    }

    let mut req_tests: Vec<String> = wt_records_raw
        .iter()
        .filter_map(|r| r.protecting_test_target.split("::").nth(1))
        .map(|s| s.split_whitespace().next().unwrap_or(s).to_string())
        .filter(|s| !s.is_empty())
        .collect();
    req_tests.sort();
    req_tests.dedup();

    let runtime_finding = if cards[card_idx].requires_db_test && !config.repo.is_harness_flow {
        let probe_status = probe_bounded_runtime_status(config, wt_id, false)?;
        Some(bounded_runtime_probe_to_finding(probe_status))
    } else {
        None
    };

    let quality_pass =
        execute_quality_audit_with_scope(&target_git_dir, wt_id, &req_tests, runtime_finding)?;
    if !quality_pass {
        audit_errors.push(format!(
            "[AUDIT_FAIL: QUALITY_AUDIT] `{wt_id}` failed Pure-Rust Fail-Closed 5-Layer Quality & Local CI Audit!"
        ));
    }

    audit_trace_honesty_for_worktree(&target_git_dir, wt_id, &mut audit_errors);

    let reviewer_gate_status = audit_reviewer_attestation_gate(
        &target_git_dir,
        wt_id,
        &cards[card_idx].worktree_dir_name,
        &mut audit_errors,
    )?;

    let wt_defects = sync_audit_defects_to_registry(
        &target_git_dir,
        wt_id,
        DefectAuditScope::GateAudit,
        &[],
        &audit_errors,
    )?;

    let new_lessons = match sync_lessons_and_handover_from_trace(
        config,
        wt_id,
        tier3_cnt,
        wt_defects.len(),
        watchdog_rep.c_h_score,
    ) {
        Ok(cnt) => cnt,
        Err(err) => {
            eprintln!("⚠️ [HANDOVER_SYNC_WARN] Unable to sync trace lessons for `{wt_id}`: {err}");
            0
        }
    };

    let local_ci_parity_label = if quality_pass && doct_outcome.overall_pass {
        "PASS"
    } else {
        "FAIL"
    };
    let dbtest_valid = cards[card_idx].is_dbtest_valid_for(&tree_digest);

    println!("================================================================================");
    println!("📊 BẢNG GIÁM SÁT TOÀN DIỆN CHO USER ({wt_id})");
    println!("================================================================================");
    print_wt_defect_lines(
        &wt_defects,
        "1. [LỖI / DEFECTS ĐÃ GẶP]        ",
        "lỗi đã xử lý và ghi nhận",
    );
    println!(
        "2. [KIỂM THỬ DATABASE (DBTEST)]   : requires_db_test={} | dbtest_verified={}",
        cards[card_idx].requires_db_test, dbtest_valid
    );
    println!(
        "3. [KIỂM CHỨNG CI/CD CỤC BỘ (LOCAL CI PARITY)] : doct_overall_pass={} | local_ci_parity={}",
        doct_outcome.overall_pass, local_ci_parity_label
    );
    println!(
        "4. [ĐỘ CHÍN CODE DO-178C (TIER 3)]: {}/{} files đạt TIER_3_PRODUCTION_VERIFIED",
        tier3_cnt,
        wt_records_raw.len()
    );
    println!(
        "5. [CHỈ SỐ ẢO GIÁC C_h]           : {:.4} ({})",
        watchdog_rep.c_h_score, watchdog_rep.verdict
    );
    println!(
        "6. [LEARNING & HANDOVER TABLE]    : +{new_lessons} bài học mới | NEXT_AGENT_HANDOVER_BRIEF.md synced"
    );
    println!("7. [REVIEWER ATTESTATION GATE]    : {reviewer_gate_status}");
    println!("================================================================================");

    if !audit_errors.is_empty() {
        eprintln!("🚨 [PRE-SIGN AUDIT FAILED FOR {wt_id}]:");
        for err in &audit_errors {
            eprintln!("  • {err}");
        }
        std::process::exit(EXIT_AWAITING_OWNER_INPUT);
    }

    cards[card_idx].defects_logged = wt_defects.len();
    cards[card_idx].pre_sign_tree_hash = Some(tree_digest.clone());
    cards[card_idx].lifecycle_state = LifecycleState::ReadyForOwnerSign.as_str().to_string();
    cards[card_idx].refresh_derived_booleans(Some(&tree_digest));
    store.upsert_card(&cards[card_idx])?;

    println!("🛑 [AWAITING_OWNER_APPROVAL] {wt_id} passed all Pre-Sign Audits!");
    println!("👉 Owner Approval Action (16-char shortcut): run `\\vault\\sign {wt_id}`");
    print_mandatory_post_milestone_chat_directive(wt_id);
    if watchdog_rep.compact_recommended {
        println!("💡 KHUYẾN NGHỊ: Chạy `/compact` ngay trước khi ký duyệt để dọn sạch ngữ cảnh!");
    }
    println!("================================================================================");
    Ok(())
}

/// Stage 3: Owner Ed25519 cryptographic approval bound to the exact live `HEAD^{tree}` digest.
pub fn run_owner_sign(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    args: &[String],
) -> Result<()> {
    let mut cards = store.load_cards()?;
    let card_idx = cards
        .iter()
        .position(|c| c.wt_id == wt_id)
        .ok_or_else(|| anyhow::anyhow!("[SIGN_BLOCKED] Unknown Worktree ID `{wt_id}`."))?;

    let target_git_dir =
        resolve_worktree_git_dir(&config.repo.repo_root, &cards[card_idx].worktree_dir_name);
    let (_head_sha, tree_digest) = assert_worktree_ready_for_gate(&target_git_dir, wt_id)?;

    if let Err(errs) = evaluate_owner_sign(&cards[card_idx], &tree_digest) {
        anyhow::bail!("{}", errs.join(" | "));
    }

    let (verifying_key, pin_fingerprint, pub_path) =
        resolve_owner_public_key_and_pin(&config.repo.repo_root, args)?;
    let canonical_payload =
        canonical_owner_sign_payload(wt_id, &cards[card_idx].branch_name, &tree_digest);
    let (sig_hex, _sig_bytes) =
        resolve_or_create_owner_signature(args, &canonical_payload, &verifying_key)?;

    // Self-check Ed25519 signature immediately before persisting
    verify_owner_signature_for_tree(
        &verifying_key,
        wt_id,
        &cards[card_idx].branch_name,
        &tree_digest,
        &sig_hex,
    )?;

    cards[card_idx].owner_signature_hash = sig_hex.clone();
    cards[card_idx].owner_signed_tree_hash = Some(tree_digest.clone());
    cards[card_idx].lifecycle_state = LifecycleState::OwnerSigned.as_str().to_string();
    cards[card_idx].refresh_derived_booleans(Some(&tree_digest));
    store.upsert_card(&cards[card_idx])?;

    println!("================================================================================");
    println!("✅ [OWNER_SIGNED] Ed25519 signature verified & bound to live HEAD^{{tree}}!");
    println!("• Worktree ID      : {wt_id}");
    println!("• Signed Tree OID  : {}", tree_digest.as_str());
    println!("• Trust Pin SHA256 : {pin_fingerprint}");
    println!("• Public Key Path  : {}", pub_path.display());
    println!(
        "• Signature (128h) : {}...",
        &sig_hex[..16.min(sig_hex.len())]
    );
    println!(
        "👉 AGENT ACTION: Worktree `{wt_id}` is now unlocked for Station 6 (`--complete-seal {wt_id}`)."
    );
    println!("================================================================================");
    Ok(())
}

/// Stage 4 (Canonical Post-Sign CI): Single CI/CD verification path shared by `--cicd-verify`, `--complete-seal`, and `--pipeline` Pass 2.
pub fn run_post_sign_ci(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    doct_overall_pass: bool,
) -> Result<CiCdAttestationReceipt> {
    let cards = store.load_cards()?;
    let card = cards
        .iter()
        .find(|c| c.wt_id == wt_id)
        .ok_or_else(|| anyhow::anyhow!("[CICD_FAIL] Unknown Worktree ID `{wt_id}`."))?;

    let target_git_dir = resolve_worktree_git_dir(&config.repo.repo_root, &card.worktree_dir_name);
    let (_head_sha, _tree_digest) = assert_worktree_ready_for_gate(&target_git_dir, wt_id)?;

    let receipt =
        execute_cicd_verification(config, wt_id, &card.worktree_dir_name, doct_overall_pass)?;

    match receipt.verdict {
        CiVerdict::RemoteCiPassed => {
            println!(
                "✅ [CICD_REMOTE_CI_PASSED] `{wt_id}` passed both local Rust verification and remote GitHub Actions CI."
            );
            Ok(receipt)
        }
        CiVerdict::LocalGatesPassedAwaitingRemoteCi => {
            println!(
                "⏳ [CICD_AWAITING_REMOTE_CI] `{wt_id}` passed all local CI parity gates; awaiting remote GitHub Actions GREEN status (`gh run watch`)."
            );
            Ok(receipt)
        }
        CiVerdict::Fail => {
            eprintln!("❌ [CICD_FAIL] `{wt_id}` failed CI/CD verification:");
            for detail in &receipt.local_failure_details {
                eprintln!("   • {detail}");
            }
            anyhow::bail!(
                "[CICD_FAIL] Worktree `{wt_id}` failed CI/CD verification ({} failure detail(s)).",
                receipt.local_failure_details.len()
            );
        }
    }
}

/// Stage 5 (Canonical Seal): Re-verifies Ed25519 over `HEAD^{tree}`, enforces CI/DBTest tree proofs, computes real metrics, and seals `CLOSED_WITH_EVIDENCE`.
pub fn run_complete_seal(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    doct_outcome: &DoctScanOutcome,
    args: &[String],
) -> Result<()> {
    let mut cards = store.load_cards()?;
    let card_idx = cards
        .iter()
        .position(|c| c.wt_id == wt_id)
        .ok_or_else(|| anyhow::anyhow!("[SEAL_BLOCKED] Unknown Worktree ID `{wt_id}`."))?;

    let target_git_dir =
        resolve_worktree_git_dir(&config.repo.repo_root, &cards[card_idx].worktree_dir_name);
    let (head_sha, tree_digest) = assert_worktree_ready_for_gate(&target_git_dir, wt_id)?;

    if !doct_outcome.overall_pass {
        anyhow::bail!(
            "[SEAL_BLOCKED: LIVING_DOCT_FAILED] `{wt_id}` has {} Living Doct / broken link violation(s); resolve before sealing: {}",
            doct_outcome.violations.len(),
            doct_outcome
                .violations
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ")
        );
    }

    if !cards[card_idx].is_dbtest_valid_for(&tree_digest) {
        anyhow::bail!(
            "[SEAL_BLOCKED: DBTEST_STALE_OR_MISSING] `{wt_id}` lacks a fresh DBTest proof matching current HEAD^{{tree}} `{}`; run `--dbtest-verify {wt_id}` first.",
            tree_digest.as_str()
        );
    }

    let pre_ci_ed25519_ok =
        verify_card_owner_ed25519(&config.repo.repo_root, args, &cards[card_idx], &tree_digest);
    if !cards[card_idx].is_owner_signed_for(&tree_digest) || !pre_ci_ed25519_ok {
        anyhow::bail!(
            "[SEAL_BLOCKED: OWNER_SIGNATURE_TREE_MISMATCH / ED25519_REVERIFY_FAILED] `{wt_id}` is missing a valid Owner Ed25519 signature over current HEAD^{{tree}} `{}`; run `\\vault\\sign {wt_id}` first.",
            tree_digest.as_str()
        );
    }

    let mut seal_reviewer_errors = Vec::new();
    let _reviewer_seal_status = audit_reviewer_attestation_gate(
        &target_git_dir,
        wt_id,
        &cards[card_idx].worktree_dir_name,
        &mut seal_reviewer_errors,
    )?;
    if !seal_reviewer_errors.is_empty() {
        anyhow::bail!(
            "[SEAL_BLOCKED: REVIEWER_ATTESTATION_FAILED] {}",
            seal_reviewer_errors.join(" | ")
        );
    }

    // Run CI/CD verification if no fresh seal-eligible proof exists for the current tree
    if !cards[card_idx].is_cicd_valid_for(&tree_digest) {
        let ci_receipt = run_post_sign_ci(config, store, wt_id, doct_outcome.overall_pass)?;
        if ci_receipt.verdict == CiVerdict::LocalGatesPassedAwaitingRemoteCi {
            println!(
                "⏳ [SEAL_AWAITING_REMOTE_CI] `{wt_id}` local gates passed; once remote GitHub Actions is GREEN, re-run `--complete-seal {wt_id}` or `--pipeline {wt_id}`."
            );
            return Ok(());
        }
        cards = store.load_cards()?;
    }

    let card_idx = cards
        .iter()
        .position(|c| c.wt_id == wt_id)
        .ok_or_else(|| anyhow::anyhow!("[SEAL_BLOCKED] Lost card `{wt_id}` after CI check."))?;

    // Cryptographic Ed25519 re-verification against live HEAD^{tree} (zero TOCTOU trust!)
    let ed25519_verified =
        verify_card_owner_ed25519(&config.repo.repo_root, args, &cards[card_idx], &tree_digest);

    if let Err(seal_errs) = evaluate_seal(&cards[card_idx], &tree_digest, ed25519_verified) {
        anyhow::bail!("{}", seal_errs.join(" | "));
    }

    let (verified_tier3_files, c_h_score) = compute_real_closure_metrics(
        &target_git_dir,
        wt_id,
        &cards[card_idx].allowed_crate_prefix,
        doct_outcome,
    );

    cards[card_idx].sealed_head_sha = Some(head_sha.clone());
    cards[card_idx].lifecycle_state = LifecycleState::ClosedWithEvidence.as_str().to_string();
    cards[card_idx].refresh_derived_booleans(Some(&tree_digest));
    if cards[card_idx].merged_main_sha.trim().is_empty() {
        cards[card_idx].merged_main_sha = "SEALED_AND_READY_FOR_FF_MERGE".to_string();
    }

    let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
    let card_settled = SettledStateCard {
        wt_id: wt_id.to_string(),
        lifecycle_state: LifecycleState::ClosedWithEvidence.as_str().to_string(),
        verified_tier3_files,
        dbtest_verified: cards[card_idx].dbtest_verified,
        cicd_verified: cards[card_idx].cicd_verified,
        c_h_score,
        active_lessons_digest:
            "Closed and sealed with cryptographic evidence; lessons & handover table synced."
                .to_string(),
        next_exact_command: "READY_FOR_NEXT_WORKTREE".to_string(),
    };
    let reports_dir = config.repo.main_root.join("docs").join("reports");
    fs::create_dir_all(&reports_dir)?;
    fs::write(
        reports_dir.join(format!("settled_state_card_{wt_slug}.json")),
        serde_json::to_string_pretty(&card_settled)?,
    )?;

    let mut all_defects = try_load_defect_registry(&target_git_dir)?;
    if target_git_dir != config.repo.main_root {
        let main_defects = try_load_defect_registry(&config.repo.main_root)?;
        for d in main_defects {
            if !all_defects.iter().any(|existing| {
                existing.wt_id == d.wt_id
                    && existing.failure_signature_hash == d.failure_signature_hash
            }) {
                all_defects.push(d);
            }
        }
    }
    let wt_defects: Vec<DefectRegistryEntry> = all_defects
        .into_iter()
        .filter(|d| d.wt_id == wt_id)
        .collect();

    store.upsert_card(&cards[card_idx])?;
    store.sync_closed_worktree_ledgers(
        &cards[card_idx],
        verified_tier3_files,
        c_h_score,
        &wt_defects,
    )?;

    let new_lessons = match sync_lessons_and_handover_from_trace(
        config,
        wt_id,
        verified_tier3_files,
        cards[card_idx].defects_logged,
        c_h_score,
    ) {
        Ok(cnt) => cnt,
        Err(err) => {
            eprintln!("⚠️ [SEAL_HANDOVER_WARN] Unable to sync lessons for `{wt_id}`: {err}");
            0
        }
    };

    println!("================================================================================");
    println!("✅ [COMPLETE & SEALED] {wt_id} is now CLOSED_WITH_EVIDENCE!");
    println!("• Sealed HEAD SHA       : {}", head_sha.as_str());
    println!("• Sealed Tree OID       : {}", tree_digest.as_str());
    println!("• Verified Tier-3 Files : {verified_tier3_files}");
    println!("• Hallucination C_h     : {c_h_score:.4}");
    println!(
        "• DBTest Verified       : {}",
        cards[card_idx].dbtest_verified
    );
    println!(
        "• CI/CD Verified        : {}",
        cards[card_idx].cicd_verified
    );
    println!("• Lessons Synced        : +{new_lessons} new lesson(s)");
    print_mandatory_post_milestone_chat_directive(wt_id);
    println!("💡 KHUYẾN NGHỊ: Chạy `/compact` ngay trước khi chuyển sang Worktree tiếp theo!");
    println!("================================================================================");
    Ok(())
}

fn verify_card_owner_ed25519(
    repo_root: &Path,
    args: &[String],
    card: &WorktreeHarnessCardState,
    tree_digest: &crate::domain::TreeDigest,
) -> bool {
    match resolve_owner_public_key_and_pin(repo_root, args) {
        Ok((verifying_key, _, _)) => verify_owner_signature_for_tree(
            &verifying_key,
            &card.wt_id,
            &card.branch_name,
            tree_digest,
            &card.owner_signature_hash,
        )
        .is_ok(),
        Err(err) => {
            eprintln!("🚨 [SEAL_ED25519_KEY_ERROR] {err}");
            false
        }
    }
}

/// Thin 2-Pass SSOT Pipeline sequencer (`--pipeline <WT-ID>`) calling the exact canonical stage engines.
pub fn run_pipeline(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    doct_outcome: &DoctScanOutcome,
    args: &[String],
) -> Result<()> {
    let cards = store.load_cards()?;
    let current_state = match cards.iter().find(|c| c.wt_id == wt_id) {
        Some(card) => card.parsed_lifecycle_state().map_err(|e| {
            anyhow::anyhow!("[CORRUPT_LIFECYCLE_STATE] `{wt_id}` has invalid lifecycle_state: {e}")
        })?,
        None => LifecycleState::Uninitialized,
    };

    println!("================================================================================");
    println!(
        "🔄 [HARNESS SSOT 1-FLOW PIPELINE] Target: {wt_id} | State: {}",
        current_state.as_str()
    );
    println!("================================================================================");

    match current_state {
        LifecycleState::Uninitialized => {
            run_prepare_wt(config, store, wt_id, args)?;
            Ok(())
        }
        LifecycleState::PreparedLessonsInjected => {
            run_pre_sign_audit(config, store, wt_id, doct_outcome)
        }
        LifecycleState::ReadyForOwnerSign => {
            println!("🛑 [AWAITING_OWNER_APPROVAL] {wt_id} is awaiting Owner signature.");
            println!("👉 Run `\\vault\\sign {wt_id}` to proceed.");
            print_mandatory_post_milestone_chat_directive(wt_id);
            Ok(())
        }
        LifecycleState::OwnerSigned => run_complete_seal(config, store, wt_id, doct_outcome, args),
        LifecycleState::ClosedWithEvidence => {
            println!("✅ [ALREADY SEALED] {wt_id} is already CLOSED_WITH_EVIDENCE.");
            Ok(())
        }
    }
}

/// Reconciles `merged_main_sha` for every `CLOSED_WITH_EVIDENCE` card whose merge SHA is still a placeholder,
/// resolving exact merge commits authoritatively via `sealed_head_sha` ancestry + historical fallback.
pub fn reconcile_merged_cards_on_main(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
) -> Result<usize> {
    let mut cards = store.load_cards()?;
    let mut updated = 0usize;

    for card in &mut cards {
        if card.lifecycle_state != LifecycleState::ClosedWithEvidence.as_str() {
            continue;
        }
        if !is_placeholder_merged_sha(&card.merged_main_sha) {
            continue;
        }
        if let Some(merge_sha) = resolve_merge_commit_on_main(
            &config.repo.main_root,
            card.sealed_head_sha.as_ref(),
            &card.branch_name,
            &card.wt_id,
        )? {
            card.merged_main_sha = merge_sha.as_str().to_string();
            updated += 1;
            println!(
                "🔗 [RECONCILE_MAIN] `{}` merged_main_sha -> {}",
                card.wt_id,
                merge_sha.as_str()
            );
        }
    }

    if updated > 0 {
        store.save_cards(&cards)?;
        store.export_trace_registry_to_markdown()?;
    }
    Ok(updated)
}

/// Dispatches non-Doct utility & operational CLI commands that do not require scanning all workspace Rust files.
/// Returns `Ok(true)` if a command was matched and handled.
pub fn try_handle_fast_cli_command(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    args: &[String],
) -> Result<bool> {
    if args.iter().any(|a| a == "--build-release-binary") {
        let req_ver = get_arg_value(args, "--release-id");
        execute_build_release_binary(config, req_ver.as_deref())?;
        return Ok(true);
    }

    if args.iter().any(|a| a == "--sync-governance") {
        sync_governance_to_all_projects(&config.repo)?;
        return Ok(true);
    }

    if args.iter().any(|a| a == "--score-learning") {
        let (h_avg, p_avg) = evaluate_and_save_learning_scorecards(&config.repo)?;
        println!(
            "📈 [DUAL LEARNING LOOP SCORECARDS] Harness OS: {h_avg:.2}/100.0 | Project: {p_avg:.2}/100.0"
        );
        return Ok(true);
    }

    if args.iter().any(|a| a == "--verify-halt-gates") {
        verify_candidate_diff_and_halt_gates(&config.repo.repo_root)?;
        println!("✅ [HALT_GATES_PASS] All candidate diff & halt gates passed.");
        return Ok(true);
    }

    if args.iter().any(|a| a == "--verify-merge-seal") {
        verify_merge_head_sealed_provenance(config, store)?;
        println!(
            "✅ [MERGE_SEAL_PASS] Incoming MERGE_HEAD verified as CLOSED_WITH_EVIDENCE with valid Owner Ed25519 signature."
        );
        return Ok(true);
    }

    if args.iter().any(|a| a == "--reconcile-main") {
        let count = reconcile_merged_cards_on_main(config, store)?;
        println!("✅ [RECONCILE_MAIN] Reconciled {count} sealed worktree card(s) on main.");
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--escalate-harness") {
        let issue = get_arg_value(args, "--issue")
            .unwrap_or_else(|| "Unspecified harness escalation".to_string());
        let source = format!("{} / {wt_id}", config.repo.project_id);
        let esc_id = append_harness_escalation_ticket(&config.repo, &source, &issue)?;
        println!("📩 [HARNESS_ESCALATION_LOGGED] {esc_id} | {source} -> {issue}");
        return Ok(true);
    }

    if args
        .iter()
        .any(|a| a == "export-ledger" || a == "--export-ledger")
    {
        let out = store.export_ledger_to_markdown(&config.repo.project_id)?;
        println!(
            "✅ [EXPORT_LEDGER] Exported lessons ledger to {}",
            out.display()
        );
        return Ok(true);
    }

    if args
        .iter()
        .any(|a| a == "export-state" || a == "--export-state")
    {
        let out = store.export_state_to_json()?;
        println!(
            "✅ [EXPORT_STATE] Exported authoritative state JSON to {}",
            out.display()
        );
        return Ok(true);
    }

    if args
        .iter()
        .any(|a| a == "export-trace-registry" || a == "--export-trace-registry")
    {
        let out = store.export_trace_registry_to_markdown()?;
        println!(
            "✅ [EXPORT_TRACE_REGISTRY] Exported trace registry to {}",
            out.display()
        );
        return Ok(true);
    }

    if args.iter().any(|a| a == "--wt-status") {
        print_worktree_status_table(config, store)?;
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--prepare-wt") {
        run_prepare_wt(config, store, &wt_id, args)?;
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--owner-sign") {
        run_owner_sign(config, store, &wt_id, args)?;
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--dbtest-verify") {
        let receipt = execute_dbtest_verification(config, &wt_id)?;
        println!(
            "✅ [DBTEST_VERIFIED] `{wt_id}` verdict={} tree={}",
            receipt.verdict, receipt.tree_digest
        );
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--log-defect") {
        handle_log_defect(config, store, &wt_id, args)?;
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--attest-binaries") {
        handle_attest_binaries(config, store, &wt_id, args)?;
        return Ok(true);
    }

    if args.iter().any(|a| a == "--graduate-lessons") {
        let candidates = analyze_rule_graduation_candidates(&config.repo)?;
        println!(
            "🎓 [RULE_GRADUATION] Detected {} recurring defect class candidate(s) eligible for graduation to `configs/gates/harness_invariants.json`.",
            candidates.len()
        );
        return Ok(true);
    }

    if let Some(lesson_id) = get_arg_value(args, "--mark-lesson-graduated") {
        let rule_id = get_arg_value(args, "--rule-id").ok_or_else(|| {
            anyhow::anyhow!(
                "[GRADUATE_INVALID] `--mark-lesson-graduated <LESSON_ID>` requires `--rule-id <RULE_ID>`."
            )
        })?;
        store.mark_lesson_graduated(&lesson_id, &rule_id)?;
        println!(
            "🎓 [LESSON_GRADUATED] Marked `{lesson_id}` as `SUPERSEDED` (GRADUATED_TO_GATE:{rule_id}); prose excluded from future JIT prompts."
        );
        return Ok(true);
    }

    if args.iter().any(|a| a == "--audit-rules-entropy") {
        let report = audit_always_on_rules_entropy(&config.repo.repo_root)?;
        println!(
            "🧹 [RULES_ENTROPY] Always-On est_tokens={} | files={} | duplicates={} | legacy_python_hits={}",
            report.estimated_tokens,
            report.scanned_files,
            report.duplicate_blocks.len(),
            report.legacy_python_refs.len()
        );
        if report.blocked {
            std::process::exit(EXIT_AWAITING_OWNER_INPUT);
        }
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--audit-quality") {
        let cards = store.load_cards()?;
        let card_opt = cards.iter().find(|c| c.wt_id == wt_id);
        let (audit_root, wt_dir_name, allowed_prefix) = if let Some(card) = card_opt {
            (
                resolve_worktree_git_dir(&config.repo.repo_root, &card.worktree_dir_name),
                card.worktree_dir_name.clone(),
                card.allowed_crate_prefix.clone(),
            )
        } else {
            (
                config.repo.repo_root.clone(),
                String::new(),
                "crates/**".to_string(),
            )
        };
        let req_tests = collect_required_tests_for_prefix(&audit_root, &allowed_prefix);
        let mut ok = execute_quality_audit_with_scope(&audit_root, &wt_id, &req_tests, None)?;
        let mut rev_errs = Vec::new();
        let rev_status =
            audit_reviewer_attestation_gate(&audit_root, &wt_id, &wt_dir_name, &mut rev_errs)?;
        println!("  • Reviewer Attestation Gate: {rev_status}");
        if !rev_errs.is_empty() {
            for e in &rev_errs {
                eprintln!("    - [Blocked] {e}");
            }
            ok = false;
        }
        if !ok {
            std::process::exit(EXIT_AWAITING_OWNER_INPUT);
        }
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--runtime-verify") {
        let fail_if_down = args.iter().any(|a| a == "--fail-if-down");
        let ok = execute_bounded_runtime_verification(config, &wt_id, fail_if_down)?;
        if !ok {
            std::process::exit(EXIT_AWAITING_OWNER_INPUT);
        }
        return Ok(true);
    }

    Ok(false)
}

/// Collects protecting `@q4_test` function targets across Rust files matching `allowed_crate_prefix` (`R2.5`).
fn collect_required_tests_for_prefix(repo_root: &Path, allowed_crate_prefix: &str) -> Vec<String> {
    let crates_dir = repo_root.join("crates");
    if !crates_dir.is_dir() {
        return Vec::new();
    }
    let mut rs_files = Vec::new();
    collect_rs_files_under(&crates_dir, &mut rs_files);
    let prefixes: Vec<&str> = allowed_crate_prefix.split(',').collect();
    let mut req_tests = Vec::new();
    for path in rs_files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/")
            || rel.ends_with("/lib.rs")
            || rel.ends_with("/build.rs")
            || rel.ends_with("arch_doc_sync.rs")
            || !prefixes.iter().any(|p| matches_allowed_prefix(&rel, p))
        {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&path) {
            for line in content.lines().take(25) {
                if let Some(rest) = line.strip_prefix("//! @q4_test:")
                    && let Some(test_fn) = rest.trim().split("::").nth(1)
                {
                    let name = test_fn.split_whitespace().next().unwrap_or(test_fn).trim();
                    if !name.is_empty() {
                        req_tests.push(name.to_string());
                    }
                }
            }
        }
    }
    req_tests.sort();
    req_tests.dedup();
    req_tests
}

fn collect_rs_files_under(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files_under(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Prints the deterministic Worktree status matrix loaded directly from `StateStore`.
fn print_worktree_status_table(config: &HarnessRuntimeConfig, store: &StateStore) -> Result<()> {
    let cards = store.load_cards()?;
    println!("================================================================================");
    println!(
        "📋 WORKTREE HARNESS STATUS ({} | backend: {:?} | {} cards)",
        config.repo.project_id,
        config.state_backend,
        cards.len()
    );
    println!("================================================================================");
    for c in &cards {
        println!(
            "• {:<6} | {:<26} | dbtest={:<5} | cicd={:<5} | defects={:<2} | merged={}",
            c.wt_id,
            c.lifecycle_state,
            c.dbtest_verified,
            c.cicd_verified,
            c.defects_logged,
            if c.merged_main_sha.is_empty() {
                "PENDING"
            } else {
                &c.merged_main_sha[..12.min(c.merged_main_sha.len())]
            }
        );
    }
    println!("================================================================================");
    Ok(())
}

/// Logs a structured defect entry into the defect registry JSON and PostgreSQL (when online).
fn handle_log_defect(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    args: &[String],
) -> Result<()> {
    let symptom =
        get_arg_value(args, "--symptom").unwrap_or_else(|| "Unspecified symptom".to_string());
    let root_cause =
        get_arg_value(args, "--cause").unwrap_or_else(|| "Unspecified root cause".to_string());
    let fix_applied = get_arg_value(args, "--fix").unwrap_or_else(|| "Pending fix".to_string());
    let lesson_candidate = get_arg_value(args, "--lesson")
        .unwrap_or_else(|| "Document root cause in TRACE_WT*.md".to_string());

    let sig_input = format!("{wt_id}|{symptom}|{root_cause}");
    let sig_hash = compute_fnv1a64_hex(sig_input.as_bytes());
    let defect_root = store
        .load_cards()
        .ok()
        .and_then(|cards| {
            cards
                .into_iter()
                .find(|c| c.wt_id == wt_id)
                .map(|c| resolve_worktree_git_dir(&config.repo.repo_root, &c.worktree_dir_name))
        })
        .unwrap_or_else(|| config.repo.repo_root.clone());
    let mut entries = try_load_defect_registry(&defect_root)?;
    let updated_entry = if let Some(existing) = entries
        .iter_mut()
        .find(|e| e.wt_id == wt_id && e.failure_signature_hash == sig_hash)
    {
        existing.attempt_count += 1;
        existing.fix_applied = fix_applied;
        existing.lesson_candidate = lesson_candidate;
        existing.clone()
    } else {
        let entry = DefectRegistryEntry {
            wt_id: wt_id.to_string(),
            failure_signature_hash: sig_hash.clone(),
            attempt_count: 1,
            symptom,
            root_cause,
            fix_applied,
            lesson_candidate,
        };
        entries.push(entry.clone());
        entry
    };
    save_defect_registry(&defect_root, &entries)?;

    if config.state_backend == crate::config::StateBackend::Postgres {
        let sql = build_sync_defect_registry_sql(&config.repo.project_id, &updated_entry);
        if let Err(err) = store.pg.exec_sql(&sql) {
            eprintln!("⚠️ [DEFECT_PG_SYNC_WARN] Non-fatal PostgreSQL defect sync warning: {err}");
        }
    }

    println!(
        "📝 [DEFECT_LOGGED] `{wt_id}` sig=`{sig_hash}` attempts={}",
        updated_entry.attempt_count
    );
    Ok(())
}

/// Attests `impacted_binaries` inside a worktree's `task_contract.json` after verifying `cargo check --bins`.
fn handle_attest_binaries(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    args: &[String],
) -> Result<()> {
    let status_default = get_arg_value(args, "--status");
    let per_bin_raw = get_arg_value(args, "--binaries");
    let mut overrides: BTreeMap<String, String> = BTreeMap::new();
    if let Some(raw) = per_bin_raw {
        for pair in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Some((k, v)) = pair.split_once('=') else {
                anyhow::bail!(
                    "[INVALID_BIN_SPEC] Expected `bin=STATUS` in `--binaries`, got `{pair}`"
                );
            };
            let k = k.trim();
            let v = v.trim();
            if k.is_empty() || v.is_empty() {
                anyhow::bail!("[INVALID_BIN_SPEC] Empty binary name or status in `{pair}`");
            }
            overrides.insert(k.to_string(), v.to_string());
        }
    }
    if status_default
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
        && overrides.is_empty()
    {
        anyhow::bail!(
            "[ATTEST_BINARIES_ARGS_REQUIRED] Provide `--status <STATUS>` and/or `--binaries <bin1=STATUS,...>`."
        );
    }

    let cards = store.load_cards()?;
    let wt_dir = if config.repo.repo_root.join("task_contract.json").exists() {
        config.repo.repo_root.clone()
    } else if let Some(card) = cards.iter().find(|c| c.wt_id == wt_id) {
        config
            .repo
            .main_root
            .join(".worktrees")
            .join(&card.worktree_dir_name)
    } else {
        anyhow::bail!("Unknown Worktree ID `{wt_id}` and no local `task_contract.json` found.");
    };

    let contract_path = wt_dir.join("task_contract.json");
    if !contract_path.exists() {
        anyhow::bail!(
            "[ATTEST_BINARIES_NO_CONTRACT] Missing `task_contract.json` at `{}`.",
            contract_path.display()
        );
    }

    let cargo_manifest = wt_dir.join("Cargo.toml");
    if cargo_manifest.exists() {
        let check_status = Command::new("cargo")
            .args([
                "check",
                "--bins",
                "--manifest-path",
                cargo_manifest.to_str().unwrap_or("Cargo.toml"),
            ])
            .status()
            .context("Failed to execute `cargo check --bins` before binary attestation")?;
        if !check_status.success() {
            anyhow::bail!(
                "[ATTEST_BINARIES_COMPILE_FAILED] `cargo check --bins` failed in `{}`.",
                wt_dir.display()
            );
        }
    }

    let binaries = universal_gates::discover_workspace_binaries(&wt_dir);
    if binaries.is_empty() {
        anyhow::bail!(
            "[ATTEST_BINARIES_NONE_FOUND] No workspace binaries discovered in `{}`.",
            wt_dir.display()
        );
    }

    let mut attested_map = serde_json::Map::new();
    for (bin_name, _) in &binaries {
        let status_val = overrides
            .get(bin_name)
            .cloned()
            .or_else(|| status_default.clone())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if status_val.is_empty() {
            anyhow::bail!(
                "[ATTEST_BINARIES_INCOMPLETE] Missing attestation status for workspace binary `{bin_name}`."
            );
        }
        attested_map.insert(bin_name.clone(), serde_json::Value::String(status_val));
    }

    let raw_contract = fs::read_to_string(&contract_path)?;
    let mut val: serde_json::Value =
        serde_json::from_str(&raw_contract).context("Invalid JSON in task_contract.json")?;
    let Some(obj) = val.as_object_mut() else {
        anyhow::bail!("task_contract.json root is not a JSON object");
    };
    obj.insert(
        "impacted_binaries".to_string(),
        serde_json::Value::Object(attested_map.clone()),
    );
    let serialized = serde_json::to_string_pretty(&val)?;
    fs::write(&contract_path, format!("{serialized}\n"))?;
    println!(
        "✅ [MULTI_BINARY_ATTESTED] Updated `impacted_binaries` in `{}` for {} binaries.",
        contract_path.display(),
        binaries.len()
    );
    Ok(())
}

/// Audits trace honesty against the latest persisted `audit_findings_<wt>.json` if present.
fn audit_trace_honesty_for_worktree(
    target_git_dir: &Path,
    wt_id: &str,
    audit_errors: &mut Vec<String>,
) {
    let defects_pre = match try_load_defect_registry(target_git_dir) {
        Ok(d) => d,
        Err(err) => {
            audit_errors.push(format!("[DEFECT_REGISTRY_CORRUPT] {err}"));
            return;
        }
    };
    let wt_defects_count_pre = defects_pre.iter().filter(|d| d.wt_id == wt_id).count();
    let (_, _, wt_slug_lower) = normalize_wt_id_parts(wt_id);
    let findings_path = target_git_dir
        .join("docs")
        .join("reports")
        .join(format!("audit_findings_{wt_slug_lower}.json"));
    let fallback_path = target_git_dir
        .join("reports")
        .join(wt_id)
        .join("audit_findings.json");
    let chosen = if findings_path.exists() {
        findings_path
    } else {
        fallback_path
    };
    if chosen.exists() {
        let f_raw = match fs::read_to_string(&chosen) {
            Ok(raw) => raw,
            Err(err) => {
                audit_errors.push(format!(
                    "[AUDIT_FINDINGS_UNREADABLE] Failed reading `{}`: {err}",
                    chosen.display()
                ));
                return;
            }
        };
        let f_rep = match serde_json::from_str::<universal_gates::AuditFindingsReport>(&f_raw) {
            Ok(rep) => rep,
            Err(err) => {
                audit_errors.push(format!(
                    "[AUDIT_FINDINGS_CORRUPT] Invalid JSON in `{}`: {err}",
                    chosen.display()
                ));
                return;
            }
        };
        let wt_slug_trace = wt_id.replace('-', "");
        let trace_file_name = format!("TRACE_{wt_slug_trace}.md");
        let trace_path = target_git_dir
            .join("docs")
            .join("traces")
            .join(&trace_file_name);
        match fs::read_to_string(&trace_path) {
            Ok(trace_text) => {
                universal_gates::audit_trace_honesty(
                    &trace_file_name,
                    &trace_text,
                    wt_defects_count_pre,
                    &f_rep,
                    audit_errors,
                );
            }
            Err(err) => {
                audit_errors.push(format!(
                    "[TRACE_FILE_UNREADABLE] Failed reading `{}` for trace honesty check: {err}",
                    trace_path.display()
                ));
            }
        }
    }
}

/// Validates a `TreeDigest` proof helper for test assertions.
#[cfg(test)]
fn parse_live_tree_digest(raw: &str) -> Result<crate::domain::TreeDigest> {
    crate::domain::TreeDigest::parse(raw).map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doct_scanner::LivingAtlasStatusReport;

    #[test]
    fn test_lifecycle_prefix_matching_and_metrics_extraction() -> Result<()> {
        assert!(matches_allowed_prefix(
            "crates/nautilus-rust-harness/src/lifecycle.rs",
            "crates/nautilus-rust-harness/**"
        ));
        assert!(matches_allowed_prefix(
            "crates/common-icd/src/types.rs",
            "crates/common-icd/"
        ));
        assert!(!matches_allowed_prefix(
            "crates/module-a-data-plane/src/lib.rs",
            "crates/common-icd/**"
        ));

        let tmp = std::env::temp_dir().join(format!("wt39_lifecycle_unit_{}", std::process::id()));
        if tmp.exists() {
            fs::remove_dir_all(&tmp)?;
        }
        fs::create_dir_all(tmp.join("docs").join("reports"))?;
        fs::write(
            tmp.join("docs")
                .join("reports")
                .join("watchdog_cognitive_report_wt39.json"),
            r#"{"c_h_score": 4.25}"#,
        )?;

        let outcome = DoctScanOutcome {
            verified_tier3_files: 2,
            total_rust_files: 3,
            c_h_score: 91.5,
            overall_pass: true,
            broken_links_count: 0,
            violations: Vec::new(),
            records: vec![
                RustFileDoctRecord {
                    rel_path: "crates/nautilus-rust-harness/src/domain.rs".to_string(),
                    taxonomy_scope: "SHARED".to_string(),
                    total_lines: 120,
                    executable_code_lines: 100,
                    safety_guard_count: 3,
                    stub_violation_count: 0,
                    protecting_test_target: "domain.rs::t1".to_string(),
                    test_assertion_count: 4,
                    maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
                    legacy_origins_evidence: Vec::new(),
                    tags: BTreeMap::new(),
                    symbols: Vec::new(),
                    unit_tests: vec!["t1".to_string()],
                },
                RustFileDoctRecord {
                    rel_path: "crates/nautilus-rust-harness/src/lib.rs".to_string(),
                    taxonomy_scope: "CRATE_ROOT".to_string(),
                    total_lines: 30,
                    executable_code_lines: 20,
                    safety_guard_count: 1,
                    stub_violation_count: 0,
                    protecting_test_target: "lib.rs::t1".to_string(),
                    test_assertion_count: 2,
                    maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
                    legacy_origins_evidence: Vec::new(),
                    tags: BTreeMap::new(),
                    symbols: Vec::new(),
                    unit_tests: vec!["t1".to_string()],
                },
            ],
            report: LivingAtlasStatusReport {
                repository_root: tmp.to_string_lossy().replace('\\', "/"),
                elapsed_ms: 1,
                rust_files_scanned: 2,
                public_symbols_indexed: 0,
                config_files_count: 0,
                sql_files_count: 0,
                markdown_links_verified: 0,
                anchors_auto_healed: 0,
                tier3_verified_files_count: 2,
                tier2_ported_files_count: 0,
                tier1_skeleton_files_count: 0,
                agent_directives: Vec::new(),
                overall_status: "PASS".to_string(),
                files: Vec::new(),
            },
        };

        let (tier3, c_h) = compute_real_closure_metrics(
            &tmp,
            "WT-39",
            "crates/nautilus-rust-harness/**",
            &outcome,
        );
        assert_eq!(tier3, 1);
        assert!((c_h - 4.25).abs() < f64::EPSILON);

        let parsed = parse_live_tree_digest(&"a".repeat(40))?;
        assert_eq!(parsed.as_str().len(), 40);

        fs::remove_dir_all(&tmp)?;
        Ok(())
    }
}
