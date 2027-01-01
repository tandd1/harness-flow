//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Canonical single-path Harness lifecycle engine unifying --prepare-wt, --close-prepare, --owner-sign, --cicd-verify, --complete-seal, --pipeline, and --reconcile-main
//! @q2_coupling: Upstream(main.rs CLI dispatcher) -> Downstream(c3_evaluator.rs, config.rs, domain.rs, git_worktree.rs, pg_store.rs, vault_crypto.rs, doct_scanner.rs, quality_audit.rs, runtime_gates.rs, runtime_soak_gate.rs, semantic_gates.rs, universal_gates.rs, learning_release.rs)
//! @q3_bounds: Clean non-main worktree with HEAD != main required before all sign/audit/CI/seal gates; Ambiguity-Zero EARS preflight lock deletes/withholds receipt on fail; --stop-gate < 300ms; cryptographic Ed25519 re-verification over HEAD^{tree} enforced at seal time; zero shadow worktree state JSON
//! @q4_test: crates/nautilus-rust-harness/src/lifecycle.rs::test_lifecycle_prefix_matching_and_metrics_extraction

use crate::c3_evaluator::{
    C3_SUBPROCESS_TIMEOUT_SECS, C3ReviewOptions, execute_c3_adversarial_review,
    is_reviewer_gate_status_verified, update_last_verify_receipt_c3_status,
    validate_reviewer_attestation_receipt_v2,
};
use crate::config::{HarnessRuntimeConfig, get_arg_value, resolve_vault_root_dir};
use crate::doct_scanner::{DoctScanOutcome, RustFileDoctRecord};
use crate::domain::{
    CiVerdict, DefectRegistryEntry, LifecycleState, WorktreeHarnessCardState,
    canonical_owner_sign_payload, evaluate_owner_sign, evaluate_pre_sign, evaluate_seal,
    is_placeholder_merged_sha,
};
use crate::git_worktree::{
    assert_worktree_ready_for_gate, resolve_merge_commit_on_main, resolve_worktree_git_dir,
};
use crate::learning_loop_engine::{
    print_prepare_wt_learning_summary, print_rule_graduation_candidates_summary,
    prune_stale_lessons, run_post_audit_learning_loop, try_handle_learning_cli_command,
};
use crate::learning_release::{
    audit_always_on_rules_entropy, count_open_harness_escalations, execute_build_release_binary,
    print_mandatory_post_milestone_chat_directive, sync_governance_to_all_projects,
    verify_merge_head_sealed_provenance,
};
use crate::pg_store::{
    StateStore, discover_and_create_worktree_card, ensure_or_create_trace_template,
    extract_yaml_target_files_from_spec, find_spec_and_plan_paths, normalize_wt_id_parts,
    provision_worktree_contract_and_git_dir, try_load_defect_registry,
};
use crate::quality_audit::{
    DefectAuditScope, FileMaturityProjection, QualityAuditOutcome, SettledStateCard,
    WatchdogCognitiveReport, audit_execution_contract_and_evidence_executing,
    audit_reviewer_attestation_gate, audit_worktree_maturity_and_trace,
    execute_quality_audit_detailed, execute_watchdog_check, print_wt_defect_lines,
    sync_audit_defects_to_registry, verify_candidate_diff_and_halt_gates,
};
use crate::runtime_gates::{
    CiCdAttestationReceipt, bounded_runtime_probe_to_finding, execute_bounded_runtime_verification,
    execute_cicd_verification, execute_dbtest_verification, probe_bounded_runtime_status,
};
use crate::runtime_soak_gate::enforce_soak_gate_for_audit;
use crate::semantic_gates::{
    any_high_risk_path, audit_global_ssot_symbol_uniqueness, audit_spec_ambiguity_zero_ears,
    normalize_risk_lane,
};
use crate::telemetry_soak_gate::{
    compute_working_tree_digest, evaluate_stop_gate_json, write_last_verify_receipt,
};
use crate::universal_gates;
use crate::vault_crypto::{
    compute_fnv1a64_hex, resolve_or_create_owner_signature, resolve_owner_public_key_and_pin,
    verify_owner_signature_for_tree,
};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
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
    let resolve_wt_first = |rel: &str| -> Option<PathBuf> {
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

    let _jit_lessons = crate::learning_loop_engine::finalize_prepare_wt_jit_injection(
        store,
        &config.repo.project_id,
        &cards[idx].allowed_crate_prefix,
        &contract_path,
    )?;

    let (pin, bud) = lock_card_pin(
        store,
        &mut cards[idx],
        &contract_path,
        get_arg_value(args, "--max-budget"),
        force_contract,
    )?;
    println!("🔒 [CONFIG_PIN_LOCKED] config_pin_hash={pin} | monotonic_budget={bud}");
    let _ = crate::architecture_db_sync::print_prepare_wt_tombstone_guards(
        store,
        &cards[idx].allowed_crate_prefix,
    )?;

    print_prepare_wt_learning_summary(config, wt_id)?;
    println!("================================================================================");
    Ok(cards[idx].clone())
}

fn lock_card_pin(
    store: &StateStore,
    card: &mut WorktreeHarnessCardState,
    path: &Path,
    raw_budget: Option<String>,
    reset_pin: bool,
) -> Result<(String, u64)> {
    use harness_core_pure::architecture_ssot::{
        compute_contract_config_pin_hash as pin_of, verify_resume_config_pin_and_budget as verify,
    };
    let val: serde_json::Value = serde_json::from_str(&fs::read_to_string(path)?)
        .with_context(|| format!("Corrupt JSON in `{}`", path.display()))?;
    let live = pin_of(&val).map_err(|e| anyhow::anyhow!("{e}"))?;
    let req = raw_budget
        .map(|s| {
            s.trim()
                .parse::<u64>()
                .with_context(|| format!("[MONOTONIC_BUDGET_INVALID] `{s}`"))
        })
        .transpose()?;
    let (pp, pb) = if reset_pin {
        (None, None)
    } else {
        (card.config_pin_hash.as_deref(), card.monotonic_budget)
    };
    let eff = verify(pp, &live, pb, req).map_err(|e| anyhow::anyhow!("{e}"))?;
    card.config_pin_hash = Some(live.clone());
    card.monotonic_budget = Some(eff);
    store.upsert_card(card)?;
    Ok((live, eff))
}

fn verify_preflight_pinned_contract(
    wt_dir: &Path,
    pinned_hash: Option<&str>,
    monotonic_budget: Option<u64>,
) -> std::result::Result<(), String> {
    use harness_core_pure::architecture_ssot::{
        compute_contract_config_pin_hash as pin_of, verify_resume_config_pin_and_budget as verify,
    };
    let Some(raw) = pinned_hash else {
        return Ok(());
    };
    let pin = raw.trim();
    if pin.len() != 16 || !pin.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("[PREFLIGHT_CONFIG_PIN_INVALID] `{pin}`"));
    }
    let p = wt_dir.join("task_contract.json");
    let text =
        fs::read_to_string(&p).map_err(|e| format!("[PREFLIGHT_CONFIG_PIN_UNREADABLE] {e}"))?;
    let val = serde_json::from_str::<serde_json::Value>(&text)
        .map_err(|e| format!("[PREFLIGHT_CONFIG_PIN_CORRUPT_JSON] {e}"))?;
    let live = pin_of(&val).map_err(|e| format!("[PREFLIGHT_CONFIG_PIN_HASH_ERROR] {e}"))?;
    verify(Some(pin), &live, monotonic_budget, None)
        .map_err(|e| format!("[PREFLIGHT_CONFIG_PIN_DRIFT] {e}"))?;
    Ok(())
}

/// Resumes a prepared worktree with fail-closed `config_pin_hash` & monotonic `monotonic_budget` (`SPEC_WT75B` R3).
pub fn run_resume_wt(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    args: &[String],
) -> Result<WorktreeHarnessCardState> {
    let mut cards = store.load_cards()?;
    let idx = cards
        .iter()
        .position(|c| c.wt_id == wt_id)
        .ok_or_else(|| anyhow::anyhow!("[RESUME_BLOCKED: WORKTREE_NOT_PREPARED] `{wt_id}`"))?;
    let p = resolve_worktree_git_dir(&config.repo.repo_root, &cards[idx].worktree_dir_name)
        .join("task_contract.json");
    anyhow::ensure!(p.is_file(), "[RESUME_BLOCKED: CONTRACT_MISSING] `{wt_id}`");
    let raw = get_arg_value(args, "--budget").or_else(|| get_arg_value(args, "--max-budget"));
    let (pin, bud) = lock_card_pin(store, &mut cards[idx], &p, raw, false)?;
    println!("✅ [WORKTREE_RESUMED] {wt_id} | config_pin_hash={pin} | monotonic_budget={bud}");
    Ok(cards[idx].clone())
}

/// Stage 1.5 (Factory Pre-Flight Gate): Executes deterministic Pre-Flight + Ambiguity-Zero EARS checklist before `G-4 IMPLEMENT` (`R1`, `WT-54` R2).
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
            let plan_text = match fs::read_to_string(pp) {
                Ok(text) => text,
                Err(err) => {
                    failures.push(format!(
                        "[PREFLIGHT_PLAN_READ_ERROR] Unable to read PLAN `{}`: {err}",
                        pp.display()
                    ));
                    String::new()
                }
            };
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
            match fs::read_to_string(sp) {
                Ok(sp_raw) => {
                    let ears_errors = audit_spec_ambiguity_zero_ears(&sp_raw);
                    for e_err in &ears_errors {
                        failures.push(e_err.clone());
                        clarification_questions.push(format!(
                            "Resolve SPEC ambiguity in `{}`: {e_err}",
                            sp.display()
                        ));
                    }
                    spec_digest_src.push_str(&sp_raw);
                }
                Err(err) => {
                    failures.push(format!(
                        "[PREFLIGHT_SPEC_READ_ERROR] Unable to read SPEC `{}`: {err}",
                        sp.display()
                    ));
                }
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

    // (5) Open Harness escalations check (Markdown inbox + PG `harness.escalations` Gate 1)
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
    if let Err(pg_esc_errs) = crate::escalation_gate::enforce_contract_file_pg_escalations(
        store,
        &config.repo.project_id,
        &wt_upper,
        &tc_path,
        false,
    ) {
        failures.extend(pg_esc_errs);
        clarification_questions.push(
            "Add open P0/P1 `harness.escalations` IDs to `resolves_escalations` or owner-approved `deferred_escalations`."
                .to_string(),
        );
    }

    // (5b) Enforce pinned `config_pin_hash` immutability fail-closed if already locked on card (`SPEC_WT75B` R3)
    if let Err(pin_err) = verify_preflight_pinned_contract(
        &wt_dir,
        cards[card_idx].config_pin_hash.as_deref(),
        cards[card_idx].monotonic_budget,
    ) {
        failures.push(pin_err);
        clarification_questions.push(
            "Restore task_contract.json to match the card's pinned config_pin_hash or re-authorize a new worktree."
                .to_string(),
        );
    }

    // (5c) Aerospace CIA Gate A: fail-closed contract load + out-of-scope BREAKING check (`REQ-WT79A-04`)
    {
        use crate::architecture_db_sync::{PathProbeKind, probe_path_kind};
        match probe_path_kind(&tc_path, "CIA_CONTRACT_STAT_FAILED") {
            Err(e) => failures.push(e.to_string()),
            Ok(PathProbeKind::Missing) => {
                failures.push(format!("[CIA_CONTRACT_MISSING] `{}`", tc_path.display()));
            }
            Ok(PathProbeKind::Dir | PathProbeKind::Other) => {
                failures.push(format!("[CIA_CONTRACT_NON_FILE] `{}`", tc_path.display()));
            }
            Ok(PathProbeKind::File) => match fs::read_to_string(&tc_path)
                .map_err(|e| format!("[CIA_CONTRACT_READ_FAILED] `{}`: {e}", tc_path.display()))
                .and_then(|raw| {
                    serde_json::from_str::<serde_json::Value>(&raw).map_err(|e| {
                        format!("[CIA_CONTRACT_MALFORMED] `{}`: {e}", tc_path.display())
                    })
                }) {
                Err(msg) => failures.push(msg),
                Ok(tc_val) => {
                    let allowed_list = tc_val
                        .get("allowed_paths")
                        .and_then(|v| v.as_array())
                        .and_then(|a| {
                            a.iter()
                                .map(|x| x.as_str().map(str::to_string))
                                .collect::<Option<Vec<_>>>()
                        })
                        .filter(|v| !v.is_empty());
                    match allowed_list {
                        None => failures.push(
                            "[CIA_CONTRACT_ALLOWED_PATHS_INVALID] `allowed_paths` must be a non-empty string array.".into(),
                        ),
                        Some(list) => {
                            if let Some(err) = crate::cia_gate::evaluate_preflight_cia_gate_a(
                                &wt_dir,
                                &config.repo.project_id,
                                &wt_upper,
                                &spec_targets,
                                &list,
                            )? {
                                failures.push(err);
                                clarification_questions.push(
                                    "Expand SPEC target_files / allowed_paths for BREAKING CIA targets.".into(),
                                );
                            }
                        }
                    }
                }
            },
        }
    }

    let stpa_stage0 = crate::harness_eval_suite::run_stage0_stpa_preflight_checks(
        (
            &wt_dir,
            &wt_upper,
            spec_opt.as_deref(),
            &spec_targets,
            cards[card_idx].requires_db_test,
        ),
        (&mut failures, &mut clarification_questions),
    )?;
    // (6) Emit machine-readable preflight receipt ONLY on PASS; delete any stale receipt on failure (`WT-54` R2)
    let status_label = if failures.is_empty() {
        "PASS"
    } else {
        "HALT_OWNER_CLARIFICATION_REQUIRED"
    };
    let spec_hash = compute_fnv1a64_hex(spec_digest_src.as_bytes());
    let reports_dir = wt_dir.join("docs").join("reports");
    let receipt_path = reports_dir.join(format!("preflight_receipt_{wt_lower}.json"));

    println!("================================================================================");
    println!("🛫 [PRE-FLIGHT GATE] `{wt_upper}` -> {status_label}");
    println!("• Spec Hash    : {spec_hash}");
    println!("• Graph Check  : {graph_msg}");
    println!("• SSOT Symbols : {} duplicate(s)", dup_findings.len());
    if !failures.is_empty() {
        if receipt_path.exists()
            && let Err(rm_err) = fs::remove_file(&receipt_path)
        {
            eprintln!(
                "⚠️ [PREFLIGHT_RECEIPT_CLEANUP_WARN] Failed removing stale receipt `{}`: {rm_err}",
                receipt_path.display()
            );
        }
        eprintln!(
            "🛑 [HALT_OWNER_CLARIFICATION_REQUIRED] Pre-Flight failed with {} issue(s) (no preflight_receipt issued):",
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

    let receipt_json = serde_json::json!({
        "receipt_type": "PREFLIGHT_RECEIPT",
        "wt_id": wt_upper,
        "status": status_label,
        "spec_hash": spec_hash,
        "graph_status": graph_msg,
        "duplicate_ssot_symbols": dup_findings.len(),
        "open_escalations": open_esc_cnt,
        "stpa_stage0": stpa_stage0,
        "failures": failures,
        "clarification_questions": clarification_questions,
    });
    fs::create_dir_all(&reports_dir)?;
    fs::write(&receipt_path, serde_json::to_string_pretty(&receipt_json)?)?;
    println!("• Receipt Path : {}", receipt_path.display());

    cards[card_idx].preflight_spec_hash = Some(spec_hash);
    store.upsert_card(&cards[card_idx])?;
    println!(
        "✅ [PREFLIGHT_PASS] `{wt_upper}` cleared all Pre-Flight + EARS checks; G-4 IMPLEMENT unlocked."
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
    let tc_close_path = target_git_dir.join("task_contract.json");
    if tc_close_path.is_file()
        && let Err(esc_errs) = crate::escalation_gate::enforce_contract_file_pg_escalations(
            store,
            &config.repo.project_id,
            wt_id,
            &tc_close_path,
            true,
        )
    {
        audit_errors.extend(esc_errs);
    }

    // Mechanical Pre-Flight verification (`R1.2`, FM-6 & `WT-54` R2 closed) when a full contract exists
    let wt_slug_pf = wt_id.to_ascii_lowercase().replace('-', "");
    let pf_receipt_path = target_git_dir
        .join("docs")
        .join("reports")
        .join(format!("preflight_receipt_{wt_slug_pf}.json"));
    let pf_receipt_exists = pf_receipt_path.is_file();
    let pf_receipt_val = fs::read_to_string(&pf_receipt_path)
        .ok()
        .and_then(|r| serde_json::from_str::<serde_json::Value>(&r).ok());
    let pf_receipt_pass = pf_receipt_val.as_ref().is_some_and(|v| {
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
    } else if target_git_dir.join("task_contract.json").is_file() && !pf_receipt_pass {
        audit_errors.push(format!(
            "[PREFLIGHT_REQUIRED] `{wt_id}` lacks a valid PASS `preflight_receipt_{wt_slug_pf}.json`; run `--preflight-wt {wt_id}` before `--close-prepare`."
        ));
    } else if pf_receipt_pass {
        let expected_spec_hash_opt = pf_receipt_val
            .as_ref()
            .and_then(|v| v.get("spec_hash"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(expected_spec_hash) = expected_spec_hash_opt {
            match find_spec_and_plan_paths(&target_git_dir, wt_id) {
                (Some(sp), Some(pp)) => {
                    match (
                        fs::read_to_string(&sp),
                        fs::read_to_string(&pp),
                        fs::read_to_string(target_git_dir.join("task_contract.json")),
                    ) {
                        (Ok(sp_raw), Ok(pp_raw), Ok(tc_raw)) => {
                            let mut live_digest_src = String::new();
                            live_digest_src.push_str(&sp_raw);
                            live_digest_src.push_str(&pp_raw);
                            live_digest_src.push_str(&tc_raw);
                            let live_spec_hash = compute_fnv1a64_hex(live_digest_src.as_bytes());
                            if live_spec_hash != expected_spec_hash {
                                audit_errors.push(format!(
                                    "[PREFLIGHT_SPEC_HASH_DRIFT] SPEC/PLAN/contract modified after Pre-Flight (receipt={expected_spec_hash}, current={live_spec_hash}); re-run `--preflight-wt {wt_id}`."
                                ));
                            }
                            for e_err in audit_spec_ambiguity_zero_ears(&sp_raw) {
                                audit_errors.push(e_err);
                            }
                        }
                        (sp_res, pp_res, tc_res) => {
                            if let Err(e) = sp_res {
                                audit_errors.push(format!(
                                    "[PREFLIGHT_SPEC_READ_ERROR] Unable to read SPEC `{}` during `--close-prepare`: {e}",
                                    sp.display()
                                ));
                            }
                            if let Err(e) = pp_res {
                                audit_errors.push(format!(
                                    "[PREFLIGHT_PLAN_READ_ERROR] Unable to read PLAN `{}` during `--close-prepare`: {e}",
                                    pp.display()
                                ));
                            }
                            if let Err(e) = tc_res {
                                audit_errors.push(format!(
                                    "[PREFLIGHT_CONTRACT_READ_ERROR] Unable to read `task_contract.json` during `--close-prepare`: {e}"
                                ));
                            }
                        }
                    }
                }
                _ => {
                    audit_errors.push(format!(
                        "[PREFLIGHT_SPEC_OR_PLAN_MISSING] Symmetric 1:1 SPEC & PLAN not found for `{wt_id}` during `--close-prepare`."
                    ));
                }
            }
        } else {
            audit_errors.push(format!(
                "[PREFLIGHT_RECEIPT_MISSING_SPEC_HASH] `{}` passed status check but omits non-empty `spec_hash`; re-run `--preflight-wt {wt_id}`.",
                pf_receipt_path.display()
            ));
        }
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

    let runtime_finding = if !config.repo.is_harness_flow && cards[card_idx].requires_db_test {
        let probe_status = probe_bounded_runtime_status(config, wt_id, false)?;
        Some(bounded_runtime_probe_to_finding(probe_status))
    } else {
        None
    };

    let quality_outcome =
        execute_quality_audit_detailed(&target_git_dir, wt_id, &req_tests, runtime_finding)?;
    let quality_pass =
        is_close_seal_accepted_verdict(quality_outcome.passed, &quality_outcome.terminal_verdict);
    if !quality_pass {
        audit_errors.push(format!(
            "[AUDIT_FAIL: QUALITY_AUDIT] `{wt_id}` failed Pure-Rust Fail-Closed 5-Layer Quality & Local CI Audit!"
        ));
    }
    enforce_soak_gate_for_audit(config, &target_git_dir, wt_id, &mut audit_errors)?;
    let mut cia_evidence = crate::cia_gate::load_verified_cia_machine_evidence(
        &target_git_dir,
        wt_id,
        &resolve_vault_root_dir(),
    )?;
    cia_evidence.workspace_tests_passed = quality_pass;
    cia_evidence.dbtest_passed = cards[card_idx]
        .dbtest_proof
        .as_ref()
        .is_some_and(|p| p.tree_digest == tree_digest);
    if let Some(cia_gate_b_err) =
        crate::cia_gate::evaluate_stage1_cia_gate_b(&target_git_dir, wt_id, &cia_evidence)?
    {
        audit_errors.push(format!("[AUDIT_FAIL: CIA_CHECKLIST] {cia_gate_b_err}"));
    }
    audit_trace_honesty_for_worktree(&target_git_dir, wt_id, &mut audit_errors);
    let prev_audit_err_len = audit_errors.len();
    let reviewer_gate_status = audit_reviewer_attestation_gate(
        &target_git_dir,
        wt_id,
        &cards[card_idx].worktree_dir_name,
        &mut audit_errors,
    )?;

    let c3_verified = is_reviewer_gate_status_verified(
        &reviewer_gate_status,
        &audit_errors[prev_audit_err_len..],
    );
    let receipt_verdict = if audit_errors.is_empty() && quality_pass {
        quality_outcome.terminal_verdict.as_str()
    } else {
        "BLOCKED"
    };
    let receipt_is_ignored = Command::new("git")
        .current_dir(&target_git_dir)
        .args(["check-ignore", "-q", ".harness/last_verify_receipt.json"])
        .status()
        .is_ok_and(|s| s.success());
    if receipt_is_ignored
        && let Err(rec_err) =
            write_last_verify_receipt(&target_git_dir, wt_id, receipt_verdict, c3_verified)
    {
        eprintln!(
            "⚠️ [STOP_RECEIPT_WARN] Unable to write .harness/last_verify_receipt.json: {rec_err}"
        );
    }

    let wt_defects = sync_audit_defects_to_registry(
        &target_git_dir,
        wt_id,
        DefectAuditScope::GateAudit,
        &[],
        &audit_errors,
    )?;

    let new_lessons = run_post_audit_learning_loop(
        config,
        store,
        wt_id,
        &target_git_dir,
        tier3_cnt,
        wt_defects.len(),
        watchdog_rep.c_h_score,
        quality_pass,
    )?;

    let handover_brief_sha256_short = compute_handover_brief_sha256_short(&config.repo.main_root);
    let total_stubs: usize = wt_records_raw.iter().map(|r| r.stub_violation_count).sum();
    let total_assertions: usize = wt_records_raw.iter().map(|r| r.test_assertion_count).sum();
    let monitor_lines = format_user_monitor_evidence_lines(&UserMonitorEvidenceInput {
        wt_id,
        card: &cards[card_idx],
        tree_digest: &tree_digest,
        quality_outcome: &quality_outcome,
        doct_outcome,
        tier3_cnt,
        total_files: wt_records_raw.len(),
        total_stubs,
        total_assertions,
        watchdog_rep: &watchdog_rep,
        new_lessons,
        handover_brief_sha256_short: handover_brief_sha256_short.as_deref(),
        reviewer_gate_status: &reviewer_gate_status,
    });

    println!("================================================================================");
    println!("📊 BẢNG GIÁM SÁT TOÀN DIỆN CHO USER ({wt_id})");
    println!("================================================================================");
    print_wt_defect_lines(
        &wt_defects,
        "1. [LỖI / DEFECTS ĐÃ GẶP]        ",
        "lỗi đã xử lý và ghi nhận",
    );
    for line in &monitor_lines {
        println!("{line}");
    }
    println!("================================================================================");
    let _ = print_rule_graduation_candidates_summary(&config.repo.main_root, 5);

    if !audit_errors.is_empty() {
        eprintln!("🚨 [PRE-SIGN AUDIT FAILED FOR {wt_id}]:");
        for err in &audit_errors {
            eprintln!("  • {err}");
        }
        std::process::exit(EXIT_AWAITING_OWNER_INPUT);
    }

    cards[card_idx].defects_logged = wt_defects.len();
    cards[card_idx].rubric_score = crate::telemetry_soak_gate::evaluate_worktree_real_rubric(
        &target_git_dir,
        wt_id,
        true,
        None,
    );
    cards[card_idx].pre_sign_tree_hash = Some(tree_digest.clone());
    cards[card_idx].lifecycle_state = LifecycleState::ReadyForOwnerSign.as_str().to_string();
    cards[card_idx].refresh_derived_booleans(Some(&tree_digest));
    store.upsert_card(&cards[card_idx])?;
    crate::telemetry_soak_gate::clear_session_verify_state_best_effort(&target_git_dir);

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
            crate::telemetry_soak_gate::clear_session_verify_state_best_effort(&target_git_dir);
            println!(
                "✅ [CICD_REMOTE_CI_PASSED] `{wt_id}` passed both local Rust verification and remote GitHub Actions CI."
            );
            Ok(receipt)
        }
        CiVerdict::LocalGatesPassedAwaitingRemoteCi => {
            crate::telemetry_soak_gate::clear_session_verify_state_best_effort(&target_git_dir);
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

    cards[card_idx].defects_logged = wt_defects.len();
    cards[card_idx].rubric_score = crate::telemetry_soak_gate::evaluate_worktree_real_rubric(
        &target_git_dir,
        wt_id,
        true,
        None,
    );
    store.upsert_card(&cards[card_idx])?;
    store.sync_closed_worktree_ledgers(
        &cards[card_idx],
        verified_tier3_files,
        c_h_score,
        &wt_defects,
    )?;
    let tc_seal_path = target_git_dir.join("task_contract.json");
    let _verified_esc = crate::escalation_gate::mark_pg_escalations_verified_in_seal(
        store,
        wt_id,
        head_sha.as_str(),
        Some(&tc_seal_path),
    )?;

    let new_lessons = run_post_audit_learning_loop(
        config,
        store,
        wt_id,
        &target_git_dir,
        verified_tier3_files,
        cards[card_idx].defects_logged,
        c_h_score,
        true,
    )?;

    println!("================================================================================");
    println!("✅ [COMPLETE & SEALED] {wt_id} is now CLOSED_WITH_EVIDENCE!");
    println!("• Sealed HEAD SHA       : {}", head_sha.as_str());
    println!("• Sealed Tree OID       : {}", tree_digest.as_str());
    println!("• Verified Tier-3 Files : {verified_tier3_files}");
    println!("• Hallucination C_h     : {c_h_score:.4}");
    println!(
        "• DBTest Verified       : {}",
        format_dbtest_seal_status(&cards[card_idx], &tree_digest)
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

    if try_handle_learning_cli_command(config, store, args)? {
        return Ok(true);
    }

    if crate::supply_chain_gate::try_handle_supply_chain_cli(&config.repo, args)? {
        return Ok(true);
    }

    if crate::learning_release::try_handle_verify_staged_cli(&config.repo.repo_root, args)? {
        return Ok(true);
    }

    if crate::learning_release::try_handle_verify_lint_ssot_cli(&config.repo, args)? {
        return Ok(true);
    }

    if crate::mutation_offload_gate::try_handle_mutation_offload_cli(&config.repo, args)? {
        return Ok(true);
    }

    if crate::cia_gate::try_handle_cia_cli(config, args)? {
        return Ok(true);
    }

    if crate::harness_eval_suite::try_handle_eval_and_retention_cli(&config.repo, args)? {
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
        crate::telemetry_soak_gate::clear_session_verify_state_best_effort(&config.repo.main_root);
        println!("✅ [RECONCILE_MAIN] Reconciled {count} sealed worktree card(s) on main.");
        if config.state_backend == crate::config::StateBackend::Postgres {
            let decs = prune_stale_lessons(store, true)?;
            let stale_cnt = decs.iter().filter(|d| d.stale).count();
            println!(
                "🧹 [RECONCILE_STALE_LESSONS] Checked {} lesson(s) -> {} stale candidate(s) (run --prune-stale-lessons to soft-deprecate).",
                decs.len(),
                stale_cnt
            );
        }
        return Ok(true);
    }

    if crate::escalation_gate::handle_escalation_cli_commands(config, store, args)? {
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

    if args.iter().any(|a| a == "--jit-lessons") {
        let target_path = get_arg_value(args, "--jit-lessons")
            .filter(|v| !v.starts_with("--"))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "[JIT_LESSONS_INVALID_PATH] Missing `<path>` argument after `--jit-lessons`."
                )
            })?;
        let limit = if args.iter().any(|a| a == "--limit") {
            let raw = get_arg_value(args, "--limit")
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "[JIT_LESSONS_INVALID_LIMIT] Missing integer value after `--limit` (allowed: 1..=5)."
                    )
                })?;
            raw.trim().parse::<usize>().map_err(|_| {
                anyhow::anyhow!(
                    "[JIT_LESSONS_INVALID_LIMIT] `--limit` must be an integer in 1..=5, got `{raw}`."
                )
            })?
        } else {
            5
        };
        let _ = crate::ast_policy_gate::handle_jit_lessons_for_path_cli(
            config,
            store,
            &target_path,
            limit,
        )?;
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--prepare-wt") {
        run_prepare_wt(config, store, &wt_id, args)?;
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--resume-wt") {
        run_resume_wt(config, store, &wt_id, args)?;
        return Ok(true);
    }

    if let Some(i) = args.iter().position(|a| a == "--init-project") {
        let pid = args
            .get(i + 1)
            .filter(|s| !s.starts_with("--"))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "[INIT_PROJECT_MISSING_ARGS] Usage: --init-project <project_id> <repo_root>"
                )
            })?;
        let root = args
            .get(i + 2)
            .filter(|s| !s.starts_with("--"))
            .cloned()
            .or_else(|| get_arg_value(args, "--target-root"))
            .ok_or_else(|| {
                anyhow::anyhow!("[INIT_PROJECT_MISSING_REPO_ROOT] Missing <repo_root>")
            })?;
        let stack = get_arg_value(args, "--stack").unwrap_or_else(|| "rust".into());
        let r = crate::architecture_db_sync::execute_init_project(
            config,
            pid,
            Path::new(&root),
            &stack,
        )?;
        println!(
            "✅ [INIT_PROJECT_READY] {} ({}, dirs={}, atlas={}, reg={}, pg={})",
            r.project_id,
            r.language_stack,
            r.canonical_dirs_ensured,
            r.atlas_path.display(),
            r.registry_updated,
            r.pg_registered
        );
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

    if let Some(wt_id) = get_arg_value(args, "--attest-binaries") {
        handle_attest_binaries(config, store, &wt_id, args)?;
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

    if args.iter().any(|a| a == "--stop-gate") {
        let mut stdin_buf = String::new();
        if let Err(err) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut stdin_buf) {
            eprintln!("⚠️ [STOP_GATE_STDIN_WARN] {err}");
        }
        println!("{}", evaluate_stop_gate_json(&stdin_buf));
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--verify-acs") {
        let cards = store.load_cards()?;
        let audit_root = cards
            .iter()
            .find(|c| c.wt_id == wt_id)
            .map(|card| resolve_worktree_git_dir(&config.repo.repo_root, &card.worktree_dir_name))
            .unwrap_or_else(|| config.repo.repo_root.clone());
        let mut ac_errors = Vec::new();
        let ok = audit_execution_contract_and_evidence_executing(
            &audit_root,
            &wt_id,
            &mut ac_errors,
            false,
            true,
        )?;
        if !ok {
            for err in &ac_errors {
                eprintln!("  ❌ {err}");
            }
            std::process::exit(EXIT_AWAITING_OWNER_INPUT);
        }
        println!("✅ [VERIFY_ACS_PASS] All behavioral & contract ACs verified for `{wt_id}`.");
        return Ok(true);
    }

    if args.iter().any(|a| a == "--debt-inventory") {
        crate::telemetry_soak_gate::run_debt_inventory_command(config)?;
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--freeze-tests") {
        let cards = store.load_cards()?;
        let freeze_root = cards
            .iter()
            .find(|c| c.wt_id == wt_id)
            .map(|card| resolve_worktree_git_dir(&config.repo.repo_root, &card.worktree_dir_name))
            .unwrap_or_else(|| config.repo.repo_root.clone());
        let files: Vec<String> = get_arg_value(args, "--files")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let must_fail = get_arg_value(args, "--must-fail-before-impl").and_then(|v| {
            match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            }
        });
        let entries = crate::mutation_freeze_gate::run_freeze_tests_command(
            &freeze_root,
            &wt_id,
            &files,
            must_fail,
        )?;
        println!(
            "🧊 [TESTS_FROZEN] `{wt_id}` locked {} acceptance test(s) into task_contract.json.",
            entries.len()
        );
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
        let pre_c3_fast = args.iter().any(|a| a == "--pre-c3-fast");
        let audit_outcome = crate::quality_audit::execute_quality_audit_with_mode(
            &audit_root,
            &wt_id,
            &req_tests,
            None,
            pre_c3_fast,
        )?;
        if pre_c3_fast {
            println!(
                "⚡ [PRE_C3_FAST] `{wt_id}` verdict={} (ready for `--run-c3-review {wt_id}`; full CI mutation remains mandatory before `--close-prepare` / `--complete-seal`).",
                audit_outcome.terminal_verdict
            );
            if !audit_outcome.passed {
                std::process::exit(EXIT_AWAITING_OWNER_INPUT);
            }
            return Ok(true);
        }
        let mut ok = audit_outcome.passed;
        let mut rev_errs = Vec::new();
        let rev_status =
            audit_reviewer_attestation_gate(&audit_root, &wt_id, &wt_dir_name, &mut rev_errs)?;
        let real_rubric = crate::telemetry_soak_gate::evaluate_worktree_real_rubric(
            &audit_root,
            &wt_id,
            audit_outcome.passed,
            None,
        );
        println!(
            "  • Reviewer Attestation Gate: {rev_status} | Real Rubric Score: {real_rubric}/100"
        );
        if !rev_errs.is_empty() {
            for e in &rev_errs {
                eprintln!("    - [Blocked] {e}");
            }
            ok = false;
        }
        let c3_verified = is_reviewer_gate_status_verified(&rev_status, &rev_errs);
        let final_verdict = if ok {
            audit_outcome.terminal_verdict.as_str()
        } else {
            "BLOCKED"
        };
        if let Err(rec_err) =
            write_last_verify_receipt(&audit_root, &wt_id, final_verdict, c3_verified)
        {
            eprintln!(
                "⚠️ [STOP_RECEIPT_WARN] Unable to write .harness/last_verify_receipt.json: {rec_err}"
            );
        }
        if ok
            && matches!(
                final_verdict,
                "ACCEPTED" | "ACCEPTED_WITH_DEFERRED_FINDINGS"
            )
        {
            crate::telemetry_soak_gate::clear_session_verify_state_best_effort(&audit_root);
        }
        if !ok {
            std::process::exit(EXIT_AWAITING_OWNER_INPUT);
        }
        return Ok(true);
    }

    if let Some(wt_id) = get_arg_value(args, "--run-c3-review") {
        let cards = match store.load_cards() {
            Ok(c) => c,
            Err(err) => {
                eprintln!(
                    "⚠️ [C3_STATE_LOAD_WARN] Unable to load worktree cards from StateStore ({err}); using `--repo-root` directly."
                );
                Vec::new()
            }
        };
        let wt_dir = cards
            .iter()
            .find(|c| c.wt_id.eq_ignore_ascii_case(&wt_id))
            .map(|c| resolve_worktree_git_dir(&config.repo.repo_root, &c.worktree_dir_name))
            .unwrap_or_else(|| config.repo.repo_root.clone());
        if wt_dir == config.repo.repo_root {
            let local_contract = wt_dir.join("task_contract.json");
            let contract_matches = fs::read_to_string(&local_contract)
                .ok()
                .and_then(|r| serde_json::from_str::<serde_json::Value>(&r).ok())
                .is_some_and(|v| {
                    ["task_id", "work_package_id", "wt_id"]
                        .iter()
                        .filter_map(|k| v.get(*k).and_then(|x| x.as_str()))
                        .any(|s| s.trim().eq_ignore_ascii_case(wt_id.trim()))
                });
            if !contract_matches {
                anyhow::bail!(
                    "🛑 [C3_WORKTREE_NOT_FOUND] Could not resolve a worktree directory matching `{wt_id}` (and `{}` lacks a matching task_contract.json).",
                    wt_dir.display()
                );
            }
        }
        let requested_provider =
            get_arg_value(args, "--provider").unwrap_or_else(|| "auto".to_string());
        let maker_model = get_arg_value(args, "--maker-model")
            .or_else(|| std::env::var("HARNESS_MAKER_MODEL").ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "gemini".to_string());
        let maker_conversation_id = get_arg_value(args, "--maker-conversation-id")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                crate::telemetry_soak_gate::resolve_active_conversation_id(
                    &wt_dir,
                    &config.repo.main_root,
                )
            })
            .unwrap_or_else(|| "maker-unspecified".to_string());
        let output_override = get_arg_value(args, "--output").map(PathBuf::from);
        let timeout_secs = match get_arg_value(args, "--timeout-secs") {
            Some(raw) => {
                let parsed = raw.trim().parse::<u64>().map_err(|e| {
                    anyhow::anyhow!(
                        "[C3_INVALID_TIMEOUT] Invalid `--timeout-secs` value `{raw}`: {e}"
                    )
                })?;
                if parsed == 0 {
                    anyhow::bail!("[C3_INVALID_TIMEOUT] `--timeout-secs` must be > 0 (got 0).");
                }
                parsed
            }
            None => C3_SUBPROCESS_TIMEOUT_SECS,
        };
        let vault_root = resolve_vault_root_dir();

        let allow_same_family_fallback = args.iter().any(|a| a == "--allow-same-family-fallback");
        let opts = C3ReviewOptions {
            requested_provider,
            maker_model,
            maker_conversation_id,
            output_override,
            timeout_secs,
            allow_same_family_fallback,
        };
        let res = execute_c3_adversarial_review(&wt_dir, &wt_id, &vault_root, &opts)?;
        let expected_rel = res
            .receipt_path
            .strip_prefix(&wt_dir)
            .unwrap_or(&res.receipt_path)
            .to_string_lossy()
            .replace('\\', "/");
        let validation = validate_reviewer_attestation_receipt_v2(
            &res.receipt,
            &wt_id,
            &wt_dir,
            &expected_rel,
            &vault_root,
        );
        let c3_approved = validation.is_ok();
        if let Err((_, ref val_err)) = validation {
            eprintln!("🛑 [C3_RECEIPT_VALIDATION_FAIL] {val_err}");
        }
        if opts.output_override.is_none()
            && let Ok((tree_digest, _)) = compute_working_tree_digest(&wt_dir)
        {
            let receipt_is_ignored = Command::new("git")
                .current_dir(&wt_dir)
                .args(["check-ignore", "-q", ".harness/last_verify_receipt.json"])
                .status()
                .is_ok_and(|s| s.success());
            if receipt_is_ignored
                && let Err(rec_err) =
                    update_last_verify_receipt_c3_status(&wt_dir, &wt_id, &tree_digest, c3_approved)
            {
                eprintln!(
                    "⚠️ [STOP_RECEIPT_WARN] Unable to update .harness/last_verify_receipt.json: {rec_err}"
                );
            }
        }
        if c3_approved {
            crate::telemetry_soak_gate::persist_c3_known_debt_candidates(
                config,
                &res.receipt.known_debt_candidates,
            )?;
            if opts.output_override.is_none() {
                let resolved = crate::telemetry_soak_gate::resolve_c3_defects_on_approval(
                    config, store, &wt_id, &wt_dir, res.round,
                )?;
                println!(
                    "✅ [C3_DEFECTS_RESOLVED] Transitioned {resolved} PENDING_C3_REMEDIATION defect(s) to RESOLVED_ON_C3_APPROVED (Round #{}).",
                    res.round
                );
            }
        } else if opts.output_override.is_none() {
            let val_err = validation.as_ref().err().map(|(_, e)| e.as_str());
            let logged = crate::telemetry_soak_gate::record_c3_rejection_defects(
                config,
                store,
                &wt_id,
                &wt_dir,
                res.round,
                &res.receipt.p0_p1_findings,
                val_err,
            )?;
            if logged > 0 {
                println!(
                    "📝 [C3_DEFECTS_LOGGED] Recorded {logged} C3 rejection finding(s) into defect_registry (stage=C3_ARBITER)."
                );
            }
        }
        println!(
            "================================================================================"
        );
        println!(
            "🛡️  [C3_ADVERSARIAL_REVIEW] `{wt_id}` Round #{} -> {}",
            res.round,
            res.receipt.verdict.as_str()
        );
        println!(
            "• Provider / Model     : {} / {} (cross_model_family={})",
            res.receipt.reviewer_provider,
            res.receipt.reviewer_model,
            res.receipt.cross_model_family
        );
        println!(
            "• Reviewed HEAD / Tree : {} / {}",
            res.receipt.reviewed_head_sha, res.receipt.reviewed_tree_sha
        );
        println!(
            "• Findings             : P0/P1={} | P2={} | KnownDebt={}",
            res.receipt.p0_p1_findings.len(),
            res.receipt.p2_deferred_backlog.len(),
            res.receipt.known_debt_candidates.len()
        );
        println!("• Signed V2 Receipt    : {}", res.receipt_path.display());
        println!(
            "• Raw Transcript Log   : {} (sha256={})",
            res.transcript_path.display(),
            res.receipt.reviewer_transcript_sha256
        );
        println!("• Rounds Ledger        : {}", res.rounds_path.display());
        println!(
            "================================================================================"
        );
        if !c3_approved {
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

fn collect_rs_files_under(dir: &Path, out: &mut Vec<PathBuf>) {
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

/// Structured inputs for rendering concise, machine-evidenced items 2–7 of the User Monitor Table (`WT-69`).
struct UserMonitorEvidenceInput<'a> {
    wt_id: &'a str,
    card: &'a WorktreeHarnessCardState,
    tree_digest: &'a crate::domain::TreeDigest,
    quality_outcome: &'a QualityAuditOutcome,
    doct_outcome: &'a DoctScanOutcome,
    tier3_cnt: usize,
    total_files: usize,
    total_stubs: usize,
    total_assertions: usize,
    watchdog_rep: &'a WatchdogCognitiveReport,
    new_lessons: usize,
    handover_brief_sha256_short: Option<&'a str>,
    reviewer_gate_status: &'a str,
}

/// Computes the 8-hex SHA-256 prefix of `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md` from disk (`REQ-WT69-03`).
fn compute_handover_brief_sha256_short(main_root: &Path) -> Option<String> {
    let handover_brief_path = main_root
        .join("docs")
        .join("traces")
        .join("NEXT_AGENT_HANDOVER_BRIEF.md");
    fs::read(&handover_brief_path).ok().map(|bytes| {
        crate::vault_crypto::compute_sha256_hex(&bytes)
            .chars()
            .take(8)
            .collect::<String>()
    })
}

/// Formats items 2–7 of `BẢNG GIÁM SÁT TOÀN DIỆN CHO USER` with inline machine proofs (`REQ-WT69-03`).
fn format_user_monitor_evidence_lines(input: &UserMonitorEvidenceInput<'_>) -> [String; 6] {
    let wt_slug = input.wt_id.to_ascii_lowercase().replace('-', "");
    let tree_short: String = input.tree_digest.as_str().chars().take(7).collect();

    let item2_dbtest = if !input.card.requires_db_test {
        "SKIPPED (requires_db_test=false)".to_string()
    } else if let Some(proof) = input
        .card
        .dbtest_proof
        .as_ref()
        .filter(|p| p.matches_tree(input.tree_digest) && !p.head_sha.as_str().trim().is_empty())
    {
        let head_short: String = proof.head_sha.as_str().chars().take(7).collect();
        format!(
            "PASS (tree={tree_short}, head={head_short}, docs/reports/dbtest_canary_{wt_slug}.json)"
        )
    } else {
        format!("FAIL (missing/stale proof for tree={tree_short})")
    };

    let local_ci_parity_label = if input.quality_outcome.passed && input.doct_outcome.overall_pass {
        "PASS"
    } else {
        "FAIL"
    };
    let item3_ci = format!(
        "{local_ci_parity_label} | checks={} ok, {} blocked, {} unverified | doct={} links | docs/reports/audit_findings_{wt_slug}.json",
        input.quality_outcome.verified_count,
        input.quality_outcome.blocked_count,
        input.quality_outcome.unverified_count,
        input.doct_outcome.report.markdown_links_verified
    );

    let item4_tier3 = format!(
        "{}/{} files (stubs={}, assertions={}) | docs/reports/migration_audit_summary.json",
        input.tier3_cnt, input.total_files, input.total_stubs, input.total_assertions
    );

    let transcript_state = if input.watchdog_rep.transcript_path.trim().is_empty()
        || input.watchdog_rep.transcript_path == "NONE_DETECTED"
    {
        "NONE_DETECTED"
    } else {
        "BOUND"
    };
    let item5_ch = format!(
        "{:.4} ({}) | steps={}, loop={:.2}, err={:.2}, churn={:.2} | transcript={transcript_state}",
        input.watchdog_rep.c_h_score,
        input.watchdog_rep.verdict,
        input.watchdog_rep.session_steps,
        input.watchdog_rep.s_loop,
        input.watchdog_rep.s_err,
        input.watchdog_rep.s_churn
    );

    let handover_proof = match input.handover_brief_sha256_short {
        Some(sha) if !sha.is_empty() => {
            format!("docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md (sha256={sha})")
        }
        _ => "docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md (MISSING)".to_string(),
    };
    let item6_learning = format!("+{} bài học mới | {handover_proof}", input.new_lessons);

    [
        format!("2. [KIỂM THỬ DATABASE (DBTEST)]   : {item2_dbtest}"),
        format!("3. [KIỂM CHỨNG CI/CD CỤC BỘ (LOCAL CI PARITY)] : {item3_ci}"),
        format!("4. [ĐỘ CHÍN CODE DO-178C (TIER 3)]: {item4_tier3}"),
        format!("5. [CHỈ SỐ ẢO GIÁC C_h]           : {item5_ch}"),
        format!("6. [LEARNING & HANDOVER TABLE]    : {item6_learning}"),
        format!(
            "7. [REVIEWER ATTESTATION GATE]    : {}",
            input.reviewer_gate_status
        ),
    ]
}

/// Formats the `--complete-seal` DBTest summary status honestly (`SKIPPED` vs `VERIFIED` vs `UNVERIFIED`).
fn format_dbtest_seal_status(
    card: &WorktreeHarnessCardState,
    tree_digest: &crate::domain::TreeDigest,
) -> String {
    if !card.requires_db_test {
        "SKIPPED (not_required)".to_string()
    } else if card.is_dbtest_valid_for(tree_digest) {
        let tree_short: String = tree_digest.as_str().chars().take(7).collect();
        format!("VERIFIED (tree={tree_short})")
    } else {
        "UNVERIFIED".to_string()
    }
}

fn is_close_seal_accepted_verdict(passed: bool, verdict: &str) -> bool {
    passed
        && matches!(
            verdict.trim().to_ascii_uppercase().as_str(),
            "ACCEPTED" | "ACCEPTED_WITH_DEFERRED_FINDINGS"
        )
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
                atlas_commit_sha: None,
                codegraph_fresh: None,
                graphify_commit_sha: None,
                active_db_objects_count: 0,
                archived_tombstones_count: 0,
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

    #[test]
    fn test_wt54_ac03_ears_ambiguity_zero_lock_blocks_unresolved_markers() {
        let missing_section = "# SPEC_WT99\n## 1. Requirements\n- WHEN x THEN y\n";
        let missing_errs = audit_spec_ambiguity_zero_ears(missing_section);
        assert!(
            missing_errs
                .iter()
                .any(|e| e.contains("UNRESOLVED_SPEC_AMBIGUITY")),
            "Missing section must fail closed: {missing_errs:?}"
        );

        let unresolved_spec = "\
# SPEC_WT99
## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Detail | Status |
| :--- | :--- | :---: |
| 1. Origin | Audit report | RESOLVED |
| 2. Units & Bounds | Timeout TBD | OPEN_QUESTION |
| 3. Failure Behavior (IF) | Fail-closed | RESOLVED |
| 4. Auth / Risk Boundary | Denied | RESOLVED |
| 5. Cross-Domain Impact | harness-flow | RESOLVED |
";
        let unresolved_errs = audit_spec_ambiguity_zero_ears(unresolved_spec);
        assert!(
            unresolved_errs
                .iter()
                .any(|e| e.contains("UNRESOLVED_SPEC_AMBIGUITY") && e.contains("TBD")),
            "Unresolved TBD/OPEN_QUESTION must fail closed: {unresolved_errs:?}"
        );

        let resolved_spec = "\
# SPEC_WT99
## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Detail | Status |
| :--- | :--- | :---: |
| 1. Origin | Audit report | RESOLVED |
| 2. Units & Bounds | Timeout 120s | RESOLVED |
| 3. Failure Behavior (IF) | Fail-closed | RESOLVED |
| 4. Auth / Risk Boundary | Denied | RESOLVED |
| 5. Cross-Domain Impact | harness-flow | RESOLVED |
";
        let ok_errs = audit_spec_ambiguity_zero_ears(resolved_spec);
        assert!(
            ok_errs.is_empty(),
            "Fully resolved 5-axis SPEC must pass: {ok_errs:?}"
        );
    }

    #[test]
    fn test_wt54_ac01_stop_gate_rust_and_receipt_and_anti_loop() -> Result<()> {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = std::env::temp_dir().join(format!("nrh_wt54_stop_gate_{unique}"));
        fs::create_dir_all(tmp.join("crates/demo/src"))?;
        fs::write(
            tmp.join("crates/demo/src/lib.rs"),
            "pub fn v() -> i32 { 1 }\n",
        )?;

        let run_git = |args: &[&str]| -> Result<()> {
            let st = Command::new("git").current_dir(&tmp).args(args).status()?;
            anyhow::ensure!(st.success(), "git {args:?} failed");
            Ok(())
        };
        run_git(&["init"])?;
        run_git(&["config", "user.email", "wt54@test.local"])?;
        run_git(&["config", "user.name", "WT54 Test"])?;
        run_git(&["add", "."])?;
        run_git(&["commit", "-m", "init"])?;

        // Read-only clean tree -> allow
        let payload_clean = serde_json::json!({
            "conversationId": "conv-wt54-1",
            "cwd": tmp.to_string_lossy(),
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": false,
            "executionNum": 0
        })
        .to_string();
        let clean_resp: serde_json::Value =
            serde_json::from_str(&evaluate_stop_gate_json(&payload_clean))?;
        assert_eq!(clean_resp["decision"], "allow");

        // Dirty .rs without receipt -> continue (< 300ms; warm measurement removes parallel test thread jitter)
        fs::write(
            tmp.join("crates/demo/src/lib.rs"),
            "pub fn v() -> i32 { 2 }\n",
        )?;
        let _warmup = evaluate_stop_gate_json(&payload_clean);
        let t0 = std::time::Instant::now();
        let dirty_resp: serde_json::Value =
            serde_json::from_str(&evaluate_stop_gate_json(&payload_clean))?;
        let elapsed_ms = t0.elapsed().as_millis();
        assert_eq!(dirty_resp["decision"], "continue");
        assert!(
            dirty_resp["reason"]
                .as_str()
                .unwrap_or("")
                .contains("STOP_GATE_BLOCKED")
        );
        assert!(
            elapsed_ms < 300,
            "Rust --stop-gate exceeded 300ms budget: {elapsed_ms}ms"
        );

        // Anti-loop guard: continuationActive == true && executionNum >= 2 -> allow
        let payload_loop = serde_json::json!({
            "conversationId": "conv-wt54-1",
            "cwd": tmp.to_string_lossy(),
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": true,
            "executionNum": 2
        })
        .to_string();
        let loop_resp: serde_json::Value =
            serde_json::from_str(&evaluate_stop_gate_json(&payload_loop))?;
        assert_eq!(loop_resp["decision"], "allow");

        // Write matching ACCEPTED receipt -> allow
        let receipt_path = write_last_verify_receipt(&tmp, "WT-54", "ACCEPTED", true)?;
        assert!(receipt_path.is_file());
        let verified_resp: serde_json::Value =
            serde_json::from_str(&evaluate_stop_gate_json(&payload_clean))?;
        assert_eq!(verified_resp["decision"], "allow");

        // Verify Windows PowerShell stop_verify_gate.ps1 parity on Windows hosts
        #[cfg(windows)]
        {
            let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .unwrap_or_else(|| Path::new("."));
            let ps_script = repo_root.join(".agents/hooks/stop_verify_gate.ps1");
            assert!(ps_script.is_file(), "stop_verify_gate.ps1 must exist");

            // Remove receipt -> PowerShell stop gate must return continue
            fs::remove_file(&receipt_path)?;
            let mut child = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    ps_script.to_str().unwrap_or(""),
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                std::io::Write::write_all(&mut stdin, payload_clean.as_bytes())?;
            }
            let out = child.wait_with_output()?;
            assert!(out.status.success());
            let ps_json: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim())?;
            assert_eq!(ps_json["decision"], "continue");

            // Recreate matching receipt with mixed-case dirty paths (`Cargo.toml` + `build.rs`) to assert Ordinal sort parity
            fs::write(tmp.join("Cargo.toml"), "[package]\nname=\"demo\"\n")?;
            fs::write(tmp.join("build.rs"), "fn main() {}\n")?;
            let _ = write_last_verify_receipt(&tmp, "WT-54", "ACCEPTED", true)?;
            let mut child_ok = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    ps_script.to_str().unwrap_or(""),
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child_ok.stdin.take() {
                std::io::Write::write_all(&mut stdin, payload_clean.as_bytes())?;
            }
            let out_ok = child_ok.wait_with_output()?;
            assert!(out_ok.status.success());
            let ps_ok_json: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out_ok.stdout).trim())?;
            assert_eq!(ps_ok_json["decision"], "allow");
        }

        fs::remove_dir_all(&tmp)?;
        Ok(())
    }

    #[test]
    fn test_wt54_ac02_native_hooks_schema_and_powershell_guards() -> Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| Path::new("."));
        let hooks_json_path = repo_root.join(".agents/hooks.json");
        let hooks_raw = fs::read_to_string(&hooks_json_path)?;
        let hooks_val: serde_json::Value = serde_json::from_str(&hooks_raw)?;
        let gate = &hooks_val["harness-v2-lifecycle-gates"];
        assert_eq!(gate["enabled"], true);
        assert!(gate["PreToolUse"].is_array());
        assert!(gate["PostToolUse"].is_array());
        assert!(gate["Stop"].is_array());

        #[cfg(windows)]
        {
            let pre_script = repo_root.join(".agents/hooks/pre_tool_guard.ps1");
            let post_script = repo_root.join(".agents/hooks/post_tool_lint.ps1");
            let run_hook = |script: &Path,
                            payload: &serde_json::Value,
                            extra_env: Option<(&str, &str)>|
             -> Result<serde_json::Value> {
                let mut cmd = Command::new("powershell");
                cmd.args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    script.to_str().unwrap_or(""),
                    "-AntigravityJson",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
                if let Some((k, v)) = extra_env {
                    cmd.env(k, v);
                }
                let mut child = cmd.spawn()?;
                if let Some(mut stdin) = child.stdin.take() {
                    std::io::Write::write_all(&mut stdin, payload.to_string().as_bytes())?;
                }
                let out = child.wait_with_output()?;
                assert!(
                    out.status.success(),
                    "Hook exited non-zero: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                Ok(serde_json::from_str(
                    String::from_utf8_lossy(&out.stdout).trim(),
                )?)
            };

            // 1. run_command blocks --no-verify, cargo build --release, Set-Content AGENTS.md
            for bad_cmd in [
                "git commit -m 'x' --no-verify",
                "cargo build --release",
                "Set-Content AGENTS.md 'hacked'",
            ] {
                let p = serde_json::json!({
                    "cwd": repo_root.to_string_lossy(),
                    "toolCall": { "name": "run_command", "args": { "CommandLine": bad_cmd } }
                });
                let resp = run_hook(&pre_script, &p, None)?;
                assert_eq!(
                    resp["decision"], "deny",
                    "Expected deny for `{bad_cmd}`, got {resp}"
                );
            }

            // 2. HARNESS_SKIP_PREFLIGHT_HOOK=1 no longer bypasses missing preflight receipt
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let fake_wt = std::env::temp_dir()
                .join(format!("nrh_wt54_hook_{unique}"))
                .join(".worktrees")
                .join("wt99-test");
            fs::create_dir_all(fake_wt.join("crates/demo/src"))?;
            fs::write(
                fake_wt.join("task_contract.json"),
                serde_json::json!({
                    "task_id": "WT-99",
                    "allowed_paths": ["crates/demo/**"]
                })
                .to_string(),
            )?;
            let src_file = fake_wt.join("crates/demo/src/lib.rs");
            fs::write(
                &src_file,
                "//! @module: M\n//! @pillar: P\n//! @icd_layers: L1\n//! @python_origin: N\n//! @q1_owner: O\n//! @q2_coupling: C\n//! @q3_bounds: B\n//! @q4_test: T\npub fn x() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        assert_eq!(1, 1);\n        assert!(true);\n    }\n}\n",
            )?;
            let p_no_pf = serde_json::json!({
                "cwd": fake_wt.to_string_lossy(),
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": src_file.to_string_lossy(),
                        "Target": "pub fn x() -> i32 { 1 }",
                        "Replacement": "pub fn x() -> i32 { 2 }"
                    }
                }
            });
            let mut cmd_bypass = Command::new("powershell");
            cmd_bypass
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    pre_script.to_str().unwrap_or(""),
                    "-TaskContractPath",
                    fake_wt.join("task_contract.json").to_str().unwrap_or(""),
                    "-RepoRoot",
                    fake_wt.to_str().unwrap_or(""),
                    "-AntigravityJson",
                ])
                .env("HARNESS_SKIP_PREFLIGHT_HOOK", "1")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            let mut ch_bypass = cmd_bypass.spawn()?;
            if let Some(mut stdin) = ch_bypass.stdin.take() {
                std::io::Write::write_all(&mut stdin, p_no_pf.to_string().as_bytes())?;
            }
            let out_bypass = ch_bypass.wait_with_output()?;
            let resp_bypass: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out_bypass.stdout).trim())?;
            assert_eq!(resp_bypass["decision"], "deny");
            assert!(
                resp_bypass["reason"]
                    .as_str()
                    .unwrap_or("")
                    .contains("PREFLIGHT_GATE_REQUIRED")
            );

            // 3. With PASS preflight receipt, deleting assert! inside inline #[cfg(test)] via ReplacementContent is DENIED
            fs::create_dir_all(fake_wt.join("docs/reports"))?;
            fs::write(
                fake_wt.join("docs/reports/preflight_receipt_wt99.json"),
                r#"{"status":"PASS","wt_id":"WT-99"}"#,
            )?;
            let p_del_assert = serde_json::json!({
                "cwd": fake_wt.to_string_lossy(),
                "toolCall": {
                    "name": "replace_file_content",
                    "args": {
                        "TargetFile": src_file.to_string_lossy(),
                        "TargetContent": "        assert_eq!(1, 1);\n        assert!(true);",
                        "ReplacementContent": "        assert_eq!(1, 1);"
                    }
                }
            });
            let mut cmd_rl2 = Command::new("powershell");
            cmd_rl2
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    pre_script.to_str().unwrap_or(""),
                    "-TaskContractPath",
                    fake_wt.join("task_contract.json").to_str().unwrap_or(""),
                    "-RepoRoot",
                    fake_wt.to_str().unwrap_or(""),
                    "-AntigravityJson",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            let mut ch_rl2 = cmd_rl2.spawn()?;
            if let Some(mut stdin) = ch_rl2.stdin.take() {
                std::io::Write::write_all(&mut stdin, p_del_assert.to_string().as_bytes())?;
            }
            let out_rl2 = ch_rl2.wait_with_output()?;
            let resp_rl2: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out_rl2.stdout).trim())?;
            assert_eq!(resp_rl2["decision"], "deny");
            assert!(
                resp_rl2["reason"]
                    .as_str()
                    .unwrap_or("")
                    .contains("RED_LINE_2_TEST_ASSERTION_REMOVAL")
            );

            // 3b. WT-76B: 1:1 migration assert_eq!/assert! -> assert_f64_bits_eq!/assert_f64_approx_eq! is ALLOWED
            let p_float_migrate = serde_json::json!({
                "cwd": fake_wt.to_string_lossy(),
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": src_file.to_string_lossy(),
                        "Target": "        assert_eq!(1, 1);\n        assert!(true);",
                        "Replacement": "        assert_f64_bits_eq!(1.0, 1.0);\n        assert_f64_approx_eq!(1.0, 1.0);"
                    }
                }
            });
            let mut cmd_f_ok = Command::new("powershell");
            cmd_f_ok
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    pre_script.to_str().unwrap_or(""),
                    "-TaskContractPath",
                    fake_wt.join("task_contract.json").to_str().unwrap_or(""),
                    "-RepoRoot",
                    fake_wt.to_str().unwrap_or(""),
                    "-AntigravityJson",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            let mut ch_f_ok = cmd_f_ok.spawn()?;
            if let Some(mut stdin) = ch_f_ok.stdin.take() {
                std::io::Write::write_all(&mut stdin, p_float_migrate.to_string().as_bytes())?;
            }
            let out_f_ok = ch_f_ok.wait_with_output()?;
            let resp_f_ok: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out_f_ok.stdout).trim())?;
            assert_eq!(resp_f_ok["decision"], "allow");

            // 3c. WT-76B: Deleting assert_f64_bits_eq! inside inline #[cfg(test)] is DENIED fail-closed
            let float_src_file = fake_wt.join("crates/demo/src/float_guard.rs");
            fs::write(
                &float_src_file,
                "//! @module: M\n//! @pillar: P\n//! @icd_layers: L1\n//! @python_origin: N\n//! @q1_owner: O\n//! @q2_coupling: C\n//! @q3_bounds: B\n//! @q4_test: T\npub fn y() -> f64 { 1.0 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_float() {\n        assert_f64_bits_eq!(1.0, 1.0);\n        assert_f64_approx_eq!(1.0, 1.0);\n    }\n}\n",
            )?;
            let p_float_del = serde_json::json!({
                "cwd": fake_wt.to_string_lossy(),
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": float_src_file.to_string_lossy(),
                        "Target": "        assert_f64_bits_eq!(1.0, 1.0);\n        assert_f64_approx_eq!(1.0, 1.0);",
                        "Replacement": "        assert_f64_approx_eq!(1.0, 1.0);"
                    }
                }
            });
            let mut cmd_f_del = Command::new("powershell");
            cmd_f_del
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    pre_script.to_str().unwrap_or(""),
                    "-TaskContractPath",
                    fake_wt.join("task_contract.json").to_str().unwrap_or(""),
                    "-RepoRoot",
                    fake_wt.to_str().unwrap_or(""),
                    "-AntigravityJson",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            let mut ch_f_del = cmd_f_del.spawn()?;
            if let Some(mut stdin) = ch_f_del.stdin.take() {
                std::io::Write::write_all(&mut stdin, p_float_del.to_string().as_bytes())?;
            }
            let out_f_del = ch_f_del.wait_with_output()?;
            let resp_f_del: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out_f_del.stdout).trim())?;
            assert_eq!(resp_f_del["decision"], "deny");
            assert!(
                resp_f_del["reason"]
                    .as_str()
                    .unwrap_or("")
                    .contains("RED_LINE_2_TEST_ASSERTION_REMOVAL")
            );

            // 4. post_tool_lint.ps1: clean file emits {} and writes session_verify_state.json; forbidden macro emits overwriteResult
            let p_post = serde_json::json!({
                "conversationId": "conv-wt54-post",
                "cwd": fake_wt.to_string_lossy(),
                "toolCall": { "name": "edit_file", "args": { "Path": src_file.to_string_lossy() } }
            });
            let post_clean = run_hook(&post_script, &p_post, None)?;
            assert!(post_clean.get("overwriteResult").is_none());
            assert!(fake_wt.join(".harness/session_verify_state.json").is_file());

            let bad_fixture = concat!("pub fn broken() { ", "to", "do!() }\n");
            fs::write(&src_file, bad_fixture)?;
            let post_dirty = run_hook(&post_script, &p_post, None)?;
            assert!(
                post_dirty["overwriteResult"]
                    .as_str()
                    .unwrap_or("")
                    .contains("RUST_STUB_SLOP")
            );

            // 5. WT-77B: pre_tool_guard.ps1 scoped git commit -n regex (no cross-; false positive) + fail-closed catch
            let p_git_chained_ok = serde_json::json!({
                "cwd": fake_wt.to_string_lossy(),
                "toolCall": {
                    "name": "run_command",
                    "args": { "CommandLine": "git commit -m \"ok\"; rg -n foo crates/" }
                }
            });
            let resp_git_ok = run_hook(&pre_script, &p_git_chained_ok, None)?;
            assert_eq!(resp_git_ok["decision"], "allow");

            let p_git_bypass_n = serde_json::json!({
                "cwd": fake_wt.to_string_lossy(),
                "toolCall": {
                    "name": "run_command",
                    "args": { "CommandLine": "git commit -m \"ok\" -n; echo hi" }
                }
            });
            let resp_git_deny = run_hook(&pre_script, &p_git_bypass_n, None)?;
            assert_eq!(resp_git_deny["decision"], "deny");
            assert!(
                resp_git_deny["reason"]
                    .as_str()
                    .unwrap_or("")
                    .contains("GIT_HOOK_BYPASS_FORBIDDEN")
            );

            let pre_src = fs::read_to_string(&pre_script)?;
            assert!(pre_src.contains("GUARD_INTERNAL_ERROR"));
            let post_src = fs::read_to_string(&post_script)?;
            assert!(post_src.contains("POST_TOOL_LINT_INTERNAL_ERROR"));

            if let Some(root_tmp) = fake_wt.parent().and_then(|p| p.parent()) {
                fs::remove_dir_all(root_tmp)?;
            }
        }

        Ok(())
    }

    #[test]
    fn test_wt60a_run_prepare_wt_scorecard_ledger_missing_vs_non_missing_error() -> Result<()> {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "nrh_wt60a_prep_guard_{}_{}",
            std::process::id(),
            unique
        ));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        let main_dir = root.join("harness-flow");
        fs::create_dir_all(main_dir.join("docs").join("traces"))?;
        fs::create_dir_all(main_dir.join("docs").join("reports"))?;
        fs::write(
            main_dir.join("README.md"),
            "# WT60A prepare guard fixture\n",
        )?;

        let git_ok = |args: &[&str]| -> Result<()> {
            let out = Command::new("git")
                .arg("-C")
                .arg(&main_dir)
                .args(args)
                .output()?;
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(())
        };
        git_ok(&["init", "-b", "main"])?;
        git_ok(&["config", "user.name", "WT60A Test"])?;
        git_ok(&["config", "user.email", "wt60a@local.test"])?;
        git_ok(&["add", "."])?;
        git_ok(&["commit", "-m", "chore: baseline"])?;

        let mut cfg = HarnessRuntimeConfig::for_repo_root(main_dir.clone());
        cfg.repo.is_harness_flow = true;
        cfg.repo.harness_flow_root = main_dir.clone();
        cfg.state_backend = crate::config::StateBackend::FileOnly;
        let store = StateStore::new(&cfg);
        let args = vec![
            "bin".to_string(),
            "--prepare-wt".to_string(),
            "WT-98".to_string(),
            "--no-db-test".to_string(),
        ];

        // 1. Missing ledger -> `[LEDGER_MISSING]` guard skips cleanly and returns prepared card
        let card = run_prepare_wt(&cfg, &store, "WT-98", &args)?;
        assert_eq!(card.wt_id, "WT-98");
        assert_eq!(
            card.lifecycle_state,
            LifecycleState::PreparedLessonsInjected.as_str()
        );

        // 2. Non-`[LEDGER_MISSING]` error inside `evaluate_and_save_learning_scorecards` (corrupt defect_and_bug_registry.json) MUST fail closed
        fs::write(
            main_dir
                .join("docs")
                .join("traces")
                .join("HARNESS_OS_LESSONS_LEDGER.md"),
            "# Harness Lessons\n",
        )?;
        fs::write(
            main_dir
                .join("docs")
                .join("reports")
                .join("defect_and_bug_registry.json"),
            "{not-valid-json",
        )?;
        let err = run_prepare_wt(&cfg, &store, "WT-98", &args).unwrap_err();
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("Corrupt JSON in defect registry"),
            "Expected evaluate_and_save_learning_scorecards defect-registry parse error to propagate fail-closed, got: {err_msg}"
        );
        assert!(
            !err_msg.contains("[LEDGER_MISSING]"),
            "Expected non-[LEDGER_MISSING] scorecard error to propagate fail-closed, got: {err_msg}"
        );

        fs::remove_dir_all(&root)?;
        Ok(())
    }

    #[test]
    fn test_wt61b_fast_cli_routes_supply_chain_and_verify_staged() -> Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("nrh_wt61b_lc_{}_{nanos}", std::process::id()));
        fs::create_dir_all(root.join("harness"))?;
        fs::write(
            root.join("harness/tools.toml"),
            "[tools]\nrust_toolchain = \"1.88.0\"\ncargo_nextest = \"0.9.150\"\ncargo_mutants = \"27.1.0\"\ncargo_deny = \"0.22.3\"\n[supply_chain]\nsupply_chain_cooldown_days = 14\ngha_cooldown_days = 14\n",
        )?;
        let git_ok = |args: &[&str]| -> Result<()> {
            let st = Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(args)
                .status()?;
            assert!(st.success(), "git {args:?} failed");
            Ok(())
        };
        git_ok(&["init", "-b", "main"])?;
        git_ok(&["config", "user.email", "t@example.com"])?;
        git_ok(&["config", "user.name", "T"])?;
        git_ok(&["add", "."])?;
        git_ok(&["commit", "-m", "init"])?;

        let mut cfg = HarnessRuntimeConfig::from_args(&[
            "bin".to_string(),
            "--repo-root".to_string(),
            root.to_string_lossy().to_string(),
            "--file-only".to_string(),
        ]);
        cfg.repo.harness_flow_root = root.clone();
        let store = StateStore::new(&cfg);
        assert!(try_handle_fast_cli_command(
            &cfg,
            &store,
            &[
                "bin".to_string(),
                "--verify-supply-chain".to_string(),
                "--base-ref".to_string(),
                "main".to_string(),
                "--offline".to_string(),
            ]
        )?);
        assert!(!try_handle_fast_cli_command(
            &cfg,
            &store,
            &["bin".to_string(), "--unknown-noop-wt61b".to_string()]
        )?);
        assert!(try_handle_fast_cli_command(
            &cfg,
            &store,
            &["bin".to_string(), "--verify-staged".to_string()]
        )?);
        if let Err(err) = fs::remove_dir_all(&root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt69_concise_user_monitor_table_evidence_and_dbtest_skipped_vs_pass() -> Result<()> {
        let tree_hex = "a1b2c3d".to_string() + &"0".repeat(33);
        let head_hex = "deadbee".to_string() + &"1".repeat(33);
        let tree = crate::domain::TreeDigest::parse(&tree_hex).map_err(|e| anyhow::anyhow!(e))?;
        let head = crate::domain::CommitSha::parse(&head_hex).map_err(|e| anyhow::anyhow!(e))?;

        let quality_ok = QualityAuditOutcome {
            passed: true,
            terminal_verdict: "ACCEPTED".to_string(),
            head_tree_oid: tree_hex.clone(),
            verified_count: 10,
            degraded_count: 0,
            unverified_count: 0,
            blocked_count: 0,
        };
        let doct_ok = DoctScanOutcome {
            verified_tier3_files: 21,
            total_rust_files: 21,
            c_h_score: 0.0,
            overall_pass: true,
            broken_links_count: 0,
            violations: Vec::new(),
            records: Vec::new(),
            report: LivingAtlasStatusReport {
                repository_root: ".".to_string(),
                elapsed_ms: 1,
                rust_files_scanned: 21,
                public_symbols_indexed: 0,
                config_files_count: 0,
                sql_files_count: 0,
                markdown_links_verified: 239,
                anchors_auto_healed: 0,
                tier3_verified_files_count: 21,
                tier2_ported_files_count: 0,
                tier1_skeleton_files_count: 0,
                atlas_commit_sha: None,
                codegraph_fresh: None,
                graphify_commit_sha: None,
                active_db_objects_count: 0,
                archived_tombstones_count: 0,
                agent_directives: Vec::new(),
                overall_status: "PASS".to_string(),
                files: Vec::new(),
            },
        };
        let watchdog_bound = WatchdogCognitiveReport {
            wt_id: "WT-69".to_string(),
            transcript_path: "C:/logs/transcript.jsonl".to_string(),
            session_steps: 42,
            c_h_score: 0.1234,
            verdict: "GREEN: CLEAN_FOCUS".to_string(),
            s_loop: 0.05,
            s_err: 0.0,
            s_churn: 0.10,
            s_stag: 0.0,
            silent_command_failures_count: 0,
            small_slice_reads_count: 0,
            latency_bottlenecks_count: 0,
            high_churn_files: Vec::new(),
            compact_recommended: false,
            peak_input_tokens: 1000,
            latest_cache_read_tokens: 500,
            cache_hit_ratio: 0.5,
            ceiling_utilization_pct: 1.0,
        };

        // Case 1: requires_db_test=false -> SKIPPED (never misleading dbtest_verified=true) + BOUND transcript + real disk sha256
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp_root =
            std::env::temp_dir().join(format!("nrh_wt69_monitor_{}_{nanos}", std::process::id()));
        fs::create_dir_all(tmp_root.join("docs").join("traces"))?;
        let handover_bytes = b"# NEXT_AGENT_HANDOVER_BRIEF\n| **`WT-69`** | concise evidence |\n";
        fs::write(
            tmp_root
                .join("docs")
                .join("traces")
                .join("NEXT_AGENT_HANDOVER_BRIEF.md"),
            handover_bytes,
        )?;
        let expected_sha8: String = crate::vault_crypto::compute_sha256_hex(handover_bytes)
            .chars()
            .take(8)
            .collect();
        let disk_sha = compute_handover_brief_sha256_short(&tmp_root);
        assert_eq!(disk_sha.as_deref(), Some(expected_sha8.as_str()));

        let mut card_skip = WorktreeHarnessCardState {
            wt_id: "WT-69".to_string(),
            requires_db_test: false,
            ..Default::default()
        };
        let c3_verified = "VERIFIED (C3_ARBITER / gpt-5.4 / APPROVED | head=deadbee | P0/P1=0, P2=1 | hmac=VALID | docs/reports/reviewer_attestation_wt69.json)";
        let lines_skip = format_user_monitor_evidence_lines(&UserMonitorEvidenceInput {
            wt_id: "WT-69",
            card: &card_skip,
            tree_digest: &tree,
            quality_outcome: &quality_ok,
            doct_outcome: &doct_ok,
            tier3_cnt: 21,
            total_files: 21,
            total_stubs: 0,
            total_assertions: 190,
            watchdog_rep: &watchdog_bound,
            new_lessons: 2,
            handover_brief_sha256_short: disk_sha.as_deref(),
            reviewer_gate_status: c3_verified,
        });
        assert_eq!(
            lines_skip[0],
            "2. [KIỂM THỬ DATABASE (DBTEST)]   : SKIPPED (requires_db_test=false)"
        );
        assert_eq!(
            lines_skip[1],
            "3. [KIỂM CHỨNG CI/CD CỤC BỘ (LOCAL CI PARITY)] : PASS | checks=10 ok, 0 blocked, 0 unverified | doct=239 links | docs/reports/audit_findings_wt69.json"
        );
        assert_eq!(
            lines_skip[2],
            "4. [ĐỘ CHÍN CODE DO-178C (TIER 3)]: 21/21 files (stubs=0, assertions=190) | docs/reports/migration_audit_summary.json"
        );
        assert_eq!(
            lines_skip[3],
            "5. [CHỈ SỐ ẢO GIÁC C_h]           : 0.1234 (GREEN: CLEAN_FOCUS) | steps=42, loop=0.05, err=0.00, churn=0.10 | transcript=BOUND"
        );
        assert_eq!(
            lines_skip[4],
            format!(
                "6. [LEARNING & HANDOVER TABLE]    : +2 bài học mới | docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md (sha256={expected_sha8})"
            )
        );
        assert_eq!(
            lines_skip[5],
            format!("7. [REVIEWER ATTESTATION GATE]    : {c3_verified}")
        );
        assert_eq!(
            format_dbtest_seal_status(&card_skip, &tree),
            "SKIPPED (not_required)"
        );

        // Case 2: requires_db_test=true with matching tree proof + missing handover brief on disk -> PASS + MISSING
        let missing_root = tmp_root.join("no_handover");
        fs::create_dir_all(&missing_root)?;
        let missing_sha = compute_handover_brief_sha256_short(&missing_root);
        assert!(missing_sha.is_none());

        card_skip.requires_db_test = true;
        card_skip.dbtest_proof = Some(crate::domain::AttestationProof {
            tree_digest: tree.clone(),
            head_sha: head.clone(),
            verified_at: "2026-12-23T00:00:00Z".to_string(),
        });
        let lines_pass = format_user_monitor_evidence_lines(&UserMonitorEvidenceInput {
            wt_id: "WT-69",
            card: &card_skip,
            tree_digest: &tree,
            quality_outcome: &quality_ok,
            doct_outcome: &doct_ok,
            tier3_cnt: 21,
            total_files: 21,
            total_stubs: 0,
            total_assertions: 190,
            watchdog_rep: &watchdog_bound,
            new_lessons: 0,
            handover_brief_sha256_short: missing_sha.as_deref(),
            reviewer_gate_status: c3_verified,
        });
        assert_eq!(
            lines_pass[0],
            "2. [KIỂM THỬ DATABASE (DBTEST)]   : PASS (tree=a1b2c3d, head=deadbee, docs/reports/dbtest_canary_wt69.json)"
        );
        assert!(
            lines_pass[4].contains("(MISSING)"),
            "Absent handover brief must report MISSING, got: {}",
            lines_pass[4]
        );
        assert_eq!(
            lines_pass[1..],
            [
                "3. [KIỂM CHỨNG CI/CD CỤC BỘ (LOCAL CI PARITY)] : PASS | checks=10 ok, 0 blocked, 0 unverified | doct=239 links | docs/reports/audit_findings_wt69.json".to_string(),
                "4. [ĐỘ CHÍN CODE DO-178C (TIER 3)]: 21/21 files (stubs=0, assertions=190) | docs/reports/migration_audit_summary.json".to_string(),
                "5. [CHỈ SỐ ẢO GIÁC C_h]           : 0.1234 (GREEN: CLEAN_FOCUS) | steps=42, loop=0.05, err=0.00, churn=0.10 | transcript=BOUND".to_string(),
                "6. [LEARNING & HANDOVER TABLE]    : +0 bài học mới | docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md (MISSING)".to_string(),
                format!("7. [REVIEWER ATTESTATION GATE]    : {c3_verified}"),
            ]
        );
        assert_eq!(
            format_dbtest_seal_status(&card_skip, &tree),
            "VERIFIED (tree=a1b2c3d)"
        );

        // Case 3: requires_db_test=true with stale/mismatched-tree proof -> FAIL + UNVERIFIED
        let stale_tree_hex = "f9e8d7c".to_string() + &"9".repeat(33);
        let stale_tree =
            crate::domain::TreeDigest::parse(&stale_tree_hex).map_err(|e| anyhow::anyhow!(e))?;
        card_skip.dbtest_proof = Some(crate::domain::AttestationProof {
            tree_digest: stale_tree,
            head_sha: head,
            verified_at: "2026-12-23T00:00:00Z".to_string(),
        });
        let lines_stale = format_user_monitor_evidence_lines(&UserMonitorEvidenceInput {
            wt_id: "WT-69",
            card: &card_skip,
            tree_digest: &tree,
            quality_outcome: &quality_ok,
            doct_outcome: &doct_ok,
            tier3_cnt: 21,
            total_files: 21,
            total_stubs: 0,
            total_assertions: 190,
            watchdog_rep: &watchdog_bound,
            new_lessons: 0,
            handover_brief_sha256_short: disk_sha.as_deref(),
            reviewer_gate_status: c3_verified,
        });
        assert_eq!(
            lines_stale[0],
            "2. [KIỂM THỬ DATABASE (DBTEST)]   : FAIL (missing/stale proof for tree=a1b2c3d)"
        );
        assert_eq!(
            lines_stale[1..],
            [
                "3. [KIỂM CHỨNG CI/CD CỤC BỘ (LOCAL CI PARITY)] : PASS | checks=10 ok, 0 blocked, 0 unverified | doct=239 links | docs/reports/audit_findings_wt69.json".to_string(),
                "4. [ĐỘ CHÍN CODE DO-178C (TIER 3)]: 21/21 files (stubs=0, assertions=190) | docs/reports/migration_audit_summary.json".to_string(),
                "5. [CHỈ SỐ ẢO GIÁC C_h]           : 0.1234 (GREEN: CLEAN_FOCUS) | steps=42, loop=0.05, err=0.00, churn=0.10 | transcript=BOUND".to_string(),
                format!(
                    "6. [LEARNING & HANDOVER TABLE]    : +0 bài học mới | docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md (sha256={expected_sha8})"
                ),
                format!("7. [REVIEWER ATTESTATION GATE]    : {c3_verified}"),
            ]
        );
        assert_eq!(format_dbtest_seal_status(&card_skip, &tree), "UNVERIFIED");

        // Case 4: requires_db_test=true with missing proof + NONE_DETECTED transcript -> FAIL + UNVERIFIED
        card_skip.dbtest_proof = None;
        let mut watchdog_unbound = watchdog_bound;
        watchdog_unbound.transcript_path = "NONE_DETECTED".to_string();
        let lines_fail = format_user_monitor_evidence_lines(&UserMonitorEvidenceInput {
            wt_id: "WT-69",
            card: &card_skip,
            tree_digest: &tree,
            quality_outcome: &quality_ok,
            doct_outcome: &doct_ok,
            tier3_cnt: 20,
            total_files: 21,
            total_stubs: 1,
            total_assertions: 185,
            watchdog_rep: &watchdog_unbound,
            new_lessons: 0,
            handover_brief_sha256_short: Some(""),
            reviewer_gate_status: "UNVERIFIED",
        });
        assert_eq!(
            lines_fail[0],
            "2. [KIỂM THỬ DATABASE (DBTEST)]   : FAIL (missing/stale proof for tree=a1b2c3d)"
        );
        assert!(
            lines_fail[3].ends_with("| transcript=NONE_DETECTED"),
            "Expected NONE_DETECTED transcript label, got: {}",
            lines_fail[3]
        );
        assert!(
            lines_fail[4].contains("(MISSING)"),
            "Empty sha256 must report MISSING, got: {}",
            lines_fail[4]
        );
        assert_eq!(
            lines_fail[1..],
            [
                "3. [KIỂM CHỨNG CI/CD CỤC BỘ (LOCAL CI PARITY)] : PASS | checks=10 ok, 0 blocked, 0 unverified | doct=239 links | docs/reports/audit_findings_wt69.json".to_string(),
                "4. [ĐỘ CHÍN CODE DO-178C (TIER 3)]: 20/21 files (stubs=1, assertions=185) | docs/reports/migration_audit_summary.json".to_string(),
                "5. [CHỈ SỐ ẢO GIÁC C_h]           : 0.1234 (GREEN: CLEAN_FOCUS) | steps=42, loop=0.05, err=0.00, churn=0.10 | transcript=NONE_DETECTED".to_string(),
                "6. [LEARNING & HANDOVER TABLE]    : +0 bài học mới | docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md (MISSING)".to_string(),
                "7. [REVIEWER ATTESTATION GATE]    : UNVERIFIED".to_string(),
            ]
        );
        assert_eq!(format_dbtest_seal_status(&card_skip, &tree), "UNVERIFIED");

        // Case 5: failing local CI parity counts (blocked & unverified) with exact items 2–7 assertions
        let quality_fail = QualityAuditOutcome {
            passed: false,
            terminal_verdict: "BLOCKED".to_string(),
            head_tree_oid: tree_hex,
            verified_count: 7,
            degraded_count: 0,
            unverified_count: 2,
            blocked_count: 1,
        };
        let lines_ci_fail = format_user_monitor_evidence_lines(&UserMonitorEvidenceInput {
            wt_id: "WT-69",
            card: &card_skip,
            tree_digest: &tree,
            quality_outcome: &quality_fail,
            doct_outcome: &doct_ok,
            tier3_cnt: 20,
            total_files: 21,
            total_stubs: 1,
            total_assertions: 185,
            watchdog_rep: &watchdog_unbound,
            new_lessons: 0,
            handover_brief_sha256_short: None,
            reviewer_gate_status: "UNVERIFIED",
        });
        assert_eq!(
            lines_ci_fail,
            [
                "2. [KIỂM THỬ DATABASE (DBTEST)]   : FAIL (missing/stale proof for tree=a1b2c3d)".to_string(),
                "3. [KIỂM CHỨNG CI/CD CỤC BỘ (LOCAL CI PARITY)] : FAIL | checks=7 ok, 1 blocked, 2 unverified | doct=239 links | docs/reports/audit_findings_wt69.json".to_string(),
                "4. [ĐỘ CHÍN CODE DO-178C (TIER 3)]: 20/21 files (stubs=1, assertions=185) | docs/reports/migration_audit_summary.json".to_string(),
                "5. [CHỈ SỐ ẢO GIÁC C_h]           : 0.1234 (GREEN: CLEAN_FOCUS) | steps=42, loop=0.05, err=0.00, churn=0.10 | transcript=NONE_DETECTED".to_string(),
                "6. [LEARNING & HANDOVER TABLE]    : +0 bài học mới | docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md (MISSING)".to_string(),
                "7. [REVIEWER ATTESTATION GATE]    : UNVERIFIED".to_string(),
            ]
        );

        if let Err(err) = fs::remove_dir_all(&tmp_root) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt70_reconcile_main_file_only_skips_pg_stale_prune() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp =
            std::env::temp_dir().join(format!("wt70_reconcile_fo_{}_{ns}", std::process::id()));
        fs::create_dir_all(&tmp)?;
        let cfg = HarnessRuntimeConfig {
            repo: crate::config::RepoContext {
                repo_root: tmp.clone(),
                main_root: tmp.clone(),
                project_id: "harness-flow".into(),
                is_harness_flow: true,
                is_worktree: false,
                legacy_python_root: tmp.join("legacy"),
                harness_flow_root: tmp.clone(),
                nautilus_rust_root: tmp.join("nr"),
                vault_root: tmp.join("vault"),
            },
            state_backend: crate::config::StateBackend::FileOnly,
            pg: crate::config::PgConnectionConfig::from_env(),
            config_errors: Vec::new(),
        };
        let store = StateStore::new(&cfg);
        let handled =
            try_handle_fast_cli_command(&cfg, &store, &["nrh".into(), "--reconcile-main".into()])?;
        assert!(handled);
        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_resume_wt_config_pin_and_monotonic_budget_fail_closed() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp =
            std::env::temp_dir().join(format!("wt75b_resume_noca_{}_{ns}", std::process::id()));
        let wt_dir = tmp.join(".worktrees").join("wt75b-task");
        fs::create_dir_all(&wt_dir)?;
        let contract = serde_json::json!({
            "wt_id": "WT-75B",
            "branch_name": "feat/wt75B-task",
            "allowed_paths": ["crates/harness-core-pure/src/architecture_ssot.rs"],
            "risk_lane": "high_risk",
            "requires_db_test": true,
            "spec_path": "docs/specs/SPEC_WT75B.md",
            "plan_path": "docs/plans/PLAN_WT75B.md"
        });
        let contract_path = wt_dir.join("task_contract.json");
        fs::write(&contract_path, serde_json::to_string_pretty(&contract)?)?;
        let pin = harness_core_pure::architecture_ssot::compute_contract_config_pin_hash(&contract)
            .map_err(anyhow::Error::msg)?;

        let cfg = HarnessRuntimeConfig {
            repo: crate::config::RepoContext {
                repo_root: tmp.clone(),
                main_root: tmp.clone(),
                project_id: "harness-flow".into(),
                is_harness_flow: true,
                is_worktree: false,
                legacy_python_root: tmp.join("legacy"),
                harness_flow_root: tmp.clone(),
                nautilus_rust_root: tmp.join("nr"),
                vault_root: tmp.join("vault"),
            },
            state_backend: crate::config::StateBackend::FileOnly,
            pg: crate::config::PgConnectionConfig::from_env(),
            config_errors: Vec::new(),
        };
        let store = StateStore::new(&cfg);
        let card = WorktreeHarnessCardState {
            wt_id: "WT-75B".to_string(),
            project_id: "harness-flow".to_string(),
            worktree_dir_name: "wt75b-task".to_string(),
            branch_name: "feat/wt75B-task".to_string(),
            config_pin_hash: Some(pin.clone()),
            monotonic_budget: Some(5800),
            ..Default::default()
        };
        store.save_cards(&[card])?;

        // 1. Matching pin + tightened budget -> PASS and persists 4200
        let args_4200 = vec![
            "nrh".to_string(),
            "--resume-wt".to_string(),
            "WT-75B".to_string(),
            "--budget".to_string(),
            "4200".to_string(),
        ];
        run_resume_wt(&cfg, &store, "WT-75B", &args_4200)?;
        let reloaded = store
            .load_cards()?
            .into_iter()
            .find(|c| c.wt_id == "WT-75B")
            .context("WT-75B card should exist")?;
        assert_eq!(reloaded.monotonic_budget, Some(4200));
        assert_eq!(reloaded.config_pin_hash.as_deref(), Some(pin.as_str()));

        // 2. Attempting to widen budget (4500 > 4200) or set 0 -> FAIL CLOSED
        let args_4500 = vec![
            "nrh".to_string(),
            "--resume-wt".to_string(),
            "WT-75B".to_string(),
            "--budget".to_string(),
            "4500".to_string(),
        ];
        let widen_err = run_resume_wt(&cfg, &store, "WT-75B", &args_4500)
            .unwrap_err()
            .to_string();
        assert!(
            widen_err.contains("MONOTONIC_BUDGET_WIDENED"),
            "{widen_err}"
        );
        let args_0 = vec![
            "nrh".to_string(),
            "--resume-wt".to_string(),
            "WT-75B".to_string(),
            "--budget".to_string(),
            "0".to_string(),
        ];
        let zero_err = run_resume_wt(&cfg, &store, "WT-75B", &args_0)
            .unwrap_err()
            .to_string();
        assert!(zero_err.contains("MONOTONIC_BUDGET_WIDENED"), "{zero_err}");

        // 3. Mutating task_contract.json -> FAIL CLOSED with RESUME_CONFIG_PIN_DRIFT
        let mut drifted = contract;
        drifted["allowed_paths"] = serde_json::json!(["crates/**", "bin/releases/**"]);
        fs::write(&contract_path, serde_json::to_string_pretty(&drifted)?)?;
        let args_none = vec![
            "nrh".to_string(),
            "--resume-wt".to_string(),
            "WT-75B".to_string(),
        ];
        let drift_err = run_resume_wt(&cfg, &store, "WT-75B", &args_none)
            .unwrap_err()
            .to_string();
        assert!(drift_err.contains("RESUME_CONFIG_PIN_DRIFT"), "{drift_err}");

        // 4. --preflight-wt fails closed on unknown WT and on drifted config_pin_hash
        let doct_stub = DoctScanOutcome {
            verified_tier3_files: 1,
            total_rust_files: 1,
            c_h_score: 0.0,
            overall_pass: true,
            broken_links_count: 0,
            violations: Vec::new(),
            records: Vec::new(),
            report: crate::doct_scanner::LivingAtlasStatusReport {
                repository_root: ".".to_string(),
                elapsed_ms: 1,
                rust_files_scanned: 1,
                public_symbols_indexed: 0,
                config_files_count: 0,
                sql_files_count: 0,
                markdown_links_verified: 0,
                anchors_auto_healed: 0,
                tier3_verified_files_count: 1,
                tier2_ported_files_count: 0,
                tier1_skeleton_files_count: 0,
                atlas_commit_sha: None,
                codegraph_fresh: None,
                graphify_commit_sha: None,
                active_db_objects_count: 0,
                archived_tombstones_count: 0,
                agent_directives: Vec::new(),
                overall_status: "PASS".to_string(),
                files: Vec::new(),
            },
        };
        let preflight_unknown = run_preflight_wt(&cfg, &store, "WT-NOPE", &doct_stub)
            .unwrap_err()
            .to_string();
        assert!(
            preflight_unknown.contains("PREFLIGHT_BLOCKED"),
            "{preflight_unknown}"
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_preflight_pinned_contract_fails_closed_on_every_error() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let wt_dir = std::env::temp_dir().join(format!(
            "wt75b_preflight_pin_fc_{}_{ns}",
            std::process::id()
        ));
        fs::create_dir_all(&wt_dir)?;

        // 0. Unpinned card skips check cleanly
        assert!(verify_preflight_pinned_contract(&wt_dir, None, Some(5000)).is_ok());

        // 1. Malformed card pin (empty, short hex, 16-char non-hex) MUST fail closed
        let empty_err =
            verify_preflight_pinned_contract(&wt_dir, Some("   "), Some(5000)).unwrap_err();
        assert!(
            empty_err.contains("PREFLIGHT_CONFIG_PIN_INVALID"),
            "{empty_err}"
        );
        let short_err =
            verify_preflight_pinned_contract(&wt_dir, Some("abcdef"), Some(5000)).unwrap_err();
        assert!(
            short_err.contains("PREFLIGHT_CONFIG_PIN_INVALID"),
            "{short_err}"
        );
        let nonhex_err =
            verify_preflight_pinned_contract(&wt_dir, Some("zzzzzzzzzzzzzzzz"), Some(5000))
                .unwrap_err();
        assert!(
            nonhex_err.contains("PREFLIGHT_CONFIG_PIN_INVALID"),
            "{nonhex_err}"
        );

        // 2. Missing contract file with valid 16-hex pin MUST fail closed
        let sample_contract = serde_json::json!({
            "wt_id": "WT-75B",
            "branch_name": "feat/wt75B-task",
            "allowed_paths": ["crates/nautilus-rust-harness/src/lifecycle.rs"],
            "risk_lane": "high_risk",
            "requires_db_test": true,
            "spec_path": "docs/specs/SPEC_WT75B.md",
            "plan_path": "docs/plans/PLAN_WT75B.md"
        });
        let expected_pin = harness_core_pure::architecture_ssot::compute_contract_config_pin_hash(
            &sample_contract,
        )
        .map_err(anyhow::Error::msg)?;
        let missing_err =
            verify_preflight_pinned_contract(&wt_dir, Some(&expected_pin), Some(5000)).unwrap_err();
        assert!(
            missing_err.contains("PREFLIGHT_CONFIG_PIN_UNREADABLE"),
            "{missing_err}"
        );

        // 3. Corrupt JSON contract MUST fail closed
        let contract_path = wt_dir.join("task_contract.json");
        fs::write(&contract_path, "{ not valid json")?;
        let corrupt_err =
            verify_preflight_pinned_contract(&wt_dir, Some(&expected_pin), Some(5000)).unwrap_err();
        assert!(
            corrupt_err.contains("PREFLIGHT_CONFIG_PIN_CORRUPT_JSON"),
            "{corrupt_err}"
        );

        // 4. Valid JSON failing pin computation (missing required wt_id/allowed_paths) MUST fail closed
        fs::write(&contract_path, r#"{"risk_lane": "high_risk"}"#)?;
        let hash_err =
            verify_preflight_pinned_contract(&wt_dir, Some(&expected_pin), Some(5000)).unwrap_err();
        assert!(
            hash_err.contains("PREFLIGHT_CONFIG_PIN_HASH_ERROR"),
            "{hash_err}"
        );

        // 5. Valid contract with drifted pin MUST fail closed
        let mut drifted = sample_contract.clone();
        drifted["allowed_paths"] = serde_json::json!(["crates/**", "bin/releases/**"]);
        fs::write(&contract_path, serde_json::to_string_pretty(&drifted)?)?;
        let drift_err =
            verify_preflight_pinned_contract(&wt_dir, Some(&expected_pin), Some(5000)).unwrap_err();
        assert!(
            drift_err.contains("PREFLIGHT_CONFIG_PIN_DRIFT"),
            "{drift_err}"
        );

        // 6. Valid contract matching pinned hash MUST pass
        fs::write(
            &contract_path,
            serde_json::to_string_pretty(&sample_contract)?,
        )?;
        assert!(verify_preflight_pinned_contract(&wt_dir, Some(&expected_pin), Some(5000)).is_ok());

        if let Err(err) = fs::remove_dir_all(&wt_dir) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75b_cli_dispatch_routes_resume_wt_to_pin_and_budget_checks() -> Result<()> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp =
            std::env::temp_dir().join(format!("wt75b_cli_resume_{}_{ns}", std::process::id()));
        let wt_dir = tmp.join(".worktrees").join("wt75b-task");
        fs::create_dir_all(&wt_dir)?;
        let contract = serde_json::json!({
            "wt_id": "WT-75B",
            "branch_name": "feat/wt75B-task",
            "allowed_paths": ["crates/nautilus-rust-harness/src/lifecycle.rs"],
            "risk_lane": "high_risk",
            "requires_db_test": true,
            "spec_path": "docs/specs/SPEC_WT75B.md",
            "plan_path": "docs/plans/PLAN_WT75B.md"
        });
        let contract_path = wt_dir.join("task_contract.json");
        fs::write(&contract_path, serde_json::to_string_pretty(&contract)?)?;
        let pin = harness_core_pure::architecture_ssot::compute_contract_config_pin_hash(&contract)
            .map_err(anyhow::Error::msg)?;
        let cfg = HarnessRuntimeConfig {
            repo: crate::config::RepoContext {
                repo_root: tmp.clone(),
                main_root: tmp.clone(),
                project_id: "harness-flow".into(),
                is_harness_flow: true,
                is_worktree: false,
                legacy_python_root: tmp.join("legacy"),
                harness_flow_root: tmp.clone(),
                nautilus_rust_root: tmp.join("nr"),
                vault_root: tmp.join("vault"),
            },
            state_backend: crate::config::StateBackend::FileOnly,
            pg: crate::config::PgConnectionConfig::from_env(),
            config_errors: Vec::new(),
        };
        let store = StateStore::new(&cfg);
        store.save_cards(&[WorktreeHarnessCardState {
            wt_id: "WT-75B".to_string(),
            project_id: "harness-flow".to_string(),
            worktree_dir_name: "wt75b-task".to_string(),
            branch_name: "feat/wt75B-task".to_string(),
            config_pin_hash: Some(pin),
            monotonic_budget: Some(5000),
            ..Default::default()
        }])?;

        // 1. CLI dispatch `--resume-wt` tightens budget and returns handled = true
        let ok_args: Vec<String> = ["nrh", "--resume-wt", "WT-75B", "--budget", "3900"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(try_handle_fast_cli_command(&cfg, &store, &ok_args)?);
        let reloaded = store
            .load_cards()?
            .into_iter()
            .find(|c| c.wt_id == "WT-75B")
            .context("WT-75B card expected")?;
        assert_eq!(reloaded.monotonic_budget, Some(3900));

        // 2. CLI dispatch `--resume-wt` rejects widened budget fail-closed
        let bad_args: Vec<String> = ["nrh", "--resume-wt", "WT-75B", "--budget", "4100"]
            .into_iter()
            .map(String::from)
            .collect();
        let err = try_handle_fast_cli_command(&cfg, &store, &bad_args)
            .unwrap_err()
            .to_string();
        assert!(err.contains("MONOTONIC_BUDGET_WIDENED"), "{err}");

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt77b_close_seal_rejects_pre_c3_fast_passed() {
        assert!(is_close_seal_accepted_verdict(true, "ACCEPTED"));
        assert!(is_close_seal_accepted_verdict(
            true,
            "ACCEPTED_WITH_DEFERRED_FINDINGS"
        ));
        assert!(!is_close_seal_accepted_verdict(true, "PRE_C3_FAST_PASSED"));
        assert!(!is_close_seal_accepted_verdict(false, "ACCEPTED"));
        assert!(!is_close_seal_accepted_verdict(true, "BLOCKED"));
        assert!(!is_close_seal_accepted_verdict(true, ""));
    }

    #[test]
    fn test_wt78b_jit_lessons_cli_dispatch_and_fail_closed_validation() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt78b_jit_cli_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(tmp.join("docs/traces"))?;
        fs::write(
            tmp.join("docs/traces/ENGINEERING_LESSONS_LEDGER.md"),
            "| Lesson ID | Category | Severity | Title | Summary | Rule |\n| --- | --- | --- | --- | --- | --- |\n| L-100 | RUST_CORE | HIGH | Guard | Fail closed | Check `ast_policy_gate.rs` |\n",
        )?;
        let cfg = HarnessRuntimeConfig::for_repo_root(tmp.clone());
        let store = StateStore::new(&cfg);

        // 1. Valid CLI invocation succeeds in FileOnly mode
        let ok_args: Vec<String> = [
            "nrh",
            "--jit-lessons",
            "crates/nautilus-rust-harness/src/ast_policy_gate.rs",
            "--limit",
            "3",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert!(try_handle_fast_cli_command(&cfg, &store, &ok_args)?);

        // 2. Non-numeric or out-of-range --limit fails closed
        for bad_args in [
            vec!["nrh", "--jit-lessons", "crates/a.rs", "--limit", "abc"],
            vec!["nrh", "--jit-lessons", "crates/a.rs", "--limit"],
            vec!["nrh", "--jit-lessons", "crates/a.rs", "--limit", "9"],
        ] {
            let owned: Vec<String> = bad_args.into_iter().map(String::from).collect();
            let err = try_handle_fast_cli_command(&cfg, &store, &owned)
                .unwrap_err()
                .to_string();
            assert!(err.contains("JIT_LESSONS_INVALID_LIMIT"), "{err}");
        }

        // 3. Missing path or traversal fails closed
        for bad_args in [
            vec!["nrh", "--jit-lessons"],
            vec!["nrh", "--jit-lessons", "../escape.rs"],
        ] {
            let owned: Vec<String> = bad_args.into_iter().map(String::from).collect();
            let err = try_handle_fast_cli_command(&cfg, &store, &owned)
                .unwrap_err()
                .to_string();
            assert!(err.contains("JIT_LESSONS_INVALID_PATH"), "{err}");
        }

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("cleanup warn: {err}");
        }
        Ok(())
    }
}
