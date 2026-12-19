//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L2_CONTAINER_ENV, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Thin CLI entrypoint shell for `nautilus-rust-harness` delegating all business logic to decomposed library modules
//! @q2_coupling: Upstream(CLI args / harness-rust.cmd) -> Downstream(nautilus_rust_harness::{config, doct_scanner, learning_release, lifecycle, pg_store, quality_audit, runtime_gates, vault_crypto})
//! @q3_bounds: Strict thin-shell ceiling <= 400 production lines; zero swallowed `let _ =`; fail-closed exit code 2 on interactive halt/Living Doct violation
//! @q4_test: crates/nautilus-rust-harness/src/main.rs::test_thin_cli_shell_doct_and_cicd_parity

use anyhow::Result;
use nautilus_rust_harness::config::{HarnessRuntimeConfig, get_arg_value};
use nautilus_rust_harness::doct_scanner::{
    print_doct_report_summary, run_doct_sync_and_verify, should_persist_doct_reports,
    should_verify_doct_links,
};
use nautilus_rust_harness::git_worktree::resolve_worktree_git_dir;
use nautilus_rust_harness::learning_loop_engine::{
    evaluate_and_save_learning_scorecards, try_handle_learning_cli_command,
};
use nautilus_rust_harness::learning_release::ensure_runtime_binary_auto_synced;
use nautilus_rust_harness::lifecycle::{
    EXIT_AWAITING_OWNER_INPUT, reconcile_merged_cards_on_main, run_complete_seal, run_pipeline,
    run_post_sign_ci, run_pre_sign_audit, run_preflight_wt, try_handle_fast_cli_command,
};
use nautilus_rust_harness::pg_store::StateStore;
use nautilus_rust_harness::quality_audit::execute_watchdog_check;
use nautilus_rust_harness::runtime_gates::is_cicd_status_passed;
use nautilus_rust_harness::vault_crypto::handle_vault_cli_commands;

/// Canonical remote CI pass status token enforced symmetrically across Pass-2 gates.
pub const REMOTE_CI_PASSED_STATUS: &str = "REMOTE_CI_PASSED";

/// Evaluates whether a CLI invocation requires a full Living Architecture Doct scan.
pub fn cli_requires_doct_scan(args: &[String]) -> bool {
    args.len() <= 1
        || args.iter().any(|a| {
            matches!(
                a.as_str(),
                "--sync"
                    | "--verify"
                    | "--preflight-wt"
                    | "--close-prepare"
                    | "--cicd-verify"
                    | "--complete-seal"
                    | "--pipeline"
                    | "--watchdog-check"
            )
        })
}

/// Dispatches a direct `--cicd-verify` check while preserving strict Pass-2 CI/CD parity semantics.
fn dispatch_cicd_verify_command(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    wt_id: &str,
    doct_overall_pass: bool,
) -> Result<()> {
    let receipt = run_post_sign_ci(config, store, wt_id, doct_overall_pass)?;
    let passed =
        is_cicd_status_passed(&receipt.status) && receipt.status.trim() == REMOTE_CI_PASSED_STATUS;
    if passed {
        println!("🎯 [CICD_PARITY_CONFIRMED] `{wt_id}` reached `{REMOTE_CI_PASSED_STATUS}`.");
    }
    Ok(())
}

/// Routes non-Doct CLI commands to the learning engine first, then general fast operational handlers.
fn try_dispatch_fast_paths(
    config: &HarnessRuntimeConfig,
    store: &StateStore,
    args: &[String],
) -> Result<bool> {
    if cli_requires_doct_scan(args) {
        return Ok(false);
    }
    if try_handle_learning_cli_command(config, store, args)? {
        return Ok(true);
    }
    try_handle_fast_cli_command(config, store, args)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // 1. Early interception for AK Vault CLI commands (zero AST scan overhead)
    if handle_vault_cli_commands(&args)? {
        return Ok(());
    }

    // 2. Construct single centralized runtime configuration and authoritative StateStore
    let config = HarnessRuntimeConfig::from_args(&args);
    if let Err(err) = config.validate() {
        anyhow::bail!("[CONFIG_INVALID] {err}");
    }
    if let Err(err) = ensure_runtime_binary_auto_synced(&config.repo) {
        eprintln!("⚠️ [RUNTIME_AUTO_SYNC_WARN] Non-fatal runtime auto-sync warning: {err}");
    }
    let store = StateStore::new(&config);

    // 3. Fast-path dispatch for utility & learning CLI commands (--score-learning, --export-ledger,
    //    --log-defect, --graduate-lessons, --mark-lesson-graduated, --sync-lessons) bypassing Doct scan
    if try_dispatch_fast_paths(&config, &store, &args)? {
        return Ok(());
    }

    // 4. Execute Living Architecture Doct scan (persisting reports only on --sync or empty args;
    //    verifying Markdown links on --sync, --verify, --close-prepare, --cicd-verify, --complete-seal, --pipeline)
    let persist_reports = should_persist_doct_reports(&args);
    let verify_links = should_verify_doct_links(&args);
    let doct_outcome =
        run_doct_sync_and_verify(&config.repo, &args, persist_reports, verify_links)?;

    if persist_reports {
        if let Err(err) = reconcile_merged_cards_on_main(&config, &store) {
            eprintln!("⚠️ [RECONCILE_MAIN_WARN] Non-fatal reconcile warning: {err}");
        }
        if let Err(err) = evaluate_and_save_learning_scorecards(&config.repo) {
            eprintln!("⚠️ [SCORECARD_WARN] Non-fatal scorecard warning: {err}");
        }
    }

    // 5. Dispatch Doct-aware lifecycle commands through the single canonical lifecycle engine
    if let Some(wt_id) = get_arg_value(&args, "--watchdog-check") {
        let cards = store.load_cards()?;
        let wt_dir = cards
            .iter()
            .find(|c| c.wt_id == wt_id)
            .map(|c| resolve_worktree_git_dir(&config.repo.repo_root, &c.worktree_dir_name))
            .unwrap_or_else(|| config.repo.repo_root.clone());
        let report = execute_watchdog_check(&wt_dir, &wt_id, doct_outcome.verified_tier3_files)?;
        println!(
            "🧠 [WATCHDOG_CHECK] `{wt_id}` C_h={:.4} verdict={} compact_recommended={}",
            report.c_h_score, report.verdict, report.compact_recommended
        );
        return Ok(());
    }

    if let Some(wt_id) = get_arg_value(&args, "--preflight-wt") {
        run_preflight_wt(&config, &store, &wt_id, &doct_outcome)?;
        return Ok(());
    }

    if let Some(wt_id) = get_arg_value(&args, "--close-prepare") {
        run_pre_sign_audit(&config, &store, &wt_id, &doct_outcome)?;
        return Ok(());
    }

    if let Some(wt_id) = get_arg_value(&args, "--cicd-verify") {
        dispatch_cicd_verify_command(&config, &store, &wt_id, doct_outcome.overall_pass)?;
        return Ok(());
    }

    if let Some(wt_id) = get_arg_value(&args, "--complete-seal") {
        run_complete_seal(&config, &store, &wt_id, &doct_outcome, &args)?;
        return Ok(());
    }

    if let Some(wt_id) = get_arg_value(&args, "--pipeline") {
        run_pipeline(&config, &store, &wt_id, &doct_outcome, &args)?;
        return Ok(());
    }

    if try_handle_fast_cli_command(&config, &store, &args)? {
        return Ok(());
    }

    // 6. Default Doct report presentation & fail-closed exit code 2 on Living Doct violations
    print_doct_report_summary(&config.repo, &doct_outcome.report);
    if !doct_outcome.violations.is_empty() {
        println!(
            "\n🚨 [AGENT_DOCT_ACTION_REQUIRED] THE FOLLOWING ITEMS MUST BE RESOLVED BY THE AGENT:"
        );
        for (i, d) in doct_outcome.violations.iter().enumerate() {
            println!("\n{}. {}", i + 1, d);
        }
        println!("\n👉 AFTER FIXING THE ABOVE, RUN:");
        println!("   D:\\harness-flow\\harness-rust.cmd --sync --verify");
        println!(
            "================================================================================"
        );
        println!("🛑 [INTERACTIVE_HALT_GATE: RED LINE 3 - LIVING DOCT VIOLATION]");
        println!("   Living Doct violation detected. Stop trial-and-error renaming.");
        println!(
            "   Action: HALT immediately. Analyze root cause and present 2 structural/naming options."
        );
        println!("   Exit Code: 2 (AWAITING_OWNER_INPUT)");
        println!(
            "================================================================================"
        );
        std::process::exit(EXIT_AWAITING_OWNER_INPUT);
    }

    println!("✅ LIVING DOCT ATLAS & AEROSPACE RTM ARE 100% SYNCHRONIZED (ZERO BROKEN LINKS).");
    println!("================================================================================");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_thin_cli_shell_doct_and_cicd_parity() -> Result<()> {
        assert!(cli_requires_doct_scan(&["bin".to_string()]));
        assert!(cli_requires_doct_scan(&[
            "bin".to_string(),
            "--complete-seal".to_string(),
            "WT-39".to_string()
        ]));
        assert!(cli_requires_doct_scan(&[
            "bin".to_string(),
            "--close-prepare".to_string(),
            "WT-39".to_string()
        ]));
        assert!(!cli_requires_doct_scan(&[
            "bin".to_string(),
            "--wt-status".to_string()
        ]));
        assert!(!cli_requires_doct_scan(&[
            "bin".to_string(),
            "--owner-sign".to_string(),
            "WT-39".to_string()
        ]));
        assert!(!cli_requires_doct_scan(&[
            "bin".to_string(),
            "--freeze-tests".to_string(),
            "WT-56".to_string()
        ]));
        for learning_flag in [
            "--score-learning",
            "export-ledger",
            "--export-ledger",
            "--log-defect",
            "--graduate-lessons",
            "--mark-lesson-graduated",
            "--sync-lessons",
        ] {
            assert!(!cli_requires_doct_scan(&[
                "bin".to_string(),
                learning_flag.to_string()
            ]));
        }
        assert!(is_cicd_status_passed(REMOTE_CI_PASSED_STATUS));
        assert!(!is_cicd_status_passed(
            "LOCAL_GATES_PASSED_AWAITING_REMOTE_CI"
        ));

        // Dispatch-level verification that all 6 learning commands route through try_dispatch_fast_paths
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("wt60a_main_{}_{ns}", std::process::id()));
        let hf_root = tmp.join("harness-flow");
        std::fs::create_dir_all(hf_root.join("docs/traces"))?;
        std::fs::create_dir_all(hf_root.join("docs/reports"))?;
        std::fs::write(
            hf_root.join("docs/traces/HARNESS_OS_LESSONS_LEDGER.md"),
            "# L\n| **`HL-001`** | `ALL` | Nguyên nhân: lỗi `main.rs` | Luôn kiểm tra `main.rs` |\n",
        )?;
        std::fs::write(
            hf_root.join("docs/traces/TRACE_WT60A.md"),
            "# T\n## [LESSON_CANDIDATES]\n## [HARNESS_ESCALATION]\n- NONE\n",
        )?;
        std::fs::write(
            hf_root.join("docs/reports/migration_audit_summary.json"),
            r#"{"tier3_verified_files_count":19}"#,
        )?;
        std::fs::write(
            hf_root.join("docs/reports/watchdog_cognitive_report_wt60a.json"),
            r#"{"c_h_score":0.12}"#,
        )?;
        let repo = nautilus_rust_harness::config::RepoContext {
            repo_root: hf_root.clone(),
            main_root: hf_root.clone(),
            project_id: "harness-flow".to_string(),
            is_harness_flow: true,
            is_worktree: false,
            legacy_python_root: tmp.join("nautilus-v2"),
            harness_flow_root: hf_root.clone(),
            nautilus_rust_root: tmp.join("nautilus-rust-v2"),
            vault_root: tmp.join("vault"),
        };
        let cfg = HarnessRuntimeConfig {
            repo,
            pg: nautilus_rust_harness::config::PgConnectionConfig::from_env(),
            state_backend: nautilus_rust_harness::config::StateBackend::FileOnly,
            config_errors: Vec::new(),
        };
        let store = StateStore::new(&cfg);
        store.save_cards(&[nautilus_rust_harness::domain::WorktreeHarnessCardState {
            wt_id: "WT-60A".to_string(),
            project_id: "harness-flow".to_string(),
            ..Default::default()
        }])?;
        assert!(!try_dispatch_fast_paths(
            &cfg,
            &store,
            &["bin".into(), "--sync".into()]
        )?);
        assert!(try_dispatch_fast_paths(
            &cfg,
            &store,
            &["bin".into(), "--score-learning".into()]
        )?);
        assert!(
            hf_root
                .join("docs/reports/harness_learning_scorecard.json")
                .is_file()
        );
        assert!(try_dispatch_fast_paths(
            &cfg,
            &store,
            &[
                "bin".into(),
                "--log-defect".into(),
                "WT-60A".into(),
                "--symptom".into(),
                "[TEST_MAIN]".into(),
            ]
        )?);
        assert!(
            hf_root
                .join("docs/reports/defect_and_bug_registry.json")
                .is_file()
        );
        assert!(try_dispatch_fast_paths(
            &cfg,
            &store,
            &["bin".into(), "--graduate-lessons".into()]
        )?);
        assert!(
            hf_root
                .join("docs/reports/rule_graduation_candidates.json")
                .is_file()
        );
        assert!(try_dispatch_fast_paths(
            &cfg,
            &store,
            &["bin".into(), "--sync-lessons".into(), "WT-60A".into()]
        )?);
        let Err(exp_err) =
            try_dispatch_fast_paths(&cfg, &store, &["bin".into(), "--export-ledger".into()])
        else {
            anyhow::bail!("Expected EXPORT_LEDGER_FILE_ONLY error");
        };
        assert!(exp_err.to_string().contains("EXPORT_LEDGER_FILE_ONLY"));
        let Err(grad_err) = try_dispatch_fast_paths(
            &cfg,
            &store,
            &[
                "bin".into(),
                "--mark-lesson-graduated".into(),
                "HL-001".into(),
                "--rule-id".into(),
                "GRAD-X".into(),
            ],
        ) else {
            anyhow::bail!("Expected GRADUATE_FILE_ONLY error");
        };
        assert!(grad_err.to_string().contains("GRADUATE_FILE_ONLY"));
        std::fs::remove_dir_all(&tmp)?;
        Ok(())
    }
}
