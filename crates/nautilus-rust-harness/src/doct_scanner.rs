//! @module: NAUTILUS_RUST_NODE
//! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Living Architecture Doct AST scanner, DO-178C tier evaluator, RepoContext-parameterized Markdown/Mermaid generator, and Markdown link verifier/healer
//! @q2_coupling: Upstream(main.rs, lifecycle.rs) -> Downstream(config::RepoContext, vault_crypto::compute_fnv1a64_hex, archify_html_compiler::sync_archify_interactive_atlas, docs/architecture/*)
//! @q3_bounds: Zero hardcoded repo paths; 8/8 @doct tags required; Atlas <= 48,000 B; Dossiers <= 45,000 B; c_h_score finite in [0.0, 100.0]
//! @q4_test: crates/nautilus-rust-harness/src/doct_scanner.rs::test_run_doct_sync_and_verify_outcome_metrics

use crate::architecture_db_sync::{self, PreparedArchitectureSsot};
use crate::config::{HarnessRuntimeConfig, RepoContext, detect_project_id};
use crate::git_worktree::resolve_main_root;
use crate::vault_crypto::compute_fnv1a64_hex;
use anyhow::{Context, Result};
use harness_core_pure::architecture_ssot::{
    ArchitectureEdge, ArchitectureNode, render_topology_mermaid_td,
};
use harness_core_pure::halt_gate_rules::line_contains_test_assertion_macro;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Mandatory architectural metadata tags required at the top of every `.rs` source file.
pub const REQUIRED_FILE_TAGS: [&str; 8] = [
    "@module",
    "@pillar",
    "@icd_layers",
    "@python_origin",
    "@q1_owner",
    "@q2_coupling",
    "@q3_bounds",
    "@q4_test",
];

/// Allowed top-level directories at the root of governed repositories.
pub const ALLOWED_ROOT_DIRS: [&str; 18] = [
    "crates",
    "configs",
    "sql",
    "data",
    "docs",
    ".git",
    ".github",
    ".githooks",
    ".cargo",
    ".config",
    ".codegraph",
    ".cloud-harness",
    ".agents",
    ".harness",
    ".nautilus-engineering",
    ".worktrees",
    "graphify-out",
    "target",
];

/// Allowed canonical subdirectories inside `docs/`.
pub const ALLOWED_DOCS_SUBDIRS: [&str; 6] = [
    "architecture",
    "specs",
    "plans",
    "decisions",
    "traces",
    "reports",
];

/// Extracted metadata for a single public Rust symbol (`pub struct`, `pub enum`, `pub fn`, `pub const`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolMetadata {
    /// Kind of Rust item (`struct`, `enum`, `fn`, `const`).
    pub kind: String,
    /// Identifier of the public symbol.
    pub name: String,
    /// 1-based line number where the symbol is declared.
    pub line: usize,
    /// Summary extracted from the preceding `///` doc comments.
    pub doc_summary: String,
    /// True when declared inside an `impl` or `trait` block (associated method/const/type), false for top-level items.
    #[serde(default)]
    pub is_associated_item: bool,
}

/// Physical evidence extracted directly from a legacy Python file in `legacy_python_root`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyPythonOriginEvidence {
    /// Relative path in the legacy Python baseline repository.
    pub legacy_rel_path: String,
    /// Whether the file or directory physically exists on disk in `legacy_python_root`.
    pub exists_on_disk: bool,
    /// Total line count of the legacy Python file.
    pub legacy_loc: usize,
    /// Deterministic 64-bit FNV-1a checksum of the legacy Python file content.
    pub fnv1a64_hex: String,
    /// Extracted `class` and `def` names found in the legacy Python file.
    pub extracted_python_symbols: Vec<String>,
}

/// Extracted architectural Doct & DO-178C RTM record for a single `.rs` source file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustFileDoctRecord {
    /// Relative path from repository root using forward slashes.
    pub rel_path: String,
    /// Canonical taxonomy scope (`SHARED`, `STRATEGY_V7`, `STRATEGY_V11`, `CRATE_ROOT`, `NODE_AUDITOR`).
    pub taxonomy_scope: String,
    /// Total line count of the source file.
    pub total_lines: usize,
    /// Executable Rust code lines (excluding blank lines and `//` comments).
    pub executable_code_lines: usize,
    /// Count of explicit safety/fail-closed guard expressions (`.is_finite()`, `Result<`, `Err(`, `Rejected`).
    pub safety_guard_count: usize,
    /// Count of forbidden stub markers detected in the source file.
    pub stub_violation_count: usize,
    /// Verified protecting test path and function name from `@q4_test`.
    pub protecting_test_target: String,
    /// Number of `assert!` / `assert_eq!` statements inside the protecting test file.
    pub test_assertion_count: usize,
    /// Machine-calculated NASA TRL / DO-178C maturity tier (`TIER_1_SKELETON_BASELINE`, `TIER_2_PORTED_LOGIC`, `TIER_3_PRODUCTION_VERIFIED`).
    pub maturity_tier: String,
    /// Physical evidence extracted from `legacy_python_root` for each `@python_origin` entry.
    pub legacy_origins_evidence: Vec<LegacyPythonOriginEvidence>,
    /// Parsed `//! @tag: value` header map.
    pub tags: BTreeMap<String, String>,
    /// Public symbols discovered in this file.
    pub symbols: Vec<SymbolMetadata>,
    /// Unit test function names (`#[test]`) discovered directly in this file.
    pub unit_tests: Vec<String>,
}

/// Complete machine-readable status report emitted to `docs/architecture/living_atlas_status.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LivingAtlasStatusReport {
    /// Repository root path formatted with forward slashes.
    pub repository_root: String,
    /// Execution duration in milliseconds.
    pub elapsed_ms: u128,
    /// Total `.rs` files scanned in `crates/`.
    pub rust_files_scanned: usize,
    /// Total public symbols indexed across `crates/`.
    pub public_symbols_indexed: usize,
    /// Total configuration files in `configs/`.
    pub config_files_count: usize,
    /// Total SQL schema files in `sql/`.
    pub sql_files_count: usize,
    /// Total Markdown hyperlinks verified across all 6 subfolders of `docs/`.
    pub markdown_links_verified: usize,
    /// Number of line anchors automatically healed during `--sync`.
    pub anchors_auto_healed: usize,
    /// Count of files at `TIER_3_PRODUCTION_VERIFIED`.
    pub tier3_verified_files_count: usize,
    /// Count of files at `TIER_2_PORTED_LOGIC`.
    pub tier2_ported_files_count: usize,
    /// Count of files at `TIER_1_SKELETON_BASELINE`.
    pub tier1_skeleton_files_count: usize,
    /// Observed Git `HEAD` commit SHA bound to the Living Atlas metadata block (`SPEC_WT75A`).
    #[serde(default)]
    pub atlas_commit_sha: Option<String>,
    /// Whether `.codegraph/codegraph.db` was observed fresh relative to `HEAD` (`SPEC_WT75A`).
    #[serde(default)]
    pub codegraph_fresh: Option<bool>,
    /// Commit SHA recorded in `graphify-out/GRAPH_REPORT.md` (`SPEC_WT75A`).
    #[serde(default)]
    pub graphify_commit_sha: Option<String>,
    /// Count of active database tables, views, and materialized views indexed (`SPEC_WT75A`).
    #[serde(default)]
    pub active_db_objects_count: usize,
    /// Count of archived, superseded, or dropped tombstone nodes (`SPEC_WT75A`).
    #[serde(default)]
    pub archived_tombstones_count: usize,
    /// Actionable directives emitted for the AI Agent if any rule is violated.
    pub agent_directives: Vec<String>,
    /// Overall gate verdict (`PASS`, `FAIL_AGENT_ACTION_REQUIRED`, or `UNVERIFIED_RUN_WITH_VERIFY`).
    pub overall_status: String,
    /// Per-file indexed records.
    pub files: Vec<RustFileDoctRecord>,
}

/// Unified Living Doct scan outcome returned to `lifecycle.rs` and `main.rs` with real Tier-3 and `C_h` metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctScanOutcome {
    /// Number of scanned non-test `.rs` files classified as `TIER_3_PRODUCTION_VERIFIED`.
    pub verified_tier3_files: usize,
    /// Total scanned non-test `.rs` files under `crates/`.
    pub total_rust_files: usize,
    /// Real cognitive health / compliance score (`c_h_score` from watchdog report if present, or violation ratio in `[0.0, 1.0]`).
    pub c_h_score: f64,
    /// Whether zero Living Doct violations were found (and link verification passed when enabled).
    pub overall_pass: bool,
    /// Number of broken or stale Markdown links detected across `docs/`.
    pub broken_links_count: usize,
    /// Full list of actionable Living Doct violation directives.
    pub violations: Vec<String>,
    /// Scanned per-file Doct records for downstream worktree maturity filtering.
    pub records: Vec<RustFileDoctRecord>,
    /// Complete Living Atlas status report generated by the scan.
    pub report: LivingAtlasStatusReport,
}

/// Type alias preserving compatibility with callers expecting `DoctScanSummary`.
pub type DoctScanSummary = DoctScanOutcome;

/// Returns `true` when CLI arguments authorize persisting Living Doct JSON/Markdown/HTML reports (`--sync` or default empty invocation).
pub fn should_persist_doct_reports(args: &[String]) -> bool {
    args.len() <= 1 || args.iter().any(|a| a == "--sync")
}

/// Returns `true` when CLI arguments require verifying Markdown links across `docs/`.
pub fn should_verify_doct_links(args: &[String]) -> bool {
    args.len() <= 1
        || args.iter().any(|a| {
            matches!(
                a.as_str(),
                "--verify"
                    | "--sync"
                    | "--close-prepare"
                    | "--pipeline"
                    | "--cicd-verify"
                    | "--complete-seal"
            )
        })
}

/// Executes the full Living Architecture Doct scan, optional Atlas/Dossier/Archify sync, and optional Markdown link verification/healing.
/// Bounds: `c_h_score` is guaranteed finite and clamped to `[0.0, 100.0]`; fails closed on unreadable files or JSON write failures.
pub fn run_doct_sync_and_verify(
    repo_ctx: &RepoContext,
    args: &[String],
    persist_reports: bool,
    verify_links: bool,
) -> Result<DoctScanOutcome> {
    let start = Instant::now();
    let do_sync = should_persist_doct_reports(args) && persist_reports;
    let crates_dir = repo_ctx.repo_root.join("crates");
    let configs_dir = repo_ctx.repo_root.join("configs");
    let sql_dir = repo_ctx.repo_root.join("sql");
    let docs_dir = repo_ctx.repo_root.join("docs");
    let arch_docs_dir = docs_dir.join("architecture");
    let reports_dir = docs_dir.join("reports");

    if do_sync {
        for sub in ALLOWED_DOCS_SUBDIRS {
            fs::create_dir_all(docs_dir.join(sub))?;
        }
    }

    let mut directives = Vec::new();
    verify_workspace_directory_and_file_placement(repo_ctx, &mut directives)?;
    let (always_on_tokens, _crate_rules_count, _lazy_skills_count, context_budget_md) =
        audit_context_and_skill_taxonomy(repo_ctx, &mut directives)?;
    crate::quality_audit::audit_code_hygiene_and_safety_boundaries(
        &repo_ctx.repo_root,
        &mut directives,
    )?;
    if !repo_ctx.is_harness_flow {
        crate::quality_audit::audit_observability_telemetry(&repo_ctx.repo_root, &mut directives)?;
    }

    let mut rs_files = Vec::new();
    collect_files_with_ext(&crates_dir, "rs", &mut rs_files)?;

    let mut cfg_files = Vec::new();
    collect_files_with_ext(&configs_dir, "json", &mut cfg_files)?;
    collect_files_with_ext(&configs_dir, "yaml", &mut cfg_files)?;

    let mut sql_files = Vec::new();
    collect_files_with_ext(&sql_dir, "sql", &mut sql_files)?;

    let mut records = Vec::new();
    let mut total_symbols = 0usize;

    for f in &rs_files {
        let rel = f
            .strip_prefix(&repo_ctx.repo_root)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") {
            continue;
        }
        let rec = parse_rust_file(repo_ctx, f, &mut directives)?;
        total_symbols += rec.symbols.len();
        records.push(rec);
    }

    let inv_manifest = crate::universal_gates::load_repo_invariant_manifest(&repo_ctx.repo_root)
        .ok()
        .flatten()
        .map(|(_, m)| m);
    for dup in
        crate::semantic_gates::audit_global_ssot_symbol_uniqueness(&records, inv_manifest.as_ref())
    {
        directives.push(dup.message);
    }

    let tier3_count = records
        .iter()
        .filter(|r| r.maturity_tier == "TIER_3_PRODUCTION_VERIFIED")
        .count();
    let tier2_count = records
        .iter()
        .filter(|r| r.maturity_tier == "TIER_2_PORTED_LOGIC")
        .count();
    let tier1_count = records
        .iter()
        .filter(|r| r.maturity_tier == "TIER_1_SKELETON_BASELINE")
        .count();

    let ssot = if do_sync || repo_ctx.repo_root.join(".git").exists() {
        Some(architecture_db_sync::prepare_architecture_ssot(
            repo_ctx, args, &records, &cfg_files, &sql_files,
        )?)
    } else {
        None
    };

    if do_sync {
        let ssot_ref = ssot.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "[ARCHITECTURE_SSOT_UNINITIALIZED] Architecture SSOT missing during --sync"
            )
        })?;
        sync_architecture_markdown_and_ssot(
            repo_ctx,
            &arch_docs_dir,
            &records,
            &context_budget_md,
            ssot_ref,
        )?;
        let runtime_cfg = HarnessRuntimeConfig::for_repo_root(repo_ctx.repo_root.clone());
        architecture_db_sync::sync_architecture_ssot_snapshot(
            repo_ctx,
            runtime_cfg.state_backend,
            &runtime_cfg.pg,
            &ssot_ref.snapshot,
        )?;
    }

    let canonical_repo_root_str = repo_ctx.display_root_uri();

    if persist_reports {
        let pre_report = LivingAtlasStatusReport {
            repository_root: canonical_repo_root_str.clone(),
            elapsed_ms: 0,
            rust_files_scanned: records.len(),
            public_symbols_indexed: total_symbols,
            config_files_count: cfg_files.len(),
            sql_files_count: sql_files.len(),
            markdown_links_verified: 0,
            anchors_auto_healed: 0,
            tier3_verified_files_count: tier3_count,
            tier2_ported_files_count: tier2_count,
            tier1_skeleton_files_count: tier1_count,
            atlas_commit_sha: ssot
                .as_ref()
                .and_then(|s| s.atlas_meta.freshness.head_commit_sha.clone()),
            codegraph_fresh: ssot
                .as_ref()
                .and_then(|s| s.atlas_meta.freshness.codegraph_fresh),
            graphify_commit_sha: ssot
                .as_ref()
                .and_then(|s| s.atlas_meta.freshness.graphify_commit_sha.clone()),
            active_db_objects_count: ssot.as_ref().map_or(0, |s| s.active_db_objects_count),
            archived_tombstones_count: ssot.as_ref().map_or(0, |s| s.archived_tombstones_count),
            agent_directives: Vec::new(),
            overall_status: "PASS".to_string(),
            files: records.clone(),
        };
        write_doct_status_reports(&arch_docs_dir, &reports_dir, &pre_report)?;
        if do_sync {
            crate::archify_html_compiler::sync_archify_interactive_atlas(
                &repo_ctx.repo_root,
                &records,
                &cfg_files,
                &sql_files,
                always_on_tokens,
                0,
            )
            .context("Archify HTML pre-sync failed")?;
        }
    }

    let mut md_files = Vec::new();
    collect_files_with_ext(&docs_dir, "md", &mut md_files)?;

    let (links_verified, anchors_healed) = if verify_links {
        let res = verify_and_heal_markdown_links(
            repo_ctx,
            &md_files,
            &records,
            do_sync,
            &mut directives,
        )?;
        verify_atlas_and_dossier_size_limits(&arch_docs_dir, &mut directives);
        res
    } else {
        (0, 0)
    };

    let broken_links_count = directives
        .iter()
        .filter(|d| {
            d.contains("[BROKEN_FILE_LINK]")
                || d.contains("[STALE_LEGACY_REPO_LINK]")
                || d.contains("[WORKTREE_URI_LEAK]")
                || d.contains("[OUT_OF_BOUNDS_LINE_ANCHOR]")
        })
        .count();

    let elapsed_ms = start.elapsed().as_millis();
    let overall_pass = directives.is_empty() && verify_links;
    let overall_status = if !directives.is_empty() {
        "FAIL_AGENT_ACTION_REQUIRED".to_string()
    } else if verify_links {
        "PASS".to_string()
    } else {
        "UNVERIFIED_RUN_WITH_VERIFY".to_string()
    };

    let report = LivingAtlasStatusReport {
        repository_root: canonical_repo_root_str,
        elapsed_ms,
        rust_files_scanned: records.len(),
        public_symbols_indexed: total_symbols,
        config_files_count: cfg_files.len(),
        sql_files_count: sql_files.len(),
        markdown_links_verified: links_verified,
        anchors_auto_healed: anchors_healed,
        tier3_verified_files_count: tier3_count,
        tier2_ported_files_count: tier2_count,
        tier1_skeleton_files_count: tier1_count,
        atlas_commit_sha: ssot
            .as_ref()
            .and_then(|s| s.atlas_meta.freshness.head_commit_sha.clone()),
        codegraph_fresh: ssot
            .as_ref()
            .and_then(|s| s.atlas_meta.freshness.codegraph_fresh),
        graphify_commit_sha: ssot
            .as_ref()
            .and_then(|s| s.atlas_meta.freshness.graphify_commit_sha.clone()),
        active_db_objects_count: ssot.as_ref().map_or(0, |s| s.active_db_objects_count),
        archived_tombstones_count: ssot.as_ref().map_or(0, |s| s.archived_tombstones_count),
        agent_directives: directives.clone(),
        overall_status,
        files: records.clone(),
    };

    if persist_reports {
        write_doct_status_reports(&arch_docs_dir, &reports_dir, &report)?;
    }

    if do_sync {
        crate::archify_html_compiler::sync_archify_interactive_atlas(
            &repo_ctx.repo_root,
            &report.files,
            &cfg_files,
            &sql_files,
            always_on_tokens,
            links_verified,
        )
        .context("Archify HTML sync failed")?;
    }

    let c_h_score = resolve_effective_ch_score(repo_ctx, args, &records, &directives);

    Ok(DoctScanOutcome {
        verified_tier3_files: tier3_count,
        total_rust_files: records.len(),
        c_h_score,
        overall_pass,
        broken_links_count,
        violations: directives,
        records,
        report,
    })
}

/// Prints a concise human-readable Living Architecture Doct audit summary to stdout/stderr.
pub fn print_doct_report_summary(repo_ctx: &RepoContext, report: &LivingAtlasStatusReport) {
    println!("================================================================================");
    println!(
        "{} LIVING ARCHITECTURE DOCT & AEROSPACE RTM AUDITOR",
        repo_ctx.project_id.to_ascii_uppercase()
    );
    println!("================================================================================");
    println!(
        "Rust Source Files Indexed : {} (Public Symbols: {})",
        report.rust_files_scanned, report.public_symbols_indexed
    );
    println!(
        "Maturity Tiers (Machine)  : {} Tier-3 Verified | {} Tier-2 Ported | {} Tier-1 Skeleton",
        report.tier3_verified_files_count,
        report.tier2_ported_files_count,
        report.tier1_skeleton_files_count
    );
    println!(
        "Static Configs & SQL Files: {} configs | {} SQL schemas",
        report.config_files_count, report.sql_files_count
    );
    println!(
        "Markdown Links Verified   : {} (Auto-Healed: {})",
        report.markdown_links_verified, report.anchors_auto_healed
    );
    println!("Overall Gate Status       : {}", report.overall_status);
    if !report.agent_directives.is_empty() {
        eprintln!(
            "--------------------------------------------------------------------------------"
        );
        eprintln!(
            "ACTIONABLE AGENT DIRECTIVES ({}):",
            report.agent_directives.len()
        );
        for d in &report.agent_directives {
            eprintln!("• {d}");
        }
    }
    println!("================================================================================");
}

fn write_doct_status_reports(
    arch_docs_dir: &Path,
    reports_dir: &Path,
    report: &LivingAtlasStatusReport,
) -> Result<()> {
    let mut persisted = report.clone();
    persisted.elapsed_ms = 0;
    let serialized = serde_json::to_string_pretty(&persisted)?;
    if arch_docs_dir.exists() {
        fs::write(arch_docs_dir.join("living_atlas_status.json"), &serialized)?;
    }
    if reports_dir.exists() {
        fs::write(
            reports_dir.join("migration_audit_summary.json"),
            &serialized,
        )?;
    }
    Ok(())
}

fn sync_architecture_markdown_and_ssot(
    repo_ctx: &RepoContext,
    arch_docs_dir: &Path,
    records: &[RustFileDoctRecord],
    context_budget_md: &str,
    ssot: &PreparedArchitectureSsot,
) -> Result<()> {
    let master_atlas = arch_docs_dir.join("00_MASTER_LIVING_ARCHITECTURE_ATLAS.md");
    let parity_map = arch_docs_dir.join("01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md");
    let ssot_doc = arch_docs_dir.join("03_MASTER_PORTING_AND_OPTIMIZATION_SSOT.md");
    let context_doc = arch_docs_dir.join("04_CONTEXT_ROUTING_AND_SKILL_TAXONOMY_SSOT.md");
    let taxonomy_guide = arch_docs_dir.join("05_SHARED_V7_V11_TAXONOMY_AND_NAMING_GUIDE.md");

    let top_mermaid =
        build_master_topology_mermaid(repo_ctx, &ssot.snapshot.nodes, &ssot.snapshot.edges);
    let inventory_md = if repo_ctx.is_harness_flow {
        let base_url = format!(
            "file:///{}",
            repo_ctx.display_root_uri().trim_end_matches('/')
        );
        build_auto_inventory_markdown_with_root(records, &base_url)
    } else {
        build_master_atlas_sitemap_markdown(repo_ctx, records)
    };
    let mindmap_md = build_auto_mindmap_mermaid(repo_ctx, records);
    let par_md = build_auto_parity_markdown(repo_ctx, records);
    let ssot_md = build_auto_migration_ssot_markdown(repo_ctx, records);

    architecture_db_sync::sync_master_atlas_4_markers(
        &master_atlas,
        &ssot.snapshot,
        &ssot.atlas_meta,
        &top_mermaid,
        &inventory_md,
    )?;
    replace_auto_block_in_file(
        &taxonomy_guide,
        "<!-- AUTO-GENERATED-MINDMAP-AS-CODE:START -->",
        "<!-- AUTO-GENERATED-MINDMAP-AS-CODE:END -->",
        &mindmap_md,
    )?;
    replace_auto_block_in_file(
        &parity_map,
        "<!-- AUTO-GENERATED-PARITY:START -->",
        "<!-- AUTO-GENERATED-PARITY:END -->",
        &par_md,
    )?;
    replace_auto_block_in_file(
        &ssot_doc,
        "<!-- AUTO-GENERATED-MIGRATION-SSOT:START -->",
        "<!-- AUTO-GENERATED-MIGRATION-SSOT:END -->",
        &ssot_md,
    )?;
    replace_auto_block_in_file(
        &context_doc,
        "<!-- BEGIN_AUTO_CONTEXT_BUDGET_TABLE -->",
        "<!-- END_AUTO_CONTEXT_BUDGET_TABLE -->",
        context_budget_md,
    )?;

    const DOSSIERS: [(&str, &str); 7] = [
        ("crates/common-icd/", "COMMON_ICD_DOSSIER.md"),
        (
            "crates/module-a-data-plane/",
            "MODULE_A_DATA_PLANE_DOSSIER.md",
        ),
        (
            "crates/module-b-strategy-core/",
            "MODULE_B_STRATEGY_CORE_DOSSIER.md",
        ),
        (
            "crates/module-c-learning-loop/",
            "MODULE_C_LEARNING_LOOP_DOSSIER.md",
        ),
        (
            "crates/module-d-telemetry/",
            "MODULE_D_TELEMETRY_DOSSIER.md",
        ),
        (
            "crates/module-e-risk-recon/",
            "MODULE_E_RISK_RECON_DOSSIER.md",
        ),
        (
            "crates/nautilus-rust-node/",
            "MASTER_SYSTEM_ASSEMBLY_DOSSIER.md",
        ),
    ];
    let dossiers_dir = arch_docs_dir.join("dossiers");
    for (prefix, fname) in DOSSIERS {
        let dossier_file = dossiers_dir.join(fname);
        if dossier_file.exists() {
            let scoped_inv = build_scoped_inventory_markdown_for_root(repo_ctx, records, prefix);
            replace_auto_block_in_file(
                &dossier_file,
                "<!-- AUTO-GENERATED-DOCT-INVENTORY:START -->",
                "<!-- AUTO-GENERATED-DOCT-INVENTORY:END -->",
                &scoped_inv,
            )?;
        }
    }

    let master_assembly = dossiers_dir.join("MASTER_SYSTEM_ASSEMBLY_DOSSIER.md");
    if master_assembly.exists() {
        replace_auto_block_in_file(
            &master_assembly,
            "<!-- AUTO-GENERATED-MINDMAP-AS-CODE:START -->",
            "<!-- AUTO-GENERATED-MINDMAP-AS-CODE:END -->",
            &mindmap_md,
        )?;
    }

    if arch_docs_dir.exists() {
        let ssot_json_path = arch_docs_dir.join("migration_ssot_registry.json");
        fs::write(&ssot_json_path, serde_json::to_string_pretty(records)?)?;
    }

    Ok(())
}

fn resolve_effective_ch_score(
    repo_ctx: &RepoContext,
    args: &[String],
    records: &[RustFileDoctRecord],
    directives: &[String],
) -> f64 {
    for flag in [
        "--complete-seal",
        "--pipeline",
        "--close-prepare",
        "--watchdog-check",
        "--cicd-verify",
    ] {
        if let Some(wt_id) = crate::config::get_arg_value(args, flag) {
            let wt_slug = wt_id.to_ascii_lowercase().replace('-', "");
            let report_path = repo_ctx
                .repo_root
                .join("docs")
                .join("reports")
                .join(format!("watchdog_cognitive_report_{wt_slug}.json"));
            if let Ok(raw) = fs::read_to_string(&report_path)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(score) = val.get("c_h_score").and_then(|v| v.as_f64())
                && score.is_finite()
            {
                return (score.clamp(0.0, 100.0) * 10_000.0).round() / 10_000.0;
            }
        }
    }

    if directives.is_empty() {
        0.0
    } else {
        let denom = records.len().max(1) as f64;
        let ratio = (directives.len() as f64 / denom).clamp(0.0, 1.0);
        (ratio * 10_000.0).round() / 10_000.0
    }
}

/// Recursively collects all files matching a given extension under `dir`.
fn collect_files_with_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_files_with_ext(&path, ext, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(path);
        }
    }
    Ok(())
}

/// Audits the physical directory layout against the 12-Category Placement Rule.
fn verify_workspace_directory_and_file_placement(
    repo_ctx: &RepoContext,
    directives: &mut Vec<String>,
) -> Result<()> {
    let repo_root = &repo_ctx.repo_root;
    if !repo_ctx.is_harness_flow {
        let allowed_root: BTreeSet<&str> = ALLOWED_ROOT_DIRS.iter().copied().collect();
        for entry in fs::read_dir(repo_root)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !allowed_root.contains(name.as_str()) {
                    directives.push(format!(
                        "[FORBIDDEN_ROOT_DIRECTORY] Directory `{name}/` at repository root violates the 5-Folder Clean-Slate Invariant.\n  \
                         👉 AGENT ACTION: Move reports into `docs/reports/`, integration tests into `crates/<crate>/tests/`, specs into `docs/specs/`, plans into `docs/plans/`, and delete `{name}/`."
                    ));
                }
            }
        }
    }

    let docs_dir = repo_root.join("docs");
    if docs_dir.exists() {
        let allowed_docs: BTreeSet<&str> = ALLOWED_DOCS_SUBDIRS.iter().copied().collect();
        for entry in fs::read_dir(&docs_dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if !allowed_docs.contains(name.as_str()) {
                    directives.push(format!(
                        "[INVALID_DOCS_SUBFOLDER] Subdirectory `docs/{name}/` is not one of the 6 canonical `docs/` folders (`architecture`, `specs`, `plans`, `decisions`, `traces`, `reports`).\n  \
                         👉 AGENT ACTION: Move files from `docs/{name}/` into the appropriate canonical subfolder under `docs/`."
                    ));
                }
            } else {
                directives.push(format!(
                    "[STRAY_FILE_IN_DOCS_ROOT] File `docs/{name}` must be placed inside one of the 6 subfolders (`docs/architecture/`, `docs/specs/`, `docs/plans/`, `docs/decisions/`, `docs/traces/`, or `docs/reports/`).\n  \
                     👉 AGENT ACTION: Move `docs/{name}` into its canonical subfolder."
                ));
            }
        }
    }

    let configs_dir = repo_root.join("configs");
    if configs_dir.exists()
        && !repo_ctx.is_harness_flow
        && repo_ctx.project_id == "nautilus-rust-v2"
    {
        let allowed_configs: BTreeSet<&str> =
            ["symbols", "gates", "calibration", "universe", "telemetry"]
                .into_iter()
                .collect();
        for entry in fs::read_dir(&configs_dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() && !allowed_configs.contains(name.as_str()) {
                directives.push(format!(
                    "[FORBIDDEN_CONFIGS_SUBFOLDER] Subdirectory `configs/{name}/` violates the 5-Subfolder Config Invariant (`symbols`, `gates`, `calibration`, `universe`, `telemetry`). Harness runtime locks belong in `.agents/harness_runtime_lock.json`, never inside `configs/`.\n  \
                     👉 AGENT ACTION: Delete `configs/{name}/`."
                ));
            }
        }
    }

    let mut all_rs = Vec::new();
    collect_files_with_ext(&repo_root.join("crates"), "rs", &mut all_rs)?;
    for rs_path in all_rs {
        let rel = rs_path
            .strip_prefix(repo_root)
            .unwrap_or(&rs_path)
            .to_string_lossy()
            .replace('\\', "/");
        let file_name = rs_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();

        if rel.contains("/src/")
            && (file_name.starts_with("test_") || file_name.ends_with("_test.rs"))
        {
            directives.push(format!(
                "[MISPLACED_TEST_FILE_IN_SRC] File `{rel}` is a standalone test file placed inside `src/`.\n  \
                 👉 AGENT ACTION: Move integration tests to `crates/<crate>/tests/{file_name}` or embed unit tests inside `#[cfg(test)] mod tests` at the bottom of the module file."
            ));
        }

        for bad_suffix in ["_v2.rs", "_new.rs", "_temp.rs", "_copy.rs", "_old.rs"] {
            if file_name.ends_with(bad_suffix) {
                directives.push(format!(
                    "[FORBIDDEN_JUNK_FILE_NAME] File `{rel}` uses forbidden suffix `{bad_suffix}`.\n  \
                     👉 AGENT ACTION: Rename or merge `{rel}` into the canonical module file as specified in `docs/specs/SPEC_01_MASTER_34_FILES_PORTING_CONTRACT.md`."
                ));
            }
        }

        if rel.contains("/src/")
            && file_name != "lib.rs"
            && file_name != "main.rs"
            && file_name != "arch_doc_sync.rs"
            && !rel.starts_with("crates/nautilus-rust-harness/")
            && !rel.starts_with("crates/harness-core-pure/")
        {
            if !file_name.starts_with("shared_") {
                directives.push(format!(
                    "[INVALID_FILE_TAXONOMY_PREFIX] File `{rel}` must start with `shared_` (strategy orchestration belongs only in `main.rs` and `module-b-strategy-core/src/lib.rs`).\n  \
                     👉 AGENT ACTION: Rename `{rel}` according to `docs/architecture/05_SHARED_V7_V11_TAXONOMY_AND_NAMING_GUIDE.md`."
                ));
            }
            if file_name.contains("v7") || file_name.contains("v11") {
                directives.push(format!(
                    "[FORBIDDEN_VERSION_IN_SHARED_FILENAME] File `{rel}` contains hardcoded strategy version (`v7` or `v11`) in its filename.\n  \
                     👉 AGENT ACTION: Remove `v7`/`v11` from `{rel}` so the component can be reused across all future strategies."
                ));
            }
            if rel.starts_with("crates/module-b-strategy-core/src/")
                && !file_name.starts_with("shared_step0")
            {
                directives.push(format!(
                    "[MISSING_PIPELINE_STEP_ORDER_PREFIX] File `{rel}` in `module-b-strategy-core` must declare its Filter/Gate execution order (`shared_step00_..shared_step06_`).\n  \
                     👉 AGENT ACTION: Rename `{rel}` with its canonical `shared_step0X_<function>_(filter|gate).rs` prefix."
                ));
            }
            if rel.starts_with("crates/module-e-risk-recon/src/")
                && !file_name.starts_with("shared_risk_gate0")
            {
                directives.push(format!(
                    "[MISSING_RISK_GATE_ORDER_PREFIX] File `{rel}` in `module-e-risk-recon` must declare its Risk Gate execution order (`shared_risk_gate01_..shared_risk_gate04_`).\n  \
                     👉 AGENT ACTION: Rename `{rel}` with its canonical `shared_risk_gate0X_<function>.rs` prefix."
                ));
            }
        }
    }

    verify_nautilus_engineering_baseline(repo_ctx, directives)?;
    Ok(())
}

/// Verifies the Pure-Rust `.nautilus-engineering/` configuration baseline (`REQ-ENG-R01` & `REQ-ENG-R02`).
fn verify_nautilus_engineering_baseline(
    repo_ctx: &RepoContext,
    directives: &mut Vec<String>,
) -> Result<()> {
    if repo_ctx.is_harness_flow {
        return Ok(());
    }
    let repo_root = &repo_ctx.repo_root;
    let required_eng_files = [
        ".nautilus-engineering/tools.toml",
        ".nautilus-engineering/rustfmt.toml",
        ".nautilus-engineering/taplo.toml",
        ".nautilus-engineering/deny.toml",
        ".nautilus-engineering/security-audit.toml",
        ".nautilus-engineering/clippy.toml",
        ".nautilus-engineering/yamllint.yaml",
        ".nautilus-engineering/markdownlint.jsonc",
        ".nautilus-engineering/lock.toml",
        "rust-toolchain.toml",
    ];

    for rel in required_eng_files {
        let full = repo_root.join(rel);
        if !full.exists() {
            directives.push(format!(
                "[MISSING_NAUTILUS_ENGINEERING_BASELINE] Required engineering standard file `{rel}` does NOT exist.\n  \
                 👉 AGENT ACTION: Restore `{rel}` according to `docs/specs/SPEC_NAUTILUS_AGENT_INTENT_AND_ENGINEERING_GATE.md`."
            ));
            continue;
        }
        let content = fs::read_to_string(&full).unwrap_or_default();
        if content.trim().is_empty() {
            directives.push(format!(
                "[EMPTY_NAUTILUS_ENGINEERING_FILE] Engineering standard file `{rel}` is empty.\n  \
                 👉 AGENT ACTION: Populate `{rel}` with the canonical `nautilus_engineering` configuration."
            ));
        }
    }

    let eng_dir = repo_root.join(".nautilus-engineering");
    if eng_dir.exists() {
        let mut py_files = Vec::new();
        collect_files_with_ext(&eng_dir, "py", &mut py_files)?;
        for py in py_files {
            let rel = py
                .strip_prefix(repo_root)
                .unwrap_or(&py)
                .to_string_lossy()
                .replace('\\', "/");
            directives.push(format!(
                "[FORBIDDEN_PYTHON_IN_ENGINEERING_DIR] Found Python script `{rel}` inside `.nautilus-engineering/`.\n  \
                 👉 AGENT ACTION: Delete `{rel}`; `{}` enforces a 100% Pure-Rust (`0 .py`) engineering gate.",
                repo_root.display()
            ));
        }
    }

    Ok(())
}

/// Classifies a Rust file into its canonical pipeline layer and Filter/Gate execution order.
pub fn classify_file_taxonomy_scope(rel_path: &str) -> String {
    let file_name = Path::new(rel_path)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if matches!(
        rel_path,
        "crates/nautilus-rust-node/src/main.rs"
            | "crates/module-b-strategy-core/src/lib.rs"
            | "crates/nautilus-rust-node/src/lib.rs"
    ) {
        return "STRATEGY_MAIN_ORCHESTRATOR".to_string();
    }
    const PREFIX_MAP: [(&str, &str); 11] = [
        ("shared_step00_", "STEP_00_PARAM_LOADER"),
        ("shared_step01_", "STEP_01_LIFECYCLE_FILTER"),
        ("shared_step02_", "STEP_02_MARKET_ENTRY_GATES"),
        ("shared_step03_", "STEP_03_CONFLUENCE_FILTER"),
        ("shared_step04_", "STEP_04_BREAKOUT_TRIGGER_GATE"),
        ("shared_step05_", "STEP_05_POSITION_SIZER_GATE"),
        ("shared_step06_", "STEP_06_EXIT_ROUTER_GATE"),
        ("shared_risk_gate01_", "RISK_GATE_01_DRAWDOWN_BREAKER"),
        ("shared_risk_gate02_", "RISK_GATE_02_PORTFOLIO_GUARD"),
        ("shared_risk_gate03_", "RISK_GATE_03_STOP_LOSS_WAL"),
        ("shared_risk_gate04_", "RISK_GATE_04_EXCHANGE_RECON"),
    ];
    for (prefix, scope) in PREFIX_MAP {
        if file_name.starts_with(prefix) {
            return scope.to_string();
        }
    }
    if file_name.starts_with("shared_") {
        if rel_path.starts_with("crates/common-icd/") {
            return "SHARED_ICD_CONTRACT".to_string();
        }
        if rel_path.starts_with("crates/module-a-data-plane/") {
            return "SHARED_DATA_AND_QUALITY_GATE".to_string();
        }
        if rel_path.starts_with("crates/module-c-learning-loop/") {
            return "SHARED_LEARNING_AND_REGIME_FILTER".to_string();
        }
        if rel_path.starts_with("crates/module-d-telemetry/") {
            return "SHARED_SENSOR_AND_FEED_GATE".to_string();
        }
    }
    if file_name == "lib.rs" {
        "CRATE_ROOT".to_string()
    } else {
        "NODE_AUDITOR".to_string()
    }
}

/// Extracts physical evidence (`exists_on_disk`, `legacy_loc`, `fnv1a64_hex`, `class`/`def` names) from `legacy_python_root`.
fn extract_legacy_python_origins(
    legacy_root: &Path,
    raw_python_origin: &str,
    rel_rs_path: &str,
    directives: &mut Vec<String>,
) -> Vec<LegacyPythonOriginEvidence> {
    let check_disk = legacy_root.exists();
    let mut results = Vec::new();

    for part in raw_python_origin.split(',') {
        let before_paren = part.split('(').next().unwrap_or(part).trim();
        if before_paren.is_empty() {
            continue;
        }
        if before_paren.starts_with("N/A") {
            results.push(LegacyPythonOriginEvidence {
                legacy_rel_path: before_paren.to_string(),
                exists_on_disk: true,
                legacy_loc: 0,
                fnv1a64_hex: "0000000000000000".to_string(),
                extracted_python_symbols: Vec::new(),
            });
            continue;
        }
        let full_path = legacy_root.join(before_paren);
        let exists = full_path.exists();

        if check_disk && !exists {
            directives.push(format!(
                "[BROKEN_PYTHON_ORIGIN_PATH] In `{rel_rs_path}`: `@python_origin` references `{before_paren}`, which does NOT exist in `{}`.\n  \
                 👉 AGENT ACTION: Update `//! @python_origin:` in `{rel_rs_path}` to the exact physical path in `{}`.",
                legacy_root.display(),
                legacy_root.display()
            ));
        }

        let mut legacy_loc = 0usize;
        let mut fnv1a64_hex = "0000000000000000".to_string();
        let mut extracted_symbols = Vec::new();

        if exists
            && full_path.is_file()
            && let Ok(bytes) = fs::read(&full_path)
        {
            fnv1a64_hex = compute_fnv1a64_hex(&bytes);
            let text = String::from_utf8_lossy(&bytes);
            let lines: Vec<&str> = text.lines().collect();
            legacy_loc = lines.len();
            for l in lines {
                let t = l.trim();
                if let Some(rest) = t.strip_prefix("class ") {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if !name.is_empty() {
                        extracted_symbols.push(format!("class {name}"));
                    }
                } else if let Some(rest) = t
                    .strip_prefix("def ")
                    .or_else(|| t.strip_prefix("async def "))
                {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if !name.is_empty() && !name.starts_with("__") {
                        extracted_symbols.push(format!("def {name}"));
                    }
                }
            }
        }

        results.push(LegacyPythonOriginEvidence {
            legacy_rel_path: before_paren.to_string(),
            exists_on_disk: exists,
            legacy_loc,
            fnv1a64_hex,
            extracted_python_symbols: extracted_symbols,
        });
    }

    results
}

/// Verifies that the protecting test declared in `@q4_test` (`path::test_fn_name`) exists and counts its assertions.
fn verify_protecting_test(
    repo_root: &Path,
    rel_rs_path: &str,
    q4_test_raw: &str,
    directives: &mut Vec<String>,
) -> usize {
    let Some((test_file_part, test_fn_part)) = q4_test_raw.split_once("::") else {
        directives.push(format!(
            "[INVALID_Q4_TEST_FORMAT] In `{rel_rs_path}`: `@q4_test` value `{q4_test_raw}` must follow `<relative_file_path>::<test_fn_name>`.\n  \
             👉 AGENT ACTION: Update `//! @q4_test:` in `{rel_rs_path}`."
        ));
        return 0;
    };

    let test_file_rel = test_file_part.trim();
    let test_fn_name = test_fn_part
        .split_whitespace()
        .next()
        .unwrap_or(test_fn_part)
        .trim();
    let full_test_path = repo_root.join(test_file_rel);

    if !full_test_path.exists() {
        directives.push(format!(
            "[MISSING_PROTECTING_TEST_FILE] In `{rel_rs_path}`: `@q4_test` points to non-existent file `{test_file_rel}`.\n  \
             👉 AGENT ACTION: Fix the test file path in `//! @q4_test:` of `{rel_rs_path}`."
        ));
        return 0;
    }

    let Ok(content) = fs::read_to_string(&full_test_path) else {
        return 0;
    };

    let fn_pattern = format!("fn {test_fn_name}");
    if !content.contains(&fn_pattern) {
        directives.push(format!(
            "[MISSING_PROTECTING_TEST_FUNCTION] In `{rel_rs_path}`: `@q4_test` references function `{test_fn_name}`, which does NOT exist in `{test_file_rel}`.\n  \
             👉 AGENT ACTION: Implement `#[test] fn {test_fn_name}()` in `{test_file_rel}`."
        ));
        return 0;
    }

    let mut assertion_count = 0usize;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        if line_contains_test_assertion_macro(t) {
            assertion_count += 1;
        }
    }

    if assertion_count == 0 {
        directives.push(format!(
            "[VACUOUS_PROTECTING_TEST] Protecting test file `{test_file_rel}` for `{rel_rs_path}` has 0 `assert!` statements (violates DO-178C §6.4.2).\n  \
             👉 AGENT ACTION: Add Golden Vector and Fail-Closed boundary assertions to `{test_file_rel}`."
        ));
    }

    assertion_count
}

/// Parses a single `.rs` source file, extracting `//! @...` tags, `pub` symbols, `///` docs, DO-178C metrics, and `#[test]` functions.
fn parse_rust_file(
    repo_ctx: &RepoContext,
    file_path: &Path,
    directives: &mut Vec<String>,
) -> Result<RustFileDoctRecord> {
    let raw = fs::read_to_string(file_path)
        .with_context(|| format!("Failed reading {}", file_path.display()))?;
    let lines: Vec<&str> = raw.lines().collect();
    let rel_path = file_path
        .strip_prefix(&repo_ctx.repo_root)
        .unwrap_or(file_path)
        .to_string_lossy()
        .replace('\\', "/");

    let is_self_scanner = rel_path.ends_with("arch_doc_sync.rs")
        || rel_path.ends_with("nautilus-rust-harness/src/main.rs")
        || rel_path.ends_with("nautilus-rust-harness/src/doct_scanner.rs")
        || rel_path.ends_with("nautilus-rust-harness/src/quality_audit.rs");

    let mut tags = BTreeMap::new();
    let mut symbols = Vec::new();
    let mut unit_tests = Vec::new();
    let mut pending_doc_lines: Vec<String> = Vec::new();
    let mut saw_test_attr = false;
    let mut brace_depth: i32 = 0;
    let mut impl_or_trait_depth: Option<i32> = None;
    let mut pending_impl_or_trait = false;
    let mut pending_cfg_test = false;
    let mut cfg_test_depth: Option<i32> = None;
    let mut in_multiline_str = false;

    let mut executable_code_lines = 0usize;
    let mut safety_guard_count = 0usize;
    let mut stub_violation_count = 0usize;

    let marker_todo_word = concat!("TO", "DO");
    let marker_fixme_word = concat!("FIX", "ME");
    let marker_stub_word = concat!("ST", "UB");
    let marker_placeholder_word = concat!("PLACE", "HOLDER");
    let macro_todo = concat!("todo", "!(");
    let macro_unimpl = concat!("unimplemented", "!(");

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        // Only parse file-level `//! @tag:` when `//!` begins at column 0 so string templates are never misread.
        if let Some(rest) = line.strip_prefix("//!") {
            let clean = rest.trim();
            if clean.starts_with('@')
                && let Some((k, v)) = clean.split_once(':')
            {
                tags.insert(k.trim().to_string(), v.trim().to_string());
            }
            continue;
        }

        if let Some(doc_line) = trimmed.strip_prefix("///") {
            let d = doc_line.trim();
            if !d.is_empty() {
                pending_doc_lines.push(d.to_string());
            }
            continue;
        }

        if trimmed.starts_with("//") {
            if !is_self_scanner {
                let upper = trimmed.to_uppercase();
                if upper.contains(marker_todo_word)
                    || upper.contains(marker_fixme_word)
                    || upper.contains(marker_stub_word)
                    || upper.contains(marker_placeholder_word)
                {
                    stub_violation_count += 1;
                    directives.push(format!(
                        "[FORBIDDEN_STUB_COMMENT] File `{rel_path}` Line {line_no} contains a placeholder comment (`{trimmed}`).\n  \
                         👉 AGENT ACTION: Replace the stub comment at line {line_no} with complete production logic (DO-178C §6.4.5)."
                    ));
                }
            }
            continue;
        }

        if !trimmed.is_empty() {
            executable_code_lines += 1;
            if !is_self_scanner && (trimmed.contains(macro_todo) || trimmed.contains(macro_unimpl))
            {
                stub_violation_count += 1;
                directives.push(format!(
                    "[FORBIDDEN_STUB_MACRO] File `{rel_path}` Line {line_no} invokes `{macro_todo}` or `{macro_unimpl}`.\n  \
                     👉 AGENT ACTION: Implement complete production logic at line {line_no} in `{rel_path}`."
                ));
            }
            if trimmed.contains(".is_finite()")
                || trimmed.contains(".is_nan()")
                || trimmed.contains("Result<")
                || trimmed.contains("Err(")
                || trimmed.contains("Rejected")
                || trimmed.contains("DriftDetected")
            {
                safety_guard_count += 1;
            }
        }

        if trimmed.starts_with("#[test]") || trimmed.starts_with("#[tokio::test]") {
            saw_test_attr = true;
            continue;
        }

        let code_stripped =
            crate::runtime_gates::strip_rust_string_literals_line(trimmed, &mut in_multiline_str);
        let code_t = code_stripped.trim();

        if cfg_test_depth.is_none() && !in_multiline_str && trimmed.starts_with("#[cfg(test)]") {
            pending_cfg_test = true;
            pending_doc_lines.clear();
            continue;
        }

        let opens = code_t.chars().filter(|&c| c == '{').count() as i32;
        let closes = code_t.chars().filter(|&c| c == '}').count() as i32;

        if pending_cfg_test {
            if !code_t.is_empty() && !code_t.starts_with("#[") {
                if opens > 0 {
                    let prev_depth = brace_depth;
                    brace_depth += opens - closes;
                    if brace_depth > prev_depth {
                        cfg_test_depth = Some(prev_depth);
                    }
                    pending_cfg_test = false;
                } else if code_t.ends_with(';') {
                    pending_cfg_test = false;
                }
            }
            continue;
        }

        if let Some(target_depth) = cfg_test_depth {
            if saw_test_attr && let Some(fn_pos) = trimmed.find("fn ") {
                let after_fn = &trimmed[fn_pos + 3..];
                let test_name: String = after_fn
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !test_name.is_empty() {
                    unit_tests.push(test_name);
                }
                saw_test_attr = false;
            }
            brace_depth += opens - closes;
            if brace_depth <= target_depth {
                cfg_test_depth = None;
            }
            pending_doc_lines.clear();
            continue;
        }

        if trimmed.starts_with("#[") {
            continue;
        }

        if saw_test_attr && let Some(fn_pos) = trimmed.find("fn ") {
            let after_fn = &trimmed[fn_pos + 3..];
            let test_name: String = after_fn
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !test_name.is_empty() {
                unit_tests.push(test_name);
            }
            saw_test_attr = false;
            pending_doc_lines.clear();
            brace_depth += opens - closes;
            continue;
        }

        let is_impl_or_trait_decl = code_t.starts_with("impl ")
            || code_t.starts_with("impl<")
            || code_t.starts_with("unsafe impl ")
            || code_t.starts_with("pub trait ")
            || code_t.starts_with("trait ");

        let currently_in_impl_or_trait = impl_or_trait_depth.is_some();

        if let Some((kind, name)) = extract_pub_symbol(trimmed) {
            let doc_summary = pending_doc_lines.first().cloned().unwrap_or_default();
            if doc_summary.is_empty() {
                directives.push(format!(
                    "[UNDOCUMENTED_SYMBOL] File `{rel_path}` Line {line_no}: `pub {kind} {name}` is missing a `///` doc-comment.\n  \
                     👉 AGENT ACTION: Add a `///` doc-comment directly above line {line_no} in `{rel_path}` explaining what `{name}` does, its parameters, units, and fail-closed bounds."
                ));
            }
            symbols.push(SymbolMetadata {
                kind,
                name,
                line: line_no,
                doc_summary,
                is_associated_item: currently_in_impl_or_trait,
            });
            pending_doc_lines.clear();
            if is_impl_or_trait_decl && impl_or_trait_depth.is_none() {
                if opens > 0 {
                    let prev_depth = brace_depth;
                    brace_depth += opens - closes;
                    if brace_depth > prev_depth {
                        impl_or_trait_depth = Some(prev_depth);
                    }
                } else if !code_t.ends_with(';') {
                    pending_impl_or_trait = true;
                }
            } else {
                brace_depth += opens - closes;
                if let Some(d) = impl_or_trait_depth
                    && brace_depth <= d
                {
                    impl_or_trait_depth = None;
                }
            }
            continue;
        }

        if is_impl_or_trait_decl && impl_or_trait_depth.is_none() {
            if opens > 0 {
                let prev_depth = brace_depth;
                brace_depth += opens - closes;
                if brace_depth > prev_depth {
                    impl_or_trait_depth = Some(prev_depth);
                }
            } else if !code_t.ends_with(';') {
                pending_impl_or_trait = true;
            }
        } else if pending_impl_or_trait {
            if opens > 0 {
                let prev_depth = brace_depth;
                brace_depth += opens - closes;
                if brace_depth > prev_depth {
                    impl_or_trait_depth = Some(prev_depth);
                }
                pending_impl_or_trait = false;
            } else if code_t.ends_with(';') {
                pending_impl_or_trait = false;
            }
        } else {
            brace_depth += opens - closes;
            if let Some(d) = impl_or_trait_depth
                && brace_depth <= d
            {
                impl_or_trait_depth = None;
            }
        }

        if !trimmed.is_empty() {
            pending_doc_lines.clear();
        }
    }

    let mut missing_tags = Vec::new();
    for req in REQUIRED_FILE_TAGS {
        if !tags.contains_key(req) {
            missing_tags.push(req);
        }
    }

    if !missing_tags.is_empty() {
        let missing_list = missing_tags.join(", ");
        directives.push(format!(
            "[MISSING_DOCT_HEADER_TAGS] File `{rel_path}` is missing mandatory Doct header tags: {missing_list}\n  \
             👉 AGENT ACTION: Add the missing `//! @tag: ...` lines at the top of `{rel_path}`."
        ));
    }

    let py_origin_raw = tags.get("@python_origin").cloned().unwrap_or_default();
    let legacy_origins_evidence = extract_legacy_python_origins(
        &repo_ctx.legacy_python_root,
        &py_origin_raw,
        &rel_path,
        directives,
    );

    let q4_test_raw = tags.get("@q4_test").cloned().unwrap_or_default();
    let test_assertion_count = if !q4_test_raw.is_empty() {
        verify_protecting_test(&repo_ctx.repo_root, &rel_path, &q4_test_raw, directives)
    } else {
        0
    };

    let maturity_tier = if stub_violation_count == 0
        && executable_code_lines >= 45
        && safety_guard_count >= 1
        && test_assertion_count >= 2
    {
        "TIER_3_PRODUCTION_VERIFIED".to_string()
    } else if stub_violation_count == 0 && executable_code_lines >= 30 && safety_guard_count >= 1 {
        "TIER_2_PORTED_LOGIC".to_string()
    } else {
        "TIER_1_SKELETON_BASELINE".to_string()
    };

    let taxonomy_scope = classify_file_taxonomy_scope(&rel_path);

    Ok(RustFileDoctRecord {
        rel_path,
        taxonomy_scope,
        total_lines: lines.len(),
        executable_code_lines,
        safety_guard_count,
        stub_violation_count,
        protecting_test_target: q4_test_raw,
        test_assertion_count,
        maturity_tier,
        legacy_origins_evidence,
        tags,
        symbols,
        unit_tests,
    })
}

/// Extracts `("struct" | "enum" | "trait" | "type" | "fn" | "const" | "static", symbol_name)` from a `pub` declaration line.
fn extract_pub_symbol(trimmed: &str) -> Option<(String, String)> {
    let prefixes = [
        ("pub struct ", "struct"),
        ("pub enum ", "enum"),
        ("pub trait ", "trait"),
        ("pub type ", "type"),
        ("pub async unsafe fn ", "fn"),
        ("pub const unsafe fn ", "fn"),
        ("pub async fn ", "fn"),
        ("pub const fn ", "fn"),
        ("pub unsafe fn ", "fn"),
        ("pub fn ", "fn"),
        ("pub static ", "static"),
        ("pub const ", "const"),
    ];
    for (prefix, kind) in prefixes {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some((kind.to_string(), name));
            }
        }
    }
    None
}

/// Classifies the legacy origin lineage badge (`[GỐC: BOT V7]`, `[GỐC: BOT V11]`, `[GỐC: V7+V11]`, or `[GỐC: SHARED]`) from `@python_origin`.
fn classify_lineage_badge(py_origin: &str) -> &'static str {
    let lower = py_origin.to_lowercase();
    let has_v7 = lower.contains("v7");
    let has_v11 = lower.contains("v11");
    match (has_v7, has_v11) {
        (true, true) => "[GỐC: V7+V11]",
        (true, false) => "[GỐC: BOT V7]",
        (false, true) => "[GỐC: BOT V11]",
        (false, false) => "[GỐC: SHARED]",
    }
}

/// Generates the auto-synced Mindmap-as-Code (`flowchart LR` with clickable `file:///` links) from live AST records.
fn build_auto_mindmap_mermaid(repo_ctx: &RepoContext, records: &[RustFileDoctRecord]) -> String {
    let base_url = format!(
        "file:///{}",
        repo_ctx.display_root_uri().trim_end_matches('/')
    );
    let mut out = String::new();
    out.push_str("```mermaid\nflowchart LR\n");
    if repo_ctx.is_harness_flow {
        out.push_str(&format!(
            "    ROOT[\"{}<br/>(Pure-Rust Harness OS: Pre-Flight / In-Flight Hooks / Post-Flight / PG :5442 SSOT / AK Vault)\"]\n",
            repo_ctx.project_id
        ));
        out.push_str(
            "    subgraph SG_CONTAINERS[\"A. KHUNG HARNESS OS PURE-RUST\"]\n        direction TB\n",
        );
        out.push_str("        C_CLI[\"nautilus-rust-harness CLI (harness-rust.cmd)<br/>Pre-Flight + Quality Audit + Living Doct + Seal\"]\n");
        out.push_str("        C_HOOKS[\"In-Flight Hooks (.agents/hooks + .githooks)<br/>PreToolUse Guard + PostTool Lint + Stop Guard\"]\n");
        out.push_str("        C_VAULT[\"AK Vault (ChaCha20 + Ed25519 Trust Pin)<br/>D:/vault/vault.enc + Owner Signoff\"]\n");
        out.push_str("    end\n");
        out.push_str("    ROOT --> SG_CONTAINERS\n");
        out.push_str("    subgraph SG_INFRA_EXT[\"B. CƠ SỞ DỮ LIỆU SSOT & LEARNING LOOP\"]\n        direction TB\n");
        out.push_str("        DB_PG[\"PostgreSQL :5442 (harness.* SSOT)<br/>worktree_cards + lessons_learned + defect_registry\"]\n");
        out.push_str("        UI_ATLAS[\"Living Architecture Atlas & Archify HTML<br/>8-Tag @doct + Global SSOT Symbol Uniqueness\"]\n");
        out.push_str("        DB_PG --> UI_ATLAS\n");
        out.push_str("    end\n");
        out.push_str("    ROOT --> SG_INFRA_EXT\n");
    } else {
        out.push_str(&format!(
            "    ROOT[\"{}<br/>(Bản Đồ Tổng Thể: 4+1 Pure-Rust Containers x 7 Crates x PG :5442 / TS :5443 / Redis :6389)\"]\n",
            repo_ctx.project_id
        ));
        out.push_str("    subgraph SG_CONTAINERS[\"A. KHUNG 2 CONTAINER ỨNG DỤNG PURE-RUST (4+1 TOPOLOGY)\"]\n        direction TB\n");
        out.push_str("        C_LIVE[\"Container 1: nautilus-rust-live-node (:8089)<br/>🤖 Unified Pure-Rust Live Engine (V7+V11, 25-Gate, Risk/Recon, Embedded Axum UI)\"]\n");
        out.push_str("        C_RES[\"Container 2: nautilus-rust-research-worker<br/>🧠 Walk-Forward Calibrator + HMM 1h + HSM8 Regret + Counterfactual Backfill\"]\n");
        out.push_str("    end\n");
        out.push_str("    ROOT --> SG_CONTAINERS\n");
        out.push_str("    subgraph SG_INFRA_EXT[\"B. KHUNG 3 CONTAINER HẠ TẦNG & TELEMETRY (4+1 PURE-RUST SSOT)\"]\n        direction TB\n");
        out.push_str("        DB_PG[\"Container 3: nautilus-rust-v2-postgres (:5442)<br/>🗄️ utif_trade_snapshot + portfolio_state + harness.* SSOT\"]\n");
        out.push_str("        DB_TS[\"Container 4: nautilus-rust-v2-timescale (:5443)<br/>⏱️ Compressed Hypertables (market_bars_1m, market_ticks, features)\"]\n");
        out.push_str("        DB_RD[\"Container 5: nautilus-rust-v2-redis (:6389)<br/>⚡ Active Positions + Telemetry Priority Queues (No-TTL)\"]\n");
        out.push_str("        UI_DASH[\"📊 PURE-RUST AXUM DASHBOARD (:8089)<br/>/api/health + /api/digest + /api/klines + Auth /api/cash_flow\"]\n");
        out.push_str("        UI_TELE[\"📲 TELEGRAM MULTI-CHANNEL ROUTER<br/>configs/telemetry/telegram_routing.json\"]\n");
        out.push_str("        DB_PG & DB_TS --> UI_DASH\n");
        out.push_str("        DB_PG & DB_RD --> UI_TELE\n");
        out.push_str("    end\n");
        out.push_str("    ROOT --> SG_INFRA_EXT\n");
    }

    let groups: [(&str, &str, &[&str], bool); 8] = [
        (
            "SG_MAIN",
            "0. FILE CHÍNH ĐIỀU PHỐI CHIẾN THUẬT (main.rs & module-b/lib.rs)",
            &["STRATEGY_MAIN_ORCHESTRATOR"],
            false,
        ),
        (
            "SG_ICD",
            "1. KHUNG SHARED: HỢP ĐỒNG DỮ LIỆU CHUNG (common-icd/shared_*_contract.rs)",
            &["SHARED_ICD_CONTRACT"],
            false,
        ),
        (
            "SG_DATA",
            "2. KHUNG SHARED: TẦNG DATABASE & CHÍNH SÁCH (module-a/shared_*.rs)",
            &["SHARED_DATA_AND_QUALITY_GATE"],
            false,
        ),
        (
            "SG_SENSOR",
            "3. KHUNG SHARED: CẢM BIẾN OBI/CVD, REDIS & TELEGRAM (module-d/shared_*.rs)",
            &["SHARED_SENSOR_AND_FEED_GATE"],
            false,
        ),
        (
            "SG_PIPE",
            "4. KHUNG SHARED: LUỒNG 7 TẦNG FILTER / GATE CHIẾN THUẬT (shared_step00 -> step06)",
            &[
                "STEP_00_PARAM_LOADER",
                "STEP_01_LIFECYCLE_FILTER",
                "STEP_02_MARKET_ENTRY_GATES",
                "STEP_03_CONFLUENCE_FILTER",
                "STEP_04_BREAKOUT_TRIGGER_GATE",
                "STEP_05_POSITION_SIZER_GATE",
                "STEP_06_EXIT_ROUTER_GATE",
            ],
            true,
        ),
        (
            "SG_RISK",
            "5. KHUNG SHARED: LUỒNG 4 CỔNG RỦI RO & ĐỐI SOÁT (shared_risk_gate01 -> 04)",
            &[
                "RISK_GATE_01_DRAWDOWN_BREAKER",
                "RISK_GATE_02_PORTFOLIO_GUARD",
                "RISK_GATE_03_STOP_LOSS_WAL",
                "RISK_GATE_04_EXCHANGE_RECON",
            ],
            true,
        ),
        (
            "SG_LEARN",
            "6. KHUNG SHARED: HỌC MÁY HSM8, 180-STATE & WALK-FORWARD (module-c/shared_*.rs)",
            &["SHARED_LEARNING_AND_REGIME_FILTER"],
            false,
        ),
        (
            "SG_ROOTS",
            "7. ĐIỂM NHẬP PHÂN HỆ & KIỂM TOÁN (lib.rs / arch_doc_sync.rs)",
            &["CRATE_ROOT", "NODE_AUDITOR"],
            false,
        ),
    ];

    let mut click_lines = if repo_ctx.is_harness_flow {
        vec![
            format!("    click C_CLI \"{base_url}/crates/nautilus-rust-harness/src/main.rs\""),
            format!("    click DB_PG \"{base_url}/sql/02_harness_master_schema.sql\""),
            format!(
                "    click UI_ATLAS \"{base_url}/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md\""
            ),
        ]
    } else {
        vec![
            format!("    click C_LIVE \"{base_url}/configs/gates/v7_gate_config_registry.json\""),
            format!("    click C_RES \"{base_url}/configs/universe/trading_universe.yaml\""),
            format!(
                "    click DB_PG \"{base_url}/sql/postgres_trading/01_nautilus_trading_live_schema.sql\""
            ),
            format!(
                "    click DB_TS \"{base_url}/sql/timescale_ticks/01_nautilus_ticks_live_schema.sql\""
            ),
            format!("    click DB_RD \"{base_url}/docker-compose.yml\""),
            format!(
                "    click UI_DASH \"{base_url}/sql/postgres_trading/01_nautilus_trading_live_schema.sql\""
            ),
            format!("    click UI_TELE \"{base_url}/configs/telemetry/telegram_routing.json\""),
        ]
    };

    for (idx_g, (sg_id, sg_title, allowed_scopes, chain_edges)) in groups.iter().enumerate() {
        let matching: Vec<&RustFileDoctRecord> = records
            .iter()
            .filter(|r| allowed_scopes.contains(&r.taxonomy_scope.as_str()))
            .collect();
        if matching.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "    subgraph {sg_id}[\"{sg_title}\"]\n        direction TB\n"
        ));
        let mut node_ids = Vec::new();
        for (idx_f, rec) in matching.iter().enumerate() {
            let node_id = format!("N_{idx_g}_{idx_f}");
            let fname = Path::new(&rec.rel_path)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| rec.rel_path.clone());
            let tier_short = match rec.maturity_tier.as_str() {
                "TIER_3_PRODUCTION_VERIFIED" => "TIER_3",
                "TIER_2_PORTED_LOGIC" => "TIER_2",
                _ => "TIER_1",
            };
            let py_origin = rec
                .tags
                .get("@python_origin")
                .map(String::as_str)
                .unwrap_or("");
            let lineage_badge = classify_lineage_badge(py_origin);
            out.push_str(&format!(
                "        {node_id}[\"{fname}<br/>{lineage_badge} | ({} | {tier_short})\"]\n",
                rec.taxonomy_scope
            ));
            click_lines.push(format!(
                "    click {node_id} \"{base_url}/{}#L1-L{}\"",
                rec.rel_path, rec.total_lines
            ));
            node_ids.push(node_id);
        }
        if *chain_edges && node_ids.len() > 1 {
            for pair in node_ids.windows(2) {
                out.push_str(&format!("        {} --> {}\n", pair[0], pair[1]));
            }
        }
        out.push_str("    end\n");
        out.push_str(&format!("    ROOT --> {sg_id}\n"));
    }

    if repo_ctx.is_harness_flow {
        out.push_str("    C_CLI -.-> DB_PG\n");
    } else {
        out.push_str("    C_LIVE & C_RES -.-> SG_MAIN\n");
        out.push_str("    SG_MAIN -.-> SG_PIPE\n");
        out.push_str("    SG_PIPE -.-> SG_RISK\n");
        out.push_str("    SG_DATA -.-> DB_PG & DB_TS\n");
        out.push_str("    SG_SENSOR -.-> DB_RD & UI_TELE\n");
    }

    for cl in click_lines {
        out.push_str(&cl);
        out.push('\n');
    }
    out.push_str("```\n");
    out
}

fn sanitize_doct_table_cell(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', "\\|")
}

fn format_sym_group(label: &str, items: &[&str], limit: usize) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    let shown: Vec<String> = items.iter().take(limit).map(|n| format!("`{n}`")).collect();
    let extra = items.len().saturating_sub(limit);
    Some(if extra > 0 {
        format!("{label}: {} (+{extra})", shown.join(", "))
    } else {
        format!("{label}: {}", shown.join(", "))
    })
}

/// Formats a compact, bounded public symbol summary without repeating `file:///` URLs per symbol.
fn format_compact_symbol_summary(symbols: &[SymbolMetadata]) -> String {
    if symbols.is_empty() {
        return "*(Binary Entrypoint / Crate Root)*".to_string();
    }
    let mut types = Vec::new();
    let mut apis = Vec::new();
    for s in symbols {
        match s.kind.as_str() {
            "struct" | "enum" | "trait" | "type" => types.push(s.name.as_str()),
            _ => apis.push(s.name.as_str()),
        }
    }
    let parts: Vec<String> = [
        format_sym_group("Types", &types, 5),
        format_sym_group("APIs", &apis, 5),
    ]
    .into_iter()
    .flatten()
    .collect();
    format!("`{} syms` — {}", symbols.len(), parts.join("; "))
}

/// Generates the compact auto-synced Markdown inventory table using a canonical `file:///` repository URL prefix.
fn build_auto_inventory_markdown_with_root(
    records: &[RustFileDoctRecord],
    canonical_repo_url: &str,
) -> String {
    let base_url = canonical_repo_url.trim_end_matches('/');
    let mut out = String::new();
    out.push_str("| Module & Scope | File `.rs` (Click để mở) | Public API Summary (`struct`/`enum`/`fn`) | Q1: Làm Gì & Sở Hữu Gì | Q2: Kết Nối (Upstream $\\to$ Downstream) | Q3: Đơn Vị & Dải Biên `[Min, Max]` | Q4: Unit Test Bảo Vệ |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n");

    for rec in records {
        let module =
            sanitize_doct_table_cell(rec.tags.get("@module").map(String::as_str).unwrap_or(""));
        let scope = sanitize_doct_table_cell(&rec.taxonomy_scope);
        let pillar =
            sanitize_doct_table_cell(rec.tags.get("@pillar").map(String::as_str).unwrap_or(""));
        let q1 =
            sanitize_doct_table_cell(rec.tags.get("@q1_owner").map(String::as_str).unwrap_or(""));
        let q2 = sanitize_doct_table_cell(
            rec.tags
                .get("@q2_coupling")
                .map(String::as_str)
                .unwrap_or(""),
        );
        let q3 =
            sanitize_doct_table_cell(rec.tags.get("@q3_bounds").map(String::as_str).unwrap_or(""));
        let q4 =
            sanitize_doct_table_cell(rec.tags.get("@q4_test").map(String::as_str).unwrap_or(""));

        let file_link = format!(
            "[`{}`]({base_url}/{}#L1-L{})",
            rec.rel_path, rec.rel_path, rec.total_lines
        );
        let sym_summary = format_compact_symbol_summary(&rec.symbols);

        out.push_str(&format!(
            "| **`{module}`**<br>🏷️ `{scope}`<br>`{pillar}` | {file_link} | {sym_summary} | {q1} | {q2} | {q3} | `{q4}` |\n"
        ));
    }

    out
}

/// Generates the dynamic `flowchart TD` architecture topology diagram for `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` (`<= 5 KB`).
fn build_master_topology_mermaid(
    repo_ctx: &RepoContext,
    nodes: &[ArchitectureNode],
    edges: &[ArchitectureEdge],
) -> String {
    render_topology_mermaid_td(&repo_ctx.project_id, nodes, edges)
}

/// Generates the auto-synced 7-Crate Micro-Dossier Sitemap table for `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`.
fn build_master_atlas_sitemap_markdown(
    repo_ctx: &RepoContext,
    records: &[RustFileDoctRecord],
) -> String {
    let base_url = format!(
        "file:///{}",
        repo_ctx.display_root_uri().trim_end_matches('/')
    );
    let mut out = String::from(
        "| Crate / Phân Hệ | Hồ Sơ Chi Tiết (Micro-Dossier) | Files `.rs` | Public Symbols | Trụ Cột Kiến Trúc | Tầng ICD |\n\
         | :--- | :--- | :---: | :---: | :--- | :--- |\n",
    );
    const CRATES_META: [(&str, &str, &str, &str, &str); 7] = [
        (
            "common-icd",
            "crates/common-icd/",
            "docs/architecture/dossiers/COMMON_ICD_DOSSIER.md",
            "P2_DOMAIN_MODELS_AND_STATE_MACHINES",
            "L1..L5",
        ),
        (
            "module-a-data-plane",
            "crates/module-a-data-plane/",
            "docs/architecture/dossiers/MODULE_A_DATA_PLANE_DOSSIER.md",
            "P1_DATABASE_SCHEMA_AND_STORAGE",
            "L1, L2, L3, L5",
        ),
        (
            "module-b-strategy-core",
            "crates/module-b-strategy-core/",
            "docs/architecture/dossiers/MODULE_B_STRATEGY_CORE_DOSSIER.md",
            "P3_STRATEGY_AND_GATE_LOGIC",
            "L1, L3, L5",
        ),
        (
            "module-c-learning-loop",
            "crates/module-c-learning-loop/",
            "docs/architecture/dossiers/MODULE_C_LEARNING_LOOP_DOSSIER.md",
            "P3, P6",
            "L1, L3, L4, L5",
        ),
        (
            "module-d-telemetry",
            "crates/module-d-telemetry/",
            "docs/architecture/dossiers/MODULE_D_TELEMETRY_DOSSIER.md",
            "P4_API_CONTRACTS_AND_REDIS_EVENTS",
            "L1, L2, L4, L5",
        ),
        (
            "module-e-risk-recon",
            "crates/module-e-risk-recon/",
            "docs/architecture/dossiers/MODULE_E_RISK_RECON_DOSSIER.md",
            "P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES",
            "L1, L2, L3, L5",
        ),
        (
            "nautilus-rust-node",
            "crates/nautilus-rust-node/",
            "docs/architecture/dossiers/MASTER_SYSTEM_ASSEMBLY_DOSSIER.md",
            "P6_RUNTIME_CONTAINERS_AND_WORKERS",
            "L1..L5",
        ),
    ];
    for (crate_name, prefix, dossier_path, pillar, icd) in CRATES_META {
        let matching: Vec<&RustFileDoctRecord> = records
            .iter()
            .filter(|r| r.rel_path.starts_with(prefix))
            .collect();
        let file_count = matching.len();
        let sym_count: usize = matching.iter().map(|r| r.symbols.len()).sum();
        let dossier_file_name = dossier_path.split('/').next_back().unwrap_or(dossier_path);
        let link = format!("[`{dossier_file_name}`]({base_url}/{dossier_path})");
        out.push_str(&format!(
            "| **`{crate_name}`** | {link} | `{file_count}` | `{sym_count}` | `{pillar}` | `{icd}` |\n"
        ));
    }
    out
}

/// Generates the auto-synced scoped Markdown inventory table for a specific crate in `docs/architecture/dossiers/`.
fn build_scoped_inventory_markdown_for_root(
    repo_ctx: &RepoContext,
    records: &[RustFileDoctRecord],
    target_crate_prefix: &str,
) -> String {
    let canonical_url = format!(
        "file:///{}",
        repo_ctx.display_root_uri().trim_end_matches('/')
    );
    let scoped: Vec<RustFileDoctRecord> = records
        .iter()
        .filter(|r| r.rel_path.starts_with(target_crate_prefix))
        .cloned()
        .collect();
    build_auto_inventory_markdown_with_root(&scoped, &canonical_url)
}

/// Generates the auto-synced Python-to-Rust migration parity table for `01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md`.
fn build_auto_parity_markdown(repo_ctx: &RepoContext, records: &[RustFileDoctRecord]) -> String {
    let base_url = format!(
        "file:///{}",
        repo_ctx.display_root_uri().trim_end_matches('/')
    );
    let legacy_display = repo_ctx.legacy_python_root.display();
    let rust_display = repo_ctx.main_root.display();
    let mut out = String::new();
    out.push_str(&format!(
        "| Phân Hệ & Nhãn Phân Loại | File Nguồn Bên `{legacy_display}` (Python Legacy) | File Đích Bên `{rust_display}` (Pure-Rust SSOT) | Tầng ICD Kiểm Soát | Public Symbols Đã Khớp Nối | Unit Test Xác Thực |\n"
    ));
    out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");

    for rec in records {
        let module =
            sanitize_doct_table_cell(rec.tags.get("@module").map(String::as_str).unwrap_or(""));
        let scope = sanitize_doct_table_cell(&rec.taxonomy_scope);
        let py_origin = sanitize_doct_table_cell(
            rec.tags
                .get("@python_origin")
                .map(String::as_str)
                .unwrap_or(""),
        );
        let icd = sanitize_doct_table_cell(
            rec.tags
                .get("@icd_layers")
                .map(String::as_str)
                .unwrap_or(""),
        );
        let q4 =
            sanitize_doct_table_cell(rec.tags.get("@q4_test").map(String::as_str).unwrap_or(""));

        let file_link = format!(
            "[`{}`]({base_url}/{}#L1-L{})",
            rec.rel_path, rec.rel_path, rec.total_lines
        );

        let sym_names: Vec<String> = if rec.symbols.is_empty() {
            vec!["`main` / `re-exports`".to_string()]
        } else {
            rec.symbols
                .iter()
                .map(|s| format!("[`{}`]({base_url}/{}#L{})", s.name, rec.rel_path, s.line))
                .collect()
        };

        out.push_str(&format!(
            "| **`{}`**<br>🏷️ `{}` | `{}` | {} | `{}` | {} | `{}` |\n",
            module,
            scope,
            py_origin,
            file_link,
            icd,
            sym_names.join(", "),
            q4
        ));
    }

    out
}

/// Generates the machine-measured DO-178C RTM & NASA TRL evidence table for `03_MASTER_PORTING_AND_OPTIMIZATION_SSOT.md`.
fn build_auto_migration_ssot_markdown(
    repo_ctx: &RepoContext,
    records: &[RustFileDoctRecord],
) -> String {
    let base_url = format!(
        "file:///{}",
        repo_ctx.display_root_uri().trim_end_matches('/')
    );
    let legacy_display = repo_ctx.legacy_python_root.display();
    let rust_display = repo_ctx.main_root.display();
    let mut out = String::new();
    out.push_str(&format!(
        "| File Đích Pure-Rust (`{rust_display}`) & Phạm Vi | Bằng Chứng Vật Lý File Gốc (`{legacy_display}`: LOC, FNV1a-64, Classes/Defs) | Dòng Thực Thi Rust (`exec_lines`) | Chốt Chặn An Toàn (`safety_guards`) | Số Lệnh `assert!` Trong Test | Cấp Độ Chín Do Máy Chấm (`Maturity Tier`) |\n"
    ));
    out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");

    for rec in records {
        let scope = sanitize_doct_table_cell(&rec.taxonomy_scope);
        let file_link = format!(
            "[`{}`]({base_url}/{}#L1-L{})<br>🏷️ `{}`",
            rec.rel_path, rec.rel_path, rec.total_lines, scope
        );

        let py_evidence_strs: Vec<String> = rec
            .legacy_origins_evidence
            .iter()
            .map(|ev| {
                let sym_preview: Vec<String> = ev
                    .extracted_python_symbols
                    .iter()
                    .take(4)
                    .cloned()
                    .collect();
                let more = if ev.extracted_python_symbols.len() > 4 {
                    format!(" (+{} more)", ev.extracted_python_symbols.len() - 4)
                } else {
                    String::new()
                };
                format!(
                    "`{}` ({} LOC, `{}`, [{}]{})",
                    ev.legacy_rel_path,
                    ev.legacy_loc,
                    &ev.fnv1a64_hex[..8],
                    sym_preview.join(", "),
                    more
                )
            })
            .collect();

        let badge = match rec.maturity_tier.as_str() {
            "TIER_3_PRODUCTION_VERIFIED" => "✅ `TIER_3_PRODUCTION_VERIFIED`",
            "TIER_2_PORTED_LOGIC" => "🔄 `TIER_2_PORTED_LOGIC`",
            _ => "⚠️ `TIER_1_SKELETON_BASELINE`",
        };

        out.push_str(&format!(
            "| {} | {} | `{}` dòng (`/{}` tổng) | `{}` guards (`{}` stubs) | `{}` asserts (`{}`) | {} |\n",
            file_link,
            py_evidence_strs.join("<br>"),
            rec.executable_code_lines,
            rec.total_lines,
            rec.safety_guard_count,
            rec.stub_violation_count,
            rec.test_assertion_count,
            rec.protecting_test_target,
            badge
        ));
    }

    out
}

/// Audits the 4-Tier Context Pyramid (`Always-On` Token Budget, Spatial Crate Rules, and Lazy Skill `USE WHEN` / `SKIP WHEN` routing).
fn audit_context_and_skill_taxonomy(
    repo_ctx: &RepoContext,
    directives: &mut Vec<String>,
) -> Result<(usize, usize, usize, String)> {
    const MAX_ALWAYS_ON_TOKENS: usize = crate::telemetry_soak_gate::ALWAYS_ON_HARD_TOKEN_CEILING;
    let target_always_on_tokens = crate::telemetry_soak_gate::ALWAYS_ON_TARGET_TOKEN_BUDGET;
    const MAX_CRATE_RULE_BYTES: usize = 4000;
    const MAX_SKILL_LINES: usize = 150;

    let repo_root = &repo_ctx.repo_root;
    let is_harness_flow = repo_ctx.is_harness_flow;
    let repo_url_raw = repo_ctx.display_root_uri();
    let repo_url = repo_url_raw.trim_end_matches('/');

    let mut out = String::new();
    out.push_str("| Tầng Kích Hoạt (`4-Tier Pyramid`) | File Quy Tắc / Kỹ Năng (Click để mở) | Cơ Chế Nạp Của Antigravity | Số Dòng (`LOC`) | Dung Lượng (`Bytes`) | Token Ước Tính (`~Bytes/4`) | Trạng Thái Kiểm Toán |\n");
    out.push_str("| :--- | :--- | :--- | :-: | :-: | :-: | :--- |\n");

    let budget = crate::telemetry_soak_gate::compute_always_on_budget_tokens(repo_root)?;
    let always_on_tokens = budget.total_tokens;
    for (_, rel, loc, bytes, est_tokens) in &budget.files {
        out.push_str(&format!(
            "| **Tầng 0 (`Always-On`)** | [`{rel}`](file:///{repo_url}/{rel}) | Nạp cố định mọi phiên (`Global System Prompt`) | `{loc}` | `{bytes}` B | `~{est_tokens}` | ✅ `PASS` |\n"
        ));
    }

    directives.extend(audit_rules_frontmatter_silent_drop(repo_root)?);

    if always_on_tokens > MAX_ALWAYS_ON_TOKENS {
        directives.push(format!(
            "[CONTEXT_BUDGET_EXCEEDED] Tier-0 Always-On rules consume `~{always_on_tokens}` tokens (hard ceiling: `{MAX_ALWAYS_ON_TOKENS}`, target: `{target_always_on_tokens}`).\n  \
             👉 AGENT ACTION: Offload module-specific rules to `crates/<crate>/AGENTS.md` (Tier 1) or workflows to `.agents/skills/<name>/SKILL.md` (Tier 2)."
        ));
    }

    let expected_crates: Vec<String> = if !is_harness_flow {
        vec![
            "common-icd".to_string(),
            "module-a-data-plane".to_string(),
            "module-b-strategy-core".to_string(),
            "module-c-learning-loop".to_string(),
            "module-d-telemetry".to_string(),
            "module-e-risk-recon".to_string(),
            "nautilus-rust-node".to_string(),
        ]
    } else {
        let mut discovered = Vec::new();
        let crates_dir = repo_root.join("crates");
        if crates_dir.exists()
            && let Ok(entries) = fs::read_dir(&crates_dir)
        {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    discovered.push(entry.file_name().to_string_lossy().to_string());
                }
            }
        }
        discovered.sort();
        discovered
    };
    let expected_crate_total = expected_crates.len();
    let mut crate_rules_count = 0usize;
    for crate_name in &expected_crates {
        let rel = format!("crates/{crate_name}/AGENTS.md");
        let path = repo_root.join("crates").join(crate_name).join("AGENTS.md");
        if !path.exists() {
            if !is_harness_flow {
                directives.push(format!(
                    "[MISSING_SPATIAL_CRATE_RULE] Crate `{crate_name}` is missing its Tier-1 spatial rule file `{rel}`.\n  \
                     👉 AGENT ACTION: Create `{rel}` (`<= 4000` bytes) with module-specific invariants."
                ));
            }
            continue;
        }
        crate_rules_count += 1;
        let text = fs::read_to_string(&path).unwrap_or_default();
        let loc = text.lines().count();
        let bytes = text.len();
        let est_tokens = bytes.div_ceil(4);
        if bytes > MAX_CRATE_RULE_BYTES {
            directives.push(format!(
                "[OVERSIZED_SPATIAL_CRATE_RULE] `{rel}` is `{bytes}` bytes (limit: `{MAX_CRATE_RULE_BYTES}` bytes).\n  \
                 👉 AGENT ACTION: Keep `{rel}` concise and move multi-step procedures to `.agents/skills/`."
            ));
        }
        out.push_str(&format!(
            "| **Tầng 1 (`Spatial Crate`)** | [`{rel}`](file:///{repo_url}/{rel}) | **`0 Token`** khi ở ngoài Crate; tự nạp khi mở file trong `crates/{crate_name}/` | `{loc}` | `{bytes}` B | `0` *(ngoài)* / `~{est_tokens}` *(trong)* | ✅ `ARINC-653 ISOLATED` |\n"
        ));
    }

    let skills_root = repo_root.join(".agents").join("skills");
    let mut skill_files = Vec::new();
    if skills_root.exists() {
        collect_files_with_ext(&skills_root, "md", &mut skill_files)?;
    }

    let mut lazy_skills_count = 0usize;
    for path in &skill_files {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(path).unwrap_or_default();
        let loc = text.lines().count();
        let bytes = text.len();
        let est_tokens = bytes.div_ceil(4);

        if rel.ends_with("/SKILL.md") {
            lazy_skills_count += 1;
            if !text.contains("USE WHEN:") || !text.contains("SKIP WHEN:") {
                directives.push(format!(
                    "[MISSING_SKILL_ROUTING_CONTRACT] Skill `{rel}` must declare both `USE WHEN:` and `SKIP WHEN:` in its YAML frontmatter `description`.\n  \
                     👉 AGENT ACTION: Add `USE WHEN: ...` and `SKIP WHEN: ...` to `{rel}` so agents never open it unnecessarily."
                ));
            }
            if loc > MAX_SKILL_LINES {
                directives.push(format!(
                    "[OVERSIZED_SKILL_FILE] Skill `{rel}` has `{loc}` lines (limit: `{MAX_SKILL_LINES}` lines).\n  \
                     👉 AGENT ACTION: Offload bulky examples or tables into a `references/*.md` file inside that skill directory."
                ));
            }
            out.push_str(&format!(
                "| **Tầng 2 (`Lazy Skill`)** | [`{rel}`](file:///{repo_url}/{rel}) | **`~45 Tokens`** chỉ mục YAML (`USE WHEN` / `SKIP WHEN`); cần mới mở | `{loc}` | `{bytes}` B | `~45` *(chờ)* / `~{est_tokens}` *(mở)* | ✅ `PROGRESSIVE DISCLOSURE` |\n"
            ));
        } else if rel.contains("/references/") {
            out.push_str(&format!(
                "| **Tầng 2.5 (`Skill Reference`)** | [`{rel}`](file:///{repo_url}/{rel}) | **`0 Token`** mặc định; chỉ đọc khi Skill chính cần tra cứu mẫu | `{loc}` | `{bytes}` B | `0` *(chờ)* / `~{est_tokens}` *(đọc)* | ✅ `ON-DEMAND TEMPLATE` |\n"
            ));
        }
    }

    out.push_str(&format!(
        "\n- **Tổng Ngân sách `Always-On` (Tầng 0)**: `~{always_on_tokens} / {MAX_ALWAYS_ON_TOKENS} Tokens` (**Tiết kiệm `> 75%` ngân sách ngữ cảnh cho suy luận code!**)\n\
         - **Số Phân vùng Crate Độc lập (Tầng 1)**: `{crate_rules_count}/{expected_crate_total} Crates` (`0 Token` chi phí chéo giữa các Module)\n\
         - **Số Kỹ năng Nạp lười (Tầng 2)**: `{lazy_skills_count} Skills` (Có hợp đồng định tuyến `USE WHEN` / `SKIP WHEN`)\n"
    ));

    Ok((always_on_tokens, crate_rules_count, lazy_skills_count, out))
}

pub use crate::git_worktree::{audit_rules_frontmatter_silent_drop, validate_rule_frontmatter};

/// Replaces content between `start_marker` and `end_marker` in a Markdown file.
fn replace_auto_block_in_file(
    md_path: &Path,
    start_marker: &str,
    end_marker: &str,
    generated_table: &str,
) -> Result<bool> {
    if !md_path.exists() {
        return Ok(false);
    }
    let content = fs::read_to_string(md_path)?;
    let Some(start_idx) = content.find(start_marker) else {
        return Ok(false);
    };
    let Some(end_idx) = content.find(end_marker) else {
        return Ok(false);
    };
    if end_idx <= start_idx {
        return Ok(false);
    }

    let mut updated = String::with_capacity(content.len() + generated_table.len());
    updated.push_str(&content[..start_idx + start_marker.len()]);
    updated.push_str("\n\n");
    updated.push_str(generated_table.trim_end());
    updated.push_str("\n\n");
    updated.push_str(&content[end_idx..]);

    if updated != content {
        fs::write(md_path, updated)?;
        return Ok(true);
    }
    Ok(false)
}

/// Extracts single-line, balanced Markdown `[label](url)` links without spanning across newlines or unlinked `[TAG]` tokens.
fn extract_markdown_links_in_line(line: &str) -> Vec<(String, String)> {
    let mut links = Vec::new();
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    while let Some(mid_rel) = line[pos..].find("](") {
        let mid = pos + mid_rel;
        let Some(close_rel) = line[mid + 2..].find(')') else {
            break;
        };
        let close = mid + 2 + close_rel;
        let mut depth = 0i32;
        let mut open_idx = None;
        let mut i = mid;
        while i > 0 {
            i -= 1;
            match bytes[i] {
                b']' => depth += 1,
                b'[' => {
                    if depth == 0 {
                        open_idx = Some(i);
                        break;
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        if let Some(open) = open_idx {
            let label = &line[open + 1..mid];
            let url = line[mid + 2..close].trim();
            if !url.is_empty() && !url.contains(' ') {
                links.push((label.to_string(), url.to_string()));
            }
        }
        pos = close + 1;
    }
    links
}

fn strip_file_repo_prefix<'a>(url: &'a str, repo_name: &str) -> Option<&'a str> {
    let lower = url.to_ascii_lowercase();
    let prefix = format!("file:///d:/{}/", repo_name.to_ascii_lowercase());
    if lower.starts_with(&prefix) {
        Some(&url[prefix.len()..])
    } else {
        None
    }
}

/// Enforces byte-size budgets for `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` (`<= 48,000 B`) and `dossiers/*.md` (`<= 45,000 B`).
fn verify_atlas_and_dossier_size_limits(arch_docs_dir: &Path, directives: &mut Vec<String>) {
    let master_atlas = arch_docs_dir.join("00_MASTER_LIVING_ARCHITECTURE_ATLAS.md");
    if master_atlas.exists()
        && let Ok(meta) = fs::metadata(&master_atlas)
        && meta.len() > 48_000
    {
        directives.push(format!(
            "[ATLAS_SIZE_LIMIT_EXCEEDED] `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` is {} bytes (> 48,000 B limit).\n  \
             👉 AGENT ACTION: Run `--sync --verify` or trim manual sections so Master Atlas stays <= 48,000 B.",
            meta.len()
        ));
    }
    let dossiers_dir = arch_docs_dir.join("dossiers");
    if dossiers_dir.exists()
        && let Ok(entries) = fs::read_dir(&dossiers_dir)
    {
        let mut dossier_paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
            .collect();
        dossier_paths.sort();
        for path in dossier_paths {
            if let Ok(meta) = fs::metadata(&path)
                && meta.len() > 45_000
            {
                let fname = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("dossier.md");
                directives.push(format!(
                    "[DOSSIER_SIZE_LIMIT_EXCEEDED] `docs/architecture/dossiers/{fname}` is {} bytes (> 45,000 B limit).\n  \
                     👉 AGENT ACTION: Run `--sync --verify` with compact auto-inventory or split manual sections so every dossier stays <= 45,000 B.",
                    meta.len()
                ));
            }
        }
    }
}

/// Verifies (and optionally auto-heals) all `file:///` repository links across `docs/`.
fn verify_and_heal_markdown_links(
    repo_ctx: &RepoContext,
    md_files: &[PathBuf],
    records: &[RustFileDoctRecord],
    auto_heal: bool,
    directives: &mut Vec<String>,
) -> Result<(usize, usize)> {
    let mut symbol_line_lookup: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut file_line_lookup: BTreeMap<String, usize> = BTreeMap::new();

    for rec in records {
        file_line_lookup.insert(rec.rel_path.clone(), rec.total_lines);
        for sym in &rec.symbols {
            symbol_line_lookup.insert((rec.rel_path.clone(), sym.name.clone()), sym.line);
        }
    }

    let repo_root = &repo_ctx.repo_root;
    let main_root = resolve_main_root(repo_root);
    let current_project = detect_project_id(&main_root);
    let mut total_verified = 0usize;
    let mut total_healed = 0usize;

    for md_path in md_files {
        let rel_md = md_path
            .strip_prefix(repo_root)
            .unwrap_or(md_path)
            .to_string_lossy()
            .replace('\\', "/");
        let content = fs::read_to_string(md_path)?;
        let mut new_content = content.clone();

        for line in content.lines() {
            for (label, url) in extract_markdown_links_in_line(line) {
                if url.starts_with("http://") || url.starts_with("https://") || url.starts_with('#')
                {
                    continue;
                }

                if url.starts_with("file:///D:/nautilus-v2/")
                    || url.starts_with("file:///d:/nautilus-v2/")
                {
                    directives.push(format!(
                        "[STALE_LEGACY_REPO_LINK] In `{rel_md}`: link `[{label}]({url})` still points to legacy `{}` instead of `{}`.\n  \
                         👉 AGENT ACTION: Update `[{label}]({url})` in `{rel_md}` to point to its canonical `file:///{}/...` target.",
                        repo_ctx.legacy_python_root.display(),
                        repo_ctx.nautilus_rust_root.display(),
                        repo_ctx.display_root_uri().trim_end_matches('/')
                    ));
                    continue;
                }

                let custom_prefix = format!(
                    "file:///{}/",
                    repo_ctx.display_root_uri().trim_end_matches('/')
                );
                let (url_repo, url_base, stripped) =
                    if let Some(s) = strip_file_repo_prefix(&url, "harness-flow") {
                        ("harness-flow", "file:///D:/harness-flow".to_string(), s)
                    } else if let Some(s) = strip_file_repo_prefix(&url, "nautilus-rust-v2") {
                        (
                            "nautilus-rust-v2",
                            "file:///D:/nautilus-rust-v2".to_string(),
                            s,
                        )
                    } else if let Some(s) = url.strip_prefix(&custom_prefix) {
                        (
                            current_project,
                            format!(
                                "file:///{}",
                                repo_ctx.display_root_uri().trim_end_matches('/')
                            ),
                            s,
                        )
                    } else {
                        continue;
                    };

                let (normalized_stripped, leaked_worktree) =
                    if let Some(after_wt) = stripped.strip_prefix(".worktrees/") {
                        if let Some((_, rest)) = after_wt.split_once('/') {
                            (rest, true)
                        } else {
                            ("", true)
                        }
                    } else {
                        (stripped, false)
                    };

                let mut current_url = url.clone();
                if leaked_worktree {
                    if auto_heal {
                        let old_link = format!("[{label}]({current_url})");
                        let healed_url = format!("{url_base}/{normalized_stripped}");
                        let new_link = format!("[{label}]({healed_url})");
                        new_content = new_content.replace(&old_link, &new_link);
                        current_url = healed_url;
                        total_healed += 1;
                    } else {
                        directives.push(format!(
                            "[WORKTREE_URI_LEAK] In `{rel_md}`: link `[{label}]({url})` leaks `.worktrees/` instead of canonical `main_root`.\n  \
                             👉 AGENT ACTION: Run `--sync --verify` to normalize worktree URIs to `{url_base}/{normalized_stripped}`."
                        ));
                    }
                }

                let (rel_target, anchor_opt) = match normalized_stripped.split_once("#L") {
                    Some((p, a)) => (p, Some(a)),
                    None => (normalized_stripped, None),
                };

                let target_fs_path = if url_repo == current_project {
                    repo_root.join(rel_target)
                } else {
                    let peer_root = if url_repo == "harness-flow" {
                        &repo_ctx.harness_flow_root
                    } else {
                        &repo_ctx.nautilus_rust_root
                    };
                    if !peer_root.exists() {
                        continue;
                    }
                    peer_root.join(rel_target)
                };

                total_verified += 1;
                if !target_fs_path.exists() {
                    directives.push(format!(
                        "[BROKEN_FILE_LINK] In `{rel_md}`: link `[{label}]({url})` points to non-existent path `{rel_target}`.\n  \
                         👉 AGENT ACTION: Fix the path in `{rel_md}` or run `harness-rust.cmd --sync --verify`."
                    ));
                    continue;
                }

                if url_repo == current_project
                    && let Some(anchor_str) = anchor_opt
                    && target_fs_path.is_file()
                {
                    let target_text = fs::read_to_string(&target_fs_path).unwrap_or_default();
                    let max_lines = target_text.lines().count().max(1);
                    let start_line_str = anchor_str.split("-L").next().unwrap_or(anchor_str);
                    let parsed_start = start_line_str.parse::<usize>().unwrap_or(1);

                    let clean_label = label.trim_matches('`').trim();
                    if auto_heal
                        && let Some(&actual_sym_line) = symbol_line_lookup
                            .get(&(rel_target.to_string(), clean_label.to_string()))
                        && !anchor_str.contains("-L")
                        && actual_sym_line != parsed_start
                    {
                        let old_link = format!("[{label}]({current_url})");
                        let healed_url = format!("{url_base}/{rel_target}#L{actual_sym_line}");
                        let new_link = format!("[{label}]({healed_url})");
                        new_content = new_content.replace(&old_link, &new_link);
                        total_healed += 1;
                        continue;
                    }

                    if parsed_start > max_lines {
                        if auto_heal {
                            let old_link = format!("[{label}]({current_url})");
                            let healed_url = format!("{url_base}/{rel_target}#L1-L{max_lines}");
                            let new_link = format!("[{label}]({healed_url})");
                            new_content = new_content.replace(&old_link, &new_link);
                            total_healed += 1;
                        } else {
                            directives.push(format!(
                                "[OUT_OF_BOUNDS_LINE_ANCHOR] In `{rel_md}`: link `[{label}]({url})` points to line {parsed_start}, but `{rel_target}` only has {max_lines} lines.\n  \
                                 👉 AGENT ACTION: Run `harness-rust.cmd --sync --verify` to auto-heal line anchors."
                            ));
                        }
                    }
                }
            }
        }

        if auto_heal && new_content != content {
            fs::write(md_path, new_content)?;
        }
    }

    Ok((total_verified, total_healed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_auto_inventory_markdown(records: &[RustFileDoctRecord]) -> String {
        build_auto_inventory_markdown_with_root(records, "file:///D:/nautilus-rust-v2")
    }

    fn build_scoped_inventory_markdown(
        records: &[RustFileDoctRecord],
        target_crate_prefix: &str,
    ) -> String {
        let scoped: Vec<RustFileDoctRecord> = records
            .iter()
            .filter(|r| r.rel_path.starts_with(target_crate_prefix))
            .cloned()
            .collect();
        build_auto_inventory_markdown(&scoped)
    }

    #[test]
    fn test_extract_pub_symbol_variants() {
        assert_eq!(
            extract_pub_symbol("pub struct MyGate {"),
            Some(("struct".to_string(), "MyGate".to_string()))
        );
        assert_eq!(
            extract_pub_symbol("pub fn evaluate(x: f64) -> bool {"),
            Some(("fn".to_string(), "evaluate".to_string()))
        );
        assert_eq!(
            extract_pub_symbol("pub enum Verdict {"),
            Some(("enum".to_string(), "Verdict".to_string()))
        );
        assert_eq!(compute_fnv1a64_hex(b"nautilus-rust-v2").len(), 16);
    }

    #[test]
    fn test_allowed_root_dirs_includes_cloud_harness_and_codegraph() {
        assert!(ALLOWED_ROOT_DIRS.contains(&".cloud-harness"));
        assert!(ALLOWED_ROOT_DIRS.contains(&".codegraph"));
        assert!(ALLOWED_ROOT_DIRS.contains(&".agents"));
    }

    #[test]
    fn test_master_atlas_and_dossiers_budget() {
        let mut tags = BTreeMap::new();
        tags.insert("@module".to_string(), "COMMON_ICD".to_string());
        tags.insert(
            "@pillar".to_string(),
            "P2_DOMAIN_MODELS_AND_STATE_MACHINES".to_string(),
        );
        tags.insert("@q1_owner".to_string(), "ICD contracts".to_string());
        tags.insert("@q2_coupling".to_string(), "Downstream".to_string());
        tags.insert("@q3_bounds".to_string(), "0 bounds".to_string());
        tags.insert("@q4_test".to_string(), "test_icd".to_string());

        let dummy_records = vec![RustFileDoctRecord {
            rel_path: "crates/common-icd/src/lib.rs".to_string(),
            taxonomy_scope: "SHARED_INFRA".to_string(),
            total_lines: 180,
            executable_code_lines: 120,
            safety_guard_count: 5,
            stub_violation_count: 0,
            protecting_test_target: "tests/test_icd.rs".to_string(),
            test_assertion_count: 10,
            maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
            legacy_origins_evidence: Vec::new(),
            tags,
            symbols: vec![SymbolMetadata {
                name: "verify_common_icd".to_string(),
                kind: "fn".to_string(),
                line: 39,
                doc_summary: "Verifies ICD contracts".to_string(),
                is_associated_item: false,
            }],
            unit_tests: vec!["test_icd".to_string()],
        }];

        let repo_ctx = RepoContext::from_repo_root(PathBuf::from("D:/nautilus-rust-v2"));
        let sitemap = build_master_atlas_sitemap_markdown(&repo_ctx, &dummy_records);
        assert!(sitemap.contains("COMMON_ICD_DOSSIER.md"));
        assert!(sitemap.contains("common-icd"));

        let top_mermaid = build_master_topology_mermaid(&repo_ctx, &[], &[]);
        assert!(top_mermaid.contains("SG_CONTAINERS"));
        assert!(top_mermaid.contains("SG_CRATES"));
        assert!(top_mermaid.len() < 5000, "Master topology must be <= 5 KB");

        let scoped_inv = build_scoped_inventory_markdown(&dummy_records, "crates/common-icd/");
        assert!(scoped_inv.contains("crates/common-icd/src/lib.rs"));
    }

    #[test]
    fn test_living_atlas_and_dossiers_file_size_limits() {
        for root in [Path::new(".")] {
            let master_atlas = root
                .join("docs")
                .join("architecture")
                .join("00_MASTER_LIVING_ARCHITECTURE_ATLAS.md");
            if master_atlas.exists()
                && let Ok(meta) = fs::metadata(&master_atlas)
            {
                assert!(
                    meta.len() <= 48_000,
                    "Master atlas {:?} must be <= 48 KB, got {} bytes",
                    master_atlas,
                    meta.len()
                );
            }
            let dossiers_dir = root.join("docs").join("architecture").join("dossiers");
            if dossiers_dir.exists()
                && let Ok(entries) = fs::read_dir(&dossiers_dir)
            {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("md")
                        && let Ok(meta) = fs::metadata(&path)
                    {
                        assert!(
                            meta.len() <= 45_000,
                            "Dossier {:?} must be <= 45 KB, got {} bytes",
                            path.file_name(),
                            meta.len()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_direction_a_compact_inventory_under_budget() {
        let mut records = Vec::new();
        for f_idx in 0..12 {
            let mut tags = BTreeMap::new();
            tags.insert("@module".to_string(), "MODULE_C_LEARNING_LOOP".to_string());
            tags.insert(
                "@pillar".to_string(),
                "P3_STRATEGY_AND_GATE_LOGIC".to_string(),
            );
            tags.insert(
                "@q1_owner".to_string(),
                "Walk-Forward optimizer and regime filter state machine".to_string(),
            );
            tags.insert(
                "@q2_coupling".to_string(),
                "Upstream(sim2real_worker) -> Downstream(module-b, configs/)".to_string(),
            );
            tags.insert(
                "@q3_bounds".to_string(),
                "ratio in [0.0, 1.35]; finite only".to_string(),
            );
            tags.insert(
                "@q4_test".to_string(),
                format!("crates/module-c-learning-loop/src/shared_mod_{f_idx}.rs::test_case"),
            );

            let mut symbols = Vec::new();
            for s_idx in 0..80 {
                let kind = if s_idx % 4 == 0 { "struct" } else { "fn" };
                symbols.push(SymbolMetadata {
                    name: format!("very_descriptive_quant_symbol_{f_idx}_{s_idx}"),
                    kind: kind.to_string(),
                    line: (s_idx + 1) * 10,
                    doc_summary: "Synthetic symbol".to_string(),
                    is_associated_item: false,
                });
            }

            records.push(RustFileDoctRecord {
                rel_path: format!("crates/module-c-learning-loop/src/shared_mod_{f_idx}.rs"),
                taxonomy_scope: "SHARED_LEARNING_AND_REGIME_FILTER".to_string(),
                total_lines: 1200,
                executable_code_lines: 900,
                safety_guard_count: 15,
                stub_violation_count: 0,
                protecting_test_target: format!("test_case_{f_idx}"),
                test_assertion_count: 20,
                maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
                legacy_origins_evidence: Vec::new(),
                tags,
                symbols,
                unit_tests: vec![format!("test_case_{f_idx}")],
            });
        }

        let compact = build_auto_inventory_markdown(&records);
        assert!(
            compact.len() <= 20_000,
            "Compact auto-inventory for 12 files x 80 symbols must be <= 20 KB, got {} bytes",
            compact.len()
        );
        assert!(compact.contains("crates/module-c-learning-loop/src/shared_mod_0.rs#L1-L1200"));
        assert!(compact.contains("`80 syms`"));
        assert!(
            !compact.contains("#L20)"),
            "Compact inventory must not repeat file:/// URLs per symbol"
        );
    }

    #[test]
    fn test_worktree_link_normalization_in_verify_and_heal() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt37_link_norm_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let wt_root = tmp.join(".worktrees").join("wt99-test");
        let docs_dir = wt_root.join("docs").join("architecture");
        let crate_src = wt_root.join("crates").join("common-icd").join("src");
        fs::create_dir_all(&docs_dir)?;
        fs::create_dir_all(&crate_src)?;
        fs::write(crate_src.join("lib.rs"), "pub fn ok() {}\n")?;

        let md_path = docs_dir.join("sample.md");
        fs::write(
            &md_path,
            "[`lib.rs`](file:///D:/nautilus-rust-v2/.worktrees/wt99-test/crates/common-icd/src/lib.rs#L1)\n",
        )?;

        let repo_ctx = RepoContext::from_repo_root(wt_root.clone());
        let mut directives = Vec::new();
        let (verified, healed) = verify_and_heal_markdown_links(
            &repo_ctx,
            std::slice::from_ref(&md_path),
            &[],
            false,
            &mut directives,
        )?;
        assert_eq!(verified, 1);
        assert_eq!(healed, 0);
        assert!(
            directives.iter().any(|d| d.contains("[WORKTREE_URI_LEAK]")),
            "Expected [WORKTREE_URI_LEAK] directive, got: {directives:?}"
        );

        let mut heal_directives = Vec::new();
        let (verified2, healed2) = verify_and_heal_markdown_links(
            &repo_ctx,
            std::slice::from_ref(&md_path),
            &[],
            true,
            &mut heal_directives,
        )?;
        assert_eq!(verified2, 1);
        assert_eq!(healed2, 1);
        assert!(
            heal_directives.is_empty(),
            "Unexpected directives after heal: {heal_directives:?}"
        );
        let updated = fs::read_to_string(&md_path)?;
        assert!(!updated.contains(".worktrees/wt99-test"));
        assert!(updated.contains("file:///D:/nautilus-rust-v2/crates/common-icd/src/lib.rs#L1"));

        let dossiers_dir = wt_root.join("docs").join("architecture").join("dossiers");
        fs::create_dir_all(&dossiers_dir)?;
        fs::write(
            dossiers_dir.join("OVERSIZED_DOSSIER.md"),
            "x".repeat(45_001),
        )?;
        let mut size_directives = Vec::new();
        verify_atlas_and_dossier_size_limits(
            &wt_root.join("docs").join("architecture"),
            &mut size_directives,
        );
        assert!(
            size_directives
                .iter()
                .any(|d| d.contains("[DOSSIER_SIZE_LIMIT_EXCEEDED]")),
            "Expected [DOSSIER_SIZE_LIMIT_EXCEEDED], got: {size_directives:?}"
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("[WARN] temp cleanup skipped: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt35_self_audit_placement_and_context_budget() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "harness_wt35_self_audit_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(35)
        ));
        let harness_crate = tmp.join("crates").join("nautilus-rust-harness");
        fs::create_dir_all(&harness_crate)?;
        fs::write(
            harness_crate.join("Cargo.toml"),
            "[package]\nname = \"nautilus-rust-harness\"\n",
        )?;
        fs::create_dir_all(tmp.join("docs").join("specs"))?;
        fs::create_dir_all(tmp.join("docs").join("bad_folder"))?;
        fs::create_dir_all(tmp.join(".agents").join("rules"))?;
        fs::create_dir_all(tmp.join("crates").join("harness-core-pure").join("src"))?;
        fs::write(
            tmp.join("crates")
                .join("harness-core-pure")
                .join("src")
                .join("helper.rs"),
            "pub fn ok() {}\n",
        )?;
        fs::create_dir_all(tmp.join("crates").join("module-a-data-plane").join("src"))?;
        fs::write(
            tmp.join("crates")
                .join("module-a-data-plane")
                .join("src")
                .join("bad_name.rs"),
            "pub fn bad() {}\n",
        )?;
        fs::write(tmp.join("AGENTS.md"), "a".repeat(34_000))?;

        let repo_ctx = RepoContext::from_repo_root(tmp.clone());
        let mut directives = Vec::new();
        verify_workspace_directory_and_file_placement(&repo_ctx, &mut directives)?;
        assert!(
            !directives
                .iter()
                .any(|d| d.contains("harness-core-pure/src/helper.rs")),
            "crates/harness-core-pure/ submodules must be exempt from shared_ prefix"
        );
        assert!(
            directives
                .iter()
                .any(|d| d.contains("[INVALID_FILE_TAXONOMY_PREFIX]") && d.contains("bad_name.rs")),
            "non-exempt crate submodules without shared_ prefix must be rejected"
        );
        assert!(
            directives
                .iter()
                .any(|d| d.contains("[INVALID_DOCS_SUBFOLDER]")),
            "harness-flow self-audit must reject non-canonical docs/ subfolders"
        );
        assert!(
            !directives
                .iter()
                .any(|d| d.contains("[FORBIDDEN_ROOT_DIRECTORY]")),
            "harness-flow self-audit must not force nautilus-rust-v2 5-root-dir invariant"
        );

        let mut tax_directives = Vec::new();
        let (tokens, _crates, _skills, table_md) =
            audit_context_and_skill_taxonomy(&repo_ctx, &mut tax_directives)?;
        assert!(tokens > 8000);
        assert!(
            tax_directives
                .iter()
                .any(|d| d.contains("[CONTEXT_BUDGET_EXCEEDED]")),
            "harness-flow self-audit must fail closed when Always-On exceeds 8000 tokens"
        );
        assert!(
            !tax_directives
                .iter()
                .any(|d| d.contains("[MISSING_SPATIAL_CRATE_RULE]")),
            "harness-flow self-audit must not demand 7 trading crates"
        );
        assert!(
            !table_md.contains("file:///D:/nautilus-rust-v2/AGENTS.md"),
            "audit table must emit dynamic repo_root links instead of hardcoded nautilus-rust-v2"
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("[WARN] temp cleanup skipped: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_extract_markdown_links_in_line_balanced() {
        let line = "| [AWAITING_OWNER_APPROVAL] | [CI](file:///D:/harness-flow/.github/workflows/harness_flow_ci.yml) |";
        let links = extract_markdown_links_in_line(line);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].0, "CI");
        assert_eq!(
            links[0].1,
            "file:///D:/harness-flow/.github/workflows/harness_flow_ci.yml"
        );
    }

    #[test]
    fn test_wt38_verify_readonly_report_persistence_and_link_flags() {
        let empty = vec!["nautilus-rust-harness.exe".to_string()];
        assert!(should_persist_doct_reports(&empty));
        assert!(should_verify_doct_links(&empty));

        let verify_only = vec![
            "nautilus-rust-harness.exe".to_string(),
            "--verify".to_string(),
        ];
        assert!(!should_persist_doct_reports(&verify_only));
        assert!(should_verify_doct_links(&verify_only));

        let sync_args = vec![
            "nautilus-rust-harness.exe".to_string(),
            "--sync".to_string(),
        ];
        assert!(should_persist_doct_reports(&sync_args));
        assert!(should_verify_doct_links(&sync_args));

        for flag in [
            "--close-prepare",
            "--pipeline",
            "--cicd-verify",
            "--complete-seal",
        ] {
            let flag_args = vec![
                "nautilus-rust-harness.exe".to_string(),
                flag.to_string(),
                "WT-39".to_string(),
            ];
            assert!(!should_persist_doct_reports(&flag_args));
            assert!(
                should_verify_doct_links(&flag_args),
                "Flag {flag} must enable Living Doct link verification"
            );
        }
    }

    #[test]
    fn test_wt38_bare_worktree_link_and_simultaneous_anchor_heal() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt38_link_heal_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        if tmp.exists()
            && let Err(err) = fs::remove_dir_all(&tmp)
        {
            eprintln!("[WARN] pre-clean skipped: {err}");
        }
        let wt_root = tmp.join(".worktrees").join("wt38-sample");
        let docs_dir = wt_root.join("docs").join("architecture");
        let crate_src = wt_root.join("crates").join("common-icd").join("src");
        fs::create_dir_all(&docs_dir)?;
        fs::create_dir_all(&crate_src)?;
        fs::write(crate_src.join("lib.rs"), "// header\npub fn ok() {}\n")?;

        let md_path = docs_dir.join("sample.md");
        fs::write(
            &md_path,
            concat!(
                "[`wt`](file:///D:/nautilus-rust-v2/.worktrees/wt38-sample)\n",
                "[`ok`](file:///D:/nautilus-rust-v2/.worktrees/wt38-sample/crates/common-icd/src/lib.rs#L99)\n",
                "[`lib.rs`](file:///D:/nautilus-rust-v2/.worktrees/wt38-sample/crates/common-icd/src/lib.rs#L500)\n",
            ),
        )?;

        let rec = RustFileDoctRecord {
            rel_path: "crates/common-icd/src/lib.rs".to_string(),
            taxonomy_scope: "SHARED_ICD_CONTRACT".to_string(),
            total_lines: 2,
            executable_code_lines: 1,
            safety_guard_count: 0,
            stub_violation_count: 0,
            protecting_test_target: "test_ok".to_string(),
            test_assertion_count: 1,
            maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
            legacy_origins_evidence: Vec::new(),
            tags: BTreeMap::new(),
            symbols: vec![SymbolMetadata {
                name: "ok".to_string(),
                kind: "fn".to_string(),
                line: 2,
                doc_summary: String::new(),
                is_associated_item: false,
            }],
            unit_tests: vec!["test_ok".to_string()],
        };

        let repo_ctx = RepoContext::from_repo_root(wt_root.clone());
        let mut heal_directives = Vec::new();
        let (verified, healed) = verify_and_heal_markdown_links(
            &repo_ctx,
            std::slice::from_ref(&md_path),
            std::slice::from_ref(&rec),
            true,
            &mut heal_directives,
        )?;
        assert_eq!(verified, 3);
        assert!(healed >= 3);
        assert!(
            heal_directives.is_empty(),
            "Unexpected directives after heal: {heal_directives:?}"
        );

        let updated = fs::read_to_string(&md_path)?;
        assert!(!updated.contains(".worktrees/wt38-sample"));
        assert!(updated.contains("[`wt`](file:///D:/nautilus-rust-v2/)"));
        assert!(
            updated.contains("[`ok`](file:///D:/nautilus-rust-v2/crates/common-icd/src/lib.rs#L2)")
        );
        assert!(updated.contains(
            "[`lib.rs`](file:///D:/nautilus-rust-v2/crates/common-icd/src/lib.rs#L1-L2)"
        ));

        let mut reverify_directives = Vec::new();
        let (verified_after, healed_after) = verify_and_heal_markdown_links(
            &repo_ctx,
            std::slice::from_ref(&md_path),
            &[rec],
            false,
            &mut reverify_directives,
        )?;
        assert_eq!(verified_after, 3);
        assert_eq!(healed_after, 0);
        assert!(reverify_directives.is_empty(), "{reverify_directives:?}");

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("[WARN] temp cleanup skipped: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt38_sanitize_doct_table_cell_across_inventory_and_parity() {
        let mut tags = BTreeMap::new();
        tags.insert("@module".to_string(), "MOD_A | MOD_B\nLINE2".to_string());
        tags.insert("@pillar".to_string(), "P1 | P2\nP3".to_string());
        tags.insert("@icd_layers".to_string(), "L1 | L5\nFAIL".to_string());
        tags.insert(
            "@python_origin".to_string(),
            "a.py | b.py\nc.py".to_string(),
        );
        tags.insert("@q1_owner".to_string(), "owner | role\nx".to_string());
        tags.insert("@q2_coupling".to_string(), "in | out\nz".to_string());
        tags.insert("@q3_bounds".to_string(), "[0, 1] | finite\nok".to_string());
        tags.insert(
            "@q4_test".to_string(),
            "mod::test_a | mod::test_b\nline2".to_string(),
        );

        let rec = RustFileDoctRecord {
            rel_path: "crates/common-icd/src/lib.rs".to_string(),
            taxonomy_scope: "SCOPE_A | SCOPE_B\nSUB".to_string(),
            total_lines: 10,
            executable_code_lines: 8,
            safety_guard_count: 1,
            stub_violation_count: 0,
            protecting_test_target: "test_a | test_b".to_string(),
            test_assertion_count: 1,
            maturity_tier: "TIER_3_PRODUCTION_VERIFIED".to_string(),
            legacy_origins_evidence: Vec::new(),
            tags,
            symbols: Vec::new(),
            unit_tests: Vec::new(),
        };

        let inv = build_auto_inventory_markdown_with_root(
            std::slice::from_ref(&rec),
            "file:///D:/harness-flow",
        );
        let inv_rows: Vec<&str> = inv.lines().collect();
        assert_eq!(inv_rows.len(), 3);
        let inv_data = inv_rows[2];
        assert!(inv_data.contains("MOD_A \\| MOD_B LINE2"));
        assert!(inv_data.contains("SCOPE_A \\| SCOPE_B SUB"));
        assert!(inv_data.contains("P1 \\| P2 P3"));
        assert!(inv_data.contains("mod::test_a \\| mod::test_b line2"));
        assert_eq!(inv_data.replace("\\|", "").matches('|').count(), 8);

        let repo_ctx = RepoContext::from_repo_root(PathBuf::from("D:/harness-flow"));
        let parity = build_auto_parity_markdown(&repo_ctx, std::slice::from_ref(&rec));
        let parity_rows: Vec<&str> = parity.lines().collect();
        assert_eq!(parity_rows.len(), 3);
        let parity_data = parity_rows[2];
        assert!(parity_data.contains("MOD_A \\| MOD_B LINE2"));
        assert!(parity_data.contains("SCOPE_A \\| SCOPE_B SUB"));
        assert!(parity_data.contains("a.py \\| b.py c.py"));
        assert!(parity_data.contains("L1 \\| L5 FAIL"));
        assert!(parity_data.contains("mod::test_a \\| mod::test_b line2"));
        assert_eq!(parity_data.replace("\\|", "").matches('|').count(), 7);
    }

    #[test]
    fn test_run_doct_sync_and_verify_outcome_metrics() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt39_doct_outcome_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(39)
        ));
        let crate_dir = tmp.join("crates").join("nautilus-rust-harness").join("src");
        let docs_arch = tmp.join("docs").join("architecture");
        let docs_reports = tmp.join("docs").join("reports");
        fs::create_dir_all(&crate_dir)?;
        fs::create_dir_all(&docs_arch)?;
        fs::create_dir_all(&docs_reports)?;
        fs::write(
            tmp.join("crates")
                .join("nautilus-rust-harness")
                .join("Cargo.toml"),
            "[package]\nname = \"nautilus-rust-harness\"\n",
        )?;

        let mut src = String::from(
            "//! @module: NAUTILUS_RUST_NODE\n\
             //! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES\n\
             //! @icd_layers: L1_AST, L5_FAIL_CLOSED\n\
             //! @python_origin: (Pure-Rust)\n\
             //! @q1_owner: Sample Tier-3 verifier\n\
             //! @q2_coupling: Standalone\n\
             //! @q3_bounds: Finite [0.0, 1.0]\n\
             //! @q4_test: crates/nautilus-rust-harness/src/sample_mod.rs::test_sample_tier3\n\n\
             /// Evaluates finite bounded input.\n\
             fn evaluate_bounded(val: f64) -> Result<f64, String> {\n\
                 if !val.is_finite() {\n\
                     return Err(\"non-finite\".to_string());\n\
                 }\n",
        );
        for i in 0..45 {
            src.push_str(&format!("    let _step_{i} = val + {i}.0;\n"));
        }
        src.push_str(
            "    Ok(val)\n}\n\n\
             #[cfg(test)]\nmod tests {\n    use super::*;\n\
                 #[test]\n    fn test_sample_tier3() {\n\
                     assert!(evaluate_bounded(1.0).is_ok());\n\
                     assert!(evaluate_bounded(f64::NAN).is_err());\n\
                 }\n}\n",
        );
        fs::write(crate_dir.join("sample_mod.rs"), src)?;

        fs::write(
            docs_reports.join("watchdog_cognitive_report_wt39.json"),
            r#"{"c_h_score": 0.1875}"#,
        )?;

        let repo_ctx = RepoContext::from_repo_root(tmp.clone());
        let args = vec![
            "nautilus-rust-harness.exe".to_string(),
            "--complete-seal".to_string(),
            "WT-39".to_string(),
        ];
        let outcome = run_doct_sync_and_verify(&repo_ctx, &args, false, true)?;
        assert_eq!(outcome.total_rust_files, 1);
        assert_eq!(outcome.verified_tier3_files, 1);
        assert_eq!(outcome.broken_links_count, 0);
        assert!(outcome.overall_pass, "Violations: {:?}", outcome.violations);
        assert!((outcome.c_h_score - 0.1875).abs() < 1e-6);

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("[WARN] temp cleanup skipped: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt59_allowed_root_dirs_includes_dot_config() {
        assert!(
            ALLOWED_ROOT_DIRS.contains(&".config"),
            "ALLOWED_ROOT_DIRS must allow `.config` for `.config/nextest.toml` SSOT parity"
        );
        assert_eq!(ALLOWED_ROOT_DIRS.len(), 18);
    }

    #[test]
    fn test_wt66_write_doct_status_reports_normalizes_elapsed_ms_to_zero() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt66_doct_elapsed_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(66)
        ));
        let arch_dir = tmp.join("docs").join("architecture");
        let rep_dir = tmp.join("docs").join("reports");
        fs::create_dir_all(&arch_dir)?;
        fs::create_dir_all(&rep_dir)?;

        let report = LivingAtlasStatusReport {
            repository_root: "D:/harness-flow".to_string(),
            elapsed_ms: 777,
            rust_files_scanned: 1,
            public_symbols_indexed: 2,
            config_files_count: 1,
            sql_files_count: 0,
            markdown_links_verified: 3,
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
        };
        write_doct_status_reports(&arch_dir, &rep_dir, &report)?;
        assert_eq!(report.elapsed_ms, 777);

        for path in [
            arch_dir.join("living_atlas_status.json"),
            rep_dir.join("migration_audit_summary.json"),
        ] {
            let parsed: LivingAtlasStatusReport =
                serde_json::from_str(&fs::read_to_string(&path)?)?;
            assert_eq!(parsed.elapsed_ms, 0);
            assert_eq!(parsed.overall_status, "PASS");
        }
        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("[WARN] temp cleanup skipped: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt75a_master_atlas_4_markers_fail_closed_and_sync_roundtrip() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt75a_atlas_markers_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .context("System clock before UNIX_EPOCH")?
                .as_nanos()
        ));
        let crate_dir = tmp.join("crates").join("nautilus-rust-harness").join("src");
        let arch_dir = tmp.join("docs").join("architecture");
        let reports_dir = tmp.join("docs").join("reports");
        fs::create_dir_all(&crate_dir)?;
        fs::create_dir_all(&arch_dir)?;
        fs::create_dir_all(&reports_dir)?;
        fs::write(
            tmp.join("crates")
                .join("nautilus-rust-harness")
                .join("Cargo.toml"),
            "[package]\nname = \"nautilus-rust-harness\"\n",
        )?;
        fs::write(
            crate_dir.join("sample.rs"),
            "//! @module: NAUTILUS_RUST_NODE\n\
             //! @pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES\n\
             //! @icd_layers: L1_AST, L5_FAIL_CLOSED\n\
             //! @python_origin: (Pure-Rust)\n\
             //! @q1_owner: Sample\n\
             //! @q2_coupling: None\n\
             //! @q3_bounds: Finite\n\
             //! @q4_test: crates/nautilus-rust-harness/src/sample.rs::test_s\n\
             pub fn s() -> bool { true }\n\
             #[cfg(test)] mod tests { #[test] fn test_s() { assert!(super::s()); } }\n",
        )?;

        let atlas_path = arch_dir.join("00_MASTER_LIVING_ARCHITECTURE_ATLAS.md");
        let repo_ctx = RepoContext::from_repo_root(tmp.clone());
        let verify_args = vec!["bin".to_string(), "--verify".to_string()];
        let sync_args = vec!["bin".to_string(), "--sync".to_string()];

        // --sync without a valid Git repository must fail closed (zero synthetic "unknown" SHA)
        let no_git_sync_err = run_doct_sync_and_verify(&repo_ctx, &sync_args, true, false)
            .expect_err("--sync outside git repo must fail closed");
        assert!(
            no_git_sync_err
                .to_string()
                .contains("[GIT_HEAD_UNAVAILABLE]")
        );

        // Initialize ephemeral git repository so HEAD commit identity is real and verifiable
        for args in [
            vec!["init"],
            vec!["config", "user.email", "test@example.com"],
            vec!["config", "user.name", "Test User"],
            vec!["add", "crates/nautilus-rust-harness/Cargo.toml"],
            vec!["-c", "commit.gpgsign=false", "commit", "-m", "init"],
        ] {
            let status = std::process::Command::new("git")
                .current_dir(&tmp)
                .args(&args)
                .status()?;
            assert!(status.success(), "git {args:?} failed in atlas test repo");
        }

        // Read-only --verify (do_sync=false) must NOT write Archify HTML, but still resolves Git commit SHA
        let verify_res = run_doct_sync_and_verify(&repo_ctx, &verify_args, true, false)?;
        assert!(
            verify_res.report.atlas_commit_sha.is_some(),
            "--verify inside git repo must populate real atlas_commit_sha"
        );
        assert!(
            !reports_dir
                .join("living_architecture_dataflow.html")
                .exists(),
            "--verify (do_sync=false) must not pre-sync Archify HTML"
        );

        // Absent Master Atlas file must fail closed during --sync (zero silent skip)
        let absent_err = run_doct_sync_and_verify(&repo_ctx, &sync_args, true, false)
            .expect_err("Absent Master Atlas file must fail closed during --sync");
        assert!(absent_err.to_string().contains("[MISSING_ATLAS_MARKER]"));

        // Missing ARCHIVE-TOMBSTONE marker must fail closed during --sync
        fs::write(
            &atlas_path,
            "# Atlas\n\
             <!-- AUTO-GENERATED-META:START --><!-- AUTO-GENERATED-META:END -->\n\
             <!-- AUTO-GENERATED-MINDMAP-AS-CODE:START --><!-- AUTO-GENERATED-MINDMAP-AS-CODE:END -->\n\
             <!-- AUTO-GENERATED-DOCT-INVENTORY:START --><!-- AUTO-GENERATED-DOCT-INVENTORY:END -->\n",
        )?;

        let err = run_doct_sync_and_verify(&repo_ctx, &sync_args, true, false)
            .expect_err("Missing 4th mandatory Atlas marker must fail closed");
        assert!(err.to_string().contains("[MISSING_ATLAS_MARKER]"));

        // With all 4 mandatory markers present, --sync populates all 4 blocks and tombstones JSON
        fs::write(
            &atlas_path,
            "# Atlas\n\
             <!-- AUTO-GENERATED-META:START --><!-- AUTO-GENERATED-META:END -->\n\
             <!-- AUTO-GENERATED-MINDMAP-AS-CODE:START --><!-- AUTO-GENERATED-MINDMAP-AS-CODE:END -->\n\
             <!-- AUTO-GENERATED-DOCT-INVENTORY:START --><!-- AUTO-GENERATED-DOCT-INVENTORY:END -->\n\
             <!-- AUTO-GENERATED-ARCHIVE-TOMBSTONE:START --><!-- AUTO-GENERATED-ARCHIVE-TOMBSTONE:END -->\n",
        )?;
        let ok = run_doct_sync_and_verify(&repo_ctx, &sync_args, true, false)?;
        let synced_md = fs::read_to_string(&atlas_path)?;
        assert!(synced_md.contains("`harness-flow`"));
        assert!(synced_md.contains("flowchart TD"));
        assert!(synced_md.contains("sample.rs"));
        assert!(synced_md.contains("ZERO_ACTIVE_TOMBSTONES"));
        assert!(
            arch_dir
                .join("living_architecture_tombstones.json")
                .is_file()
        );
        let df_html = fs::read_to_string(reports_dir.join("living_architecture_dataflow.html"))?;
        assert!(df_html.contains("harness-flow"));
        assert!(df_html.contains("nautilus-rust-harness"));
        assert_eq!(ok.report.archived_tombstones_count, 0);

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("[WARN] temp cleanup skipped: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt76b_verify_protecting_test_counts_canonical_float_macros() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!(
            "wt76b_doct_float_macros_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .context("System clock before UNIX_EPOCH")?
                .as_nanos()
        ));
        let crate_dir = tmp.join("crates").join("common-icd").join("src");
        fs::create_dir_all(&crate_dir)?;
        fs::write(
            crate_dir.join("float_sample.rs"),
            concat!(
                "#[cfg(test)]\n",
                "mod tests {\n",
                "    #[test]\n",
                "    fn test_float_macros() {\n",
                "        // assert_f64_bits_eq!(0.0, 0.0);\n",
                "        assert_f64_bits_eq!(0.0, 0.0);\n",
                "        assert_f64_bits_ne!(0.0, 1.0);\n",
                "        assert_f64_approx_eq!(1.0, 1.0 + 1e-15);\n",
                "        approx_eq!(f64, 1.0, 1.0, epsilon = 1e-12);\n",
                "        assert_unrecognized!(1.0, 1.0);\n",
                "    }\n",
                "}\n",
            ),
        )?;

        let mut directives = Vec::new();
        let count = verify_protecting_test(
            &tmp,
            "crates/common-icd/src/float_sample.rs",
            "crates/common-icd/src/float_sample.rs::test_float_macros",
            &mut directives,
        );
        assert_eq!(count, 4);
        assert!(
            directives.is_empty(),
            "Unexpected directives: {directives:?}"
        );

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("[WARN] temp cleanup skipped: {err}");
        }
        Ok(())
    }

    #[test]
    fn test_wt77b_rule_frontmatter_silent_drop_gate() -> Result<()> {
        // 1. Valid triggers (BOM + CRLF safe)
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
                "---\ntrigger: glob\nglobs:\n  - \"crates/**/*.rs\"\n---\n# Body\n"
            )
            .is_ok()
        );
        assert!(
            validate_rule_frontmatter(".agents/rules/d.md", "---\ntrigger: manual\n---\n").is_ok()
        );

        // 2. Fail-closed rejections: missing, unclosed, unknown trigger, duplicate trigger, missing description/globs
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
        ] {
            let err = validate_rule_frontmatter(".agents/rules/bad.md", bad)
                .expect_err("Expected invalid frontmatter to fail closed");
            assert!(
                err.contains("RULE_SILENT_DROP_FRONTMATTER_INVALID"),
                "{err}"
            );
        }

        // 3. Directory scan catches missing frontmatter while ignoring non-.md files
        let tmp = std::env::temp_dir().join(format!(
            "wt77b_rule_fm_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .context("System clock before UNIX_EPOCH")?
                .as_nanos()
        ));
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

        let missing_repo = tmp.join("missing_rules_repo");
        fs::create_dir_all(missing_repo.join(".agents"))?;
        let mut tax_dirs = Vec::new();
        let tax_err = audit_context_and_skill_taxonomy(
            &RepoContext::from_repo_root(missing_repo),
            &mut tax_dirs,
        )
        .expect_err("Missing .agents/rules under .agents must fail --verify closed")
        .to_string();
        assert!(tax_err.contains("RULE_SILENT_DROP_SCAN_ERROR"), "{tax_err}");

        if let Err(err) = fs::remove_dir_all(&tmp) {
            eprintln!("[WARN] temp cleanup skipped: {err}");
        }
        Ok(())
    }
}
