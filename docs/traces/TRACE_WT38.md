# TRACE_WT38 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- `D-01`: Extracted `should_persist_doct_reports(do_sync)` returning `do_sync` in `crates/nautilus-rust-harness/src/main.rs` so `--verify` without `--sync` runs full DOCT/link/budget verification in-memory and exits 0/2 without overwriting `docs/architecture/living_atlas_status.json` or `docs/reports/migration_audit_summary.json`.
- `D-02`: Fixed `verify_and_heal_markdown_links` in `crates/nautilus-rust-harness/src/main.rs` to normalize bare `.worktrees/<name>` links to `""` (`file:///D:/<repo>/`) and track `current_url` across worktree-leak replacement and `#L` anchor healing in one pass.
- `D-03`: Applied `sanitize_doct_table_cell` across `@module`, `taxonomy_scope`, `@pillar`, `@icd_layers`, `@python_origin`, `@q4_test`, and `protecting_test_target` in `build_auto_inventory_markdown_with_root`, `build_auto_parity_markdown`, and `build_auto_migration_ssot_markdown`.
- `D-04`: Left `build_auto_mindmap_mermaid` untouched because `harness-flow` has neither `05_SHARED_V7_V11_TAXONOMY_AND_NAMING_GUIDE.md` nor `dossiers/MASTER_SYSTEM_ASSEMBLY_DOSSIER.md`, and `task_contract.json` untouched (`spec_path`/`plan_path` are auto-discovered from `docs/specs/` and `docs/plans/`).

## [DEFECTS_AND_BUGS_FIXED]
- `BUG-01`: `--verify` persisted `living_atlas_status.json` and `migration_audit_summary.json` due to `should_persist_doct_reports = do_sync || do_verify`. Fixed to `do_sync` only.
- `BUG-02`: Bare `.worktrees/<name>` URLs without a trailing `/` returned `(stripped, true)` in `verify_and_heal_markdown_links`, leaving `.worktrees/<name>` unstripped, and subsequent `#L` anchor healing matched against stale `url` after `new_content` already replaced the leaked `.worktrees/` prefix.
- `BUG-03`: `build_auto_inventory_markdown_with_root` and `build_auto_parity_markdown` left `@module`, `taxonomy_scope`, `@pillar`, `@icd_layers`, and `@q4_test` unsanitized against `|` and newlines.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Scope: `crates/nautilus-rust-harness/src/main.rs`, `docs/specs/SPEC_WT38_NRH_VERIFY_READONLY_AND_LINK_SANITIZATION.md`, `docs/plans/PLAN_WT38_NRH_VERIFY_READONLY_AND_LINK_SANITIZATION.md`, `docs/traces/TRACE_WT38.md`, and synced DOCT artifacts.
- Verification in `.worktrees/wt38-task`: `cargo fmt --check` PASS, `cargo clippy --all-targets -- -D warnings` PASS, `cargo test` PASS (`62 passed; 0 failed; 0 ignored`).

## [FRICTION_TAGS]
- `IMMUTABLE_CONTRACT_HOOK`: Pre-tool hook blocked direct edits to `task_contract.json` (`[RED_LINE_1_CONTRACT_IMMUTABLE]`); `find_spec_and_plan_paths` discovers `SPEC_WT38_*` and `PLAN_WT38_*` dynamically.
- `CLEANUP_REPORTS_NOT_EMPTY`: `D:\harness-flow\reports` still contains git-tracked `WP-19/` and `WT-29/` (6 files each); only empty `reports/WT-30` was removed.

## [LESSON_CANDIDATES]
- `LC-01`: Multi-step string replacements on the same Markdown link inside `verify_and_heal_markdown_links` must update `current_url` after each rewrite so subsequent anchor healing does not match stale text.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-38 (`feat/wt38-task`, `risk_lane: high_risk`)
- SKIPPED: `NRH-1.4.12` release binary build, `--audit-quality` / C3 Arbiter attestation, `--close-prepare`, `--complete-seal`, and merge to `main` (explicitly deferred per Track 1 instructions).
- UNCHECKED: End-to-end CLI `--verify` invocation against a freshly compiled `NRH-1.4.12` binary (verified via unit test `test_wt38_verify_readonly_report_persistence_flag` + `cargo test` 62/62).
- RISKS: Active `NRH-1.4.11` binary on `main` does not yet include the `WT-38` fixes until Owner authorizes C3 review and `NRH-1.4.12` release packaging.
