# TRACE_WT37 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- `D-01`: Replaced per-symbol `file:///` URLs in the DOCT auto-inventory table (`build_auto_inventory_markdown_with_root`) with `format_compact_symbol_summary` and added `sanitize_doct_table_cell` to keep `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` and crate dossiers compact (commit `ad97bdf`, merged to `main` via `6f49eb9`).
- `D-02`: Added `verify_atlas_and_dossier_size_limits` enforcing `<= 48,000` B for `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` and `<= 45,000` B for `docs/architecture/dossiers/*.md`.
- `D-03`: Normalized `file:///` prefixes via `resolve_project_main_root` in `archify_html_compiler.rs` (`render_archify_interactive_html`, `render_archify_6pillars_html`, `render_archify_dataflow_html`, `sync_archify_interactive_atlas`), `build_scoped_inventory_markdown_for_root`, `LivingAtlasStatusReport::repository_root`, and added `.worktrees/` detection/healing in `verify_and_heal_markdown_links`.

## [DEFECTS_AND_BUGS_FIXED]
- `BUG-01`: Master Atlas and crate dossiers exceeded byte-size budgets due to verbose per-symbol `file:///` anchor links in the auto-generated inventory table. Fixed in `ad97bdf` (`crates/nautilus-rust-harness/src/main.rs`, `+365 / -42` total across 2 files).
- `BUG-02`: `archify_html_compiler.rs` and `LivingAtlasStatusReport` leaked `.worktrees/<wt>` paths when executed from a worktree. Fixed via `resolve_project_main_root` normalization (`crates/nautilus-rust-harness/src/archify_html_compiler.rs`, `+32` lines diff).

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Scope: 2 files modified in `ad97bdf` (`main.rs` and `archify_html_compiler.rs`), merged via `6f49eb9`.
- Release artifact packaged as `NRH-1.4.11` (`bin/releases/NRH-1.4.11/nautilus-rust-harness.exe`, `binary_fnv1a64: 41616075c3374de3`, `git_commit_sha: 6f49eb9bbfdd25ba95f8bc1b2e14b8805c113564`).
- Trace backfill recorded on `main` post-merge prior to `WT-38`.

## [FRICTION_TAGS]
- `TRACE_BACKFILL_POST_MERGE`: `TRACE_WT37.md` remained at its initialization stub on `main` after merge `6f49eb9` and was backfilled on `main` prior to `WT-38`.

## [LESSON_CANDIDATES]
- `LC-01`: Auto-generated Markdown tables must bound per-row URL verbosity and sanitize cell delimiters (`|`, newlines) so DOCT syncs never inflate Atlas/Dossier byte budgets.
- `LC-02`: Read-only `--verify` and link-healing paths require explicit unit tests covering edge cases (bare `.worktrees/<wt>` links and combined leak + anchor drift).

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-37 (`ad97bdf` merged as `6f49eb9`, packaged as `NRH-1.4.11`)
- SKIPPED: Historical per-turn token counts and exact pre-merge `cargo test` stdout from the original WT-37 session were not re-captured during post-merge backfill.
- UNCHECKED: `--verify` read-only JSON non-mutation, bare `.worktrees/<wt>` URI edge case, and combined leak + `#L` anchor auto-heal in one pass (deferred to `WT-38`).
- RISKS: Active `NRH-1.4.11` binary still sets `should_persist_doct_reports = do_sync || do_verify`, which mutates `living_atlas_status.json` and `migration_audit_summary.json` during `--verify` until `WT-38` lands.
