# TRACE_WT37 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- `D-01`: Replaced per-symbol `file:///` URLs in the DOCT auto-inventory table (`build_auto_inventory_markdown_with_root`) with `format_compact_symbol_summary` and added `sanitize_doct_table_cell` to keep `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` and crate dossiers compact (commit `ad97bdf`, merged to `main` via `6f49eb9`).
- `D-02`: Added `verify_atlas_and_dossier_size_limits` enforcing `<= 48,000` B for `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` and `<= 45,000` B for `docs/architecture/dossiers/*.md`.
- `D-03`: Normalized `file:///` prefixes via `resolve_project_main_root` in `archify_html_compiler.rs` (`render_archify_interactive_html`, `render_archify_6pillars_html`, `render_archify_dataflow_html`, `sync_archify_interactive_atlas`), `build_scoped_inventory_markdown_for_root`, `LivingAtlasStatusReport::repository_root`, and added `.worktrees/` detection/healing in `verify_and_heal_markdown_links`.
- `D-04`: Backfilled `SPEC_WT37_COMPACT_DOCT_INVENTORY_AND_URI_NORMALIZATION.md`, `PLAN_WT37_COMPACT_DOCT_INVENTORY_AND_URI_NORMALIZATION.md`, and `TRACE_WT37.md` in `.worktrees/wt37-compact-doct-inventory` for `--audit-quality WT-37` and `--close-prepare` readiness.

## [DEFECTS_AND_BUGS_FIXED]
- `[45f054a049e5baf9]` (`DISHONEST_TRACE_RECONCILIATION`): Initial post-merge backfill in `TRACE_WT37.md` claimed an empty defect registry while documenting the Atlas/Dossier bloat and URI normalization fixes under `## [DEFECTS_AND_BUGS_FIXED]`; reconciled with `docs/reports/defect_and_bug_registry.json`.
- Compact DOCT inventory & URI normalization fixes (`ad97bdf`, merged to `main` via `6f49eb9`): Replaced per-symbol `file:///` URLs with `format_compact_symbol_summary` + `sanitize_doct_table_cell`, added `verify_atlas_and_dossier_size_limits` (`<= 48,000 B` Atlas / `<= 45,000 B` Dossier), and normalized `file:///` prefixes via `resolve_project_main_root` across `archify_html_compiler.rs`, `build_scoped_inventory_markdown_for_root`, `LivingAtlasStatusReport::repository_root`, and `verify_and_heal_markdown_links`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Scope: 2 files modified in `ad97bdf` (`main.rs` and `archify_html_compiler.rs`, `+365/-42` total) plus `SPEC`/`PLAN`/`TRACE` closure docs.
- Release artifact packaged on `main` as `NRH-1.4.11` (`bin/releases/NRH-1.4.11/nautilus-rust-harness.exe`, `binary_fnv1a64: 41616075c3374de3`, `git_commit_sha: 6f49eb9bbfdd25ba95f8bc1b2e14b8805c113564`), subsequently superseded by `NRH-1.4.12`.

## [FRICTION_TAGS]
- `TRACE_BACKFILL_POST_MERGE`: `SPEC_WT37`, `PLAN_WT37`, and `TRACE_WT37` were backfilled post-merge after `ad97bdf` / `6f49eb9` so `WT-37` passes `--audit-quality` and closes cleanly.

## [LESSON_CANDIDATES]
- `LC-01`: Auto-generated Markdown tables must bound per-row URL verbosity and sanitize cell delimiters (`|`, newlines) so DOCT syncs never inflate Atlas/Dossier byte budgets.
- `LC-02`: Read-only `--verify` and link-healing paths require explicit unit tests covering edge cases (bare `.worktrees/<wt>` links and combined leak + anchor drift).

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-37 (`ad97bdf` merged as `6f49eb9`, packaged as `NRH-1.4.11`)
- SKIPPED: Historical per-turn token counts and exact pre-merge `cargo test` stdout from the original WT-37 session were not re-captured during post-merge backfill; `--close-prepare` is deferred to final consolidated batch.
- UNCHECKED: `--verify` read-only JSON non-mutation, bare `.worktrees/<wt>` URI edge case, and combined leak + `#L` anchor auto-heal in one pass (subsequently addressed in `WT-38`).
- RISKS: Active `NRH-1.4.11` binary on `main` at the time of `6f49eb9` retained `should_persist_doct_reports = do_sync || do_verify` until `WT-38` / `NRH-1.4.12` landed.
