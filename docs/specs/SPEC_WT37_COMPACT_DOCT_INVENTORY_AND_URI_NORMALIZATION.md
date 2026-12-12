---
id: SPEC_WT37_COMPACT_DOCT_INVENTORY_AND_URI_NORMALIZATION
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-37
status: BACKFILLED_POST_MERGE
created_at: 2026-12-12
updated_at: 2026-12-12
---

# SPEC_WT37 — Compact DOCT Inventory, Atlas/Dossier Byte Limits & Worktree URI Normalization

## 1. Problem Statement
1. **Atlas & Dossier byte-size bloat**: `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` and `docs/architecture/dossiers/*.md` exceeded byte-size budgets due to verbose per-symbol `file:///` anchor links in the auto-generated DOCT inventory table.
2. **Worktree URI leaks in HTML/Markdown generators**: `archify_html_compiler.rs`, `build_scoped_inventory_markdown_for_root`, `LivingAtlasStatusReport::repository_root`, and `verify_and_heal_markdown_links` leaked or failed to heal `.worktrees/<wt>` paths when invoked inside a worktree.

## 2. Requirements (`L5_FAIL_CLOSED`)
1. Replace per-symbol `file:///` URLs in `build_auto_inventory_markdown_with_root` with `format_compact_symbol_summary` and sanitize table cells via `sanitize_doct_table_cell`.
2. Enforce `verify_atlas_and_dossier_size_limits` (`<= 48,000` bytes for `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` and `<= 45,000` bytes for `docs/architecture/dossiers/*.md`).
3. Normalize `file:///` prefixes via `resolve_project_main_root` across `archify_html_compiler.rs` renderers, `build_scoped_inventory_markdown_for_root`, `LivingAtlasStatusReport::repository_root`, and detect/heal `.worktrees/` paths in `verify_and_heal_markdown_links`.
