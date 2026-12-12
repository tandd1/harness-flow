---
id: PLAN_WT37_COMPACT_DOCT_INVENTORY_AND_URI_NORMALIZATION
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-37
status: BACKFILLED_POST_MERGE
target_files:
  - task_contract.json
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/archify_html_compiler.rs
  - docs/specs/SPEC_WT37_COMPACT_DOCT_INVENTORY_AND_URI_NORMALIZATION.md
  - docs/plans/PLAN_WT37_COMPACT_DOCT_INVENTORY_AND_URI_NORMALIZATION.md
  - docs/traces/TRACE_WT37.md
created_at: 2026-12-12
updated_at: 2026-12-12
---

# PLAN_WT37 — Compact DOCT Inventory, Atlas/Dossier Byte Limits & Worktree URI Normalization

- **Spec 1:1**: [`SPEC_WT37_COMPACT_DOCT_INVENTORY_AND_URI_NORMALIZATION.md`](../specs/SPEC_WT37_COMPACT_DOCT_INVENTORY_AND_URI_NORMALIZATION.md)

## 1. Execution Steps
1. Implement `format_compact_symbol_summary`, `sanitize_doct_table_cell`, and `verify_atlas_and_dossier_size_limits` in `crates/nautilus-rust-harness/src/main.rs` (`ad97bdf`).
2. Normalize `file:///` prefixes via `resolve_project_main_root` across `crates/nautilus-rust-harness/src/archify_html_compiler.rs` and `main.rs`, plus `.worktrees/` detection/healing in `verify_and_heal_markdown_links`.
3. Add unit tests (`test_direction_a_compact_inventory_under_budget`, `test_worktree_link_normalization_in_verify_and_heal`, and archify HTML worktree test), merge `ad97bdf` to `main` (`6f49eb9`), and backfill `SPEC_WT37`, `PLAN_WT37`, and `TRACE_WT37`.
4. Run `--audit-quality WT-37` and verify `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --workspace`.

## 2. Impact Analysis
- **Direct Scope**: `crates/nautilus-rust-harness/src/main.rs` and `crates/nautilus-rust-harness/src/archify_html_compiler.rs` (`+365/-42` lines in `ad97bdf`) plus `docs/` backfill artifacts.
- **Downstream Impact**: Keeps Atlas/Dossiers within `48,000` B / `45,000` B budgets and normalizes worktree URIs across HTML/Markdown outputs. Three residual edge cases (`--verify` report persistence, bare `.worktrees/<name>` links, full cell sanitization) were resolved subsequently in `WT-38`.
- **Risk**: `high_risk` per `task_contract.json` (`harness` binary source); requires independent C3 Arbiter attestation.
