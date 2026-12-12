---
id: SPEC_WT38_NRH_VERIFY_READONLY_AND_LINK_SANITIZATION
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-38
status: IN_PROGRESS
created_at: 2026-12-12
updated_at: 2026-12-12
---

# SPEC_WT38 — NRH Read-Only `--verify`, Worktree Link Normalization & Table Cell Sanitization

## 1. Problem Statement
1. **Read-only `--verify` mutation bug**: `main.rs` sets `should_persist_doct_reports = do_sync || do_verify`, causing `--verify` (without `--sync`) to overwrite `docs/architecture/living_atlas_status.json` and `docs/reports/migration_audit_summary.json` on disk.
2. **Worktree link normalization & double-mutation bug in `verify_and_heal_markdown_links`**:
   - Bare `.worktrees/<name>` links without a trailing `/` fall into `else { (stripped, true) }`, leaving `.worktrees/<name>` unstripped.
   - When a link has both a `.worktrees/<name>/` leak and a stale or out-of-bounds `#L` anchor, `auto_heal` replaces `url` in `new_content` for the leak, then attempts to match the stale original `url` during anchor healing, failing to heal the anchor in one pass.
3. **Incomplete `sanitize_doct_table_cell` coverage**: `build_auto_inventory_markdown_with_root` and `build_auto_parity_markdown` sanitize `q1..q4` (or only `py_origin.replace('|', "\\|")`), leaving `@module`, `taxonomy_scope`, `@pillar`, `@icd_layers`, and `@q4_test` unsanitized against `|` or newlines.

## 2. Requirements (`L5_FAIL_CLOSED`)
1. `should_persist_doct_reports(do_sync)` MUST return `false` when `do_sync == false` (`--verify` runs in-memory audit and returns PASS/FAIL without mutating JSON/MD files).
2. `verify_and_heal_markdown_links` MUST strip bare `.worktrees/<name>` to `""` (`file:///D:/<repo>/`) and track `current_url` so simultaneous worktree-leak and `#L` anchor healing succeeds in one pass.
3. All `@doct` metadata cells (`@module`, `taxonomy_scope`, `@pillar`, `@icd_layers`, `@python_origin`, `@q1..@q4`) emitted into Markdown inventory and parity tables MUST pass through `sanitize_doct_table_cell`.
