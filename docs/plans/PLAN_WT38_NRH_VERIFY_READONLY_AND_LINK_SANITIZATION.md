---
id: PLAN_WT38_NRH_VERIFY_READONLY_AND_LINK_SANITIZATION
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-38
status: IN_PROGRESS
target_files:
  - task_contract.json
  - crates/nautilus-rust-harness/src/main.rs
  - docs/specs/SPEC_WT38_NRH_VERIFY_READONLY_AND_LINK_SANITIZATION.md
  - docs/plans/PLAN_WT38_NRH_VERIFY_READONLY_AND_LINK_SANITIZATION.md
  - docs/traces/TRACE_WT38.md
created_at: 2026-12-12
updated_at: 2026-12-12
---

# PLAN_WT38 — NRH Read-Only `--verify`, Worktree Link Normalization & Table Cell Sanitization

- **Spec 1:1**: [`SPEC_WT38_NRH_VERIFY_READONLY_AND_LINK_SANITIZATION.md`](../specs/SPEC_WT38_NRH_VERIFY_READONLY_AND_LINK_SANITIZATION.md)

## 1. Execution Steps
1. Bind `spec_path` and `plan_path` in `task_contract.json`.
2. Patch `crates/nautilus-rust-harness/src/main.rs`:
   - Fix `should_persist_doct_reports(do_sync)` so `--verify` without `--sync` does not write JSON reports.
   - Fix bare `.worktrees/<name>` normalization and `current_url` tracking in `verify_and_heal_markdown_links`.
   - Apply `sanitize_doct_table_cell` across `@module`, `taxonomy_scope`, `@pillar`, `@icd_layers`, `@python_origin`, and `@q4_test` in inventory/parity/SSOT table builders.
3. Add unit tests covering all 3 fixes in `crates/nautilus-rust-harness/src/main.rs`.
4. Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `harness-rust.cmd --sync --verify` inside `.worktrees/wt38-task`.

## 2. Impact Analysis
- **Direct Scope**: `crates/nautilus-rust-harness/src/main.rs` only (no signature changes to `archify_html_compiler.rs` or `universal_gates.rs`).
- **Downstream Impact**: `NRH` `--verify` becomes strictly read-only on `main`; `--sync --verify` behavior remains preserved.
- **Risk**: `high_risk` per `task_contract.json` (`harness` binary source). Requires independent C3 Arbiter attestation before `--close-prepare` / release packaging.
