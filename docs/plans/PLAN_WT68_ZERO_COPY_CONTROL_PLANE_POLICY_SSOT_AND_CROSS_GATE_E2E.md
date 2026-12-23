---
id: PLAN_WT68_ZERO_COPY_CONTROL_PLANE_POLICY_SSOT_AND_CROSS_GATE_E2E
spec_ref: docs/specs/SPEC_WT68_ZERO_COPY_CONTROL_PLANE_POLICY_SSOT_AND_CROSS_GATE_E2E.md
module: nautilus_rust_harness
milestone: WT-68
status: READY_FOR_WT68
created_at: 2026-12-23
updated_at: 2026-12-23
---

# PLAN_WT68 — Implementation Checklist (`NRH-2.0.5`)

- **1:1 Specification**: [`SPEC_WT68_ZERO_COPY_CONTROL_PLANE_POLICY_SSOT_AND_CROSS_GATE_E2E.md`](../specs/SPEC_WT68_ZERO_COPY_CONTROL_PLANE_POLICY_SSOT_AND_CROSS_GATE_E2E.md)

## 1. Execution Checklist

- [ ] **Step 1 — Prepare Worktree (`WT-68`)**:
  - Commit `SPEC_WT68` + `PLAN_WT68` on `D:\harness-flow` `main`.
  - Run `D:\harness-flow\harness-rust.cmd --prepare-wt WT-68 --branch feat/wt68-zero-copy-control-plane-ssot` and `--preflight-wt WT-68`.
- [ ] **Step 2 — `R1` Canonical Policy Resolver (`crates/nautilus-rust-harness/src/config.rs`)**:
  - Add `resolve_control_plane_policy_file(repo_root, control_plane_root, rel_path)` and unit test local-first / control-plane-fallback semantics.
- [ ] **Step 3 — `R2` Zero-Copy Governance Sync & Lint SSOT (`crates/nautilus-rust-harness/src/learning_release.rs`)**:
  - Stop syncing `harness/tools.toml` and `harness/config/lint_ssot_baseline.toml` into downstream repos in `sync_governance_to_all_projects`.
  - Resolve `lint_ssot_baseline.toml` and `tools.toml` via `resolve_control_plane_policy_file` in `verify_lint_ssot_for_repo`.
  - Update the two superseded downstream-copy assertions in `WT-62B`/`WT-65` tests to assert `!proj_root.join("harness").exists()` and add `test_wt68_zero_copy_control_plane_cross_gate_e2e`.
- [ ] **Step 4 — `R3`, `R4` & `R6` Supply-Chain Gate, Mutation Policy Parity, Linux CI Hermeticity & Codex High-Reasoning (`supply_chain_gate.rs`, `lifecycle.rs`, `mutation_freeze_gate.rs`, `c3_evaluator.rs`)**:
  - Update `verify_supply_chain_in_repo` and `try_handle_supply_chain_cli` (`RC-0A` canonical signature) to resolve `harness/tools.toml` from `control_plane_root`, wire `&config.repo` in `lifecycle.rs`, bind `cfg.repo.harness_flow_root = root.clone()` in `test_wt61b_fast_cli_routes_supply_chain_and_verify_staged` for Linux CI hermeticity, and add downstream fallback + fail-closed missing unit test.
  - Resolve `harness/config/lint_ssot_baseline.toml` via `resolve_control_plane_policy_file` in `mutation_freeze_gate.rs`.
  - Pass `"-c", "model_reasoning_effort=high"` in `C3Provider::Codex.command_spec()` (`c3_evaluator.rs`) and update `test_wt58_codex_jsonl_priority_waterfill_and_cross_model_enforcement` so `--ignore-user-config` preserves high reasoning (`reasoning_output_tokens > 0`).
- [ ] **Step 5 — Verification, C3 Review, Quality Audit & Close-Prepare (`WT-68`)**:
  - Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --no-fail-fast`, `--sync --verify`, `--verify-lint-ssot`, `--verify-supply-chain --offline`, `--verify-halt-gates`.
  - Write 6-block `docs/traces/TRACE_WT68.md`.
  - Commit, run `--run-c3-review WT-68`, `--audit-quality WT-68`, and `--close-prepare WT-68` (`🛑 [AWAITING_OWNER_APPROVAL]`).
- [ ] **Step 6 — Post-Sign Seal & Owner `NRH-2.0.5` Release**:
  - After Owner `\vault\sign WT-68`, run `--complete-seal WT-68`, merge to `main`, reconcile, and notify Owner to run `--build-release-binary --release-id NRH-2.0.5`.
