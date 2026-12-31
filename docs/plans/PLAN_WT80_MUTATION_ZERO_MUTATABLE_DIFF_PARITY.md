# PLAN_WT80 — Fail-Closed Zero-Mutatable-Diff Parity in `cargo-mutants` Gate

- **Linked Spec**: [SPEC_WT80_MUTATION_ZERO_MUTATABLE_DIFF_PARITY.md](../specs/SPEC_WT80_MUTATION_ZERO_MUTATABLE_DIFF_PARITY.md)
- **Worktree ID**: `WT-80`
- **Target Branch**: `feat/wt80-mutation-zero-mutatable-diff-parity`

## Impact Analysis
- **Blast Radius (`4` Rust files `<= 7`, `0` new deps, `0` breaking public signatures)**:
  1. `crates/harness-core-pure/src/mutation_policy.rs`: Add pure fail-closed `pub fn is_cargo_mutants_zero_mutatable_diff(exit_success: bool, stderr: &str) -> bool` + comprehensive unit tests (`REQ-WT80-01`).
  2. `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`: Wire `is_cargo_mutants_zero_mutatable_diff` into `execute_cargo_mutants_once` reusing canonical `parse_and_evaluate_mutants_outcomes` (keeping production lines `<= 2500` for T7 anti-debt ceiling) + live subprocess tests (`REQ-WT80-02`).
  3. `crates/nautilus-rust-harness/src/git_worktree.rs` & `crates/nautilus-rust-harness/src/c3_evaluator.rs`: Extend single canonical `resolve_diff_base_for_commit(..., allow_self_base: bool)` so Stage-1 live working-tree prechecks on `HEAD == main` diff against `HEAD` instead of pulling `main`'s release commit (`bin/releases/NRH-*/*.exe`), exclude `bin/releases/` from `is_reviewable_bundle_diff_path`, and add end-to-end Git unit tests (`REQ-WT80-03`).

## Execution Steps
1. Provision `WT-80` contract (`high_risk`, `--no-db-test`) and run `--preflight-wt WT-80`.
2. Implement `is_cargo_mutants_zero_mutatable_diff` in `crates/harness-core-pure/src/mutation_policy.rs` and wire into `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs` (zero edits to existing tests).
3. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `--sync --verify`.
4. Log defect in `defect_and_bug_registry.json`, commit with `TRACE_WT80.md`, refresh Graphify/CodeGraph, run `--audit-quality WT-80 --pre-c3-fast` -> `--run-c3-review WT-80` -> commit attestation -> `--close-prepare WT-80` -> Owner `\vault\sign WT-80` -> `--complete-seal WT-80` -> merge `main` -> package `NRH-2.0.14`.
