# PLAN_WT80C — LINT-2 Production-Only Scope for `DESTRUCTIVE_COMMAND_VIOLATION`

- **Linked Spec**: [SPEC_WT80C_LINT2_DESTRUCTIVE_COMMAND_PROD_ONLY_SCOPE.md](../specs/SPEC_WT80C_LINT2_DESTRUCTIVE_COMMAND_PROD_ONLY_SCOPE.md)
- **Worktree ID**: `WT-80C`
- **Target Branch**: `feat/wt80C-task`

## Impact Analysis
- **Blast Radius (`1` Rust file `<= 7`, `0` new deps, `0` breaking public signatures)**:
  1. `crates/nautilus-rust-harness/src/quality_audit.rs`: Gate `[DESTRUCTIVE_COMMAND_VIOLATION]` inside `audit_code_hygiene_and_safety_boundaries` with `if !is_test_file && prod_line_map.contains_key(&line_no)` (reusing the exact production-line map already built via `crate::semantic_gates::extract_production_code_lines`) and add comprehensive unit test `test_wt80c_lint2_destructive_command_prod_only_scope` covering all 5 tokens across production, inline `#[cfg(test)]`, and `/tests/` scopes (`REQ-WT80C-01`, `AC-WT80C-01`).

## Execution Steps
1. Run `--prepare-wt WT-80C --risk-lane high_risk --no-db-test --force-contract` and `--preflight-wt WT-80C`.
2. Implement `REQ-WT80C-01` and `test_wt80c_lint2_destructive_command_prod_only_scope` in `crates/nautilus-rust-harness/src/quality_audit.rs` (zero edits to existing tests).
3. Run `cargo fmt --all -- --check`, `--verify-halt-gates`, `cargo clippy --workspace --all-targets -- -D warnings`, full `cargo test --workspace`, and `--sync --verify`.
4. Commit with `TRACE_WT80C.md`, push, refresh Graphify, run `--audit-quality WT-80C --pre-c3-fast` -> `--run-c3-review WT-80C` -> GHA Diff Mutation Offload -> commit C3 attestation -> full `--audit-quality WT-80C` -> `--close-prepare WT-80C` -> Owner `\vault\sign WT-80C` -> `--complete-seal WT-80C` -> merge `main` -> Owner packages `NRH-2.0.15`.
