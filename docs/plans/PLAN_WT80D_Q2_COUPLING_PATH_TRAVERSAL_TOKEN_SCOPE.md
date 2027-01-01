# PLAN_WT80D — Path-Segment Scope for `@q2_coupling` Traversal Validation (`INVALID_DOCT_Q2_COUPLING`)

- **Linked Spec**: [SPEC_WT80D_Q2_COUPLING_PATH_TRAVERSAL_TOKEN_SCOPE.md](../specs/SPEC_WT80D_Q2_COUPLING_PATH_TRAVERSAL_TOKEN_SCOPE.md)
- **Worktree ID**: `WT-80D`
- **Target Branch**: `feat/wt80D-task`

## Impact Analysis
- **Blast Radius (`1` Rust file `<= 7`, `0` new deps, `0` breaking public signatures)**:
  1. `crates/nautilus-rust-harness/src/cia_boundary_adapters.rs`: Replace the raw `q2_raw.contains("..") || q2_raw.contains('\\')` check inside `validate_doct_coupling_metadata` with a pure helper `has_forbidden_q2_traversal_or_backslash(q2_raw)` that still rejects every `\` and every path-segment `..` (`..`, `../`, `/..`, `/../`, delimiter-bounded), while allowing prose/identifier range notation (`module-a..module-e`, `shared_step00..shared_step06`). Add comprehensive unit test `test_wt80d_q2_coupling_allows_range_notation_and_blocks_path_traversal` (`REQ-WT80D-01`, `AC-WT80D-01`).

## Execution Steps
1. Run `--prepare-wt WT-80D --risk-lane high_risk --no-db-test --force-contract` and `--preflight-wt WT-80D`.
2. Implement `REQ-WT80D-01` (`has_forbidden_q2_traversal_or_backslash`) and `test_wt80d_q2_coupling_allows_range_notation_and_blocks_path_traversal` in `crates/nautilus-rust-harness/src/cia_boundary_adapters.rs` (zero edits to existing tests).
3. Run `cargo fmt --all -- --check`, `--verify-halt-gates`, `cargo clippy --workspace --all-targets -- -D warnings`, full `cargo test --workspace`, and `--sync --verify`.
4. Commit with `TRACE_WT80D.md`, push, refresh Graphify, run `--audit-quality WT-80D --pre-c3-fast` -> `--run-c3-review WT-80D` -> GHA Diff Mutation Offload -> commit C3 attestation -> full `--audit-quality WT-80D` -> `--close-prepare WT-80D` -> Owner `\vault\sign WT-80D` -> `--complete-seal WT-80D` -> merge `main` -> Owner packages `NRH-2.0.16`.
