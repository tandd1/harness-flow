# PLAN_WT77A — Audit Speed, Graph Freshness Topology Check & Zero-Prod-Diff Mechanical Fast Lane

- **Linked Spec**: [SPEC_WT77A_AUDIT_SPEED_AND_ZERO_PROD_DIFF_FAST_LANE.md](../specs/SPEC_WT77A_AUDIT_SPEED_AND_ZERO_PROD_DIFF_FAST_LANE.md)
- **Worktree ID**: `WT-77A`
- **Target Branch**: `feat/wt77A-audit-speed-and-zero-prod-diff-fast-lane`

## Impact Analysis

- **Blast Radius (`5` Rust files, `<= 7` threshold, `0` breaking public signatures)**:
  1. `crates/harness-core-pure/src/mutation_policy.rs`: Additive pure functions `classify_zero_prod_diff_for_file`, `is_zero_prod_diff_governed_non_rust_path`, and `MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT = 50`. Zero existing function signatures modified.
  2. `crates/nautilus-rust-harness/src/git_worktree.rs`: Add ancestor topology-fresh graph check (`is_graph_commit_topology_fresh`), machine-verified `evaluate_repo_zero_prod_diff`, and cryptographic attestation-only audit reuse helpers (`compute_non_attestation_audit_digest`, `try_load_verified_audit_reuse`, `save_verified_audit_reuse`).
  3. `crates/nautilus-rust-harness/src/universal_gates.rs`: Wire `is_graph_commit_topology_fresh` in `inspect_graph_index_freshness`; delegate `execute_local_rust_verification_suite` to internal `pub(crate) fn run_local_rust_verification_suite_dedup` (`0` sibling `pub fn` wrapper drift).
  4. `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`: Wire `evaluate_repo_zero_prod_diff` into `run_diff_mutation_gate_with_control_plane` (`ZERO_PROD_DIFF_MUTATION_SKIPPED`) and `evaluate_atomic_scope_cap` (`ATOMIC_SCOPE_ZERO_PROD_TEST_ONLY_FAST_LANE` up to `MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT = 50`).
  5. `crates/nautilus-rust-harness/src/quality_audit.rs`: Wire intra-audit Clippy/test deduplication and `.git/harness_state/verified_audit_reuse_<wt>.json` cryptographic attestation-only digest reuse with strict TOCTOU invalidation.
- **Security / Invariant Preservation**:
  - Red Line #2 test assertion count invariance remains 100% active.
  - High-risk C3 cross-model review, Owner Vault Ed25519 signoff, Remote GitHub Actions CI, and Living Doct remain 100% enforced.
  - Any single production line or non-Rust governed file edit immediately disqualifies `ZERO_PROD_DIFF` (`L5_FAIL_CLOSED`).

## Execution Steps

1. Prepare worktree `WT-77A` via `--prepare-wt WT-77A` (`high_risk`) and pass `--preflight-wt WT-77A`.
2. Implement `classify_zero_prod_diff_for_file` & `is_zero_prod_diff_governed_non_rust_path` + unit tests in `crates/harness-core-pure/src/lib.rs`.
3. Implement `REQ-WT77A-01` (ancestor topology-fresh graph check) & `REQ-WT77A-02` (`run_local_rust_verification_suite_dedup`) + unit tests in `crates/nautilus-rust-harness/src/universal_gates.rs`.
4. Implement `REQ-WT77A-03` (`evaluate_repo_zero_prod_diff`, `ZERO_PROD_DIFF_MUTATION_SKIPPED`, `ATOMIC_SCOPE_ZERO_PROD_TEST_ONLY_FAST_LANE`) + unit tests in `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`.
5. Implement `REQ-WT77A-02` wiring & `REQ-WT77A-04` (attestation-only non-attestation digest reuse with tamper invalidation) + unit tests in `crates/nautilus-rust-harness/src/quality_audit.rs`.
6. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `--sync --verify`.
7. Write 6-section `docs/traces/TRACE_WT77A.md`, commit, refresh Graphify/CodeGraph, run `--dbtest-verify WT-77A`, `--audit-quality WT-77A` -> `--run-c3-review WT-77A` -> `--close-prepare WT-77A` for Owner `\vault\sign WT-77A`.
