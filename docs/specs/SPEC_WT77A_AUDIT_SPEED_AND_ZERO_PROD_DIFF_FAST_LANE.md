---
id: SPEC_WT77A_AUDIT_SPEED_AND_ZERO_PROD_DIFF_FAST_LANE
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-77A
status: READY_FOR_WT77A
superseded_by: null
target_files:
  - crates/harness-core-pure/src/mutation_policy.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - docs/specs/SPEC_WT77A_AUDIT_SPEED_AND_ZERO_PROD_DIFF_FAST_LANE.md
  - docs/plans/PLAN_WT77A_AUDIT_SPEED_AND_ZERO_PROD_DIFF_FAST_LANE.md
  - docs/traces/TRACE_WT77A.md
created_at: 2026-12-28
updated_at: 2026-12-28
commit_binding: c8bb503
---

# SPEC_WT77A — Audit Speed, Graph Freshness Topology Check & Zero-Prod-Diff Mechanical Fast Lane

- **Plan**: [`PLAN_WT77A_AUDIT_SPEED_AND_ZERO_PROD_DIFF_FAST_LANE.md`](../plans/PLAN_WT77A_AUDIT_SPEED_AND_ZERO_PROD_DIFF_FAST_LANE.md) | **Base**: `c8bb503` (post-`WT-76B`).
- **Scope**: `5` Rust files (`<= 7` blast radius), `0` new crates, `0` `unsafe`, `0` SQL DDL, `0` breaking public signatures.

## 1. Problem Statement (Measured Evidence)

Empirical telemetry (`WT-76B`, `WT-70E`) identified 4 redundant bottlenecks adding 3–10 min/WT without improving production safety:
1. **False-positive `GRAPH_INDEX_STALE`** (`universal_gates.rs`): local worktree `GRAPH_REPORT.md` at ancestor commit `built_commit` fails closed after an attestation-only commit (`docs/reports/reviewer_attestation_<wt>.json`) even with 0 `.rs`/`.sql` drift.
2. **Intra-audit duplicate `cargo clippy` & `cargo test`** (`quality_audit.rs`, `universal_gates.rs`): Layer 2 runs `cargo test --workspace`, Layer 3 runs strict clippy (`-W dead_code -W unused_imports -W unused_variables -D warnings`), then `execute_local_rust_verification_suite` runs both a second time on the same unchanged tree.
3. **Cold re-execution on `--close-prepare`** (`lifecycle.rs`, `quality_audit.rs`): committing only `reviewer_attestation_<wt>.json` after `--audit-quality` forces full cold `cargo test` + `cargo clippy` (~2.5 min).
4. **No machine-verified `ZERO_PROD_DIFF` fast lane** (`mutation_freeze_gate.rs`): pure `#[cfg(test)]` refactors (`117` `clippy::float_cmp` fixes across `30` files, `0` prod lines modified) still run `cargo-mutants` and hit `ATOMIC_SCOPE_BLOCK_LIMIT = 15`.

## 2. Requirements (Fail-Closed & Backward-Compatible)

### REQ-WT77A-01: Topology-Fresh Graph Check for Ancestor Non-Code Commits
- **WHEN** `universal_gates::inspect_graph_index_freshness` finds `built_commit != HEAD` (local or main fallback), **THE SYSTEM SHALL** verify `git merge-base --is-ancestor <built_commit> HEAD` and inspect `git diff --name-only <built_commit>..HEAD` plus dirty working-tree paths.
- **THE SYSTEM SHALL** return `(true, ...)` ONLY when `built_commit` is an ancestor of `HEAD` AND 0 `.rs`/`.sql` files changed (committed or dirty); otherwise fail closed with `[GRAPH_INDEX_STALE]`.

### REQ-WT77A-02: Intra-Audit Duplicate Clippy & Test Deduplication
- **THE SYSTEM SHALL** preserve `universal_gates::execute_local_rust_verification_suite` (`0` breaking API changes, `0` sibling `pub fn` wrapper drift per `LC-WT75C-02`), delegating to `pub(crate) fn run_local_rust_verification_suite_dedup`.
- **WHEN** Layer 3 `run_pure_rust_clippy_dead_code_audit` emitted `CLIPPY_JSON_AST_DEAD_CODE_CLEAN`, **THE SYSTEM SHALL** emit `LOCAL_CLIPPY_STRICT_PASS` without a redundant second `cargo clippy`.
- **WHEN** Layer 2 `AC-BEHAVIOR` ran `cargo test --workspace` and wrote a passing log with `test result: ok.` and all `required_test_names`, **THE SYSTEM SHALL** reuse that stdout in Layer 3 (failing closed to live execution if anything is missing or narrowed).

### REQ-WT77A-03: Machine-Verified `ZERO_PROD_DIFF` Classifier & Test-Only Fast Lane
- **THE SYSTEM SHALL** implement pure deterministic `mutation_policy::classify_zero_prod_diff_for_file`, `mutation_policy::is_zero_prod_diff_governed_non_rust_path`, and `mutation_policy::MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT` (`50`), wired via `git_worktree::evaluate_repo_zero_prod_diff`.
- **THE SYSTEM SHALL** classify a diff as `ZERO_PROD_DIFF` ONLY IF:
  1. Zero governed non-Rust files changed (`.sql`, `Cargo.toml`, `Cargo.lock`, `configs/`, `.agents/`, `.github/`, `harness/config/`, `.ps1`, `.cmd`, `.sh`);
  2. Non-Rust changes are restricted strictly to ephemeral/auto-synced harness receipts and the active WT's own lifecycle metadata (`task_contract.json` with valid branch-bound `task_id`, `docs/specs/SPEC_<WT>(_*.md|.md)`, `docs/plans/PLAN_<WT>(_*.md|.md)`, `docs/traces/TRACE_<WT>.md`, `docs/reports/reviewer_attestation_<wt>.json`); any other `docs/` file (ADRs, other WTs' docs, `docs/*.rs`, arbitrary JSON) fails closed (`is_zero_prod_diff = false`);
  3. For every changed `.rs` file outside `/tests/`, `100%` of deleted/added lines lie outside `base_prod_lines`/`head_prod_lines`, and zero `#[cfg(test)]` header lines were removed/modified.
- **THE SYSTEM SHALL** define `pub const MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT: usize = 50;` in `mutation_freeze_gate.rs`, emit `Verified` (`ZERO_PROD_DIFF_MUTATION_SKIPPED`) in `run_diff_mutation_gate_with_control_plane` when `is_zero_prod_diff == true`, and emit `Verified` (`ATOMIC_SCOPE_ZERO_PROD_TEST_ONLY_FAST_LANE`) in `evaluate_atomic_scope_cap` for `16..=50` files ONLY when `is_zero_prod_diff == true` (any prod line or governed non-Rust change fails closed to `15`).

### REQ-WT77A-04: Cryptographic Attestation-Only Reuse Across `--audit-quality` -> `--close-prepare`
- **THE SYSTEM SHALL** persist a SHA-256 non-attestation workspace digest under `.git/harness_state/verified_audit_reuse_<wt>.json` ONLY when `execute_quality_audit_detailed` finishes `ACCEPTED` (`terminal_verdict == "ACCEPTED" && blocked == 0 && unverified == 0`) after live behavioral & clippy verification.
- **WHEN** a subsequent audit runs (e.g., `--close-prepare` after committing `reviewer_attestation_<wt>.json`), **THE SYSTEM SHALL** reuse `AC-BEHAVIOR` + Clippy + `cargo test` ONLY IF `HARNESS_AUDIT_NO_CACHE` is not truthy, non-attestation digest matches SHA-256 bit-for-bit, `audited_head_sha == HEAD` or `verify_reviewer_head_binding` confirms ONLY the attestation receipt was committed between `audited_head_sha..HEAD`, all `required_test_names` match, and `docs/reports/ac_behavior_<wt>.log` SHA-256 matches and contains `test result: ok.` (no `FAILED`). Any single-byte drift invalidates reuse (`L5_FAIL_CLOSED`).

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner-authorized (`2026-12-28`) post-`WT-76B` to resolve measured audit latency & 3-WT fragmentation before unified `NRH-2.0.12`. | `RESOLVED` |
| **2. Units & Bounds** | `5 <= 7` Rust files; `ATOMIC_SCOPE_BLOCK_LIMIT = 15` (prod); `MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT = 50` (`ZERO_PROD_DIFF` only); 64-hex SHA-256. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Any git error, non-ancestor `built_commit`, `.rs`/`.sql` drift, prod line edit, `#[cfg(test)]` tamper, digest mismatch, or `HARNESS_AUDIT_NO_CACHE=1` fails closed to cold execution (`L5_FAIL_CLOSED`). | `RESOLVED` |
| **4. Auth / Risk Boundary** | Zero weakening of MakerChecker, high-risk C3 cross-model review, Red Line #2, Owner Ed25519 Vault signing, or Remote CI. | `RESOLVED` |
| **5. Cross-Domain Impact** | Applies to `D:\harness-flow` and `D:\nautilus-rust-v2` (unblocks 30 pure-test `clippy::float_cmp` files under `NRH-2.0.12`). | `RESOLVED` |

## 4. Acceptance Criteria

1. **AC-WT77A-01**: `harness-core-pure` tests verify `classify_zero_prod_diff_for_file` accepts inline `#[cfg(test)]` edits, rejects prod edits, `#[cfg(test)]` tamper, empty diffs, and governed non-Rust paths.
2. **AC-WT77A-02**: `universal_gates` tests verify `inspect_graph_index_freshness` passes for ancestor non-code commits and fails closed (`GRAPH_INDEX_STALE`) on `.rs`/`.sql` drift or non-ancestor commits.
3. **AC-WT77A-03**: `mutation_freeze_gate` tests verify `ZERO_PROD_DIFF_MUTATION_SKIPPED` and `ATOMIC_SCOPE_ZERO_PROD_TEST_ONLY_FAST_LANE` (`16..=50` pure-test pass, `> 50` blocks, 1 prod line blocks).
4. **AC-WT77A-04**: `quality_audit` tests verify attestation-only reuse hits on attestation-only commit and fails closed on any 1-byte drift or `HARNESS_AUDIT_NO_CACHE=1`.
5. **AC-BEHAVIOR-WT77A**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `--sync --verify` all exit `0`.
