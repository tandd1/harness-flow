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

- **1:1 Implementation Plan**: [`PLAN_WT77A_AUDIT_SPEED_AND_ZERO_PROD_DIFF_FAST_LANE.md`](../plans/PLAN_WT77A_AUDIT_SPEED_AND_ZERO_PROD_DIFF_FAST_LANE.md)
- **Baseline**: `D:\harness-flow` `main` (`c8bb503`, post-`WT-76B`).
- **Atomic Scope**: `5` Rust files (`<= 7` blast radius, `<= 10` advisory cap), `0` new external crates, `0` `unsafe` blocks, `0` SQL DDL migrations, `0` breaking public signatures.

---

## 1. Problem Statement (Measured Evidence)

Empirical telemetry from `WT-76B` and `WT-70E` revealed 4 concrete bottlenecks in `nautilus-rust-harness` that add 3–10 minutes of redundant wall-clock overhead per worktree without increasing production safety:

1. **False-positive `GRAPH_INDEX_STALE` on non-code commits (`universal_gates.rs:1868-2021`)**:
   - When `graphify-out/GRAPH_REPORT.md` exists locally in a worktree at `built_commit` (`b8018cf0`) and the next commit adds only `docs/reports/reviewer_attestation_<wt>.json` (`9fa5c24`), `used_main_fallback` is `false`, so `inspect_graph_index_freshness` bypasses the zero `.rs`/`.sql` drift check and fails closed with `GRAPH_INDEX_STALE` even after running `graphify update .` (which intentionally leaves outputs untouched when code-graph topology did not change).
2. **Intra-audit duplicate `cargo clippy` and `cargo test` (`quality_audit.rs:2075-2110`, `universal_gates.rs:747,2278`)**:
   - Within a single `execute_quality_audit_detailed` invocation, Layer 2 executes `AC-BEHAVIOR` (`cargo test --workspace`), Layer 3 runs `cargo clippy --workspace --all-targets --message-format=json -- -W dead_code -W unused_imports -W unused_variables -D warnings`, and then `execute_local_rust_verification_suite` immediately runs `cargo clippy --workspace --all-targets -- -D warnings` a second time AND `cargo test --workspace` a second time on the exact same unchanged tree.
3. **Cold re-execution of heavy Layer 2/3 subprocesses during `--close-prepare` after attestation-only commit (`lifecycle.rs:809`, `quality_audit.rs:1868`)**:
   - Committing only `docs/reports/reviewer_attestation_<wt>.json` after `--audit-quality` already passed forces `--close-prepare` to re-run full `cargo test` and `cargo clippy` (~2.5 min) with no cryptographic non-attestation tree digest reuse.
4. **No machine-verified `ZERO_PROD_DIFF` mechanical test-only fast lane (`mutation_freeze_gate.rs:802,2377`)**:
   - Pure test-only refactors touching inline `#[cfg(test)]` blocks (e.g. `117` `clippy::float_cmp` fixes across `30` files in `nautilus-rust-v2` with `0` production lines modified) still trigger `cargo-mutants` subprocess execution (`collect_crates_prod_rust_diff` only excludes `/tests/`) and hit the `15`-file hard cap (`ATOMIC_SCOPE_BLOCK_LIMIT = 15`), forcing 3 fragmented worktrees.

---

## 2. Requirements (Fail-Closed & Backward-Compatible)

### REQ-WT77A-01: Topology-Fresh Graph Check for Ancestor Non-Code Commits
- **WHEN** `universal_gates::inspect_graph_index_freshness` finds `built_commit` differs from `HEAD` (whether local report or main fallback), **THE SYSTEM SHALL** verify via Git whether `built_commit` is an ancestor of `HEAD` (`git merge-base --is-ancestor <built_commit> HEAD`) and collect `git diff --name-only <built_commit>..HEAD` plus dirty working-tree paths.
- **THE SYSTEM SHALL** return `(true, ...)` ONLY when `built_commit` is a verified ancestor of `HEAD` AND zero `.rs`/`.sql` files changed since `built_commit` (including dirty files). Any `.rs`/`.sql` drift or non-ancestor `built_commit` MUST still fail closed with `[GRAPH_INDEX_STALE]`.

### REQ-WT77A-02: Intra-Audit Duplicate Clippy & Test Deduplication
- **THE SYSTEM SHALL** keep `universal_gates::execute_local_rust_verification_suite` as the single canonical `pub fn` (`0` breaking API changes, `0` sibling `pub fn` wrapper drift per `LC-WT75C-02`), delegating to an internal `pub(crate) fn run_local_rust_verification_suite_dedup`.
- **WHEN** Layer 3 `run_pure_rust_clippy_dead_code_audit` already passed with `CLIPPY_JSON_AST_DEAD_CODE_CLEAN` (`-W dead_code -W unused_imports -W unused_variables -D warnings`), **THE SYSTEM SHALL** emit `LOCAL_CLIPPY_STRICT_PASS` reusing that superset pass without spawning a redundant second `cargo clippy`.
- **WHEN** Layer 2 `AC-BEHAVIOR` executed `cargo test --workspace` on the same workspace and wrote a passing log containing `test result: ok.` and all `required_test_names`, **THE SYSTEM SHALL** reuse that verified stdout in Layer 3 instead of spawning a second `cargo test --workspace` (and fail closed to live execution if any required test name or `test result: ok.` is missing or if `AC-BEHAVIOR` ran a narrowed/non-workspace command).

### REQ-WT77A-03: Machine-Verified `ZERO_PROD_DIFF` Classifier & Test-Only Fast Lane
- **THE SYSTEM SHALL** implement pure deterministic `mutation_policy::classify_zero_prod_diff_for_file`, `mutation_policy::is_zero_prod_diff_governed_non_rust_path`, and `mutation_policy::MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT` (`50`) in `crates/harness-core-pure/src/mutation_policy.rs`, wired through `git_worktree::evaluate_repo_zero_prod_diff`.
- **THE SYSTEM SHALL** classify a repository diff as `ZERO_PROD_DIFF` ONLY IF:
  1. Zero governed non-Rust files changed (`.sql`, `Cargo.toml`, `Cargo.lock`, `configs/`, `.agents/`, `.github/`, `harness/config/`, `.ps1`, `.cmd`, `.sh`);
  2. Non-Rust changes are restricted strictly to ephemeral/auto-synced harness receipts and the active WT's own lifecycle metadata (`task_contract.json` with valid `task_id`, `docs/specs/SPEC_<WT>(_*.md|.md)`, `docs/plans/PLAN_<WT>(_*.md|.md)`, `docs/traces/TRACE_<WT>.md`, `docs/reports/reviewer_attestation_<wt>.json`); any other `docs/` file (ADRs, other WTs' docs, `docs/*.rs`, arbitrary JSON) fails closed (`is_zero_prod_diff = false`). (`REQ-WT77A-04`'s digest still hashes `task_contract.json`, `SPEC`, `PLAN`, and `TRACE` byte-for-byte.);
  3. For every changed `.rs` file outside `/tests/`, `100%` of deleted lines lie outside `base_prod_lines`, `100%` of added lines lie outside `head_prod_lines`, and zero `#[cfg(test)]` header lines were removed/modified.
- **THE SYSTEM SHALL** define `pub const MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT: usize = 50;` in `mutation_freeze_gate.rs`, emit `Verified` (`ZERO_PROD_DIFF_MUTATION_SKIPPED`) in `run_diff_mutation_gate_with_control_plane` when `evaluate_repo_zero_prod_diff` returns `is_zero_prod_diff == true`, and emit `Verified` (`ATOMIC_SCOPE_ZERO_PROD_TEST_ONLY_FAST_LANE`) in `evaluate_atomic_scope_cap` for `16..=50` files ONLY when machine-verified `is_zero_prod_diff == true` (any single production line or governed non-Rust file change fails closed to the strict `15`-file hard cap).

### REQ-WT77A-04: Cryptographic Attestation-Only Reuse Across `--audit-quality` -> `--close-prepare`
- **THE SYSTEM SHALL** persist a SHA-256 non-attestation workspace digest receipt under `.git/harness_state/verified_audit_reuse_<wt>.json` when `execute_quality_audit_detailed` finishes `ACCEPTED` (`blocked == 0 && unverified == 0`) after executing real behavioral & clippy verification.
- **WHEN** a subsequent audit runs (e.g., `--close-prepare` right after committing `docs/reports/reviewer_attestation_<wt>.json`), **THE SYSTEM SHALL** reuse the heavy `AC-BEHAVIOR` + Clippy + `cargo test` results ONLY IF `HARNESS_AUDIT_NO_CACHE` is not truthy, current non-attestation tree digest matches SHA-256 bit-for-bit, `audited_head_sha == HEAD` or `git_worktree::verify_reviewer_head_binding` confirms ONLY the attestation receipt was committed between `audited_head_sha..HEAD`, all `required_test_names` match, and `docs/reports/ac_behavior_<wt>.log` SHA-256 matches and contains `test result: ok.`. Any single byte change to any code, config, SQL, hook, trace, or spec file MUST invalidate the digest and force full cold execution (`L5_FAIL_CLOSED`).

---

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner-authorized Option 1 (`2026-12-28`) after sealing `WT-76B` to resolve measured audit latency (`9m11s` / `2m25s` attestation re-audit, `GRAPH_INDEX_STALE` false block, 3-WT fragmentation on 30 pure-test files) before cutting a unified `NRH-2.0.12` release. | `RESOLVED` |
| **2. Units & Bounds** | `5 <= 7` Rust files touched; `ATOMIC_SCOPE_BLOCK_LIMIT = 15` unchanged for all production edits; `MECHANICAL_TEST_ONLY_SCOPE_BLOCK_LIMIT = 50` strictly bounded to machine-verified `ZERO_PROD_DIFF`; SHA-256 hex digest binding (`64` hex chars). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Any git error, non-ancestor `built_commit`, `.rs`/`.sql` drift, single production line modification, `#[cfg(test)]` header tamper, digest mismatch, or `HARNESS_AUDIT_NO_CACHE=1` fails closed to full cold gate execution (`L5_FAIL_CLOSED`). | `RESOLVED` |
| **4. Auth / Risk Boundary** | Zero weakening of MakerChecker, high-risk C3 cross-model review, Red Line #2 assertion invariance, Owner Ed25519 Vault signing, or Remote GitHub Actions CI. | `RESOLVED` |
| **5. Cross-Domain Impact** | Applies uniformly to both `D:\harness-flow` and `D:\nautilus-rust-v2` (allowing all `30` pure-test `clippy::float_cmp` files in `nautilus-rust-v2` to execute safely without 3x fragmentation after releasing `NRH-2.0.12`). | `RESOLVED` |

---

## 4. Acceptance Criteria

1. **AC-WT77A-01**: Unit tests in `harness-core-pure` verify `classify_zero_prod_diff_for_file` accepts inline `#[cfg(test)]` edits, rejects any production-line addition/deletion, rejects `#[cfg(test)]` header tampering, and rejects governed non-Rust paths (`.sql`, `Cargo.toml`, `configs/`, `.ps1`).
2. **AC-WT77A-02**: Unit tests in `universal_gates` verify `inspect_graph_index_freshness` returns `true` for ancestor non-code commits (`docs/reports/reviewer_attestation_*.json`) and returns `false` (`GRAPH_INDEX_STALE`) on any `.rs`/`.sql` drift or non-ancestor commit.
3. **AC-WT77A-03**: Unit tests in `mutation_freeze_gate` verify `ZERO_PROD_DIFF_MUTATION_SKIPPED` and `ATOMIC_SCOPE_ZERO_PROD_TEST_ONLY_FAST_LANE` (`16..=50` pure-test files pass, `> 50` blocks, and `16` files with 1 production line edit blocks!).
4. **AC-WT77A-04**: Unit tests in `quality_audit` verify attestation-only audit reuse hits when only `reviewer_attestation_<wt>.json` is committed and fails closed (cache miss) on any single-byte edit to any `.rs` or trace file or when `HARNESS_AUDIT_NO_CACHE=1`.
5. **AC-BEHAVIOR-WT77A**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `--sync --verify` all exit `0`.
