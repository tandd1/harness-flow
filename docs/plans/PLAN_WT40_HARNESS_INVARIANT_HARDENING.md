---
id: PLAN_WT40_HARNESS_INVARIANT_HARDENING
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-40
status: IN_PROGRESS
target_repo: D:\harness-flow
target_files:
  - task_contract.json
  - configs/gates/harness_invariants.json
  - crates/nautilus-rust-harness/src/config.rs
  - crates/nautilus-rust-harness/src/domain.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/vault_crypto.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - docs/specs/SPEC_WT40_HARNESS_INVARIANT_HARDENING.md
  - docs/plans/PLAN_WT40_HARNESS_INVARIANT_HARDENING.md
  - docs/traces/TRACE_WT40.md
created_at: 2026-12-13
updated_at: 2026-12-13
---

# PLAN_WT40 — Post-WT39 Invariant Hardening & Deferred C3 Finding Closure

- **Spec 1:1:** [`SPEC_WT40_HARNESS_INVARIANT_HARDENING.md`](../specs/SPEC_WT40_HARNESS_INVARIANT_HARDENING.md)

## 1. Pre-Flight & Worktree Provisioning
1. Commit `SPEC_WT40` and `PLAN_WT40` on `main`.
2. Provision isolated worktree `WT-40` via `D:\harness-flow\harness-rust.cmd --prepare-wt WT-40 --risk-lane high`.
3. Align `task_contract.json` `allowed_paths`, `spec_path`, and `plan_path` inside `.worktrees/wt40-*`.

## 2. Implementation Checkpoints
1. **Core Domain & State Store (`domain.rs`, `pg_store.rs`)**:
   - Simplify `refresh_derived_booleans` (eliminate identical `if/else`).
   - Resolve live worktree `HEAD^{tree}` in `StateStore::save_cards` and `upsert_card` before refreshing derived booleans; warn loudly on `load_cards_from_postgres` readback failure.
2. **Lifecycle & Git Guards (`lifecycle.rs`, `git_worktree.rs`)**:
   - Move pre-CI Owner signature + Ed25519 tree verification ahead of `run_post_sign_ci` in `run_complete_seal`.
   - Enforce explicit `is_ancestor_of_head` check before `rev-list --count` in `verify_reviewer_head_binding`.
3. **CI Symmetry, Config Fail-Closed, Vault Root & Thin CLI (`runtime_gates.rs`, `config.rs`, `vault_crypto.rs`, `main.rs`)**:
   - Enforce `workflow_jobs_ok` symmetrically across `harness-flow` and `nautilus-rust-v2` against real workflow files.
   - Fail-closed `HarnessRuntimeConfig::validate()` on invalid `HARNESS_STATE_BACKEND` and invalid/zero PG ports.
   - Honor `HARNESS_VAULT_ROOT` in `vault_crypto.rs`.
   - Delete dead fallback in `main.rs::dispatch_cicd_verify_command` and align `configs/gates/harness_invariants.json` (`HARNESS-PASS2-CICD-PARITY` + `HARNESS-LIFECYCLE-CICD-EDGE`, Owner-approved Option A) with the modular `main.rs -> lifecycle.rs -> runtime_gates.rs` call chain.
4. **Tests & Structural Guard (`tests/lifecycle_e2e_test.rs` + unit tests)**:
   - Fix `count_production_lines` in `T7` so mid-file `#[cfg(test)]` helpers do not truncate the count.
   - Add regression tests for R1–R6 (stale wire boolean projection, unsigned seal fail-closed before CI, non-ancestor amended reviewer commit, invalid config env fail-closed, `T7` accurate `quality_audit.rs` line count).

## 3. Verification & Closure (`G-5` & `G-6`)
1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace -- --test-threads=4`, and `harness-rust.cmd --sync --verify`.
2. Complete `docs/traces/TRACE_WT40.md` and commit implementation on `WT-40`.
3. Run independent C3 Arbiter (`Model: pro`, read-only) and commit `docs/reports/reviewer_attestation_wt40.json`.
4. Run `--dbtest-verify WT-40`, `--audit-quality WT-40`, and `--close-prepare WT-40` -> halt at `🛑 [AWAITING_OWNER_APPROVAL]` for `\vault\sign WT-40`.
5. After Owner signs and merges to `main`, package `NRH-1.4.14` via `--build-release-binary` only upon explicit Owner release sign-off.

## Impact Analysis
- **Files Touched (`9` `.rs` files)**: `config.rs`, `domain.rs`, `git_worktree.rs`, `pg_store.rs`, `vault_crypto.rs`, `runtime_gates.rs`, `lifecycle.rs`, `main.rs`, and `tests/lifecycle_e2e_test.rs`.
- **Blast Radius**: Surgical internal hardening inside `crates/nautilus-rust-harness` only; zero public CLI flag removals, zero SQL DDL changes, zero new external crates, and 100% compatibility with `D:\nautilus-rust-v2`.
- **Risk & Mitigation**: `HIGH_RISK` (core Harness OS invariants). Mitigated by active `NRH-1.4.13` remaining untouched until explicit release promotion, full workspace test + E2E suite, Living Doct verification, and independent C3 Arbiter review.
