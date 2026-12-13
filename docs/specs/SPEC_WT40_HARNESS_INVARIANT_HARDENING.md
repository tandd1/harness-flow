---
id: SPEC_WT40_HARNESS_INVARIANT_HARDENING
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

# SPEC_WT40 — Post-WT39 Invariant Hardening & Deferred C3 Finding Closure

- **Plan 1:1:** [`PLAN_WT40_HARNESS_INVARIANT_HARDENING.md`](../plans/PLAN_WT40_HARNESS_INVARIANT_HARDENING.md)

## 1. Problem Statement
Post-release forensic audit of `WT-39` / `NRH-1.4.13` (plus the 3 deferred non-blocking findings recorded by C3 Arbiter in `docs/reports/reviewer_attestation_wt39.json`) identified 6 concrete technical gaps that should be closed at their canonical owners:
1. **Stale Derived Wire Booleans (`domain.rs`, `pg_store.rs`)**: `WorktreeHarnessCardState::refresh_derived_booleans` contains identical `if/else` branches (`domain.rs:318-326`), and `StateStore::save_cards` / `upsert_card` (`pg_store.rs:353, 376`) overwrite tree-bound wire booleans with `refresh_derived_booleans(None)`, causing stale proofs to project `dbtest_verified=true` / `cicd_verified=true` in DB/JSON/`--wt-status`. Additionally, `upsert_card` silently ignores a `load_cards_from_postgres()` error when refreshing derived JSON (`pg_store.rs:387`).
2. **Inverted Fail-Closed Ordering in `run_complete_seal` (`lifecycle.rs`)**: `run_complete_seal` executes `run_post_sign_ci` (`cargo fmt`/`clippy`/`test`/`gh`) BEFORE checking Owner Ed25519 tree signature validity (`lifecycle.rs:630-664`), and returns `Ok(())` when awaiting remote CI even if Owner has not signed.
3. **Structural Line-Count Guard Truncation in `T7` (`tests/lifecycle_e2e_test.rs`)**: `count_production_lines` stops at the first `#[cfg(test)]` attribute in a file (e.g., a single test helper at `quality_audit.rs:415`), miscounting `quality_audit.rs` as 414 lines instead of ~2,214 production lines before `mod tests`.
4. **Missing Explicit Ancestor Check in `verify_reviewer_head_binding` (`git_worktree.rs`)**: `git rev-list --count A..B` exits `0` even when `A` is not an ancestor of `B` (diverged/amended commit), undermining the intended ancestry invariant before checking the diff.
5. **Asymmetrical CI Workflow Job Validation (`runtime_gates.rs`)**: `execute_cicd_verification` scans `verified_ci_jobs` for `nautilus-rust-v2` but hardcodes `workflow_jobs_ok = true` in the `else` branch (`runtime_gates.rs:776-780`), while `harness-flow` only checks `!verified_ci_jobs.is_empty()` rather than verifying required workflow jobs symmetrically.
6. **Non-Fail-Closed Env Parsing, Hardcoded Vault Path & Dead Fallback (`config.rs`, `vault_crypto.rs`, `main.rs`)**: Invalid `HARNESS_STATE_BACKEND` or invalid/zero `HARNESS_PG_PORT` / `HARNESS_DBTEST_*_PORT` silently fall back instead of failing `HarnessRuntimeConfig::validate()`; `vault_crypto.rs:624` hardcodes `D:\vault\owner_public_key.pem` instead of honoring `HARNESS_VAULT_ROOT`; and `main.rs:72-86` carries a redundant fallback branch in `dispatch_cicd_verify_command`.

---

## 2. Normative Requirements (`L5_FAIL_CLOSED`, Zero New Dependencies)

### R1 — Accurate Derived Wire Booleans & Loud Export Warnings (`domain.rs`, `pg_store.rs`)
1. Remove identical `if/else` branches in `domain.rs::refresh_derived_booleans(current_tree: Option<&TreeDigest>)`.
2. In `pg_store.rs::save_cards` and `upsert_card`, resolve the live `HEAD^{tree}` of each active (non-`CLOSED_WITH_EVIDENCE`) worktree when its directory exists so derived wire booleans accurately reflect tree freshness (falling back to `None` only when no live worktree exists on disk).
3. In `pg_store.rs::upsert_card`, replace silent `if let Ok(all_cards)` with explicit `match` logging `⚠️ [PG_STORE_DERIVED_EXPORT_WARN]` on readback error.

### R2 — Fail-Closed Owner Signature Verification Before CI in `run_complete_seal` (`lifecycle.rs`)
1. In `lifecycle::run_complete_seal`, verify `is_dbtest_valid_for(&tree_digest)`, `is_owner_signed_for(&tree_digest)`, and cryptographic Ed25519 signature (`resolve_owner_public_key_and_pin` + `verify_owner_signature_for_tree`) **before** invoking `run_post_sign_ci`.
2. Any missing, wrong-tree, or cryptographically invalid Owner signature MUST fail closed immediately without executing `run_post_sign_ci` or returning `Ok(())`.

### R3 — Exact Production Line Counter in `T7` (`tests/lifecycle_e2e_test.rs`)
1. Update `count_production_lines` in `tests/lifecycle_e2e_test.rs` to count production lines up to the module-level `#[cfg(test)]` `mod tests` declaration (skipping isolated mid-file `#[cfg(test)]` helper items cleanly), and assert `quality_audit.rs` reports `> 1,500` and `<= 2,500` production lines.

### R4 — Explicit Ancestor Verification in `verify_reviewer_head_binding` (`git_worktree.rs`)
1. Call `is_ancestor_of_head(git_dir, reviewed.as_str())` explicitly in `verify_reviewer_head_binding` before `git rev-list --count`, returning `[REVIEWER_ATTESTATION_STALE_HEAD]` when `reviewed_head_sha` is not an ancestor of `HEAD`.
2. Add a regression unit test verifying that an amended/diverged commit with identical tree is rejected as non-ancestor.

### R5 — Symmetrical CI Workflow Job Enforcement (`runtime_gates.rs`)
1. Enforce `workflow_jobs_ok` symmetrically for BOTH `harness-flow` and `nautilus-rust-v2` against actual required jobs present in the detected workflow file (`wf_path`), reporting any missing job name(s) in `local_failure_details`.

### R6 — Fail-Closed Config Validation, `HARNESS_VAULT_ROOT` & Clean `--cicd-verify` Dispatch (`config.rs`, `vault_crypto.rs`, `main.rs`)
1. Capture invalid `HARNESS_STATE_BACKEND` and invalid/zero `HARNESS_PG_PORT`/`HARNESS_DBTEST_*_PORT` environment overrides in `HarnessRuntimeConfig` so `config.validate()` returns `Err(...)` fail-closed.
2. In `vault_crypto.rs::resolve_owner_public_key_and_pin` and private key resolution, honor `HARNESS_VAULT_ROOT` before falling back to `D:\vault`.
3. Remove the dead fallback branch in `main.rs::dispatch_cicd_verify_command` and route `--cicd-verify` exclusively through `lifecycle::run_post_sign_ci`; update `configs/gates/harness_invariants.json` (`HARNESS-PASS2-CICD-PARITY` + `HARNESS-LIFECYCLE-CICD-EDGE`, Owner-approved Option A) to enforce the modular `main.rs -> lifecycle::run_post_sign_ci -> runtime_gates::execute_cicd_verification` call chain.

---

## 3. Acceptance Criteria
1. `cargo fmt --all -- --check` exits `0`.
2. `cargo clippy --workspace --all-targets -- -D warnings` exits `0`.
3. `cargo test --workspace -- --test-threads=4` exits `0` with new regression tests covering R1–R6 passing.
4. `D:\harness-flow\harness-rust.cmd --sync --verify` exits `0` (0 broken links, 0 `@doct` violations).
5. Independent C3 Arbiter (`Model: pro`, read-only) attests `docs/reports/reviewer_attestation_wt40.json`.
6. `--close-prepare WT-40` passes cleanly and halts at `🛑 [AWAITING_OWNER_APPROVAL]` for `\vault\sign WT-40`.
