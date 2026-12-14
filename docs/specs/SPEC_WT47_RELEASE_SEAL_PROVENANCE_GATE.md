---
id: SPEC_WT47_RELEASE_SEAL_PROVENANCE_GATE
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-47
status: APPROVED_FOR_EXECUTION
target_repo: D:\harness-flow
target_files:
  - task_contract.json
  - .githooks/pre-merge-commit
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - docs/specs/SPEC_WT47_RELEASE_SEAL_PROVENANCE_GATE.md
  - docs/plans/PLAN_WT47_RELEASE_SEAL_PROVENANCE_GATE.md
  - docs/traces/TRACE_WT47.md
created_at: 2026-12-14
updated_at: 2026-12-14
---

# SPEC_WT47 — Fail-Closed Release Gate 3 (Sealed WT + Ed25519 Provenance) & Pre-Merge Seal Hook (`NRH-1.5.6`)

- **Plan 1:1:** [`PLAN_WT47_RELEASE_SEAL_PROVENANCE_GATE.md`](../plans/PLAN_WT47_RELEASE_SEAL_PROVENANCE_GATE.md)
- **Baseline:** `D:\harness-flow` `main @ 6f95c33` (`NRH-1.5.5`), after removing dangling `WT-42..WT-46` worktrees/branches/cards.

---

## 1. Problem Statement (Root-Cause Audit of `WT-42..WT-46` Bypass)

Forensic audit of `D:\harness-flow` revealed **3 fail-open enforcement gaps** that allowed `WT-42..WT-46` (`NRH-1.5.1..NRH-1.5.5`) to be merged into `main` and packaged into Central Vault releases while their PostgreSQL `harness.worktree_cards` remained `PREPARED_LESSONS_INJECTED` with empty `owner_signature_hash`:

1. **Missing Gate 3 in `learning_release::execute_build_release_binary`**: `run_pre_release_quality_gates` enforces only Gate 1 (`cargo clippy`) and Gate 2 (`cargo test`). It never inspects `harness.worktree_cards`, never verifies `CLOSED_WITH_EVIDENCE`, and never cryptographically re-verifies Owner Ed25519 signatures against the pinned public key before building and auto-pushing `NRH-*`.
2. **Missing `.githooks/pre-merge-commit` Seal Enforcement**: `.githooks/` only contains `pre-commit`, allowing `git merge feat/wt*` into `main` without checking whether the incoming branch passed 2PC seal (`CLOSED_WITH_EVIDENCE` + Ed25519).
3. **Missing High-Risk Classification for Release & Git Modules**: `semantic_gates::is_high_risk_path` omits `learning_release.rs` and `git_worktree.rs`, allowing edits to release packaging and git guards without automatic `high_risk` C3 Arbiter escalation.

---

## 2. Normative Requirements (`L5_FAIL_CLOSED`, Zero New Dependencies)

### R1 — Gate 3: Sealed WT & Ed25519 Provenance Gate in `execute_build_release_binary` (`learning_release.rs`, `lifecycle.rs`, `git_worktree.rs`)
1. Update `execute_build_release_binary(config, store, requested_version)` (invoked from `lifecycle::try_handle_fast_cli_command`) to run **Gate 3/3** before compiling or packaging any `NRH-*` binary.
2. Implement pure/reusable `verify_release_seal_and_ed25519_provenance(harness_root, cards, verifying_key) -> Result<ReleaseProvenanceVerdict>` enforcing all 4 fail-closed invariants:
   - **Check 3a (Clean `main` Branch)**: `harness_root` MUST be on `main` (or `master`) with zero uncommitted non-ephemeral files (`[PRE_RELEASE_GATE_3_FAILED: NOT_ON_MAIN]` / `[PRE_RELEASE_GATE_3_FAILED: DIRTY_MAIN_WORKTREE]`).
   - **Check 3b (No Unsealed Merged Worktrees)**: Any `harness-flow` card with `lifecycle_state != CLOSED_WITH_EVIDENCE` whose branch exists with commits ahead of the latest verified sealed commit and is an ancestor of `HEAD` MUST fail closed (`[PRE_RELEASE_GATE_3_FAILED: UNSEALED_WT_MERGED]`).
   - **Check 3c (Cryptographic Ed25519 Re-Verification)**: Resolve Owner Ed25519 public key via `vault_crypto::resolve_owner_public_key_and_fingerprint(&config.repo)` (pinned to `HARNESS_OWNER_PUBLIC_KEY_PIN`). Identify `CLOSED_WITH_EVIDENCE` cards with `owner_signed_tree_hash`, 128-hex `owner_signature_hash`, and `sealed_head_sha` (ancestor of `HEAD`) where:
     1. `git rev-parse <sealed_head_sha>^{tree} == owner_signed_tree_hash`, AND
     2. `verify_owner_signature_for_tree(verifying_key, wt_id, branch_name, owner_signed_tree_hash, owner_signature_hash)` succeeds.
   - **Check 3d (Zero Unapproved Code Above Sealed Commit)**: At least one cryptographically verified sealed card MUST cover `HEAD` such that every file in `git diff --name-only <sealed_head_sha>..HEAD` belongs strictly to the release-metadata allowlist (`docs/reports/rust_binary_release_manifest.json`, `docs/reports/worktree_harness_state.json`, `.agents/harness_runtime_lock.json`, `docs/traces/ENGINEERING_LESSONS_LEDGER.md`, `docs/traces/TRACE_REGISTRY.md`, `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md`, `runtime_registry.json`, `bin/releases/**`). Any other changed file (`crates/**`, `Cargo.toml`, `.githooks/**`, `configs/**`, `sql/**`, `AGENTS.md`, etc.) fails closed with `[PRE_RELEASE_GATE_3_FAILED: UNSEALED_OR_UNSIGNED_RELEASE_CODE]`.

### R2 — Defense-in-Depth Pre-Merge Seal Gate (`--verify-merge-seal` & `.githooks/pre-merge-commit`)
1. Add `--verify-merge-seal` fast CLI command in `lifecycle::try_handle_fast_cli_command` delegating to `learning_release::verify_merge_head_sealed_provenance(config, store)`:
   - When `main`/`master` has an active `MERGE_HEAD` (resolved via `git rev-parse --verify MERGE_HEAD`), verify that a `CLOSED_WITH_EVIDENCE` card exists whose `sealed_head_sha == MERGE_HEAD` (or matching `owner_signed_tree_hash == MERGE_HEAD^{tree}`) and whose Ed25519 signature verifies against the pinned Owner public key. Otherwise fail closed with `[MERGE_BLOCKED: UNSEALED_OR_UNSIGNED_BRANCH]`.
   - When not on `main`/`master` or no `MERGE_HEAD` exists, return `Ok(())` cleanly.
2. Create Pure-Rust `.githooks/pre-merge-commit` invoking `D:\harness-flow\harness-rust.cmd --verify-merge-seal --repo-root "$REPO_ROOT"`.

### R3 — High-Risk Path Hardening (`semantic_gates.rs`)
1. Add `"crates/nautilus-rust-harness/src/learning_release.rs"` and `"crates/nautilus-rust-harness/src/git_worktree.rs"` to `core_harness_files` in `semantic_gates::is_high_risk_path`.

### R4 — Deterministic Verification & Regression Coverage
1. Add unit & integration tests covering:
   - Valid Ed25519-signed `CLOSED_WITH_EVIDENCE` card on `main` (exact tree & release-metadata-only follow-up commit) -> PASS.
   - `PREPARED_LESSONS_INJECTED` card -> FAIL CLOSED.
   - Forged/empty Ed25519 signature on spoofed `CLOSED_WITH_EVIDENCE` card -> FAIL CLOSED.
   - Extra unapproved `.rs` commit on `main` above a validly signed sealed WT -> FAIL CLOSED reporting the unapproved file.
   - `verify_merge_head_sealed_provenance` rejecting unsealed `MERGE_HEAD` and passing Ed25519-sealed `MERGE_HEAD`.
   - `is_high_risk_path` returning `true` for `learning_release.rs` and `git_worktree.rs`.

---

## 3. Behavioral Acceptance Criteria

1. `AC-WT47-01`: `cargo test --workspace` passes 100% including Gate 3 positive/negative Ed25519 provenance tests and merge-seal tests.
2. `AC-WT47-02`: `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings.
3. `AC-WT47-03`: `D:\harness-flow\harness-rust.cmd --sync --verify` passes with 0 Living Doct violations and `T7` prod-line ceiling intact across all modules.
4. `AC-WT47-04`: `WT-47` completes full 2PC (`--preflight-wt`, C3 Arbiter `APPROVED`, `--audit-quality`, `--close-prepare`, Owner `\vault\sign WT-47`, `--complete-seal`), merges to `main`, and passes Gate 3 during `--build-release-binary --release-id NRH-1.5.6`.
