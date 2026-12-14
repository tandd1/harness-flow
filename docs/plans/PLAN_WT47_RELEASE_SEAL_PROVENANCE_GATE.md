---
id: PLAN_WT47_RELEASE_SEAL_PROVENANCE_GATE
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

# PLAN_WT47 — Fail-Closed Release Gate 3 (Sealed WT + Ed25519 Provenance) & Pre-Merge Seal Hook (`NRH-1.5.6`)

- **Spec 1:1:** [`SPEC_WT47_RELEASE_SEAL_PROVENANCE_GATE.md`](../specs/SPEC_WT47_RELEASE_SEAL_PROVENANCE_GATE.md)

---

## Impact Analysis (`5` `.rs` Files + `.githooks/pre-merge-commit` + Docs)

- **Rust Crate (`5` files)**:
  - `git_worktree.rs`: Export reusable git helpers (`commit_tree_digest`, `is_rev_ancestor_of_head`, `changed_files_between`, `is_working_tree_clean_excluding_receipts`) — zero duplicated `Command::new("git")` logic.
  - `learning_release.rs`: Implement `ReleaseProvenanceVerdict`, `is_release_metadata_only_path`, `verify_release_seal_and_ed25519_provenance`, `verify_merge_head_sealed_provenance`, and enforce Gate 3 inside `execute_build_release_binary(config, store, requested_version)`.
  - `lifecycle.rs`: Pass `store` to `execute_build_release_binary` and dispatch `--verify-merge-seal` in `try_handle_fast_cli_command`.
  - `semantic_gates.rs`: Add `learning_release.rs` and `git_worktree.rs` to `core_harness_files` in `is_high_risk_path`.
  - `tests/lifecycle_e2e_test.rs`: Add E2E regression test verifying Gate 3 + merge-seal fail-closed behavior and `T7` compliance.
- **Git Hook (`1` file)**: `.githooks/pre-merge-commit` calling `D:\harness-flow\harness-rust.cmd --verify-merge-seal --repo-root "$REPO_ROOT"`.
- **5-Layer ICD Check**:
  - `L1_AST`: Zero new Cargo dependencies; reuses `ed25519_dalek` and `vault_crypto::verify_owner_signature_for_tree`.
  - `L2_CONTAINER_ENV`: Respects `.githooks` path already configured via `core.hooksPath = .githooks`.
  - `L3_DB_SCHEMA`: Read-only queries via existing `StateStore::load_cards()` against `harness.worktree_cards` (zero DDL changes).
  - `L4_JSON_WIRE`: Zero breaking JSON schema changes.
  - `L5_FAIL_CLOSED`: Fail-closed on missing key/pin, invalid Ed25519 signature, unsealed card, dirty main, or any non-metadata diff above sealed commit.

---

## Execution Checkpoints

### Checkpoint 1 — Worktree Setup & Pre-Flight (`G-2 -> G-3`)
- [ ] Clean up dangling `WT-42..WT-46` worktrees, merged branches, and `PREPARED_LESSONS_INJECTED` cards in PostgreSQL.
- [ ] Run `D:\harness-flow\harness-rust.cmd --prepare-wt WT-47 --repo-root D:\harness-flow`.
- [ ] Copy symmetric `SPEC_WT47` and `PLAN_WT47` into `WT-47` worktree, verify `task_contract.json` (`high_risk`, `allowed_paths`), and pass `--preflight-wt WT-47`.

### Checkpoint 2 — Implement Gate 3, Pre-Merge Hook & High-Risk Escalation (`G-4`)
- [ ] Add reusable git query helpers in `crates/nautilus-rust-harness/src/git_worktree.rs`.
- [ ] Implement Gate 3 (`verify_release_seal_and_ed25519_provenance` + `verify_merge_head_sealed_provenance`) in `crates/nautilus-rust-harness/src/learning_release.rs` and enforce it inside `execute_build_release_binary`.
- [ ] Wire `store` into `execute_build_release_binary` and add `--verify-merge-seal` in `crates/nautilus-rust-harness/src/lifecycle.rs`.
- [ ] Add `learning_release.rs` and `git_worktree.rs` to `is_high_risk_path` in `crates/nautilus-rust-harness/src/semantic_gates.rs`.
- [ ] Create Pure-Rust `.githooks/pre-merge-commit`.
- [ ] Add positive and fail-closed adversarial unit & E2E tests.

### Checkpoint 3 — Verification, C3 Arbiter, Owner Sign & Release (`G-5 -> G-6`)
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `harness-rust.cmd --sync --verify`.
- [ ] Complete `docs/traces/TRACE_WT47.md` (6 DO-178C blocks + accountability footer) and commit on `WT-47`.
- [ ] Run independent C3 Arbiter (`Model: pro`, `<= 3` turns) and commit `docs/reports/reviewer_attestation_wt47.json`.
- [ ] Run `--audit-quality WT-47` and `--close-prepare WT-47` -> halt at `🛑 [AWAITING_OWNER_APPROVAL]` for Owner `\vault\sign WT-47`.
- [ ] After Owner signs: run `--complete-seal WT-47`, merge `WT-47` to `main`, run `--reconcile-main WT-47`, and run `--build-release-binary --release-id NRH-1.5.6` to verify Gate 3 end-to-end live!
