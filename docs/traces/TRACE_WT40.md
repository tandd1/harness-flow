# TRACE_WT40 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **R1 (`domain.rs`, `pg_store.rs`)**: Removed duplicate `if/else` branches in `WorktreeHarnessCardState::refresh_derived_booleans(Some(tree))` while preserving `is_dbtest_valid_for` (`!requires_db_test => true`). Updated `StateStore::save_cards` and `upsert_card` via `resolve_live_tree_for_card` to resolve live worktree `HEAD^{tree}` for active (non-`CLOSED_WITH_EVIDENCE`) worktrees on disk, falling back to `None` only when no live worktree exists; replaced silent `if let Ok(all_cards)` in `upsert_card` with an explicit `match` emitting `⚠️ [PG_STORE_DERIVED_EXPORT_WARN]`.
- **R2 (`lifecycle.rs`)**: Reordered `run_complete_seal` to verify `is_dbtest_valid_for(&tree_digest)`, `is_owner_signed_for(&tree_digest)`, and cryptographic Ed25519 tree signature (`verify_card_owner_ed25519`) BEFORE invoking `run_post_sign_ci`, failing closed immediately on unsigned/tampered trees without executing CI.
- **R3 (`tests/lifecycle_e2e_test.rs`)**: Fixed `count_production_lines` in `T7` to stop at module-level `#[cfg(test)]` followed by `mod tests` / `pub mod tests` (ignoring isolated mid-file `#[cfg(test)]` helper items such as `quality_audit.rs:415` and `1500`), and added explicit bounds assertion `1500 < qa_prod_lines <= 2500`.
- **R4 (`git_worktree.rs`)**: Added explicit `is_ancestor_of_head(git_dir, reviewed.as_str())` check in `verify_reviewer_head_binding` before `git rev-list --count`, returning `[REVIEWER_ATTESTATION_STALE_HEAD]` when a commit diverges/is amended.
- **R5 (`runtime_gates.rs`)**: Enforced symmetrical `workflow_jobs_ok = verified_ci_jobs.len() == required_jobs.len()` across both `harness-flow` (`3/3` jobs in `harness_flow_ci.yml`) and `nautilus-rust-v2` (`4/4` jobs in `rust_aerospace_ci.yml`), reporting exact missing job names in `local_failure_details`.
- **R6 (`config.rs`, `learning_release.rs`, `vault_crypto.rs`, `main.rs`, `configs/gates/harness_invariants.json`)**: Added fail-closed `config_errors: Vec<String>`, `parse_state_backend_str`, and `parse_port_str` to `HarnessRuntimeConfig` / `PgConnectionConfig` (initializing `config_errors: Vec::new()` in the 2 `learning_release.rs` test struct literals); honored `HARNESS_VAULT_ROOT` before `D:\vault` in `vault_crypto.rs`; removed the dead fallback branch in `main.rs::dispatch_cicd_verify_command`; and updated `configs/gates/harness_invariants.json` (Owner-approved Option A) so `HARNESS-PASS2-CICD-PARITY` enforces `main.rs -> run_post_sign_ci` while `HARNESS-LIFECYCLE-CICD-EDGE` enforces `lifecycle.rs -> execute_cicd_verification` + `CiVerdict::RemoteCiPassed`.

## [DEFECTS_AND_BUGS_FIXED]
- **WT40-DEF-01**: `pg_store.rs::test_pg_store_file_only_no_worktree_shadow_and_sql_proof_persistence` previously passed a dummy `aaaa...` `TreeDigest` fixture for a real live worktree `wt88-store` while asserting `dbtest_verified && cicd_verified`. Updated that fixture setup to `git_worktree::current_tree_digest(&wt_dir)?` / `current_head_sha(&wt_dir)?` (keeping all 4 assertions unchanged) and added `test_pg_store_stale_proof_projects_false_when_head_tree_moves` to explicitly verify stale proofs project `false`.
- **WT40-DEF-02**: Initial `cargo clippy --workspace --all-targets -- -D warnings` flagged unused imports `CommitSha` and `TreeDigest` in `pg_store.rs` tests after fixture alignment; removed unused imports and re-verified 0 warnings.
- **WT40-DEF-03**: `--close-prepare WT-40` Layer 3 Universal Invariant Manifest flagged `HARNESS-PASS2-CICD-PARITY` (`configs/gates/harness_invariants.json`) because it still expected pre-WT39 monolith symbol `execute_cicd_verification` in `main.rs` after R6 removed the dead fallback branch. Halted per Red Lines 1 & 3; with explicit Owner approval (Option A), expanded `task_contract.json.allowed_paths` to include `configs/gates/harness_invariants.json` and updated `required_call_edges` to enforce the modular `main.rs -> run_post_sign_ci` (`HARNESS-PASS2-CICD-PARITY`) and `lifecycle.rs -> execute_cicd_verification` + `CiVerdict::RemoteCiPassed` (`HARNESS-LIFECYCLE-CICD-EDGE`) call chain.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- `cargo fmt --all -- --check`: PASS (exit 0)
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings, exit 0)
- `cargo test --workspace -- --test-threads=4`: 77 passed, 0 failed (`69` lib unit tests + `1` bin unit test + `7` E2E integration tests in `lifecycle_e2e_test.rs`)
- `D:\harness-flow\harness-rust.cmd --repo-root D:\harness-flow\.worktrees\wt40-harness-invariant-hardening --sync --verify`: PASS (`14` Rust files indexed, `253` public symbols, `13` Tier-3 verified, `246` Markdown links verified, `0` broken links)

## [FRICTION_TAGS]
- `PRE_EXISTING_TEST_FIXTURE_STALE_TREE`: `pg_store.rs` line 2000 used synthetic `aaaa...` tree digest against a live temp worktree; resolved by binding fixture to `current_tree_digest(&wt_dir)` without weakening assertions.

## [LESSON_CANDIDATES]
- `[L-WT40-01]`: Never fall back to `refresh_derived_booleans(None)` in `StateStore` when the target `.worktrees/<dir>` exists on disk; always bind wire projections to live `HEAD^{tree}` so stale proofs surface `false` immediately.
- `[L-WT40-02]`: Always verify `is_ancestor_of_head` before `git rev-list --count A..B` because `git rev-list --count` exits `0` on diverged/amended non-ancestor commits.
- `[L-WT40-03]`: When modularizing a monolith entrypoint into library modules, audit `configs/gates/harness_invariants.json` `required_call_edges` in the same worktree so dead fallback branches do not mask stale call-edge rules.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-40
- Branch: feat/wt40-harness-invariant-hardening (merged to `main` at `7ddd007`, branch & worktree cleaned)
- Lifecycle: CLOSED_WITH_EVIDENCE (Sealed HEAD `24e3986`, Tree `5232b9cb`, GitHub Actions Run `49094216644` 3/3 GREEN)
- SKIPPED: `--build-release-binary` (`NRH-1.4.14` release promotion) awaits explicit separate Owner authorization per Red Line 1; active runtime remains `NRH-1.4.13`.
- UNCHECKED: None (`--dbtest-verify WT-40` passed live PostgreSQL `:5442` check; `--close-prepare WT-40` passed 5-layer audit `VERIFIED=9/BLOCKED=0`; C3 Arbiter `pro` attested `APPROVED_WITH_DEFERRED_FINDINGS`; `--complete-seal WT-40` verified Ed25519 + remote CI + sealed to `:5442`).
- RISKS: 2 non-blocking deferred findings recorded by C3 Arbiter in `docs/reports/reviewer_attestation_wt40.json` (`vault_crypto.rs` fallback strings when `HARNESS_VAULT_ROOT` is set without `HARNESS_VAULT_PATH`, and `runtime_gates.rs:679-687,718` workflow candidate display fallback); active release binary `NRH-1.4.13` remains unchanged until explicit Owner release promotion.
