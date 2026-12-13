---
id: PLAN_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-39
status: IN_PROGRESS
target_repo: D:\harness-flow
target_files:
  - Cargo.toml
  - task_contract.json
  - crates/nautilus-rust-harness/Cargo.toml
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/config.rs
  - crates/nautilus-rust-harness/src/domain.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/vault_crypto.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - docs/specs/SPEC_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE.md
  - docs/plans/PLAN_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE.md
  - docs/traces/TRACE_WT39.md
  - docs/traces/HARNESS_INBOX_ESCALATIONS.md
created_at: 2026-12-13
updated_at: 2026-12-13
---

# PLAN_WT39 — True Root-Cause Decomposition & Deterministic Lifecycle Refactoring

- **Spec 1:1:** [`SPEC_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE.md`](../specs/SPEC_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE.md)

---

## 1. Pre-Flight Baseline Hygiene
1. Clean `D:\harness-flow\main` before branching (restore accidental `"."` entry in `harness/config/rust_runtime_registry.json`; commit `ESC-012`, `harness_learning_scorecard.json`, `SPEC_WT39`, and `PLAN_WT39`).
2. Provision isolated worktree `WT-39` via `harness-rust.cmd --prepare-wt WT-39`.
3. Verify bidirectional 1:1 sync of `SPEC_WT39` & `PLAN_WT39` and bind `spec_path`, `plan_path`, and `allowed_paths` in `task_contract.json`.

---

## 2. Six Incremental Green-Build Checkpoints (Zero Wrapping, Always Compilable)

Every checkpoint MUST leave `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` **100% green** before advancing to the next checkpoint.

### Checkpoint 1 — Crate Spine, Compiler Lints, `config.rs`, `domain.rs` & `git_worktree.rs`
- Add `[lib]` (`src/lib.rs`) to `crates/nautilus-rust-harness/Cargo.toml` (0 new external dependencies).
- Add `let_underscore_must_use = "deny"` to `[workspace.lints.clippy]` in `Cargo.toml`.
- Create **`src/config.rs`** (`HarnessRuntimeConfig`, `RepoContext`, `StateBackend::Postgres | FileOnly`) replacing the 192 scattered hardcoded paths/ports/project strings.
- Create **`src/domain.rs`** (pure Functional Core, 0 I/O): `LifecycleState`, `CiVerdict`, `TreeDigest`, `CommitSha`, `AttestationProof`, `WorktreeHarnessCardState` (proof-backed `is_*_valid_for(&tree)` methods; bare booleans strictly derived wire projections), pure gate evaluators, and comprehensive unit tests (`T1`).
- Create **`src/git_worktree.rs`**: `resolve_main_root` via `git rev-parse --git-common-dir`, `assert_worktree_ready_for_gate` (clean working tree + `HEAD != main` + not on `main`), and merge ancestry resolver (`sealed_head_sha` primary + historical branch fallback).
- **Gate**: `cargo test` green.

### Checkpoint 2 — Extract `vault_crypto.rs` & `pg_store.rs` (Delete Duplicate Decrypt & 4x Psql Helpers)
- Move Vault ChaCha20 + Ed25519 subsystem (`main.rs:L222..936`) into **`src/vault_crypto.rs`**:
  - Unify duplicate decrypt/MAC loop into ONE `decrypt_vault_entry`.
  - Add `verify_owner_signature_for_tree(public_key, wt_id, tree_digest, sig_hex)` for real cryptographic re-verification at `--complete-seal`.
  - Delete duplicate `handle_vault_cli_commands` dispatch (`L8969`).
- Move PostgreSQL & exporter subsystem (`L6665..7104`, `L7720..8037`) into **`src/pg_store.rs`**:
  - Consolidate all 4 duplicate `psql`/`docker exec` helpers (`L6697`, `L6972`, `L10315`, `L10450`) into ONE `PgExecutor`.
  - Implement single-authority `StateStore`: reads/writes `harness.worktree_cards` directly in PostgreSQL `:5442` (`StateBackend::Postgres`), eliminating `.worktrees/<wt>/docs/reports/worktree_harness_state.json` shadow writes completely; emits `main_root/docs/reports/worktree_harness_state.json` and `TRACE_REGISTRY.md` strictly as derived one-way exports.
  - Eliminate all 8 swallowed DB `let _ =` calls.
- **Gate**: `cargo test` green.

### Checkpoint 3 — Extract `doct_scanner.rs`, `quality_audit.rs`, `runtime_gates.rs`, `learning_release.rs` & Delete Dead Code
- Move Living Doct AST scanner, Markdown/Mermaid builders (parameterized on `&RepoContext`), and link healer (`L938..2579`) into **`src/doct_scanner.rs`**.
- Move ExecutionContract, 5-layer quality audit, Watchdog (`OtelGenAiSpan`), Code Hygiene, Defect Registry, and Reviewer Gate (`L2580..3356`, `L4145..5104`, `L6490..6663`, `L7108..7718`) into **`src/quality_audit.rs`**:
  - Upgrade `validate_reviewer_attestation_receipt` to enforce `reviewed_head_sha == HEAD` (allowing only the single attestation-only top commit).
- Move DBTest behavioral canaries, CI/CD parity verifier, and bounded runtime probes (`L8345..8960`, `L10197..10795`) into **`src/runtime_gates.rs`**:
  - Fix `execute_cicd_verification`: use `git_worktree::resolve_main_root`, pass `.current_dir(&target_git_dir)` to `gh run list`, enforce `doct_overall_pass` symmetrically on ALL repos, honor `resolve_workspace_test_threads`, print & persist every non-`Verified` `local_suite_findings`, and populate `AttestationProof` (`verified_tree_hash`, `verified_head_sha`).
  - Bind `DbTestCanaryReceipt` to `AttestationProof` (`verified_tree_hash`, `verified_head_sha`).
- Move learning scorecards, escalations, governance sync, and release binary builder (`L3100..4144`) into **`src/learning_release.rs`** (fixing stale `L4012` release exe path to `&config.harness_flow_root`).
- **DELETE** ~305 lines of zero-caller `SPEC_18` dead stubs (`L8040..8344`) and their orphaned tests.
- **Gate**: `cargo test` green.

### Checkpoint 4 — Build Single `lifecycle.rs` Engine & Reduce `main.rs` to Thin CLI Shell (`<= 400` Lines)
- Create **`src/lifecycle.rs`** containing the ONE canonical implementation of each stage (deleting copy-pasted duplicates from `execute_pipeline_ssot`):
  - `prepare_wt`
  - `run_pre_sign_audit` (invoked identically by `--close-prepare` AND `--pipeline` Pass 1: clean-tree/`HEAD != main` guard -> tree-bound `dbtest` -> `watchdog` -> `quality_audit` + `ExecutionBinding` -> Reviewer `HEAD` check -> `sync_lessons` -> canonical 7-item table + `\vault\sign <WT-ID>`)
  - `run_owner_sign` (clean-tree guard + fresh `dbtest` tree match -> Ed25519 sign over `HEAD^{tree}` -> persist `owner_signed_tree_hash` in `settled_state_card`)
  - `run_post_sign_ci` (invoked identically by `--cicd-verify`, `--complete-seal`, `--pipeline` Pass 2 -> non-zero `Err` on `CiVerdict::Fail`, distinct `⏳` vs `✅` vs `❌`)
  - `run_complete_seal` (included in `should_verify_links`, enforces `run_post_sign_ci` receipt, cryptographically re-verifies Ed25519 over current `HEAD^{tree}`, computes real `(verified_tier3_files, c_h_score)` deleting `(0, 100.0)`, persists `sealed_head_sha = current HEAD`, seals in PostgreSQL SSOT, regenerates derived `main` exports)
  - `reconcile_merged_cards_on_main` (queries PostgreSQL SSOT, resolves real merge commit SHA via `sealed_head_sha` ancestry + pre-WT39 branch fallback, updates DB + derived exports, propagates errors cleanly)
  - `run_pipeline` (pure thin sequencer over the exact stage functions above)
- Slim **`src/main.rs`** down to `<= 400` lines: parse CLI -> construct `HarnessRuntimeConfig` -> dispatch directly (skip Living Doct AST scan on non-Doct commands like `--wt-status`, `export-ledger`, `--prepare-wt`, `--dbtest-verify`, `--build-release-binary`).
- Resolve ALL remaining `let _ =` occurrences until **`cargo clippy --workspace --all-targets -- -D warnings`** passes with `let_underscore_must_use = "deny"`!
- **Gate**: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` all 100% green.

### Checkpoint 5 — Real-Worktree Black-Box E2E Suite & Structural Anti-Debt Guard (`tests/lifecycle_e2e_test.rs`)
- Implement reusable `TempGitWorktreeFixture` (`git init`, initial commit on `main`, `git worktree add .worktrees/wt99-e2e`, `HARNESS_STATE_BACKEND=file`, `CARGO_BIN_EXE_nautilus-rust-harness`).
- Implement `T2..T7` per `SPEC_WT39`:
  - `T2`: Dirty working tree & `HEAD == main` hard-block.
  - `T3`: `--close-prepare` == `--pipeline` Pass 1 exact parity.
  - `T4`: TOCTOU post-dbtest / post-reviewer / post-sign tamper hard-block.
  - `T5`: `--cicd-verify` fail-closed non-zero exit + finding visibility + standalone `--complete-seal` link verification.
  - `T6`: Zero worktree shadow JSON creation + `main` merge reconcile resolving exact real `main` merge commit SHA.
  - `T7`: Structural anti-debt guard asserting `main.rs <= 450` prod lines, extracted modules `<= 2,500` prod lines, and `Cargo.toml` clippy denies intact.
- **Gate**: `cargo test --workspace` exits `0` with all unit + E2E tests passing.

### Checkpoint 6 — Living Doct Sync, Independent C3 Arbiter Review & Seal (`G-5` & `G-6`)
1. Run `harness-rust.cmd --sync --verify` inside `WT-39` -> confirm `0` `@doct` violations and `0` broken links across all 13 `.rs` modules.
2. Complete 6-block `docs/traces/TRACE_WT39.md` (with Accountability Footer) and mark `ESC-012` resolved in `docs/traces/HARNESS_INBOX_ESCALATIONS.md`.
3. Spawn independent C3 Arbiter (`Model: pro`, read-only, `<= 3` turns) -> commit `docs/reports/reviewer_attestation_wt39.json`.
4. Run `--close-prepare WT-39` -> present 7-item monitoring table + `\vault\sign WT-39` to Owner.
5. After Owner signs and CI passes -> `--complete-seal WT-39` -> merge to `D:\harness-flow\main`.
6. **Explicit Separate Owner Gate (Release Promotion)**: Request Owner confirmation before running `cargo build --release` / `--build-release-binary` for `NRH-1.4.13`, then run live reconcile + `--verify` against `D:\nautilus-rust-v2` confirming `WT-61` `merged_main_sha` resolves to `226d474f8fcbf73327441bb92372ecdc16c9d768`.

---

## 3. Impact Analysis (`> 7` `.rs` Files — Mandatory Section)
- **Files Touched**: `Cargo.toml`, `crates/nautilus-rust-harness/Cargo.toml`, `1` refactored `main.rs` (`12,631 -> <= 400` lines), `11` new cohesive source modules (`lib.rs` + 10 domain/adapter modules), `1` new E2E integration test suite (`tests/lifecycle_e2e_test.rs`), and 1:1 governance docs (`SPEC_WT39`, `PLAN_WT39`, `TRACE_WT39`, `HARNESS_INBOX_ESCALATIONS.md`, `task_contract.json`).
- **Untouched Stable Modules**: `universal_gates.rs` and `archify_html_compiler.rs` stay intact (called cleanly by the extracted modules).
- **External Compatibility**: 100% backward-compatible with `harness-rust.cmd`, `D:\nautilus-rust-v2` `arch_doc_sync.rs`, and existing PostgreSQL `:5442` `harness.worktree_cards` / `harness.trace_registry` tables (zero breaking SQL DDL migration — uses existing JSONB columns).
- **Risk & Mitigation**: `HIGH_RISK` (core Harness OS engine). Mitigated by: (a) active `NRH-1.4.12` binary remains untouched during development, (b) 6 sequential green-build checkpoints preserving every valid existing unit test, (c) `let_underscore_must_use = "deny"` compiler guard, (d) real-worktree E2E suite `T1..T7`, (e) mandatory C3 Arbiter review, and (f) separate Owner approval before building/promoting `NRH-1.4.13`.
