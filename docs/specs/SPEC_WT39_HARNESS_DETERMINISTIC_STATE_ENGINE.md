---
id: SPEC_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-39
status: IN_PROGRESS
target_repo: D:\harness-flow
closes_escalations: [ESC-012]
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

# SPEC_WT39 — True Root-Cause Architecture Refactoring: Decomposed FCIS Modules, Compiler-Enforced Error Discipline, Single-Authority SSOT & TOCTOU-Proof Lifecycle Engine

- **Plan 1:1:** [`PLAN_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE.md`](../plans/PLAN_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE.md)

## 1. Problem Statement (Root Causes — Zero Patchwork Allowed)
Forensic decomposition of `crates/nautilus-rust-harness/src/main.rs` (`12,631` lines, `155` prod functions) and `ESC-001..ESC-012` proved that wrapping `main.rs` with new helpers will NOT stop recurring bugs. The **6 true root causes** that MUST be eliminated at their canonical owners in `WT-39`:
1. **God-File Monolith + Dead/Duplicate Code**: `main.rs` contains 13 tangled subsystems (`10,796` prod lines), `305` lines of zero-caller dead `SPEC_18` stubs (`L8040..8344`), 4 duplicate PostgreSQL execution helpers (`L6697`, `L6972`, `L10315`, `L10450`), 2 duplicate vault decrypt loops (`L470`, `L723`), duplicate vault CLI dispatch (`L9814` & `L8969`), a stale release path (`L4012` pointing to `D:\nautilus-rust-v2\target\release\...`), and `192` scattered hardcoded paths/ports/project strings.
2. **Duplicated Lifecycle Paths (Split-Brain)**: `execute_pipeline_ssot` (`L5110..5512`) copy-pastes `--prepare-wt`, `--close-prepare`, `--cicd-verify`, and `--complete-seal`, causing every bugfix to diverge across flags (`--close-prepare` vs `--pipeline` Pass 1; `--cicd-verify` printing `✅` on `FAIL`; `--complete-seal` missing from `should_verify_links`, discarding CI receipt via `let _ =`, and hardcoding `(0, 100.0)`). Furthermore, `main()` runs a full Living Doct AST scan even for non-Doct commands (`--wt-status`, `export-ledger`, `--prepare-wt`, etc.).
3. **TOCTOU & Loose Boolean Gates**: Domain logic trusts bare `dbtest_verified: bool`, `cicd_verified: bool`, unchecked `reviewed_head_sha`, and bare `owner_signature_hash.len() == 128`, with zero clean-working-tree or `HEAD != main` guard.
4. **Dual-Master State Split-Brain (`main` JSON vs `.worktrees/*` JSON vs PostgreSQL `:5442`)**: `load_or_init_worktree_states` never reads PostgreSQL, `save_worktree_states` writes competing JSON copies into `.worktrees/*` while swallowing DB sync errors (`L6486`), and `reconcile_sealed_merged_cards_on_main` reads ONLY `main`'s local JSON (leaving `WT-61` permanently stuck at `SEALED_AND_READY_FOR_FF_MERGE`).
5. **Unchecked Silent Error Swallowing**: `66` production `let _ =` statements swallow DB (`8`), FS (`23`), audit/reconcile/export (`18`), and receipt (`14`) errors/returns because `Cargo.toml` does not deny `clippy::let_underscore_must_use`.
6. **Zero Lifecycle & Worktree Integration Tests**: `0` files in `crates/nautilus-rust-harness/tests/`, `0` real `git worktree add` tests, `0` tests exercising the lifecycle state machine or enforcing structural anti-debt bounds.

---

## 2. Normative Requirements (`L5_FAIL_CLOSED`, Zero Wrappers)

### R1 — Monolith Decomposition into Functional Core / Imperative Shell + `[lib]`
1. Add `[lib]` (`src/lib.rs`) to `crates/nautilus-rust-harness/Cargo.toml` with **0 new external crate dependencies**.
2. Decompose `main.rs` (`12,631` lines) cleanly into cohesive, single-owner modules (every module carrying a valid 8-tag `@doct` header):
   - **`src/main.rs` (`<= 400` prod lines)**: Thin CLI shell only (parse CLI -> build `HarnessRuntimeConfig` -> dispatch directly; do NOT run Living Doct AST scan for non-Doct commands).
   - **`src/config.rs`**: Single `HarnessRuntimeConfig` & `RepoContext` parsed ONCE at startup from CLI/env/executable root, eliminating all 192 scattered hardcoded `D:\`, `nautilus-rust-v2`, `5442`/`5443`/`5433`, and stale `L4012` literals.
   - **`src/domain.rs`** *(Functional Core — 0 I/O)*: Strongly-typed `LifecycleState` enum (`rank() -> u8`), `CiVerdict` enum (`is_seal_eligible()`, `is_hard_failure()`), `TreeDigest` & `CommitSha` 40-char lowercase hex newtypes, `AttestationProof`, `WorktreeHarnessCardState`, and pure gate evaluators (`evaluate_pre_sign`, `evaluate_owner_sign`, `evaluate_seal`).
   - **`src/git_worktree.rs`**: Single Git/Worktree adapter using `git rev-parse --git-common-dir`, `assert_worktree_ready_for_gate` (clean `git status --porcelain` excluding `.gitignored` receipts + `HEAD != main` + not on `main`), and merge ancestry resolution.
   - **`src/pg_store.rs`**: ONE unified `PgExecutor` (deleting all 4 duplicate `psql`/`docker exec` helpers) + authoritative PostgreSQL `:5442` read/write store (`harness.worktree_cards`, `harness.trace_registry`, `harness.lessons_learned`, closure ledgers) + one-way derived exporters (`export_state_to_json`, `export_trace_registry_to_markdown`, `export_ledger_to_markdown`).
   - **`src/vault_crypto.rs`**: ChaCha20 + Ed25519 vault store & cryptographic signature creation/re-verification (unifying duplicate `decrypt_vault_entry`; deleting duplicate vault dispatch).
   - **`src/doct_scanner.rs`**: Living Doct AST scanner, Markdown/Mermaid builders (parameterized on `&RepoContext`), and link healer.
   - **`src/quality_audit.rs`**: `ExecutionContract`, 5-layer quality audit, Watchdog (`OtelGenAiSpan`), Code Hygiene, Defect Registry, and Reviewer Gate.
   - **`src/runtime_gates.rs`**: DBTest behavioral canaries, CI/CD parity verifier, and bounded runtime probes.
   - **`src/lifecycle.rs`**: Single canonical lifecycle orchestrator (`prepare_wt`, `run_pre_sign_audit`, `run_owner_sign`, `run_post_sign_ci`, `run_complete_seal`, `reconcile_merged_cards_on_main`, `run_pipeline`).
   - **`src/learning_release.rs`**: Learning loop scorecards, escalations, governance sync, and release binary builder (fixing stale `L4012` release exe path).
3. **Dead Code Deletion**: Permanently DELETE the ~305 lines of zero-caller `SPEC_18` dead stubs (`VectorDocument`, `DocumentChunk`, `RrfSearchResult`, `compute_rrf_score`, `chunk_text`, `contextualize_chunk`, `convert_gdocs_to_markdown`, `convert_gsheets_to_csv`, `SemanticSecurityFirewall`, `evaluate_ragas_triad`) and their dead unit tests (keeping `OtelGenAiSpan` used by Watchdog).

### R2 — Compiler-Enforced Error Discipline (Zero Silent Swallowing)
1. Add `let_underscore_must_use = "deny"` to `[workspace.lints.clippy]` in `Cargo.toml` alongside existing `unwrap_used`/`expect_used`/`panic` denies.
2. Eliminate ALL `66` production `let _ =` statements across the crate:
   - Critical state/DB/reconcile/CI/FS operations MUST propagate `Result` via `?`.
   - Any intentionally non-fatal side-effect (e.g., optional telemetry flush or temp cleanup) MUST be handled explicitly with `if let Err(err) = ... { eprintln!("[WARN] ...: {err}"); }` — never silently discarded.

### R3 — True TOCTOU Elimination (Replace Bare Booleans, Never Wrap Them)
1. **Domain Model (`src/domain.rs`)**:
   - Store cryptographic proofs directly inside existing PostgreSQL JSONB cards (`dbtest_canary_card`, `ci_attestation_card`, `settled_state_card`) via typed `AttestationProof { tree_digest: TreeDigest, head_sha: CommitSha, verified_at: String }`.
   - Gate evaluation functions MUST ONLY accept `card.is_dbtest_valid_for(&current_tree)`, `card.is_owner_signed_for(&current_tree)`, and `card.is_cicd_valid_for(&current_tree)`. Bare `dbtest_verified` / `cicd_verified` booleans are **read-only derived SQL/JSON wire projections** computed FROM the proofs on write — NEVER consulted as gate truth for active WTs!
   - Historical already-`CLOSED_WITH_EVIDENCE` cards remain backward-compatible and read-only intact.
2. **Clean-Tree & Non-Main Guard (`src/git_worktree.rs`)**:
   - `assert_worktree_ready_for_gate` MUST run before `--close-prepare`, `--pipeline` Pass 1, `--owner-sign`, `--cicd-verify`, `--pipeline` Pass 2, and `--complete-seal`.
   - Fails closed if `git status --porcelain` is non-empty OR `HEAD == main` OR current branch is `main`.
3. **C3 Reviewer Attestation Binding**:
   - `validate_reviewer_attestation_receipt` MUST verify `reviewed_head_sha == HEAD` (or allow ONLY the single top attestation commit above `reviewed_head_sha` whose `git diff --name-only <reviewed_head_sha>..HEAD` touches exclusively `docs/reports/reviewer_attestation_<wt>.json`). Any code/SQL/config/spec edit invalidates the attestation (`[REVIEWER_ATTESTATION_STALE_HEAD]`).
4. **Ed25519 Re-Verification at `--complete-seal`**:
   - `--owner-sign` verifies fresh tree-bound Pass 1 (`dbtest` proof matches `HEAD^{tree}` when `requires_db_test`), signs `(wt_id, current HEAD^{tree})`, and persists `owner_signed_tree_hash = current HEAD^{tree}` inside `settled_state_card`.
   - `--complete-seal` MUST cryptographically re-verify the Ed25519 signature against the vault public key and the **current `HEAD^{tree}`** (deleting the fake `owner_signature_hash.len() == 128` check) AND persist `sealed_head_sha = current HEAD` inside `settled_state_card`.

### R4 — Single Lifecycle Engine (Zero Flag Divergence)
1. **Pre-Sign (`lifecycle::run_pre_sign_audit`)**:
   - Called identically by BOTH `--close-prepare <WT-ID>` AND `--pipeline <WT-ID>` Pass 1 (delete the duplicated Pass 1 body from `execute_pipeline_ssot`).
   - Deterministic order: `assert_worktree_ready_for_gate` -> tree-bound `dbtest` -> `watchdog` -> `quality_audit` + `ExecutionBinding` -> Reviewer `HEAD` verification -> `sync_lessons_and_handover_from_trace` -> canonical **7-item monitoring table** + `🛑 [AWAITING_OWNER_APPROVAL]` + `\vault\sign <WT-ID>` (zero raw `--owner-sign` / zero passphrase prompts).
2. **Post-Sign CI (`lifecycle::run_post_sign_ci`)**:
   - Called identically by `--cicd-verify`, `--complete-seal`, and `--pipeline` Pass 2.
   - Resolves `target_git_dir` via `git_worktree::resolve_main_root` (`--git-common-dir`), passes `.current_dir(&target_git_dir)` to `gh run list`, evaluates `doct_overall_pass` symmetrically for ALL repos (`nautilus-rust-v2` & `harness-flow`), honors `resolve_workspace_test_threads(target_git_dir)` deterministically (`HARNESS_TEST_THREADS` > `harness_invariants.json`), prints EVERY non-`Verified` finding from `local_suite_findings` AND persists them in `ci_attestation_card`, and binds `verified_tree_hash = current HEAD^{tree}`.
   - Returns `Err` (non-zero exit) on `CiVerdict::Fail` for BOTH `--cicd-verify` and `--pipeline` Pass 2; prints distinct `⏳ [CICD_AWAITING_REMOTE_CI]` vs `✅ [CICD_REMOTE_CI_PASSED]` vs `❌ [CICD_FAIL]`.
3. **Seal (`lifecycle::run_complete_seal`)**:
   - `--complete-seal` MUST be included in `should_verify_links` so standalone `--complete-seal` runs Living Doct cleanly without needing `--verify`.
   - Calls `run_post_sign_ci` and enforces `CiVerdict::is_seal_eligible()` + tree match (deleting `let _ = execute_cicd_verification(...)?;`).
   - Cryptographically re-verifies Ed25519 over current `HEAD^{tree}`, computes **real** `(verified_tier3_files, c_h_score)` (deleting hardcoded `(0, 100.0)`), stores `sealed_head_sha = current HEAD`, seals `CLOSED_WITH_EVIDENCE` in PostgreSQL `:5442`, and regenerates derived `main_root` exports.

### R5 — Single-Authority State SSOT (Eliminate Dual-Master JSON Completely)
1. **Explicit Storage Backend (`StateBackend`)**:
   - Production default: **`StateBackend::Postgres`** — reads and writes `harness.worktree_cards` directly in PostgreSQL `:5442` (fail-closed on DB errors).
   - Isolated E2E/CI test mode (`HARNESS_STATE_BACKEND=file` or offline temp-dir repo): **`StateBackend::FileOnly`** — reads and writes strictly ONE file at `main_root/docs/reports/worktree_harness_state.json`.
   - **NEVER write `worktree_harness_state.json` inside `.worktrees/<wt>/`**! Eliminate worktree-local shadow state completely.
2. **Derived One-Way Export**:
   - After every PostgreSQL state mutation, export `main_root/docs/reports/worktree_harness_state.json` and `main_root/docs/traces/TRACE_REGISTRY.md` strictly as derived read-only artifacts (preserving CI parity with `arch_doc_sync.rs:238-253`).
3. **PostgreSQL-Authoritative Reconcile (`lifecycle::reconcile_merged_cards_on_main`)**:
   - Queries `StateStore` (PostgreSQL `harness.worktree_cards` in prod) for all `CLOSED_WITH_EVIDENCE` cards with `merged_main_sha IN ('', 'SEALED_AND_READY_FOR_FF_MERGE', 'PENDING_MERGE')`.
   - Resolves exact merge commit SHA on `main` using `sealed_head_sha` (primary, immutable: `git merge-base --is-ancestor <sealed_head_sha> HEAD` + `--ancestry-path --merges`) with branch-name fallback ONLY for pre-WT39 historical cards lacking `sealed_head_sha` (such as `WT-61`).
   - Updates `harness.worktree_cards.merged_main_sha` in PostgreSQL (which automatically updates view `harness.trace_registry`) and regenerates `TRACE_REGISTRY.md` & derived `worktree_harness_state.json`. Propagates errors cleanly (zero `let _ =`).

### R6 — Real-Worktree E2E Regression Harness & Structural Anti-Debt Guardrails
1. Create **`crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs`** using `env!("CARGO_BIN_EXE_nautilus-rust-harness")` and real temporary `git init` + `git worktree add .worktrees/<wt>` repos (`0` new crates).
2. Mandatory automated tests (ALL must pass in `cargo test --workspace`):
   - **T1 (Functional Core Unit Tests in `src/domain.rs`)**: `LifecycleState` rank monotonicity, `CiVerdict`, `TreeDigest`/`CommitSha` strict parsing, `AttestationProof` TOCTOU invalidation on 1-byte tree change, bare-boolean non-bypass proof.
   - **T2 (Dirty Tree & `HEAD == main` Rejection E2E)**: Real worktree with uncommitted file blocks `--close-prepare` and `--owner-sign` (non-zero exit); `HEAD == main` blocks `--close-prepare` (non-zero exit).
   - **T3 (`--close-prepare` == `--pipeline` Pass 1 Parity E2E)**: Both invoke the exact same engine, enforce `execution_binding.json`, and emit the identical 7-item monitoring contract.
   - **T4 (TOCTOU Post-Check, Post-Reviewer & Post-Sign Tamper E2E)**: Modifying and committing a file after `dbtest`, after C3 reviewer attestation, or after `--owner-sign` hard-blocks `--owner-sign` / `--complete-seal`.
   - **T5 (`--cicd-verify` Fail-Closed & `--complete-seal` Standalone Link Verification E2E)**: Failing local gate exits non-zero (never `✅`), prints the exact failing finding; standalone `--complete-seal` without `--verify` still runs Living Doct link checks.
   - **T6 (Single-Authority SSOT & Main Reconcile E2E)**: Verify `.worktrees/<wt>/docs/reports/worktree_harness_state.json` is NEVER created as a shadow master; merge sealed worktree into `main` -> run reconcile on `main` -> assert `merged_main_sha` resolves to exact real `main` merge commit SHA (reproducing & permanently closing the `WT-61` bug).
   - **T7 (Structural Anti-Debt Self-Audit Guard Test)**: Programmatically asserts at test time that:
     - `crates/nautilus-rust-harness/src/main.rs` has `<= 450` production lines;
     - No extracted module in `crates/nautilus-rust-harness/src/` exceeds `2,500` production lines (except frozen legacy `universal_gates.rs` until touched);
     - `Cargo.toml` retains `let_underscore_must_use = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`.

---

## 3. Acceptance Criteria
1. `cargo fmt --all -- --check` exits `0`.
2. `cargo clippy --workspace --all-targets -- -D warnings` exits `0` **with `let_underscore_must_use = "deny"` enabled**.
3. `cargo test --workspace` exits `0` (all surviving non-dead unit tests + new `domain.rs` unit tests + all 7 E2E & structural guard tests `T1..T7`).
4. `harness-rust.cmd --sync --verify` exits `0` (`0` broken links, `0` `@doct` violations across all 13 `.rs` modules).
5. Independent C3 Arbiter (`Model: pro`, read-only) attests `docs/reports/reviewer_attestation_wt39.json` (`APPROVED` or `APPROVED_WITH_DEFERRED_FINDINGS`).
6. Live verification on `D:\nautilus-rust-v2` (read-only `--verify` + reconcile test after Owner-approved binary promotion `NRH-1.4.13`) confirms `WT-61` reconciles cleanly to real merge SHA `226d474f8fcbf73327441bb92372ecdc16c9d768`.
