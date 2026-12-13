# TRACE_WT39 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **Architectural Decomposition (Functional Core / Imperative Shell)**: Decomposed monolithic `crates/nautilus-rust-harness/src/main.rs` (12,631 LOC) into a library crate (`crates/nautilus-rust-harness/src/lib.rs`) + 11 cohesive modules (`config.rs`, `domain.rs`, `git_worktree.rs`, `pg_store.rs`, `vault_crypto.rs`, `doct_scanner.rs`, `quality_audit.rs`, `runtime_gates.rs`, `lifecycle.rs`, `learning_release.rs`, plus thin CLI shell `main.rs` at ~185 production lines), preserving `universal_gates.rs` and `archify_html_compiler.rs` with zero new external dependencies.
- **Compiler-Enforced Error Handling**: Enabled `let_underscore_must_use = "deny"` under `[workspace.lints.clippy]` in root `Cargo.toml` alongside `unwrap_used`, `expect_used`, and `panic` denies; eliminated all production `let _ =` swallowed results.
- **TOCTOU-Free Cryptographic Attestation**: Bound `dbtest`, `owner-sign`, and `cicd` stages to `AttestationProof` (`HEAD^{tree}` digest + `HEAD` commit SHA) persisted inside existing PostgreSQL `:5442` JSONB columns (`dbtest_canary_card`, `ci_attestation_card`, `settled_state_card`) with zero breaking SQL DDL changes.
- **Single-Authority State SSOT**: Made PostgreSQL `:5442` (`StateBackend::Postgres`) the sole production authority for `harness.worktree_cards`, with `StateBackend::FileOnly` for isolated E2E tests writing strictly to `<main_root>/docs/reports/worktree_harness_state.json` and never creating shadow JSON files inside `.worktrees/*`.
- **Canonical Lifecycle Convergence & Pure-Rust Doct Compliance**: Unified `--close-prepare` with `--pipeline` Pass 1 and `--cicd-verify`/`--complete-seal` with `--pipeline` Pass 2; included `--complete-seal` in `should_verify_doct_links` with fail-closed `!doct_outcome.overall_pass` blocking; adopted honest Pure-Rust `@python_origin: (Pure-Rust)` headers across all 12 decomposed modules per Owner decision.
- **ESC-012 Closure Readiness**: All 6 root-cause gaps in `ESC-012` are implemented and covered by `T1..T7` (`72/72` workspace tests passing). `HARNESS_INBOX_ESCALATIONS.md` keeps `ESC-012` at `OPEN_NEEDS_HARNESS_BUILD` until separate Owner-authorized `NRH-1.4.13` release binary promotion runs `--build-release-binary`.

## [DEFECTS_AND_BUGS_FIXED]
1. **Latent `ESC-001` Escalation Counter Off-By-One (`learning_release.rs`)**:
   - *Symptom*: `append_harness_escalation_ticket` matched `starts_with("| **ESC-")` while actual table rows in `HARNESS_INBOX_ESCALATIONS.md` use Markdown backticks (`| **`ESC-`), causing ticket numbering to reset to `ESC-001`.
   - *Root Cause*: Pattern mismatch against backtick-formatted `ESC-ID` cells.
   - *Fix*: Updated row parser to handle both `| **`ESC-` and `| **ESC-` formats and verified via `test_escalation_inbox_append_count_and_resolve`.
2. **Stale Release Binary Output Path (`learning_release.rs`)**:
   - *Symptom*: `execute_build_release_binary` checked a hardcoded legacy path instead of `&config.harness_flow_root`.
   - *Root Cause*: Hardcoded path left over from monolith migration.
   - *Fix*: Parameterized binary resolution strictly on `HarnessRuntimeConfig.harness_flow_root` / `RepoContext`.
3. **Ephemeral Receipt Self-Sabotage in Clean-Tree Gate (`git_worktree.rs`)**:
   - *Symptom*: Real-worktree E2E (`T3`/`T5`/`T6`) revealed that running `--close-prepare` or `--cicd-verify` wrote untracked Harness receipt JSONs in `docs/reports/`, causing the immediate next `--owner-sign` to fail with `DIRTY_WORKTREE`.
   - *Root Cause*: `assert_worktree_ready_for_gate` treated ephemeral runtime receipt files identically to user source edits.
   - *Fix*: Used `git status --porcelain --untracked-files=all` with an explicit narrow allowlist (`is_ephemeral_harness_receipt_path`) for runtime receipts only, never exempting `reviewer_attestation_*.json`, `task_contract.json`, or source/spec files.
4. **Missing Fail-Closed Doct Gate in `run_complete_seal` (`lifecycle.rs`)**:
   - *Symptom*: E2E test `T5` showed standalone `--complete-seal` passed when a broken Markdown link existed if `doct_outcome.overall_pass` was not explicitly checked before sealing.
   - *Root Cause*: `run_complete_seal` ran `should_verify_doct_links` but omitted an early fail-closed check on `!doct_outcome.overall_pass`.
   - *Fix*: Added explicit `[SEAL_BLOCKED: LIVING_DOCT_FAILED]` fail-closed gate in `lifecycle::run_complete_seal`.
5. **Living Doct Pure-Rust `@python_origin` & Stub-Comment False Positive (`doct_scanner.rs`, `domain.rs`)**:
   - *Symptom*: `NRH-1.4.12 --sync --verify` flagged `N/A (Pure-Rust)` as `[BROKEN_PYTHON_ORIGIN_PATH]` across 12 modules and flagged test comment `// 6. Placeholder merged SHA detection` at `domain.rs:581` as `[FORBIDDEN_STUB_COMMENT]`.
   - *Root Cause*: Active `NRH-1.4.12` binary lacks WT-39's `N/A` prefix handler (though it skips empty `before_paren` in `(Pure-Rust)`), and the word `Placeholder` triggered the DO-178C stub comment filter.
   - *Fix*: Updated the 12 pure-Rust module headers to `//! @python_origin: (Pure-Rust)` (per Owner direction) and reworded the unit test comment to `// 6. Sentinel merged SHA detection` without modifying any assertion.
6. **Quality Audit Unwired Public Symbols & Blast-Radius Header (`doct_scanner.rs`, `domain.rs`, `lifecycle.rs`, `quality_audit.rs`, `PLAN_WT39`)**:
   - *Symptom*: Initial `--audit-quality WT-39` flagged 6 `UNWIRED_DEAD_ARTIFACT` symbols (`evaluate_bounded`, `can_transition_to`, `parse_live_tree_digest`, `save_cards`, `validate_execution_contract_terminal_state`, `audit_execution_contract_and_evidence`), `BLAST_RADIUS_EXCEEDED_NO_IMPACT_ANALYSIS` (`## 3. Impact Analysis` vs `## Impact Analysis`), and `CONTRACT_EVIDENCE_FAILED` (pending `--dbtest-verify WT-39`).
   - *Root Cause*: Extracted test-only helpers remained `pub`, `reconcile_merged_cards_on_main` bypassed `store.save_cards`, `evaluate_seal` did not call `can_transition_to`, and the PLAN heading numbered `## 3. Impact Analysis`.
   - *Fix*: Wired `can_transition_to` into `domain::evaluate_seal` and `store.save_cards(&cards)` into `lifecycle::reconcile_merged_cards_on_main`; scoped test-only helpers with `#[cfg(test)]`; updated PLAN heading to `## Impact Analysis`; verified `72/72` workspace tests, `clippy --all-targets -- -D warnings`, and `--sync --verify` PASS.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Parallel Subagent Decomposition**: Delegated bounded module extractions (`doct_scanner.rs`, `quality_audit.rs`, `runtime_gates.rs`, `learning_release.rs`) and initial structural cartography to `flash`-pinned subagents, keeping main coordinator context focused on architecture, domain core, lifecycle convergence, and verification.
- **Context Compaction Checkpoints**: Executed regular `/compact` checkpoints between major extraction and E2E milestones to keep input tokens well within the safe TTFT ceiling.
- **Verification Snapshot**:
  - `cargo fmt --all -- --check`: Exit 0
  - `cargo clippy --workspace --all-targets -- -D warnings`: Exit 0 (`let_underscore_must_use = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`)
  - `cargo test --workspace -- --test-threads=4`: 72/72 PASS (65 lib unit tests + 1 bin test + 6 real-worktree black-box E2E tests `T2..T7`)
  - `D:\harness-flow\harness-rust.cmd --sync --verify`: PASS (14 Rust files indexed, 246 Markdown links verified, 0 broken links, 0 Doct violations)

## [FRICTION_TAGS]
- `FRICTION_BOOTSTRAP_VERIFIER_SKEW`: Active `NRH-1.4.12` binary lacked WT-39's `N/A (Pure-Rust)` parser branch; resolved cleanly under Red Line 3 Owner approval via `(Pure-Rust)` while keeping `N/A` support in WT-39 `doct_scanner.rs`.
- `FRICTION_EPHEMERAL_RECEIPT_CLEAN_TREE`: Harness runtime receipts in `docs/reports/` caused `git status --porcelain` collisions during multi-stage E2E flows; fixed via explicit receipt-only allowlist in `git_worktree.rs`.
- `FRICTION_PUB_VISIBILITY_AUDIT`: Bulk monolith extraction exposed 6 test-only or unwired `pub` symbols caught by `universal_gates.rs` Layer 3; resolved by wiring production invariants (`can_transition_to`, `save_cards`) and tightening test-only visibility.

## [LESSON_CANDIDATES]
- **LC-WT39-01 (`Real-Worktree Black-Box E2E Catches Self-Sabotage`)**: Running the compiled CLI binary against real temporary `git init` + `git worktree add` fixtures (`tests/lifecycle_e2e_test.rs`) immediately caught two subtle cross-stage bugs (ephemeral receipt `DIRTY_WORKTREE` collision and missing `!doct_outcome.overall_pass` seal gate) that unit tests alone did not surface.
- **LC-WT39-02 (`Minimal Public Surface During Monolith Decomposition`)**: When splitting a monolith into library modules, default internal helpers to private or `#[cfg(test)]` and only export symbols with verified cross-module production callers to pass `UNWIRED_DEAD_ARTIFACT` on the first audit.
- **LC-WT39-03 (`Commit Order for Tree-Bound DBTest & C3 Attestation`)**: Commit all code/docs (`SHA_1`), obtain independent C3 Arbiter attestation referencing `reviewed_head_sha = SHA_1` in a single attestation-only commit (`SHA_2`), and then execute `--dbtest-verify` and `--close-prepare` on `SHA_2` so `HEAD^{tree}` proofs stay 100% TOCTOU-clean.

## [ACCOUNTABILITY_FOOTER]
- **Worktree**: `WT-39` (`feat/wt39-harness-deterministic-state-engine`)
- **Spec**: `docs/specs/SPEC_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE.md`
- **Plan**: `docs/plans/PLAN_WT39_HARNESS_DETERMINISTIC_STATE_ENGINE.md`
- **Maker**: Antigravity Maker
- **Checker**: Machine Verifiers (`fmt`, `clippy`, `cargo test`, `--sync --verify`, `--dbtest-verify`, `--audit-quality`), Independent C3 Arbiter (`pro`, `APPROVED_WITH_DEFERRED_FINDINGS`), and Owner (`\vault\sign WT-39`)
- **SKIPPED**: `cargo build --release` and `--build-release-binary` (`NRH-1.4.13` release promotion) intentionally skipped per Red Line 1 pending separate explicit Owner authorization after `WT-39` seal and merge to `main`.
- **UNCHECKED**: Live post-release `NRH-1.4.13` cross-repo `--reconcile-main` against `D:\nautilus-rust-v2` (`WT-61` merge SHA `226d474f8fcbf73327441bb92372ecdc16c9d768`) awaits Owner-authorized `NRH-1.4.13` release binary build; 3 non-blocking C3 Arbiter deferred cleanup items (`domain.rs:318-326`, `main.rs:72-86`/`runtime_gates.rs:776-780`, `lifecycle.rs:630-664`) deferred cleanly with zero security impact.
- **RISKS**: Low operational risk during `WT-39` closure because active `NRH-1.4.12` binary remains untouched until explicit release promotion; `graphify-out/GRAPH_REPORT.md` index refresh should be run on `main` post-merge (`allowed_paths` excludes `graphify-out/`).
- **Lifecycle**: `READY_FOR_OWNER_SIGN`
