---
id: SPEC_WT80B_SHIFT_LEFT_LINT_ESCALATIONS_AND_RELEASE_PROVENANCE
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-80B
status: IN_PROGRESS
superseded_by: null
target_files:
  - configs/gates/harness_invariants.json
  - sql/09_harness_escalations_lifecycle.sql
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/escalation_gate.rs
  - crates/nautilus-rust-harness/src/cia_gate.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - docs/specs/SPEC_WT80B_SHIFT_LEFT_LINT_ESCALATIONS_AND_RELEASE_PROVENANCE.md
  - docs/plans/PLAN_WT80B_SHIFT_LEFT_LINT_ESCALATIONS_AND_RELEASE_PROVENANCE.md
  - docs/traces/TRACE_WT80B.md
created_at: 2027-01-01
updated_at: 2027-01-01
commit_binding: cfa324a
---

# SPEC_WT80B — Shift-Left Lints (`LINT-1..4`), PG Escalation Lifecycle (`RC-5`), AC Build/Exec Split (`RC-4`), and Diamond-Merge Provenance (`RC-6`)

Plan: [`PLAN_WT80B`](../plans/PLAN_WT80B_SHIFT_LEFT_LINT_ESCALATIONS_AND_RELEASE_PROVENANCE.md) | Base: `cfa324a` | Debts: PG `:5442` `harness.known_tech_debt` `debt_id 16, 17, 18, 19, 20, 21, 23` | `9` `.rs` + `1` `.sql` + `1` `.json` (`0` new Cargo deps, `0` `unsafe`, all `src/*.rs <= 2,500` prod LOC, Thin-Dispatcher in `lifecycle.rs` & `pg_store.rs <= 25` added prod lines).

## Requirements (EARS)
- **REQ-WT80B-01 (`LINT-1` / `debt_id=16` — Stage-1 Fail-Open & Hardcoded Gate Invariants)**: Add `production_only` `BLOCKED` rules in `configs/gates/harness_invariants.json` blocking `.unwrap_or(true)` on `security`/`active`/`verified`/`passed`/`allowed` flags and blocking hardcoded `_passed: false` / `_passed: true` literals in `crates/nautilus-rust-harness/src/`. Replace literal `true` assignments in `git_worktree.rs::persist_verified_audit_reuse_receipt` and `cia_gate.rs::try_handle_cia_cli` with derived verified boolean bindings so zero path waivers are required.
- **REQ-WT80B-02 (`LINT-2` / `debt_id=17` — Scoped Destructive Command Check)**: Scope `[DESTRUCTIVE_COMMAND_VIOLATION]` in `quality_audit.rs` to `!is_test_file && prod_line_map.contains_key(&line_no)` matching `[UNSLOP_NAKED_UNWRAP]`, so unit/integration test fixtures containing SQL `DROP`/`TRUNCATE` strings do not false-flag while production destructive statements remain `BLOCKED`.
- **REQ-WT80B-03 (`LINT-3` / `debt_id=18` — Tier-1 Integration Test Summarization)**: Update `c3_evaluator.rs` diff budget emission to treat `tier == 1` integration test files (`crates/*/tests/*.rs`) identically to inline `#[cfg(test)]` hunks (`is_summarizable_test = is_inline_test || tier == 1`), summarizing overflowed test diffs instead of recording them in `truncated_prod_files`.
- **REQ-WT80B-04 (`LINT-4` / `debt_id=23` — Metadata/Attestation-Only Stage-1 Pre-Commit Guard)**: Update `git_worktree.rs::evaluate_stage1_shift_left_halt_details` to skip `C3_BUNDLE_PROD_TRUNCATED` when staged files vs `HEAD` are non-empty and 100% metadata-only/attestation-only (`is_permitted_attestation_commit_file`, `is_release_metadata_only_path`, or `is_ephemeral_harness_receipt_path`), while keeping full live prod-diff enforcement on all code/config/SQL commits and ensuring untracked `docs/reports/audit_findings_*.json` never causes pre-commit self-blocking.
- **REQ-WT80B-05 (`RC-4` / `debt_id=19` — AC-BEHAVIOR Compile vs Exec Split)**: Implement `run_cargo_test_split_build_and_exec` in `escalation_gate.rs` and wire into `pg_store.rs::execute_behavioral_ac_to_evidence` so `cargo test` commands compile via `cargo test ... --no-run` on a dedicated compile timer before running the test binary under the execution timer, logging `[AC_TIMING] build_ms=<B> exec_ms=<E> split=<bool>` and failing closed on compile errors, non-zero exit codes, or timeouts.
- **REQ-WT80B-06 (`RC-5` / `debt_id=20` — 4-State PG `harness.escalations` & 3 Machine-Enforced Gates)**: Add idempotent `sql/09_harness_escalations_lifecycle.sql` (`harness.escalations` with FK `REFERENCES harness.project_registry(project_id)`, 4-state `CHECK`, view `harness.v_open_harness_escalations`) and dedicated `escalation_gate.rs` (`<= 800` prod LOC, 8 `@doct` tags) implementing: (a) `--preflight-wt` fail-closed halt `[OPEN_ESCALATIONS_UNACKNOWLEDGED]` when PG has unacknowledged `OPEN` `P0`/`P1` tickets not listed in `task_contract.json.resolves_escalations` or `deferred_escalations`; (b) `--close-prepare` assignment validation (`OPEN -> ASSIGNED_TO_WT`), C3 bundle injection of verbatim PG escalation rows, and `--complete-seal` `VERIFIED_IN_SEAL` transition bound to `sealed_head_sha`; (c) `--build-release-binary` block `[RELEASE_BLOCKED_UNVERIFIED_ESCALATIONS]` on unverified `P0`/`P1` tickets and ancestor-verified (`git merge-base --is-ancestor`) `VERIFIED_IN_SEAL -> RELEASED_RESOLVED` transition; (d) `--harness-inbox` CLI inspection and `--escalate-harness` PG persistence.
- **REQ-WT80B-07 (`RC-6` / `debt_id=21` — Diamond-Merge Gate 3 Provenance & Cross-Repo Cleanliness)**: Upgrade `learning_release.rs::verify_release_provenance_gate_3` (via pure/git helper in `escalation_gate.rs`) to accept multi-parent diamond merges ONLY when every parent is covered by an Ed25519-verified `CLOSED_WITH_EVIDENCE` card and `git diff-tree --cc` shows zero non-metadata edits in the merge commit itself (fail-closed on unsigned parent or evil merge code). Preserve dynamic `registered_projects` excluding legacy read-only `nautilus-v2`, write isolated runtime sync telemetry under `<proj>/.git/harness_state/`, and skip rewriting `.agents/harness_runtime_lock.json` timestamp when pin fields are unchanged. Preserve 100% backward compatibility for `HarnessRuntimeConfig`, `PgConnectionConfig`, and all existing tests.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-approved Option A (`WT-80B`) resolving PG `:5442` `harness.known_tech_debt` rows `16, 17, 18, 19, 20, 21, 23`. | `RESOLVED` |
| 2. Bounds | `9` `.rs` (`## Impact Analysis` in `PLAN_WT80B`) + `1` `.sql` + `1` `.json` (`11` governed files `<= 15` hard cap); `0` new deps; all `src/*.rs <= 2,500` prod LOC; `lifecycle.rs` & `pg_store.rs <= 25` added prod lines. | `RESOLVED` |
| 3. Failure Behavior (IF) | Invalid escalation transitions, unacknowledged `P0`/`P1` PG tickets, failed `cargo test --no-run`, unsigned diamond-merge parent, evil merge conflict code edit, or PG SQL error in Postgres mode -> fail-closed `Err` / `BLOCKED`. | `RESOLVED` |
| 4. Auth | Zero Red Line 1–4 weakening; zero `--build-release-binary` invocation by agent; `HarnessRuntimeConfig` & `PgConnectionConfig` signatures 100% unchanged. | `RESOLVED` |
| 5. Cross-Domain Impact | Pure `D:\harness-flow` + additive PG `:5442` migration `sql/09_harness_escalations_lifecycle.sql` (0 changes to `D:\nautilus-rust-v2` or 17 legacy tables). | `RESOLVED` |

## Acceptance Criteria
- **AC-WT80B-01**: Unit and DB tests cover positive, negative, and boundary cases for `REQ-WT80B-01..07` (LINT-1 invariant trigger/clean, LINT-2 test vs prod destructive DDL, LINT-3 Tier-1 test summarization, LINT-4 metadata-only staged skip vs code-diff enforce, RC-4 cargo test split build/exec + build-failure fail-closed, RC-5 4-state escalation transitions + 3 gates + `sql/09` idempotency, RC-6 valid diamond merge vs unsigned parent vs evil merge + dynamic `registered_projects` excluding `nautilus-v2` + no-churn runtime pin).
- **AC-BEHAVIOR-WT80B**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, and `--dbtest-verify WT-80B` exit `0`.
