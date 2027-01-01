---
id: PLAN_WT80B_SHIFT_LEFT_LINT_ESCALATIONS_AND_RELEASE_PROVENANCE
spec: SPEC_WT80B_SHIFT_LEFT_LINT_ESCALATIONS_AND_RELEASE_PROVENANCE
milestone: WT-80B
status: IN_PROGRESS
created_at: 2027-01-01
updated_at: 2027-01-01
---

# PLAN_WT80B — Shift-Left Lints (`LINT-1..4`), PG Escalation Lifecycle (`RC-5`), AC Build/Exec Split (`RC-4`), and Diamond-Merge Provenance (`RC-6`)

Spec: [`SPEC_WT80B`](../specs/SPEC_WT80B_SHIFT_LEFT_LINT_ESCALATIONS_AND_RELEASE_PROVENANCE.md)

## Impact Analysis
`WT-80B` touches `9` Rust source files (`> 7` threshold), `1` SQL migration, and `1` invariant config (`11` total governed files, within the `<= 15` hard cap; Owner-approved `cia_gate.rs` addition to eliminate `LINT-1` waivers):
1. **New isolated modules (zero breaking upstream impact)**:
   - `sql/09_harness_escalations_lifecycle.sql`: Strictly additive table `harness.escalations` (FK `REFERENCES harness.project_registry(project_id)`) and view `harness.v_open_harness_escalations`; zero edits to legacy tables.
   - `crates/nautilus-rust-harness/src/escalation_gate.rs` + `lib.rs`: New Thin-Dispatcher module housing `RC-4` build/exec split, `RC-5` 4-state PG escalation engine & `--harness-inbox`, and `RC-6` diamond-merge provenance verifier (`<= 800` prod LOC, 8 `@doct` tags).
2. **Surgical 1–25 line hooks in existing modules (100% signature backward compatibility)**:
   - `configs/gates/harness_invariants.json`: Additive Stage-1 `forbidden_patterns` (`LINT-1`).
   - `cia_gate.rs` (`+2` prod lines, headroom `1,000+`): Derive `workspace_tests_passed` from `vt(r, &rep, &req, db)?` return value (`!verified_targets.is_empty()`) instead of hardcoded literal `true` (`LINT-1`, zero waivers).
   - `quality_audit.rs` (`+2` prod lines, headroom `22`): Scope `[DESTRUCTIVE_COMMAND_VIOLATION]` to production lines (`LINT-2`).
   - `c3_evaluator.rs` (`+8` prod lines, headroom `28`): Summarize `tier == 1` tests (`LINT-3`) & inject bound PG escalations (`RC-5`).
   - `git_worktree.rs` (`+18` prod lines, headroom `324`): Derive verified booleans for `LINT-1` + skip `C3_BUNDLE_PROD_TRUNCATED` on metadata/attestation-only staged commits (`LINT-4`).
   - `pg_store.rs` (`+14` prod lines, headroom `93`): Route `cargo test` behavioral ACs through `escalation_gate::run_cargo_test_split_build_and_exec` (`RC-4`).
   - `learning_release.rs` (`+35` prod lines, headroom `353`): Wire diamond-merge Gate 3 fallback, dynamic `registered_projects` excluding `nautilus-v2`, no-churn isolated runtime pin sync, and PG escalation release gate (`RC-5`/`RC-6`).
   - `lifecycle.rs` (`+24` prod lines, headroom `98`): Wire `--preflight-wt`, `--close-prepare`, `--complete-seal`, `--harness-inbox`, and `--escalate-harness` to `escalation_gate` (`RC-5`).
3. **Zero impact on `D:\nautilus-rust-v2`**, `HarnessRuntimeConfig`, `PgConnectionConfig`, or pre-existing tests.

## Execution Steps
1. **Provision & Pre-Flight**: Run `--prepare-wt WT-80B --risk-lane high_risk --deps WT-79B`, move SPEC/PLAN into worktree (keep `main` clean), re-run `--prepare-wt WT-80B --force-contract`, and verify `--preflight-wt WT-80B` PASS.
2. **Migration & Core Engine (`REQ-WT80B-05..07`)**: Author `sql/09_harness_escalations_lifecycle.sql` (apply idempotently on PG `:5442` via `--dbtest-verify`) and `escalation_gate.rs` (exported in `lib.rs`).
3. **Stage-1 Lints (`REQ-WT80B-01..04`)**: Add `LINT-1` rules in `configs/gates/harness_invariants.json` and apply surgical fixes in `quality_audit.rs`, `c3_evaluator.rs`, and `git_worktree.rs`.
4. **Thin-Dispatcher Wiring (`REQ-WT80B-05..07`)**: Wire `pg_store.rs`, `learning_release.rs`, and `lifecycle.rs`, keeping every module strictly under `2,500` prod LOC.
5. **Verify & Closeout**: Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, `--verify-halt-gates`, `--dbtest-verify WT-80B`, Graphify/CodeGraph sync, `--audit-quality WT-80B --pre-c3-fast`, C3 Arbiter, GHA Governance CI + Diff Mutation Offload, and `--close-prepare WT-80B` for Owner `\vault\sign WT-80B`.
