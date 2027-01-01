---
id: PLAN_WT81A_THIN_HARNESS_EVAL_SUITE_AND_RETENTION_HYGIENE
spec: SPEC_WT81A_THIN_HARNESS_EVAL_SUITE_AND_RETENTION_HYGIENE
milestone: WT-81A
status: APPROVED
created_at: 2027-01-02
updated_at: 2027-01-02
---

# PLAN_WT81A — Two-Layer Aerospace STPA/FMEA Stage-0 Pre-Flight, Thin Harness Eval Mini-Suite (`--eval-harness`), Rule Retirement Advisor & Release Retention Hygiene (`--prune-releases`)

Spec: [`SPEC_WT81A`](../specs/SPEC_WT81A_THIN_HARNESS_EVAL_SUITE_AND_RETENTION_HYGIENE.md)

## Impact Analysis
`WT-81A` touches `4` Rust source files (`<= 7` threshold; `7` total governed files well below the `15` atomic cap), `0` SQL migrations, `0` new dependencies, and `0` edits to pre-existing tests:
1. **Pure SSOT Gate-3 Metadata Whitelist (`+1` line)**:
   - `crates/harness-core-pure/src/lib.rs`: Add `"docs/reports/harness_eval_scorecard.json"` to `halt_gate_rules::is_release_metadata_only_path` (1:1 parity with `harness_learning_scorecard.json`).
2. **New Isolated Thin-Dispatcher Module (`<= 900` prod LOC, 8 `@doct` tags)**:
   - `crates/nautilus-rust-harness/src/harness_eval_suite.rs` + `lib.rs` (`+1` line): Houses (a) the `12`-case historical regression eval suite (`--eval-harness`, `WT-70..WT-80D + WT-81A`), (b) read-only rule retirement advisor grounded on `defect_and_bug_registry.json` Array schema, (c) safe semantic-versioned release retention pruner (`--prune-releases`, exempting frozen `nautilus-v2`, preserving `NHR-1.3.38`), (d) live `read_graph_freshness` + Atlas cross-check, and (e) **Prospective Stage-0 STPA/FMEA Capability Detector, Matrix Gate & Ground-Truth Probes** (`detect_spec_capabilities`, `audit_stage0_stpa_fmea_grounding`, `run_stage0_stpa_preflight_checks`).
3. **Minimal Thin-Dispatcher Wiring (`<= 15` added prod lines, `lifecycle.rs` headroom preserved)**:
   - `crates/nautilus-rust-harness/src/lifecycle.rs` (`2,429` lines before `mod tests`; adding `<= 10` prod lines stays safely under the `2,500` ceiling): Calls `harness_eval_suite::try_handle_eval_and_retention_cli` in `try_handle_fast_cli_command` and `harness_eval_suite::run_stage0_stpa_preflight_checks` in `run_preflight_wt`.
4. **Cross-Repo & Rollback Safety**:
   - Strictly read-only inspection of active registered projects' `.agents/harness_runtime_lock.json` (`D:\nautilus-rust-v2`, `D:\harness-flow`), honoring Zero-Touch exemption for frozen `D:\nautilus-v2`. Single-commit rollback cleanly reverts all 4 files with zero schema/data impact.

## Execution Steps
1. **Provision & Pre-Flight (`high_risk`, `--no-db-test`)**: Confirm `main @ 00f09e8` (`NRH-2.0.16`), run `D:\harness-flow\harness-rust.cmd --prepare-wt WT-81A --risk-lane high_risk --no-db-test --deps WT-80D`, move `SPEC_WT81A` + `PLAN_WT81A` into the `WT-81A` worktree (keeping `main` clean), run `--prepare-wt WT-81A --risk-lane high_risk --no-db-test --force-contract`, and verify `--preflight-wt WT-81A` PASS.
2. **Gate-3 Whitelist & Core Eval/Retirement Engine (`REQ-WT81A-01`, `REQ-WT81A-02`)**: Whitelist `"docs/reports/harness_eval_scorecard.json"` in `crates/harness-core-pure/src/lib.rs`. Create `crates/nautilus-rust-harness/src/harness_eval_suite.rs` (8 `@doct` tags, exported in `lib.rs`) implementing the `12` isolated regression cases (`WT-70..WT-80D + WT-81A`), `left_catch_ratio_pct` telemetry, deterministic `harness_eval_scorecard.json` writer, and JSON-Array-grounded Rule Retirement Advisor protecting `L5_FAIL_CLOSED`/security/Ed25519 rules.
3. **Safe Release Pruner & Live Graph Freshness (`REQ-WT81A-03`, `REQ-WT81A-04`)**: Implement strict `NRH-<major>.<minor>.<patch>` semver parser, `ignored_non_semver_entries` guard (`NHR-1.3.38`), protected-set builder (`rust_runtime_registry.json` + active projects' lockfiles with `nautilus-v2` Zero-Touch exemption + `keep_last in [3, 20]`), dry-run default, fail-closed `--apply` root guard, and live `architecture_db_sync::read_graph_freshness` + `living_atlas_status.json` cross-check.
4. **Prospective Stage-0 STPA/FMEA Gate & Thin-Dispatcher Wiring (`REQ-WT81A-04`, `REQ-WT81A-05`)**: Implement Capability Detector (`FS_MUTATION`, `EXTERNAL_SCHEMA_READ`, `NEW_REPORT_ARTIFACT`, `GIT_OR_AUTH_GATE`, `SQL_SCHEMA`), mandatory `## [STPA_FMEA_HAZARD_MATRIX]` (`UCA-1..UCA-4`) validator, Ground-Truth Probes (`commit_binding` vs. `HEAD`, new `docs/reports/*.json` vs. `is_release_metadata_only_path`), and `capability_hazards` receipt enrichment. Wire into `lifecycle.rs` (`<= 15` added prod lines) and write 1:1 fault-injection unit tests for every row of `## [STPA_FMEA_HAZARD_MATRIX]`.
5. **Full Verification, Mutation Offload, C3 Review & 2PC Closeout**: Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--impact-check --verify`, `--verify-halt-gates`, `--sync --verify`, `graphify update .`, `--eval-harness`, `--prune-releases` (dry-run), write `docs/traces/TRACE_WT81A.md` (with `### [ACCOUNTABILITY FOOTER]`), run full `$env:HARNESS_MUTATION_OFFLOAD='github_actions'` `--audit-quality WT-81A` -> `--run-c3-review WT-81A` -> `--close-prepare WT-81A` -> HALT at `🛑 [AWAITING_OWNER_APPROVAL]` for Owner `\vault\sign WT-81A` -> `--complete-seal WT-81A`.
