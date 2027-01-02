---
id: SPEC_WT81A_THIN_HARNESS_EVAL_SUITE_AND_RETENTION_HYGIENE
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-81A
status: APPROVED
superseded_by: null
target_files:
  - crates/harness-core-pure/src/lib.rs
  - crates/nautilus-rust-harness/src/harness_eval_suite.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - docs/specs/SPEC_WT81A_THIN_HARNESS_EVAL_SUITE_AND_RETENTION_HYGIENE.md
  - docs/plans/PLAN_WT81A_THIN_HARNESS_EVAL_SUITE_AND_RETENTION_HYGIENE.md
  - docs/traces/TRACE_WT81A.md
created_at: 2027-01-02
updated_at: 2027-01-02
commit_binding: 00f09e8
---

# SPEC_WT81A — Two-Layer Aerospace STPA/FMEA Stage-0 Pre-Flight, Thin Harness Eval Mini-Suite (`--eval-harness`), Rule Retirement Advisor & Release Retention Hygiene (`--prune-releases`)

Plan: [`PLAN_WT81A`](../plans/PLAN_WT81A_THIN_HARNESS_EVAL_SUITE_AND_RETENTION_HYGIENE.md) | Base: `00f09e8` (`NRH-2.0.16`, post `WT-80B + WT-80D`) | `4` `.rs` files (`0` new Cargo deps, `0` `unsafe`, `0` SQL migrations, all `src/*.rs <= 2,500` prod LOC, Thin-Dispatcher hooks in `lifecycle.rs <= 15` added prod lines).

## Context & Closed-Loop Position (`Loop & Harness Engineering 2.0 + DO-178C / STPA`)
Telemetry from [`docs/reports/rule_graduation_candidates.json`](../reports/rule_graduation_candidates.json) (`353` historical defects) reveals `left_catch_ratio = 13.3%` (`C3_ARBITER = 110` vs. `PRE_COMMIT = 11`, `mean_detection_stage = 3.32`). Relying solely on retrospective Top-N accident lists misses novel failure modes. `WT-81A` establishes a **Two-Layer Aerospace Safety Architecture**:
- **Layer 1 — Prospective Stage-0 Hazard Analysis (`DO-178C / MIT STPA / ARP4761 FMEA`)**: Before coding starts, `--preflight-wt` automatically detects which **Capability Boundaries** (`FS_MUTATION`, `EXTERNAL_SCHEMA_READ`, `NEW_REPORT_ARTIFACT`, `GIT_OR_AUTH_GATE`, `SQL_SCHEMA`) a SPEC touches, enforces a mandatory `## [STPA_FMEA_HAZARD_MATRIX]` covering all 4 UCA classes (`UCA-1..UCA-4`) with ground-truth evidence and 1:1 fault-injection tests, and runs automated **Ground-Truth Probes** (`SPEC.commit_binding` vs. `HEAD`, new `docs/reports/*.json` vs. `is_release_metadata_only_path`, live `Graphify`/`CodeGraph` freshness).
- **Layer 2 — Retrospective Meta-Eval & Thin Harness Hygiene (`--eval-harness`, `--prune-releases`)**: Verifies all live compiled gates against `12` historical regression cases (`WT-70..WT-80D`), tracks `left_catch_ratio`, enriches Capability Hazards from graduated defect classes, flags zero-signal rules for retirement (advisory-only), and safely prunes obsolete `bin/releases/NRH-*` directories (`71` dirs on disk).
- **Downstream Closed Loop (`WT-81B -> WT-81C`)**: Feeds `WT-81B` (`work_queue_scheduler.rs`) and gates `WT-81C` (`decision_telemetry.rs` Auto-AST graduation via `--eval-harness`).

## Requirements (EARS)
- **REQ-WT81A-01 (Historical Regression Mini-Suite — `--eval-harness` & Gate-3 Metadata Parity)**:
  - **UBIQUITOUS**: Create Thin-Dispatcher module `crates/nautilus-rust-harness/src/harness_eval_suite.rs` (`<= 900` prod LOC, 8 `@doct` tags, exported in `lib.rs`) implementing a deterministic suite of `12` historical regression cases drawn from `WT-70..WT-80D` using isolated in-memory and ephemeral RAII tempdir fixtures (`0` mutations to the live repo):
    1. `LINT-1` fail-open `.unwrap_or(true)` / safety-domain fallback (`evaluate_invariant_manifest` & `audit_ast_fail_open_on_safety_domain`),
    2. `LINT-2` prod vs. `#[cfg(test)]`/`tests/` destructive SQL (`audit_code_hygiene_and_safety_boundaries`),
    3. `LINT-3` inline test diff split & summary (`split_rust_diff_prod_and_inline_tests`, `summarize_inline_test_diff`),
    4. `LINT-4` metadata-only staged commit & release metadata guard (`is_staged_commit_metadata_or_attestation_only`, `is_release_metadata_only_path`),
    5. `RC-5` 4-state PG escalation preflight & close-prepare binding (`evaluate_preflight_open_escalations`, `evaluate_close_prepare_escalation_bindings`),
    6. `RC-6` evil/unsigned diamond merge provenance (`verify_diamond_merge_provenance`),
    7. `WT-79B` broken `@doct` `@q2_coupling` traversal (`../`, `\`) rejected (`validate_doct_coupling_metadata`),
    8. **`WT-80D`** range notation in `@q2_coupling` (`module-a..module-e`, `P1..P6`) allowed with `0` false-positives (`validate_doct_coupling_metadata`),
    9. Always-On rules token ceiling `<= 4,000` (`audit_always_on_rules_entropy`),
    10. Spec ambiguity-zero EARS guard (`audit_spec_ambiguity_zero_ears`),
    11. High-risk path classification symmetry (`any_high_risk_path`),
    12. Stage-0 STPA/FMEA Capability Matrix fail-closed guard (new `WT-81A` self-eval case: missing `## [STPA_FMEA_HAZARD_MATRIX]` or unwhitelisted report artifact fails closed; complete matrix passes).
  - **UBIQUITOUS**: Whitelist `"docs/reports/harness_eval_scorecard.json"` (and `"docs/reports/rule_graduation_candidates.json"` referenced by Stage-0/retirement) in `crates/harness-core-pure/src/lib.rs::halt_gate_rules::is_release_metadata_only_path` (1:1 parity with `harness_learning_scorecard.json`) so Gate 3 never rejects scorecard/graduation updates.
  - **WHEN** invoked via `harness-rust.cmd --eval-harness [--repo-root <path>]` (with `--repo-root` parsed upstream by `config::RepoContext::resolve` into `repo.repo_root`):
    - **THE SYSTEM SHALL** run every positive (must-catch) and negative (must-not-false-positive) case against the live compiled gate functions, measure `elapsed_us` in-memory (`#[serde(default, skip_serializing)]` so consecutive JSON outputs are byte-identical), compute `catch_rate_pct`, `false_positive_count`, `always_on_tokens`, `left_catch_ratio_pct` (from `rule_graduation_candidates.json` when present), and write a byte-deterministic JSON scorecard to `docs/reports/harness_eval_scorecard.json` (fail-closed `Err` if `catch_rate_pct < 100.0` or `false_positive_count > 0`).
- **REQ-WT81A-02 (Rule & Patch Retirement Advisor — Grounded on Real Array Schema)**:
  - **UBIQUITOUS**: Parse [`docs/reports/defect_and_bug_registry.json`](../reports/defect_and_bug_registry.json) as its verified top-level JSON **Array** of defect records (`wt_id`, `symptom`, `root_cause`, `lesson_candidate`, etc.), [`docs/reports/rule_graduation_candidates.json`](../reports/rule_graduation_candidates.json), and [`configs/gates/harness_invariants.json`](../../configs/gates/harness_invariants.json) inside `harness_eval_suite.rs`.
  - **UBIQUITOUS**: Correlate each `forbidden_patterns` rule deterministically by matching `rule_id` OR all `contains_all_tokens` against each defect record's `symptom`/`root_cause`/`lesson_candidate`, compute `hit_count` and `distinct_wt_span` against total distinct WTs in the registry, and emit `retire_candidates` (rules with `0` hits across `>= 30` distinct WTs and not referenced in graduation candidates) into `harness_eval_scorecard.json`.
  - **UBIQUITOUS**: Advisory-only (`0` automatic rule deletion). Never classify immutable safety/security rules (`L5_FAIL_CLOSED`, `HARNESS-NO-HARDCODED-PGPASSWORD`, `HARNESS-NO-PYTHON-SUBPROCESS`, `HARNESS-NO-FAIL-OPEN-*`, `HARNESS-NO-SILENT-OK-*`, Ed25519/provenance call edges) as retirement candidates (`L5_FAIL_CLOSED`).
- **REQ-WT81A-03 (Central Release Vault Retention Hygiene — `--prune-releases`)**:
  - **WHEN** invoked via `harness-rust.cmd --prune-releases [--keep-last <N>] [--apply]`:
    - **THE SYSTEM SHALL** default to **dry-run** (`--apply` omitted prints the retention plan with `0` filesystem deletions), bound `keep_last` to `[3, 20]` (default `5`, fail-closed `Err` on out-of-range or unparseable values), and build a **protected release set** containing:
      - (a) `latest_active_runtime` and `active_version` from `harness/config/rust_runtime_registry.json`,
      - (b) every `runtime_version_pin` from `.agents/harness_runtime_lock.json` across all active `registered_projects` — explicitly exempting Zero-Touch frozen legacy `nautilus-v2` (`norm.contains("nautilus-v2") && !norm.contains("nautilus-rust-v2")`, matching `learning_release.rs`), and
      - (c) the `keep_last` newest semantic-versioned `NRH-<major>.<minor>.<patch>` directories in `bin/releases/`.
    - **IF** `rust_runtime_registry.json` or any active registered project's `.agents/harness_runtime_lock.json` is missing, unreadable, or malformed JSON: **THE SYSTEM SHALL** fail closed (`Err`) with `0` deletions.
    - **IF** a directory in `bin/releases/` does not match strict `NRH-<major>.<minor>.<patch>` semver (e.g. legacy typo `NHR-1.3.38`): **THE SYSTEM SHALL** never delete it and record it under `ignored_non_semver_entries` in the audit summary.
    - **WHEN** `--apply` is explicitly supplied: verify target root is `harness-flow` (fail-closed `Err` on any non-`harness-flow` repo), delete only unprotected valid `NRH-*` directories, and emit a deterministic retention summary.
- **REQ-WT81A-04 (Two-Layer Aerospace Stage-0 STPA/FMEA Pre-Flight Gate & Live Graph Freshness)**:
  - **UBIQUITOUS**: Reuse `architecture_db_sync::read_head_commit_info` and `architecture_db_sync::read_graph_freshness` directly (plus cross-check `docs/architecture/living_atlas_status.json::atlas_commit_sha` vs. `HEAD`) during `--eval-harness` to emit `STALE_CODEGRAPH_INDEX`, `STALE_GRAPHIFY_INDEX`, and `STALE_ATLAS_SNAPSHOT` directives deterministically without relying on stale cached JSON alone.
  - **UBIQUITOUS**: Implement `detect_spec_capabilities` + `audit_stage0_stpa_fmea_grounding` in `harness_eval_suite.rs`, invoked from `lifecycle.rs::run_preflight_wt`:
    - Automatically infer touched **Capabilities** (`FS_MUTATION`, `EXTERNAL_SCHEMA_READ`, `NEW_REPORT_ARTIFACT`, `GIT_OR_AUTH_GATE`, `SQL_SCHEMA`) from SPEC content and `target_files`.
    - **WHEN** a SPEC carries `## [STPA_FMEA_HAZARD_MATRIX]` (mandatory for any `high_risk` WT or any WT with `milestone >= WT-81`): require all 4 STPA UCA classes (`UCA-1`, `UCA-2`, `UCA-3`, `UCA-4`) plus ground-truth & fault-injection columns to be populated (`L5_FAIL_CLOSED`).
    - Run automated **Stage-0 Ground-Truth Probes**:
      1. `SPEC.commit_binding` staleness check against live `HEAD` (non-empty hex prefix; if not an ancestor of `HEAD` or unreadable -> fail-closed; if behind `HEAD` on a newly drafted SPEC -> emit actionable warning/error directive),
      2. Cross-layer SSOT whitelist probe: any newly introduced `docs/reports/<name>.json` output path declared in SPEC requirements must be covered by `is_release_metadata_only_path` or explicitly listed in `target_files` alongside `crates/harness-core-pure/src/lib.rs`,
      3. Enrich `preflight_receipt_<wt>.json` (and print stdout summary) with `capability_hazards` combining both **Prospective STPA UCA templates** for detected capabilities AND **Retrospective graduated defect classes** from `rule_graduation_candidates.json` mapped to those capabilities (zero mutation of `task_contract.json` after preflight digest).
- **REQ-WT81A-05 (Thin-Dispatcher CLI & Pre-Flight Wiring, Zero-Regression Parity)**:
  - **UBIQUITOUS**: Wire `--eval-harness` and `--prune-releases` in `lifecycle.rs::try_handle_fast_cli_command` and wire Stage-0 STPA/FMEA grounding in `lifecycle.rs::run_preflight_wt` with `<= 15` total added prod lines in `lifecycle.rs` (keeping `lifecycle.rs <= 2,500` prod LOC ceiling), `0` edits to `main.rs`, `0` signature changes to `HarnessRuntimeConfig`/`PgConnectionConfig`, and `0` edits to pre-existing tests.

## [STPA_FMEA_HAZARD_MATRIX]
| Capability | Hazard (UCA-1..UCA-4) | Ground-Truth Evidence (Measured on Disk `00f09e8`) | Mitigation & 1:1 Fault-Injection Test |
| :--- | :--- | :--- | :--- |
| `FS_MUTATION` (`--prune-releases`) | **UCA-1 (Not Provided)**: Missing legacy exemption crashes pruning on `D:\nautilus-v2` | Verified `rust_runtime_registry.json` lists `D:/nautilus-v2` with `exists(.agents/harness_runtime_lock.json) == False`; `learning_release.rs:257` exempts `nautilus-v2 && !nautilus-rust-v2` | Reuse legacy exemption for `nautilus-v2`; fail-closed on missing/corrupt lockfile in active projects. Test: `test_wt81a_prune_releases_exempts_legacy_and_fails_closed_on_active_lock` |
| `FS_MUTATION` (`--prune-releases`) | **UCA-2 (Incorrect)**: Non-semver dir `NHR-1.3.38` deleted or crashes parser; string sort misorders `NRH-2.0.10` vs `NRH-2.0.5` | Verified `bin/releases/` has `71` dirs including typo `NHR-1.3.38` and semver `NRH-2.0.16` | Parse strict `(u64, u64, u64)` semver for `NRH-X.Y.Z`; never delete non-matching dirs, report in `ignored_non_semver_entries`. Test: `test_wt81a_prune_releases_semver_sort_and_ignores_non_semver` |
| `FS_MUTATION` (`--prune-releases`) | **UCA-4 (Applied Too Long)**: Deleting pinned/active release, out-of-range `keep_last`, or running `--apply` on downstream repo | Verified `nautilus-rust-v2` & `harness-flow` pin `NRH-2.0.16` | Dry-run default; `keep_last in [3, 20]`; protect registry active + all active project pins + `keep_last`; reject `--apply` if `!is_harness_flow`. Test: `test_wt81a_prune_releases_dry_run_bounds_and_apply_guard` |
| `EXTERNAL_SCHEMA_READ` | **UCA-2 (Incorrect)**: Assuming `defect_and_bug_registry.json` is an object with `rule_id` or `living_atlas_status.json.graphify_commit_sha` is populated | Verified `defect_and_bug_registry.json` (`318 KB`) is JSON Array (`358` items, no `rule_id`); `living_atlas_status.json` has `graphify_commit_sha: null` while live `GRAPH_REPORT.md` has `2dab2aa1` | Deserialize registry as `Vec<DefectRecord>` with deterministic token correlation; call live `read_graph_freshness` + cross-check atlas SHA. Test: `test_wt81a_retirement_advisor_and_live_graph_freshness` |
| `NEW_REPORT_ARTIFACT` | **UCA-1 (Not Provided)**: Writing `docs/reports/harness_eval_scorecard.json` without Gate-3 metadata whitelist breaks `--build-release-binary` | Verified `crates/harness-core-pure/src/lib.rs:1056` whitelists `harness_learning_scorecard.json` but omits `harness_eval_scorecard.json` | Add `"docs/reports/harness_eval_scorecard.json"` to `is_release_metadata_only_path`; Stage-0 probe catches missing report whitelists on future SPECs. Test: `test_wt81a_eval_scorecard_metadata_whitelist_and_stage0_probe` |
| `GIT_OR_AUTH_GATE` | **UCA-3 (Wrong Timing / Sequence)**: Running `--pre-c3-fast` or omitting mutation proof on `high_risk` WT causes C3 Round 1 rejection; stale `commit_binding` misaligns SPEC | Verified `WT-80D` Round 1 C3 reject + `lifecycle.rs:2430` (`2,429` lines, `high_risk`) | Classify `WT-81A` as `high_risk`; run `HARNESS_MUTATION_OFFLOAD=github_actions` full `--audit-quality` before C3; Stage-0 checks `STPA_FMEA_HAZARD_MATRIX` & `commit_binding`. Test: `test_wt81a_stage0_stpa_matrix_and_eval_suite_fail_closed` |

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-approved Two-Layer Aerospace STPA/FMEA + Loop & Harness Engineering 2.0 roadmap (`WT-81A -> WT-81B -> WT-81C`) on `00f09e8` (`NRH-2.0.16`). | `RESOLVED` |
| 2. Units & Bounds | `4` `.rs` files (`<= 7` standard, `7` total governed files `<= 15` cap); `0` new Cargo deps; `0` `unsafe`; `harness_eval_suite.rs <= 900` prod LOC; `lifecycle.rs <= 15` added prod lines (`<= 2,500` total); `keep_last in [3, 20]` (default `5`); `12` eval cases (`WT-70..WT-80D + WT-81A`). | `RESOLVED` |
| 3. Failure Behavior (IF) | Eval regression (`catch_rate_pct < 100.0` or `false_positive_count > 0`), invalid `keep_last`, missing/corrupt active project lockfile, non-`harness-flow` `--prune-releases --apply`, missing STPA matrix UCA-1..UCA-4, or unwhitelisted new `docs/reports/*.json` -> fail-closed `Err` (`0` deletions). | `RESOLVED` |
| 4. Auth / Risk Boundary | `high_risk` lane (touches `lifecycle.rs` + `harness-core-pure`); independent C3 Arbiter + GHA diff mutation offload required; `--prune-releases` dry-run default, never deletes active/pinned/non-semver dirs, never runs `--build-release-binary`. | `RESOLVED` |
| 5. Cross-Domain Impact | Read-only reads of active registered projects' `.agents/harness_runtime_lock.json` (protecting `D:\nautilus-rust-v2`, exempting frozen `D:\nautilus-v2`); provides Stage-0 STPA enforcement & `--eval-harness` ablation gate for `WT-81B`/`WT-81C`. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT81A-01**: Unit & fault-injection tests cover every positive, negative, and boundary hazard in `## [STPA_FMEA_HAZARD_MATRIX]` and `REQ-WT81A-01..05` (`12/12` eval cases pass + intentional gate regression fails closed; `WT-80D` range notation has `0` false-positives; retirement advisor handles JSON Array registry and excludes `L5_FAIL_CLOSED`/security rules; `--prune-releases` exempts `nautilus-v2`, ignores `NHR-1.3.38`, protects active+pinned+`keep_last`, rejects out-of-range `keep_last`/corrupt active lockfile/downstream `--apply`; live `read_graph_freshness` + Stage-0 STPA matrix & report-whitelist probe fail closed on missing UCA/whitelist).
- **AC-BEHAVIOR-WT81A**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, `--eval-harness --repo-root D:\harness-flow`, and `--prune-releases --repo-root D:\harness-flow` (dry-run) exit `0`.
