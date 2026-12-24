# TRACE_WT71 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **Bin-Only Mutation Targets, SPEC-Aware `forbidden_paths`, & Shift-Left Gates (`SPEC_WT71`)**: Implemented all 5 requirements (`REQ-WT71-01..05`) strictly within `8 <= 10` governed files (`0` bytes added to `.agents/`, `0` new external crates, `0` pre-existing test assertion mutations, all modules strictly `<= 2,500` production lines).
- **`REQ-WT71-01` (Dynamic Cargo Target Filter)**: Added `MutationCargoTargetFilter` (`LibOnly`, `BinsOnly`, `DefaultTargets`), `crate_manifest_has_lib_target`, `is_rust_binary_entry_path`, `extract_touched_crate_roots`, and `select_mutation_cargo_target_filter` in `crates/harness-core-pure/src/mutation_policy.rs`; wired `resolve_mutation_target_filter_for_repo` (`telemetry_soak_gate.rs`, re-exported from `mutation_freeze_gate.rs`) into `build_cargo_mutants_invocation`, `verify_scoped_filter_covers_all_modules`, and `--bin <stem>` in `build_cargo_test_command_for_file` (`crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`).
- **`REQ-WT71-02` (SPEC-Aware `forbidden_paths`)**: Added `resolve_contract_forbidden_paths(is_hf_project, spec_targets)` in `crates/nautilus-rust-harness/src/pg_store.rs` keeping `bin/releases/**` immutable for `harness-flow` and exempting `crates/nautilus-rust-node/src/bin/arch_doc_sync.rs` in project repos ONLY on exact normalized SPEC `target_files` match (rejecting wildcard globs).
- **`REQ-WT71-03` (Stage 1 `<1s` Fail-Closed `.ok().unwrap_or_default()` Guard)**: Added `HARNESS-NO-SILENT-OK-UNWRAP-OR-DEFAULT` to `configs/gates/harness_invariants.json` and `AST_SILENT_OK_UNWRAP_OR_DEFAULT` (single-line & multi-line) to `audit_ast_fail_open_on_safety_domain` (`crates/nautilus-rust-harness/src/semantic_gates.rs`).
- **`REQ-WT71-04` (Stage 2 `0.1s` C3 Pre-Check)**: Added `verify_c3_preconditions_before_invocation` in `crates/nautilus-rust-harness/src/c3_evaluator.rs` failing closed before any C3 LLM invocation on dirty worktrees or missing/corrupt/blocked/stale `docs/reports/audit_findings_<wt>.json`.
- **`REQ-WT71-05` (Shift-Left Metrics & Target Left Stage Routing)**: Added `ShiftLeftMetrics`, `defect_stage_rank`, `compute_shift_left_metrics`, and `recommend_shift_left_gate` in `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`, added `target_left_stage` to `RuleGraduationCandidate`, and persisted `shift_left_metrics` into `docs/reports/rule_graduation_candidates.json` (`crates/nautilus-rust-harness/src/learning_loop_engine.rs`).

## [DEFECTS_AND_BUGS_FIXED]
- **Audit Round 1 (5 BLOCKED findings resolved at root cause)**:
  1. `HARNESS-NO-SILENT-OK-UNWRAP-OR-DEFAULT` self-match on error message string literal in `semantic_gates.rs` -> rephrased error message without raw literal chain.
  2. `UNWIRED_DEAD_ARTIFACT` false-positive on `pub fn bad_single`/`bad_multi` inside inline test fixture string in `semantic_gates.rs` -> changed fixture functions to private `fn`.
  3. `MUTATION_SAFETY_BRANCH_MISSED` (4 safety mutants across `c3_evaluator.rs:2046` and `telemetry_soak_gate.rs:442`) -> added independent branch-coverage unit tests for `blocked_count > 0` vs `verdict == "BLOCKED"` and `format_rule_graduation_candidates_summary` at `total_defects == 0` vs `2` (plus full `defect_stage_rank` and `recommend_shift_left_gate` branch coverage).
  4. `GRAPH_INDEX_STALE` when `graphify update .` skipped report rewrite on unchanged topology -> refreshed via `graphify cluster-only . --no-viz --no-label` + `codegraph sync .`.
  5. Restored `compute_glicko2_lesson_update` untouched in `learning_loop_engine.rs` and delegated `read_contract_jit_lesson_ids` to `telemetry_soak_gate.rs` to stay `<= 2,500` prod lines (`T7`) without expanding mutation diff surface.
- **C3 Review Round #1 (`codex-c3`, 2 P1 findings resolved at root cause)**:
  1. `c3_evaluator.rs:2038` (`fail_closed_and_auth_boundary`): Eliminated `"UNKNOWN"` fallback on `terminal_verdict` and validated the full canonical `AuditFindingsReport` schema fail-closed (`blocked_count`, `unverified_count`, `verified_count`, non-empty `head_tree_oid`, and `terminal_verdict` strictly in `{"ACCEPTED", "ACCEPTED_WITH_DEFERRED_FINDINGS"}`; missing/invalid fields or unrecognized verdicts fail closed as `C3_PRECHECK_AUDIT_CORRUPT`, while `BLOCKED` / `blocked_count > 0` / `unverified_count > 0` / `verified_count == 0` fail closed as `C3_PRECHECK_AUDIT_BLOCKED`).
  2. `telemetry_soak_gate.rs:604` (`zero_synthetic_and_fallback_audit`): Changed `defect_stage_rank(stage: &str) -> Option<u8>` to return `None` fail-closed for unrecognized stages (removing `_ => 2`), added `unclassified_defects` to `ShiftLeftMetrics`, and updated `compute_shift_left_metrics` so missing/unknown stages are tracked explicitly under `"UNCLASSIFIED"` and never credited as early Stage 1–2 catches or allowed to bias `mean_detection_stage`.
- **C3 Review Round #2 (`codex-c3`, 1 P1 finding resolved at root cause)**:
  1. `telemetry_soak_gate.rs:1417` (`zero_synthetic_and_fallback_audit`): Changed `resolve_mutation_target_filter_for_repo` to return `Result<MutationCargoTargetFilter>`, explicitly matching `io::ErrorKind::NotFound` to preserve legacy `LibOnly` for synthetic layouts without per-crate manifests while failing closed (`MUTATION_TARGET_MANIFEST_UNREADABLE`) whenever an existing `Cargo.toml` cannot be read (eliminating silent `.map_or(src_lib, ...)` fallback), wired into `run_diff_mutation_gate_using_programs` via `or_block!`.
- **C3 Review Round #3 (`codex-c3`, 2 P1 findings resolved at root cause)**:
  1. `semantic_gates.rs:1250` (`spec_and_scope_fidelity`): Replaced the 3-line backward search window with `find_silent_ok_unwrap_chain_spans` (reusing `extract_production_code_lines`, stripping unlimited intervening blank lines, `//` line comments, and `/* ... */` block comments) so AST-confirmed `.ok().unwrap_or_default()` chains match across arbitrarily long multi-line spans whenever any line in `(ok_ln..=unwrap_ln)` is diff-touched; added regression test with >3 intervening comment/blank lines.
  2. `telemetry_soak_gate.rs:445` (`zero_synthetic_and_fallback_audit`): Eliminated `.ok()` swallowing when deserializing `shift_left_metrics` in `format_rule_graduation_candidates_summary`; present-but-malformed `shift_left_metrics` now logs `[RULE_GRADUATION_SHIFT_LEFT_METRICS_INVALID]` and fails closed (`None`), with unit test coverage for absent, null, and malformed payloads.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Kept pure target-filter logic in `crates/harness-core-pure/src/mutation_policy.rs` and Shift-Left metrics/routing in `telemetry_soak_gate.rs` so `mutation_freeze_gate.rs` and `learning_loop_engine.rs` stay strictly `<= 2,500` production lines (`T7`).
- Verified empirical `cargo nextest list` behavior on `D:\nautilus-rust-v2` (`nautilus-rust-node`) before coding (`--lib --bins` errors on bin-only crates; `--bins` and omitted target flag succeed).

## [FRICTION_TAGS]
- `PREFLIGHT_GRAPH_STALE` on `a769cff` resolved immediately via `graphify update .` + `codegraph sync .`.

## [LESSON_CANDIDATES]
- **`HL-068`** (`HARNESS_OS` / `HIGH`): Never Pass `--lib` (Even Combined With `--bins`) to Cargo/Nextest on Bin-Only Crates -> Nguyên nhân: `cargo nextest run --package <bin-only> --lib` (và cả `--lib --bins`) thoát lỗi `error: no library targets found` với crate chỉ có `[[bin]]` như `nautilus-rust-node`. Quy tắc: Dùng `select_mutation_cargo_target_filter` (`crates/harness-core-pure/src/mutation_policy.rs`) để truyền `--bins` khi toàn bộ crate chạm tới là bin-only và bỏ cờ target (`DefaultTargets`) khi trộn crate lib và bin-only.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-71
- Spec: docs/specs/SPEC_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES.md
- Plan: docs/plans/PLAN_WT71_BIN_ONLY_MUTATION_TARGETS_SPEC_FORBIDDEN_PATHS_AND_SHIFT_LEFT_GATES.md
- Lifecycle: IMPLEMENTING_VERIFIED
- SKIPPED: None
- UNCHECKED: None
- RISKS: Low — `MutationCargoTargetFilter` defaults to `LibOnly`, `resolve_contract_forbidden_paths` fails closed on globs and `bin/releases/**`, and `verify_c3_preconditions_before_invocation` prevents wasted C3 rounds on dirty/stale trees.
