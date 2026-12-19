---
wt_id: WT-60A
risk_lane: high_risk
status: READY_AFTER_WT60
target_files:
  - crates/nautilus-rust-harness/src/learning_loop_engine.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - configs/gates/harness_invariants.json
  - docs/traces/HARNESS_OS_LESSONS_LEDGER.md
  - docs/specs/SPEC_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md
  - docs/plans/PLAN_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md
  - docs/traces/TRACE_WT60A.md
---

# SPEC_WT60A — Single-Owner Learning Consolidation & Fast CLI Spine (Stage 2a of 3)

- **Plan**: [`PLAN_WT60A`](../plans/PLAN_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md)
- **Prerequisite**: `WT-60` (Stage 1) merged & sealed on `main`.
- **Owner-Approved Atomic Split**: Stage 2a (`WT-60A`) isolates the `R1` single-owner consolidation refactor (`<= 92 KB` diff -> `0%` C3 bundle truncation); Stage 2b (`WT-60A2`) adds `R2`–`R4` (Trace->PG upsert, anti-truncation rubric, stale-lesson pruning, Bayesian feedback, `REC-*` trade gate) cleanly on top of `WT-60A` with zero `main.rs` edits (`~38 KB` diff -> `0%` truncation & leaf-scoped `cargo-mutants`).
- **Budget**: `6` `.rs` + `1` `.json` = **`7 <= 10` governed files** (`0` waivers, `0` new deps, `0` SQL changes -> `--no-db-test`, `GIT_DIFF <= 92 KB` -> `0%` C3 bundle truncation).

## 1. Normative Requirements (`L1`, `L4`, `L5_FAIL_CLOSED`)

### R1 — Single-Owner Consolidation From `learning_release.rs` & `lifecycle.rs` (`RC-0A`, `L1`)
1. **MOVE** `LessonScoreItem`, `LearningLoopScorecard`, `score_single_lesson_row`, `evaluate_and_save_learning_scorecards`, `should_auto_escalate_harness_lesson`, `sync_lessons_and_handover_from_trace`, `RuleGraduationCandidate`, `analyze_rule_graduation_candidates`, and `extract_defect_class_key` from `learning_release.rs` -> `learning_loop_engine.rs` (`learning_release.rs <= 1,500` prod lines; update `learning_release.rs:8` `@q4_test` -> `test_build_release_binary_rejects_non_harness_flow_origin`; update `tests/lifecycle_e2e_test.rs` & `telemetry_soak_gate.rs` directly with **zero `pub use` shim**, closing C3 P2 #1).
2. **MOVE** `handle_log_defect`, prepare-wt handover/scorecard display tail (`print_prepare_wt_learning_context`), and fast CLI learning arms (`try_handle_learning_cli_command`) from `lifecycle.rs` -> `learning_loop_engine.rs` (`lifecycle.rs <= 2,000` prod lines).
3. **Fail-Closed Parity**: `sync_lessons_and_handover_from_trace` fails closed (`[TRACE_NOT_FOUND]`) when `TRACE_<WT>.md` is missing; `analyze_rule_graduation_candidates` fails closed via `try_load_defect_registry` and `load_repo_invariant_manifest`; `lifecycle.rs` propagates errors via `?` (zero silent error swallowing); single-ledger repo parity (`harness-flow` writes `harness_learning_scorecard.json` only).
4. Wire `try_handle_learning_cli_command` in `main.rs` fast CLI dispatch (bypassing Doct scan in `cli_requires_doct_scan` for `--score-learning`, `--export-ledger`, `--log-defect`, `--graduate-lessons`, `--mark-lesson-graduated`, `--sync-lessons`).
5. Extend `configs/gates/harness_invariants.json::HARNESS-LEARNING-LOOP-EDGE` to enforce `mark_lesson_graduated`, `export_ledger_to_markdown`, `fetch_jit_lessons`, `inject_jit_lessons_into_contract`, `sync_lessons_and_handover_from_trace`, `evaluate_and_save_learning_scorecards`, `analyze_rule_graduation_candidates`, and `try_handle_learning_cli_command` in `learning_loop_engine.rs`.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Stage 2a of Owner-approved atomic split (`WT-60A` R1 consolidation <= 92 KB diff + `WT-60A2` R2–R4 <= 40 KB diff) guaranteeing `0%` C3 bundle truncation (`RESOLVED`).
2. **Units & Bounds**: `learning_release.rs <= 1,500`, `lifecycle.rs <= 2,000`, `learning_loop_engine.rs <= 2,500`, `main.rs <= 400` prod lines; rubric `0..=100` (`4 x 25`), `GIT_DIFF <= 92 KB` (`RESOLVED`).
3. **Failure Behavior (IF)**: Missing `TRACE_<WT>.md` -> `Err([TRACE_NOT_FOUND])`; corrupt defect registry or invariant manifest -> propagated `Err`; PG sync error in `handle_log_defect` -> propagated `Err` (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (core lifecycle + `harness_invariants.json`); zero SQL DDL edits (`--no-db-test`); `StateBackend::FileOnly` skips `:5442` (`RESOLVED`).
5. **Cross-Domain Impact**: Zero overlap with `WT-60A2` (R2–R4) and `WT-60B` (`.agents/skills/*`, `error_sanitizer.rs`) (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT60A-01**: `learning_release.rs <= 1,500`, `lifecycle.rs <= 2,000`, `learning_loop_engine.rs <= 2,500`, `main.rs <= 400` prod lines; `0` `pub use` shims; `HARNESS-LEARNING-LOOP-EDGE` updated & passing.
2. **AC-WT60A-02**: Single-ledger parity (`harness-flow` writes `harness_learning_scorecard.json` only), fail-closed missing trace `[TRACE_NOT_FOUND]`, and all fast CLI learning commands dispatched via `try_handle_learning_cli_command`.
3. **AC-WT60A-03**: Full `fmt`, `clippy`, `rustdoc`, `nextest`, `--sync --verify`, `cargo-mutants` (`>= 85%`, `0` safety missed), cross-model `codex-c3` (`0%` truncation, `APPROVED`), Remote CI GREEN, and `--close-prepare WT-60A` PASS.
