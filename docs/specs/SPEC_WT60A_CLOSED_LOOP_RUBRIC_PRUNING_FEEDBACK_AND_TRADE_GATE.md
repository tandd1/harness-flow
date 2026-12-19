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

# SPEC_WT60A — Single-Owner Learning Consolidation From `learning_release.rs` (Stage 2a)

- **Plan**: [`PLAN_WT60A`](../plans/PLAN_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md)
- **Prerequisite**: `WT-60` (Stage 1) merged & sealed on `main`.
- **Owner-Approved Atomic Split**: Stage 2a (`WT-60A`) isolates the `R1.1` single-owner consolidation move from `learning_release.rs` -> `learning_loop_engine.rs` (`~68 KB <= 80 KB` diff -> `0%` C3 bundle truncation); follow-on Stage 2b moves `lifecycle.rs`/`main.rs` CLI arms and adds `R2`–`R4` features cleanly on top.
- **Budget**: `6` `.rs` + `1` `.json` = **`7 <= 10` governed files** (`0` waivers, `0` new deps, `0` SQL changes -> `--no-db-test`, `GIT_DIFF <= 80 KB` -> `0%` C3 bundle truncation).

## 1. Normative Requirements (`L1`, `L4`, `L5_FAIL_CLOSED`)

### R1 — Single-Owner Consolidation From `learning_release.rs` (`RC-0A`, `L1`)
1. **MOVE** `LessonScoreItem`, `LearningLoopScorecard`, `score_single_lesson_row`, `evaluate_and_save_learning_scorecards`, `should_auto_escalate_harness_lesson`, `sync_lessons_and_handover_from_trace`, `RuleGraduationCandidate`, `analyze_rule_graduation_candidates`, and `extract_defect_class_key` from `learning_release.rs` -> `learning_loop_engine.rs` (`learning_release.rs <= 1,500` prod lines; update `learning_release.rs:8` `@q4_test` -> `test_build_release_binary_rejects_non_harness_flow_origin`; update `lifecycle.rs`, `main.rs`, `tests/lifecycle_e2e_test.rs`, and `telemetry_soak_gate.rs` imports directly with **zero `pub use` shim**, closing C3 P2 #1).
2. **Fail-Closed Parity**:
   - `sync_lessons_and_handover_from_trace` fails closed (`[TRACE_NOT_FOUND]` / `[TRACE_MALFORMED]`) when `TRACE_<WT>.md` is absent or empty/non-Markdown, validates PostgreSQL card & executes PG handover sync before local file mutations, upserts the matching `WT-*` row in `NEXT_AGENT_HANDOVER_BRIEF.md`, and gates `POST_RELEASE_MAINTENANCE_BACKLOG.md` to downstream repos only.
   - `evaluate_and_save_learning_scorecards` returns `(Option<f64>, Option<f64>)` (zero synthetic `100.0` or duplicate project score), fails closed via `try_load_defect_registry` and `[LEDGER_MISSING]` on missing primary ledger, and enforces single-ledger repo parity (`harness-flow` writes `harness_learning_scorecard.json` only).
   - `analyze_rule_graduation_candidates` fails closed via `try_load_defect_registry` and `load_repo_invariant_manifest` (manifest is optional when absent in minimal fixtures, fail-closed on parse/IO error).
   - `lifecycle.rs` propagates `sync_lessons_and_handover_from_trace` errors via `?` (zero silent error swallowing).
3. Extend `configs/gates/harness_invariants.json::HARNESS-LEARNING-LOOP-EDGE` to enforce `mark_lesson_graduated`, `export_ledger_to_markdown`, `fetch_jit_lessons`, `inject_jit_lessons_into_contract`, `sync_lessons_and_handover_from_trace`, `evaluate_and_save_learning_scorecards`, and `analyze_rule_graduation_candidates` in `learning_loop_engine.rs`.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Stage 2a of Owner-approved atomic split isolating `learning_release.rs -> learning_loop_engine.rs` consolidation (`<= 80 KB` diff -> `0%` C3 bundle truncation) before Stage 2b (`lifecycle.rs`/`main.rs` CLI move + R2–R4) (`RESOLVED`).
2. **Units & Bounds**: `learning_release.rs <= 1,500`, `learning_loop_engine.rs <= 2,500`, `lifecycle.rs <= 2,500`, `main.rs <= 400` prod lines; rubric `0..=100` (`4 x 25`), `GIT_DIFF <= 80 KB` (`RESOLVED`).
3. **Failure Behavior (IF)**: Missing/malformed `TRACE_<WT>.md` -> `Err([TRACE_NOT_FOUND])`/`Err([TRACE_MALFORMED])`; missing ledger in `build_scorecard` -> `Err([LEDGER_MISSING])`; corrupt defect registry or invariant manifest -> propagated `Err` (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (core lifecycle + `harness_invariants.json`); zero SQL DDL edits (`--no-db-test`); `StateBackend::FileOnly` skips `:5442` (`RESOLVED`).
5. **Cross-Domain Impact**: Zero overlap with Stage 2b (`lifecycle.rs`/`main.rs` CLI refactor + R2–R4) and `WT-60B` (`.agents/skills/*`, `error_sanitizer.rs`) (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT60A-01**: `learning_release.rs <= 1,500`, `learning_loop_engine.rs <= 2,500`, `lifecycle.rs <= 2,500`, `main.rs <= 400` prod lines; `0` `pub use` shims; `HARNESS-LEARNING-LOOP-EDGE` updated & passing.
2. **AC-WT60A-02**: Single-ledger parity (`harness-flow` writes `harness_learning_scorecard.json` only, returning `(Some(h), None)`), fail-closed missing/malformed trace, fail-closed corrupt registry/manifest, and zero silent error swallowing in `lifecycle.rs`.
3. **AC-WT60A-03**: Full `fmt`, `clippy`, `rustdoc`, `nextest`, `--sync --verify`, `cargo-mutants` (`>= 85%`, `0` safety missed), cross-model `codex-c3` (`0%` truncation, `APPROVED`), Remote CI GREEN, and `--close-prepare WT-60A` PASS.
