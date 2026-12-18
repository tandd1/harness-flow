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

# SPEC_WT60A — Anti-Truncation Rubric, Trace->PG Upsert, Deterministic Stale-Lesson Pruning, Effectiveness Feedback & `REC-*` Trade Gate (Stage 2 of 2)

- **Plan**: [`PLAN_WT60A`](../plans/PLAN_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md)
- **Prerequisite**: `WT-60` (Stage 1) merged & sealed on `main`.
- **Budget**: `6` `.rs` + `1` `.json` = **`7 <= 10` governed files** (`0` waivers, `0` new deps, `0` SQL changes -> `--no-db-test`, `GIT_DIFF <= 92 KB` -> `0%` C3 bundle truncation).

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)

### R1 — Single-Owner Consolidation From `learning_release.rs` & `lifecycle.rs` (`RC-0A`, `L1`)
1. **MOVE** `LessonScoreItem`, `LearningLoopScorecard`, `score_single_lesson_row`, `evaluate_and_save_learning_scorecards`, `should_auto_escalate_harness_lesson`, `sync_lessons_and_handover_from_trace`, `RuleGraduationCandidate`, `analyze_rule_graduation_candidates`, and `extract_defect_class_key` from `learning_release.rs` -> `learning_loop_engine.rs` (`learning_release.rs <= 1,500` prod lines; update `learning_release.rs:8` `@q4_test` -> `test_build_release_binary_rejects_non_harness_flow_origin`; update `tests/lifecycle_e2e_test.rs:1203` directly to `learning_loop_engine::analyze_rule_graduation_candidates` with **zero `pub use` shim**, closing C3 P2 #1).
2. **MOVE** `handle_log_defect`, prepare-wt handover/scorecard display tail, and fast CLI learning arms from `lifecycle.rs` -> `learning_loop_engine.rs` (`lifecycle.rs <= 2,000` prod lines; single thin call `try_handle_learning_cli_command`).
3. Wire `--sync-lessons`, `--prune-stale-lessons`, and `--validate-trade-rec` in `main.rs` fast CLI dispatch (bypassing Doct scan in `cli_requires_doct_scan`).
4. Extend `configs/gates/harness_invariants.json::HARNESS-LEARNING-LOOP-EDGE` to enforce `mark_lesson_graduated`, `sync_lessons_and_handover_from_trace`, `prune_stale_lessons`, and `validate_trade_recommendation_wire` in `learning_loop_engine.rs`.

### R2 — Real Trace -> PG `:5442` Upsert & Anti-Truncation Defect-Escape Rubric (`L3`, `L4`, `L5`)
1. Upgrade `sync_lessons_and_handover_from_trace` (and `--sync-lessons`) to parse `HL-*`/`L-*`/`LC-*`, extract `source_anchors`, and execute transactional idempotent `INSERT ... ON CONFLICT (lesson_id) DO UPDATE` into BOTH `harness.lessons_learned` and `harness.lesson_engineering_details` when `StateBackend::Postgres` (skipping DB in `FileOnly`).
2. Harden `score_single_lesson_row`: detect unbalanced backticks, `summary == rule_text` duplication, and truncated prose (`<= 40`, `NEEDS_REPAIR`); compute per-lesson scoped recurrence penalties from `defect_and_bug_registry.json` + live `harness.v_defect_escape_scorecard`; enforce single-ledger repo parity (`harness-flow` -> `HARNESS_OS_LESSONS_LEDGER.md` only).

### R3 — Deterministic Stale-Lesson Pruning (`--prune-stale-lessons`) & Closed-Loop Feedback (`L1`, `L4`, `L5`)
1. Implement `--prune-stale-lessons`: when `row.source_anchors` is explicitly populated, evaluate `row.source_anchors` authoritatively (closing C3 P2 #2 so `HL-001`, `HL-004`, `HL-008` prune cleanly); otherwise extract file/symbol anchors from prose. Verify against disk + `graphify-out/graph.json` + `syn` AST (`crates/**/*.rs`). Soft-transition ALL-missing-anchor lessons to `DEPRECATED` (`STALE_ANCHOR:...`, `deprecated_at = NOW()`, `last_verified_sha = <head_sha>`, **zero `DELETE`**).
2. Auto-wire `run_post_audit_learning_loop` inside `--close-prepare` & `--complete-seal`: Trace->PG sync, bounded effectiveness/Glicko-2 feedback (`[0.0, 1.0]`, fail-closed on `NaN`/`Inf`), and `main_root`-scoped graduation candidate analysis linking lesson IDs (keeping isolated worktrees clean for `--owner-sign`).

### R4 — Cross-Repo Trade Recommendation Evidence Gate (`--validate-trade-rec`, `L4`, `L5`)
1. Define `#[serde(deny_unknown_fields)] pub struct TradeRecommendationWire` matching `D:\nautilus-rust-v2` `public.hsm8_recommendations` 1:1 (`recommendation_id 1..=64`, `strategy_id 1..=16`, `symbol 1..=32`, `severity` allowlist, `category 1..=32`, `title 1..=128`, non-empty `recommendation`, `status` allowlist, optional finite `regret_score in [0.0, 1.0]`).
2. Implement `validate_trade_recommendation_wire`, `validate_trade_rec_json_str`, and CLI `--validate-trade-rec --file <path>`.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Stage 2 of Owner-approved atomic split of `WT-60` (`<= 92 KB` diff for `0%` C3 truncation), incorporating both C3 Round #2 P2 improvements (`RESOLVED`).
2. **Units & Bounds**: `learning_loop_engine.rs <= 2,500`, `learning_release.rs <= 1,500`, `lifecycle.rs <= 2,000` prod lines; `effectiveness_score` & `regret_score` finite in `[0.0, 1.0]`; `0` row `DELETE`s (`RESOLVED`).
3. **Failure Behavior (IF)**: Non-finite `f64` or out-of-bounds `REC-*` -> `Err([TRADE_REC_INVALID])`/`Err([L5_FAIL_CLOSED])`; truncated/unbalanced-backtick ledger row -> `<= 40` (`NEEDS_REPAIR`); all-missing anchors -> soft `DEPRECATED` (`STALE_ANCHOR:...`) (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (core lifecycle + `harness_invariants.json`); zero SQL DDL edits (`--no-db-test`); `StateBackend::FileOnly` skips `:5442` (`RESOLVED`).
5. **Cross-Domain Impact**: `TradeRecommendationWire` matches `D:\nautilus-rust-v2` `WT-63 X-07` & `WT-72`; zero overlap with `WT-60B` (`.agents/skills/*`, `error_sanitizer.rs`) (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT60A-01**: `learning_release.rs <= 1,500`, `lifecycle.rs <= 2,000`, `learning_loop_engine.rs <= 2,500` prod lines; `0` `pub use` shims; `HARNESS-LEARNING-LOOP-EDGE` updated & passing.
2. **AC-WT60A-02**: Anti-truncation rubric rejects truncated/unbalanced-backtick/`summary == rule_text` rows (`<= 40`, `NEEDS_REPAIR`); single-ledger parity & scoped defect penalty verified.
3. **AC-WT60A-03**: `--prune-stale-lessons` soft-deprecates `HL-001`, `HL-004`, `HL-008` (`STALE_ANCHOR:...`, zero `DELETE`) while keeping live-anchor lessons `VALID`; effectiveness feedback stays bounded in `[0.0, 1.0]` and rejects `NaN`/`Inf`.
4. **AC-WT60A-04**: `TradeRecommendationWire` accepts 38-char `REC-ADVERSE_EXCURSION_EXCEEDED-SOLUSDT` and fails closed on every invalid bound/enum/unknown field; full `fmt`, `clippy`, `rustdoc`, `nextest`, `--sync --verify`, `cargo-mutants` (`>= 85%`, `0` safety missed), cross-model `codex-c3` (`0%` truncation, `APPROVED`), Remote CI GREEN, and `--close-prepare WT-60A` PASS.
