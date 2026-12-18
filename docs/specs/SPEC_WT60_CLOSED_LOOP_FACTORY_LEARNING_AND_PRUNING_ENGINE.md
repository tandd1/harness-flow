---
wt_id: WT-60
risk_lane: high_risk
status: IN_PROGRESS
target_files:
  - crates/nautilus-rust-harness/src/learning_loop_engine.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - sql/07_harness_closed_loop_learning.sql
  - configs/gates/harness_invariants.json
  - docs/traces/HARNESS_OS_LESSONS_LEDGER.md
  - docs/specs/SPEC_WT60_CLOSED_LOOP_FACTORY_LEARNING_AND_PRUNING_ENGINE.md
  - docs/plans/PLAN_WT60_CLOSED_LOOP_FACTORY_LEARNING_AND_PRUNING_ENGINE.md
  - docs/traces/TRACE_WT60.md
---

# SPEC_WT60 — T7 Liberation, PostgreSQL `:5442` `VARCHAR(64)` Schema, `json_agg` Ledger SSOT & Fail-Closed JIT Injection (Stage 1 of 2)

- **Plan**: [`PLAN_WT60`](../plans/PLAN_WT60_CLOSED_LOOP_FACTORY_LEARNING_AND_PRUNING_ENGINE.md)
- **Staged Split (Owner-Approved Atomic Scope `<= 90 KB` Diff for 0% C3 Truncation)**:
  - **`WT-60` (Stage 1 — this WT)**: T7 ceiling liberation (`lifecycle.rs`, `pg_store.rs` -> `telemetry_soak_gate.rs`, `semantic_gates.rs`, `learning_loop_engine.rs`), forward-only `sql/07_harness_closed_loop_learning.sql` (`VARCHAR(64)` + `HL-001..HL-014`/`HL-048..HL-057` backfill), `json_agg` ledger export (fixing `|` corruption & single-ledger repo parity), and fail-closed top-K JIT contract injection (`<= 1,400 B` / total contract `<= 5,800 B`) + atomic `hit_count += 1` + `mark_lesson_graduated`.
  - **`WT-60A` (Stage 2 — immediately after `WT-60` merges)**: Move rubric/sync/graduation from `learning_release.rs` into `learning_loop_engine.rs`, anti-truncation rubric + `v_defect_escape_scorecard`, real Trace->PG upsert, `--prune-stale-lessons`, closed-loop effectiveness/Glicko-2 feedback, and `--validate-trade-rec` (`TradeRecommendationWire`).
- **Budget**: `6` `.rs` + `1` `.sql` + `1` `.json` = **`8 <= 10` governed files** (`0` waivers, `0` new deps, `universal_gates.rs` / `c3_evaluator.rs` / `learning_release.rs` / `.agents/skills/*` untouched). Live `--dbtest-verify WT-60` required.

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)

### R1 — Root-Cause T7 Ceiling Liberation & Single-Owner Moves (`RC-0A`, `L1`)
1. **MOVE** Stop-Gate & Working-Tree Digest helpers (`is_stop_gate_code_config_sql_path`, `compute_working_tree_digest`, `write_last_verify_receipt`, `evaluate_stop_gate_json`) from `lifecycle.rs` -> `telemetry_soak_gate.rs` (keeping pre-existing tests in `lifecycle.rs` intact, zero duplicate wrappers).
2. **MOVE** EARS Spec Ambiguity Validator (`audit_spec_ambiguity_zero_ears`) from `lifecycle.rs` -> `semantic_gates.rs`, and register `"crates/nautilus-rust-harness/src/learning_loop_engine.rs"` in `semantic_gates.rs::core_harness_files`.
3. **MOVE** PG lesson functions (`export_ledger_to_markdown`, `fetch_jit_lessons`, `mark_lesson_graduated`, `default_jit_lessons` [deleted], `build_export_ledger_query_sql`) from `pg_store.rs` -> new `crates/nautilus-rust-harness/src/learning_loop_engine.rs` (`8` `@tag:` headers, `///` docs, `TIER_3_PRODUCTION_VERIFIED`), exported via `pub mod learning_loop_engine;` in `lib.rs`.
4. Update `configs/gates/harness_invariants.json`: keep `HARNESS-PG-TOCTOU-PERSISTENCE` verifying `pre_sign_tree_hash` + `preflight_spec_hash` in `pg_store.rs`, and add `HARNESS-LEARNING-LOOP-EDGE` verifying `mark_lesson_graduated`, `export_ledger_to_markdown`, `fetch_jit_lessons`, and `inject_jit_lessons_into_contract` in `learning_loop_engine.rs`.

### R2 — Forward-Only PostgreSQL `:5442` Migration & Full-Fidelity Backfill (`L3`, `L5`)
1. Create idempotent `sql/07_harness_closed_loop_learning.sql` inside `BEGIN; ... COMMIT;`:
   - Drop & recreate `harness.v_active_lessons` atomically around `ALTER COLUMN` widening `lesson_id` from `VARCHAR(32)` to `VARCHAR(64)` across `harness.lessons_learned`, `harness.lesson_engineering_details`, and `harness.lesson_trade_contexts`, and widening `superseded_by` to `VARCHAR(64)` on `harness.lessons_learned` (the sole table defining `superseded_by`).
   - Add idempotent columns `deprecated_at TIMESTAMPTZ`, `source_anchors TEXT[] NOT NULL DEFAULT '{}'`, `last_verified_sha VARCHAR(40)` (plus `bayesian_*`/`last_scored_at` `IF NOT EXISTS`) and GIN index `idx_harness_lessons_source_anchors`.
   - Idempotently backfill the `24` untruncated Harness OS engineering lessons (`HL-001..HL-014`, `HL-048..HL-057`) into `harness.lessons_learned` + `harness.lesson_engineering_details`, preserving existing `SUPERSEDED`/`DEPRECATED` `validity_state` on re-runs (`harness.lesson_trade_contexts` is widened for `REC-*` trade lessons populated by `WT-60A` / `nautilus-rust-v2`).

### R3 — `json_agg` Ledger Export & Single-Ledger Repo Parity (`L3`, `L4`)
1. Replace `|| ' | ' ||` SQL splitting in `build_export_ledger_query_sql` / `export_ledger_to_markdown` with `SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text` deserialized into `#[serde(deny_unknown_fields)] pub struct ExportedLessonRow`, escaping `|` ONLY when rendering Markdown table cells (`|e|` preserved).
2. Enforce single-ledger selector `canonical_ledger_filename(is_harness_flow)`: `harness-flow` uses `HARNESS_OS_LESSONS_LEDGER.md`; downstream repos use `ENGINEERING_LESSONS_LEDGER.md` (including `--prepare-wt` highlights in `lifecycle.rs`).

### R4 — Fail-Closed Active JIT Injection Into `task_contract.json` (`L4`, `L5`)
1. Delete silent `default_jit_lessons()` (`LESSON-01..03`) fallback: `fetch_jit_lessons` MUST fail closed (`Err`) on DB/parse error in `StateBackend::Postgres`; in `StateBackend::FileOnly`, return `Ok(Vec::new())` only when the canonical ledger file is `NotFound` and propagate any other I/O error as `Err`.
2. During `--prepare-wt`: rank `VALID` lessons by `(crate_overlap_boost, effectiveness_score, bayesian_skill_mu - 2*bayesian_uncertainty_sigma, severity_weight, hit_count, lesson_id)`, fetch up to 10 ordered candidates, inject compact `#[serde(deny_unknown_fields)] pub struct JitLessonEntry` into `task_contract.json.jit_lessons` (skipping an oversized entry via `continue` so smaller lower-ranked entries can still fit) strictly capped at `<= 1,400 bytes` AND total `task_contract.json <= 5,800 bytes` (`< 6 KB` C3 inline ceiling), fail closed if `task_contract.json` is missing, and atomically increment `hit_count = hit_count + 1` in PG `:5442` strictly for entries written to `task_contract.json`.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Audited directly against `D:\harness-flow` HEAD `6bc2c38`, live PostgreSQL `:5442`, git `3811d9a7~1`, and Owner-approved 2-stage atomic split (`WT-60` + `WT-60A`) after C3 Round #2 (`RESOLVED`).
2. **Units & Bounds**: `lifecycle.rs <= 2,150`, `pg_store.rs <= 2,300`, `telemetry_soak_gate.rs <= 1,300`, `semantic_gates.rs <= 1,900`, `learning_loop_engine.rs <= 900` prod lines; `jit_lessons <= 1,400 B`; `task_contract.json <= 5,800 B`; `lesson_id VARCHAR(64)`; total `GIT_DIFF <= 95 KB` (`0%` C3 truncation) (`RESOLVED`).
3. **Failure Behavior (IF)**: PG unreachable in `StateBackend::Postgres` -> fail-closed `Err` (never synthetic `LESSON-01..03`); invalid/empty `mark_lesson_graduated` args -> `Err([GRADUATE_INVALID])`; corrupt JSON contract -> `Err` (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (`sql/07`, core lifecycle/PG modules, `harness_invariants.json`); `StateBackend::FileOnly` performs zero `:5442` I/O; zero secrets (`RESOLVED`).
5. **Cross-Domain Impact**: `VARCHAR(64)` matches `D:\nautilus-rust-v2` `public.hsm8_recommendations.recommendation_id` (`WT-63 X-07`); `WT-60A` immediately adds rubric/sync/pruning/feedback/`REC-*` on top; `WT-60B` remains zero-overlap (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT60-01**: `lifecycle.rs <= 2,150` & `pg_store.rs <= 2,300` prod lines; `learning_loop_engine.rs` `TIER_3_PRODUCTION_VERIFIED` registered in `semantic_gates.rs::core_harness_files` & `harness_invariants.json`; `0` duplicate wrappers.
2. **AC-WT60-02**: `sql/07_harness_closed_loop_learning.sql` applies twice idempotently on `:5442` (`--dbtest-verify WT-60` PASS); `lesson_id` is `VARCHAR(64)`; `24` untruncated `HL-*` rows backfilled; `json_agg` export preserves literal `|` (`|e|`) cleanly.
3. **AC-WT60-03**: Unit tests prove `StateBackend::Postgres` fails closed on unreachable DB (no `LESSON-01..03`), `jit_lessons <= 1,400 B` and total `task_contract.json <= 5,800 B`, and `mark_lesson_graduated` rejects empty args.
4. **AC-WT60-04**: `cargo fmt --check`, `clippy --all-targets -- -D warnings`, `rustdoc -D warnings`, `nextest --profile ci`, `--dbtest-verify WT-60`, `--sync --verify`, `cargo-mutants` (`>= 85%`, `0` safety missed), cross-model `codex-c3` (`0%` truncation, `APPROVED`), Remote CI GREEN, and `--close-prepare WT-60` (`ACCEPTED`) all PASS.
