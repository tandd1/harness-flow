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

# SPEC_WT60 — T7 Liberation, PG `:5442` `VARCHAR(64)`, `json_agg` Ledger & Fail-Closed JIT (Stage 1/2)

- **Plan**: [`PLAN_WT60`](../plans/PLAN_WT60_CLOSED_LOOP_FACTORY_LEARNING_AND_PRUNING_ENGINE.md) | **Stage 2 (`WT-60A`)**: rubric anti-truncation, Trace->PG sync, `--prune-stale-lessons`, Glicko-2 feedback, `--validate-trade-rec`.
- **Budget**: `6` `.rs` + `1` `.sql` + `1` `.json` = **`8 <= 10` governed files** (`0` waivers, `0` new deps, `universal_gates.rs`/`c3_evaluator.rs`/`learning_release.rs`/`.agents/skills/*` untouched). Live `--dbtest-verify WT-60` required.

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)

### R1 — T7 Ceiling Liberation & Single-Owner Moves (`RC-0A`, `L1`)
1. **MOVE** Stop-Gate helpers (`is_stop_gate_code_config_sql_path`, `compute_working_tree_digest`, `write_last_verify_receipt`, `evaluate_stop_gate_json`) from `lifecycle.rs` -> `telemetry_soak_gate.rs` (hardened fail-closed on empty/malformed JSON, missing `cwd`/non-git root, failed git, and corrupt `.harness/session_verify_state.json`; pre-existing tests kept in `lifecycle.rs`).
2. **MOVE** `audit_spec_ambiguity_zero_ears` from `lifecycle.rs` -> `semantic_gates.rs`; register `crates/nautilus-rust-harness/src/learning_loop_engine.rs` in `semantic_gates.rs::core_harness_files`.
3. **MOVE** PG lesson functions (`export_ledger_to_markdown`, `fetch_jit_lessons`, `mark_lesson_graduated`, `build_export_ledger_query_sql`; delete `default_jit_lessons`) from `pg_store.rs` -> `learning_loop_engine.rs` (`8` `@tag:` headers, `TIER_3_PRODUCTION_VERIFIED`, `pub mod learning_loop_engine;` in `lib.rs`).
4. Update `configs/gates/harness_invariants.json`: keep `HARNESS-PG-TOCTOU-PERSISTENCE` in `pg_store.rs`; add `HARNESS-LEARNING-LOOP-EDGE` covering `mark_lesson_graduated`, `export_ledger_to_markdown`, `fetch_jit_lessons`, and `inject_jit_lessons_into_contract` in `learning_loop_engine.rs`.

### R2 — Forward-Only PG `:5442` Migration & Backfill (`L3`, `L5`)
1. Create idempotent `sql/07_harness_closed_loop_learning.sql` (applied after `sql/02_harness_master_schema.sql`) inside `BEGIN; ... COMMIT;`:
   - Atomically `DROP`/`CREATE VIEW harness.v_active_lessons` around `ALTER COLUMN` widening `lesson_id` to `VARCHAR(64)` across `harness.lessons_learned`, `harness.lesson_engineering_details`, and `harness.lesson_trade_contexts`, and widening `superseded_by` to `VARCHAR(64)` on `harness.lessons_learned` (the sole table defining it).
   - Add `deprecated_at`, `source_anchors TEXT[]`, `last_verified_sha VARCHAR(40)`, `bayesian_*`/`last_scored_at` (`IF NOT EXISTS`) and GIN index `idx_harness_lessons_source_anchors`.
   - Backfill the `24` untruncated engineering lessons (`HL-001..HL-014`, `HL-048..HL-057`) into `lessons_learned` + `lesson_engineering_details`, preserving existing `SUPERSEDED`/`DEPRECATED` states (`lesson_trade_contexts` holds `REC-*` trade lessons populated in `WT-60A`).

### R3 — `json_agg` Ledger Export & Single-Ledger Parity (`L3`, `L4`)
1. Replace `|| ' | ' ||` splitting with `SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text` -> `#[serde(deny_unknown_fields)] pub struct ExportedLessonRow`, escaping `|` only in Markdown output.
2. `canonical_ledger_filename(is_harness_flow)` selects `HARNESS_OS_LESSONS_LEDGER.md` (`harness-flow`) vs `ENGINEERING_LESSONS_LEDGER.md` (downstream).

### R4 — Fail-Closed Active JIT Injection (`L4`, `L5`)
1. Delete `default_jit_lessons()` (`LESSON-01..03`): `fetch_jit_lessons` clamps `limit <= MAX_JIT_CANDIDATES (10)`, fails closed (`Err`) on PG/parse error in `StateBackend::Postgres`, and in `StateBackend::FileOnly` returns `Ok(Vec::new())` only on `NotFound` while propagating other I/O errors as `Err`.
2. `--prepare-wt` ranks `VALID` lessons by `(crate_overlap_boost, effectiveness_score, mu - 2*sigma, severity_weight, hit_count, lesson_id)` (up to `10` candidates), skips oversized entries via `continue`, writes `task_contract.json.jit_lessons` (`<= 1,400 B`; total `<= 5,800 B`) atomically via sibling temp file + `sync_all` + `rename`, fails closed if `task_contract.json` is missing, and increments `hit_count += 1` via `WITH updated AS (UPDATE ... RETURNING lesson_id) SELECT COUNT(*) FROM updated` verifying exact updated count in PG mode (zero DB I/O in `FileOnly`).

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: `D:\harness-flow` `6bc2c38`, live PG `:5442`, Owner-approved 2-stage split (`WT-60` + `WT-60A`) (`RESOLVED`).
2. **Units & Bounds**: `lifecycle.rs <= 2,150`, `pg_store.rs <= 2,300`, `telemetry_soak_gate.rs <= 1,300`, `semantic_gates.rs <= 1,900`, `learning_loop_engine.rs <= 900` prod lines; `MAX_JIT_CANDIDATES = 10`; `jit_lessons <= 1,400 B`; `task_contract.json <= 5,800 B`; `lesson_id VARCHAR(64)` (`RESOLVED`).
3. **Failure Behavior (IF)**: PG unreachable -> `Err`; missing/corrupt contract -> `Err`; non-`NotFound` FileOnly read -> `Err`; hit-count mismatch -> `Err`; invalid stop-gate input/git/session state -> `continue` (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane; `StateBackend::FileOnly` performs zero `:5442` I/O; zero secrets (`RESOLVED`).
5. **Cross-Domain Impact**: `VARCHAR(64)` aligns with `nautilus-rust-v2` `hsm8_recommendations.recommendation_id`; `WT-60A`/`WT-60B` zero-overlap (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT60-01**: T7 prod ceilings met; `learning_loop_engine.rs` `TIER_3_PRODUCTION_VERIFIED` registered in `semantic_gates.rs` & `harness_invariants.json`; `0` duplicate wrappers.
2. **AC-WT60-02**: `sql/07` applies twice idempotently on `:5442` (`--dbtest-verify WT-60` PASS); `VARCHAR(64)` verified; `24` `HL-*` rows backfilled; `json_agg` preserves `|e|`.
3. **AC-WT60-03**: Unit tests prove fail-closed PG & FileOnly I/O, `limit <= 10` clamp, exact `1,400 B`/`5,800 B` acceptance + `+1 B` rejection, atomic contract write, missing contract error, and fail-closed stop-gate.
4. **AC-WT60-04**: `fmt`, `clippy -D warnings`, `rustdoc -D warnings`, `nextest --profile ci`, `--dbtest-verify`, `--sync --verify`, `cargo-mutants` (`>= 85%`, `0` safety missed), cross-model `codex-c3` (`0%` truncation, `APPROVED`), Remote CI GREEN, `--close-prepare` (`ACCEPTED`).
