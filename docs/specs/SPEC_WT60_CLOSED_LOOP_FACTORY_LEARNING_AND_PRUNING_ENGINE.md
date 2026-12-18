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

# SPEC_WT60 — T7 Liberation, PG `VARCHAR(64)`, `json_agg` Ledger & Fail-Closed JIT (Stage 1/2)

- **Plan**: [`PLAN_WT60`](../plans/PLAN_WT60_CLOSED_LOOP_FACTORY_LEARNING_AND_PRUNING_ENGINE.md) | **Budget**: `8 <= 10` governed files (`0` waivers, `0` new deps, live `--dbtest-verify WT-60`). Stage 2 (`WT-60A`): rubric anti-truncation, Trace->PG sync, `--prune-stale-lessons`, Glicko-2 feedback, `--validate-trade-rec`.

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)
- **R1 (`L1` T7 Moves)**: Move Stop-Gate (`lifecycle.rs` -> `telemetry_soak_gate.rs`, fail-closed on empty/malformed JSON, missing `cwd`/non-git root, failed git, corrupt `session_verify_state.json`, or corrupt `last_verify_receipt.json`), `audit_spec_ambiguity_zero_ears` (`lifecycle.rs` -> `semantic_gates.rs`), and PG lesson helpers (`pg_store.rs` -> `learning_loop_engine.rs`, exported in `lib.rs`, registered in `semantic_gates.rs::core_harness_files` and `configs/gates/harness_invariants.json::HARNESS-LEARNING-LOOP-EDGE`). Delete `default_jit_lessons()`.
- **R2 (`L3` SQL `07`)**: Idempotent `sql/07_harness_closed_loop_learning.sql` inside `BEGIN; ... COMMIT;` with fail-closed `DO $$` prerequisite check for `sql/02` tables; drop/recreate `harness.v_active_lessons`; widen `lesson_id` (`VARCHAR(64)`) across all 3 tables & `superseded_by` on `lessons_learned`; add `deprecated_at`, `source_anchors`, `last_verified_sha`, `bayesian_*`, GIN index; backfill `24` `HL-*` engineering rows (`lessons_learned` + `lesson_engineering_details`, preserving `SUPERSEDED`/`DEPRECATED`).
- **R3 (`L3`/`L4` Ledger Export)**: `COALESCE(json_agg(row_to_json(t)), '[]'::json)::text` -> `#[serde(deny_unknown_fields)] ExportedLessonRow` (fail-closed on empty/malformed PG output, escape `|` only in Markdown). `canonical_ledger_filename(is_harness_flow)` enforces single-ledger parity.
- **R4 (`L4`/`L5` Fail-Closed JIT & Graduation)**: `fetch_jit_lessons` clamps `limit <= 10`, fails closed on PG/parse error or non-`NotFound` FileOnly I/O, excludes `SUPERSEDED`/`DEPRECATED` rows; `mark_lesson_graduated` fails closed in `FileOnly` (`[GRADUATE_FILE_ONLY]`). `inject_jit_lessons_into_contract` validates any pre-existing `jit_lessons` array, skips oversized items via `continue` (`<= 1,400 B` / total `<= 5,800 B`), writes atomically (`create_new` nonce temp + `sync_all` + `rename`, propagating clock/filename errors); `finalize_prepare_wt_jit_injection` rolls back `task_contract.json` if `WITH updated AS (UPDATE ... RETURNING lesson_id) SELECT COUNT(*) FROM updated` fails or mismatches.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: `D:\harness-flow` `6bc2c38`, live PG `:5442`, Owner 2-stage split (`RESOLVED`).
2. **Units & Bounds**: `lifecycle <= 2,150`, `pg_store <= 2,300`, `learning_loop_engine <= 900` prod lines; `MAX_JIT_CANDIDATES = 10`; `jit_lessons <= 1,400 B`; total contract `<= 5,800 B`; `VARCHAR(64)` (`RESOLVED`).
3. **Failure Behavior (IF)**: PG/parse/clock/filename/contract/hit-count errors -> `Err` with rollback; invalid stop-gate input/receipt/session/git -> `continue` (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane; `FileOnly` performs zero `:5442` I/O; zero secrets (`RESOLVED`).
5. **Cross-Domain Impact**: `VARCHAR(64)` aligns with `nautilus-rust-v2` `hsm8_recommendations`; `WT-60A`/`WT-60B` zero-overlap (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT60-01**: T7 ceilings met; `learning_loop_engine.rs` `TIER_3_PRODUCTION_VERIFIED` registered in `semantic_gates.rs` & `harness_invariants.json`; `0` duplicate wrappers.
2. **AC-WT60-02**: `sql/07` runs twice idempotently on `:5442` (`--dbtest-verify WT-60` PASS); `VARCHAR(64)` & `24` `HL-*` rows verified; `json_agg` preserves `|e|`.
3. **AC-WT60-03**: Unit tests prove fail-closed PG/FileOnly/graduation, `LIMIT 10`, exact `1,400 B`/`5,800 B` + `+1 B` rejection, malformed `jit_lessons` rejection, atomic write, and fail-closed stop-gate.
4. **AC-WT60-04**: `fmt`, `clippy -D warnings`, `rustdoc -D warnings`, `nextest --profile ci`, `--dbtest-verify`, `--sync --verify`, `cargo-mutants` (`>= 85%`, `0` safety missed), C3 (`0%` truncation, `APPROVED`), Remote CI GREEN, `--close-prepare` (`ACCEPTED`).
