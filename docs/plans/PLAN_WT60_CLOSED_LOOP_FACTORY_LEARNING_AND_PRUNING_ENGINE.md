# PLAN_WT60 — T7 Liberation, PostgreSQL `:5442` `VARCHAR(64)` Schema, `json_agg` Ledger SSOT & Fail-Closed JIT Injection (Stage 1 of 2)

- **Spec**: [`SPEC_WT60`](../specs/SPEC_WT60_CLOSED_LOOP_FACTORY_LEARNING_AND_PRUNING_ENGINE.md)
- **Risk Lane**: `high_risk` | **Governed Files**: `6` `.rs` + `1` `.sql` + `1` `.json` = **`8 <= 10`** (`0` waivers, `0` new deps) | **Diff Target**: `<= 90 KB` (`0%` C3 bundle truncation).

## Impact Analysis

- **Blast Radius**: `6` `.rs` files (`learning_loop_engine.rs`, `lib.rs`, `lifecycle.rs`, `telemetry_soak_gate.rs`, `semantic_gates.rs`, `pg_store.rs`), `1` idempotent SQL migration (`sql/07_harness_closed_loop_learning.sql`), and `1` invariant manifest (`configs/gates/harness_invariants.json`). Zero edits to `universal_gates.rs`, `c3_evaluator.rs`, `learning_release.rs`, `.agents/skills/*`, or `Cargo.lock`.
- **Line Budget (`T7 <= 2,500`)**: `lifecycle.rs <= 2,150`, `pg_store.rs <= 2,300`, `telemetry_soak_gate.rs <= 1,300`, `semantic_gates.rs <= 1,900`, `learning_loop_engine.rs <= 900`.
- **Rollback Strategy**: Pure Git revert of merge commit; `sql/07_harness_closed_loop_learning.sql` is strictly additive and backward-compatible with `NRH-1.5.12`.

## 1. 5-Layer ICD Mapping & Checklist

- [x] **CHK-01 (`L1` T7 Liberation)**: Move Stop-Gate (`lifecycle.rs` -> `telemetry_soak_gate.rs`), EARS (`lifecycle.rs` -> `semantic_gates.rs`), and PG lesson helpers (`pg_store.rs` -> `learning_loop_engine.rs`); export `learning_loop_engine` in `lib.rs`; register in `semantic_gates.rs::core_harness_files` & `configs/gates/harness_invariants.json`.
- [x] **CHK-02 (`L3` SQL `07`)**: Create idempotent `sql/07_harness_closed_loop_learning.sql` (`DROP/CREATE VIEW v_active_lessons`, `VARCHAR(64)`, `deprecated_at`, `source_anchors`, `last_verified_sha`, `HL-001..014`/`HL-048..057` backfill) and verify via live `--dbtest-verify WT-60`.
- [x] **CHK-03 (`L4`/`L5` `json_agg` & Fail-Closed JIT)**: Implement `build_export_ledger_query_sql`, `render_exported_ledger_markdown`, `export_ledger_to_markdown`, `fetch_jit_lessons` (fail-closed in `Postgres`, zero `LESSON-01..03`), `inject_jit_lessons_into_contract` (`<= 1,400 B` & total `<= 5,800 B`), `increment_jit_lesson_hit_counts`, `mark_lesson_graduated`, and `finalize_prepare_wt_jit_injection`.
- [ ] **CHK-04 (Verification & Closure)**: Run `fmt`, `clippy`, `rustdoc`, `nextest`, `--dbtest-verify WT-60`, `--sync --verify`, `cargo-mutants`, cross-model `codex-c3` (`0%` truncation, `APPROVED`), Remote CI GREEN, `--close-prepare WT-60`, Owner `\vault\sign WT-60`, `--complete-seal WT-60`, merge `--no-ff`, then execute `WT-60A`.
