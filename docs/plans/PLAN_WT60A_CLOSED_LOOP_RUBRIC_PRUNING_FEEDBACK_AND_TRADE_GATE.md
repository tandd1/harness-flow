# PLAN_WT60A — Anti-Truncation Rubric, Trace->PG Upsert, Deterministic Stale-Lesson Pruning, Effectiveness Feedback & `REC-*` Trade Gate (Stage 2 of 2)

- **Spec**: [`SPEC_WT60A`](../specs/SPEC_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md)
- **Risk Lane**: `high_risk` (`--no-db-test`) | **Governed Files**: `6` `.rs` + `1` `.json` = **`7 <= 10`** (`0` waivers, `0` new deps) | **Diff Target**: `<= 92 KB` (`0%` C3 bundle truncation).

## Impact Analysis

- **Blast Radius**: `6` `.rs` files (`learning_loop_engine.rs`, `learning_release.rs`, `lifecycle.rs`, `main.rs`, `telemetry_soak_gate.rs`, `tests/lifecycle_e2e_test.rs`) and `configs/gates/harness_invariants.json`. Zero SQL edits (`sql/07` already sealed in `WT-60`), zero edits to `universal_gates.rs`, `c3_evaluator.rs`, `pg_store.rs`, or `.agents/skills/*`.
- **Line Budget (`T7 <= 2,500`)**: `learning_release.rs <= 1,500`, `lifecycle.rs <= 2,000`, `learning_loop_engine.rs <= 2,500`.
- **Rollback Strategy**: Pure Git revert of merge commit.

## 1. Checklist

- [ ] **CHK-01**: Provision `WT-60A` (`--prepare-wt WT-60A --risk-lane high_risk --no-db-test`), move `SPEC_WT60A`/`PLAN_WT60A` into worktree, pass `--preflight-wt WT-60A`.
- [ ] **CHK-02**: Move scoring/sync/graduation (`learning_release.rs`) and defect/CLI learning arms (`lifecycle.rs`) into `learning_loop_engine.rs`; update `tests/lifecycle_e2e_test.rs:1203` directly (zero `pub use` shim); wire `--sync-lessons`, `--prune-stale-lessons`, `--validate-trade-rec` in `main.rs`; update `harness_invariants.json`.
- [ ] **CHK-03**: Implement hardened anti-truncation rubric, Trace->PG upsert, `--prune-stale-lessons` (authoritative `source_anchors` priority closing C3 P2 #2), effectiveness/Glicko-2 feedback, `main_root`-scoped graduation scan, and `TradeRecommendationWire` + `--validate-trade-rec`.
- [ ] **CHK-04**: Pass `fmt`, `clippy`, `rustdoc`, `nextest`, `--sync --verify`, `cargo-mutants` (`>= 85%`, `0` safety missed), cross-model `codex-c3` (`0%` truncation, `APPROVED`), Remote CI GREEN, `--close-prepare WT-60A`, Owner `\vault\sign WT-60A`, `--complete-seal WT-60A`, merge `--no-ff`, then execute `WT-60B`.
