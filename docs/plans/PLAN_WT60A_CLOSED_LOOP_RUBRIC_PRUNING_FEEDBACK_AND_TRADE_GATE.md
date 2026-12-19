# PLAN_WT60A — Single-Owner Learning Consolidation & Fast CLI Spine (Stage 2a of 3)

- **Spec**: [`SPEC_WT60A`](../specs/SPEC_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md)
- **Risk Lane**: `high_risk` (`--no-db-test`) | **Governed Files**: `6` `.rs` + `1` `.json` = **`7 <= 10`** (`0` waivers, `0` new deps) | **Diff Target**: `<= 92 KB` (`0%` C3 bundle truncation).

## Impact Analysis

- **Blast Radius**: `6` `.rs` files (`learning_loop_engine.rs`, `learning_release.rs`, `lifecycle.rs`, `main.rs`, `telemetry_soak_gate.rs`, `tests/lifecycle_e2e_test.rs`) and `configs/gates/harness_invariants.json`. Zero SQL edits, zero edits to `universal_gates.rs`, `c3_evaluator.rs`, `pg_store.rs`, or `.agents/skills/*`.
- **Line Budget (`T7 <= 2,500`)**: `learning_release.rs <= 1,500`, `lifecycle.rs <= 2,000`, `learning_loop_engine.rs <= 2,500`, `main.rs <= 400`.
- **Follow-On**: `WT-60A2` (Stage 2b: R2–R4 features & tests, zero `main.rs` edits) and `WT-60B` (Stage 3: skill hygiene & error sanitizer) execute after `WT-60A` seals.
- **Rollback Strategy**: Pure Git revert of merge commit.

## 1. Checklist

- [x] **CHK-01**: Provision `WT-60A` (`--prepare-wt WT-60A --risk-lane high_risk --no-db-test`), scope `SPEC_WT60A`/`PLAN_WT60A` to Stage 2a R1 consolidation, pass `--preflight-wt WT-60A`.
- [x] **CHK-02**: Move scoring/sync/graduation (`learning_release.rs`) and defect/CLI learning arms (`lifecycle.rs`) into `learning_loop_engine.rs`; update `tests/lifecycle_e2e_test.rs` & `telemetry_soak_gate.rs` directly (zero `pub use` shim); wire `try_handle_learning_cli_command` in `main.rs`; update `harness_invariants.json`.
- [ ] **CHK-03**: Pass `fmt`, `clippy`, `rustdoc`, `nextest`, `--sync --verify`, cross-model `codex-c3` (`0%` truncation, `APPROVED`), `cargo-mutants` (`>= 85%`, `0` safety missed), Remote CI GREEN, `--close-prepare WT-60A`, Owner `\vault\sign WT-60A`, `--complete-seal WT-60A`, merge `--no-ff`, then execute `WT-60A2` and `WT-60B`.
