# PLAN_WT60A — Single-Owner Learning Consolidation From `learning_release.rs` (Stage 2a)

- **Spec**: [`SPEC_WT60A`](../specs/SPEC_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md)
- **Risk Lane**: `high_risk` (`--no-db-test`) | **Governed Files**: `6` `.rs` + `1` `.json` = **`7 <= 10`** (`0` waivers, `0` new deps) | **Diff Target**: `<= 80 KB` (`0%` C3 bundle truncation).

## Impact Analysis

- **Blast Radius**: Move learning functions from `learning_release.rs` into `learning_loop_engine.rs`; update direct imports in `lifecycle.rs`, `main.rs`, `telemetry_soak_gate.rs`, and `tests/lifecycle_e2e_test.rs` (zero `pub use` shims); extend `configs/gates/harness_invariants.json`. Zero SQL edits, zero CLI routing rewrite in `main.rs`.
- **Line Budget (`T7 <= 2,500`)**: `learning_release.rs <= 1,500`, `learning_loop_engine.rs <= 2,500`, `lifecycle.rs <= 2,500`, `main.rs <= 400`.
- **Follow-On**: Stage 2b (`lifecycle.rs`/`main.rs` CLI move + R2–R4 features) and `WT-60B` (skill hygiene & error sanitizer) execute after `WT-60A` seals.
- **Rollback Strategy**: Pure Git revert of merge commit.

## 1. Checklist

- [x] **CHK-01**: Provision `WT-60A` (`--prepare-wt WT-60A --risk-lane high_risk --no-db-test`), scope `SPEC_WT60A`/`PLAN_WT60A` to Stage 2a `learning_release.rs -> learning_loop_engine.rs` consolidation, pass `--preflight-wt WT-60A`.
- [x] **CHK-02**: Move scoring/sync/graduation from `learning_release.rs` into `learning_loop_engine.rs`; update `lifecycle.rs`, `main.rs`, `tests/lifecycle_e2e_test.rs`, and `telemetry_soak_gate.rs` directly (zero `pub use` shim); harden fail-closed trace/registry/ledger/card boundaries; update `harness_invariants.json`.
- [ ] **CHK-03**: Pass `fmt`, `clippy`, `rustdoc`, `nextest`, `--sync --verify`, cross-model `codex-c3` (`0%` truncation, `APPROVED`), `cargo-mutants` (`>= 85%`, `0` safety missed), Remote CI GREEN, `--close-prepare WT-60A`, Owner `\vault\sign WT-60A`, `--complete-seal WT-60A`, merge `--no-ff`, then execute Stage 2b and `WT-60B`.
