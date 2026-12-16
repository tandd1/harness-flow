# PLAN_WT57 — Real `rubric_score`, `known_tech_debt`, Rule Budget & Watchdog

- **Spec**: [`SPEC_WT57`](../specs/SPEC_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md) | `high_risk`, Atomic `<=15`, `T7<=2500`, C3 `<=122880 B`.
- **Split (`A1`)**: `WT-57 (R2..R5)`->`WT-58 (R1)`->`WT-59`->`NRH-2.0.0`.

## Impact Analysis
- **L1**: `telemetry_soak_gate.rs` (8-tag `@doct`, `TIER_3`) + thin hooks in 8 crates; `#[serde(default)]` defect cols; `find_session_transcript(cid)`.
- **L2**: Zero edits to `mutation_freeze_gate.rs`/`semantic_gates.rs`; `cargo-mutants` `>=85%`, 0 safety missed.
- **L3**: Idempotent 2x `sql/06` (`DEFAULT 0`, `CHECK`, `known_tech_debt`, `v_defect_escape_scorecard` `BIGINT`, clean `HL-001..009`; `sql/02` immutable).
- **L4**: Fail-closed `--debt-inventory` & `persist_c3_known_debt_candidates`; Watchdog `DEGRADED: TRANSCRIPT_UNBOUND`.
- **L5**: `<git-dir>/harness_state/gate_history_<wt>.jsonl`; `evaluate_worktree_real_rubric->0` on empty/unverified/corrupt; entropy I/O->`Blocked`.

## Checkpoints
- [x] **CP-1..3**: Prepare/Preflight, code+tests, `sql/06` 2x, Always-On `2,255` tok, Atlas & `TRACE_WT57.md`.
- [ ] **CP-4**: `fmt`, `clippy`, `nextest`, `--sync --verify`, `--dbtest-verify`, C3 `APPROVED`, CI 3/3, `--close-prepare`->`\vault\sign WT-57`->`--complete-seal`.
