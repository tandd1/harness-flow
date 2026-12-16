# PLAN_WT57 — Real `rubric_score`, `known_tech_debt`, Rule Budget SSOT & Watchdog

- **Spec**: [`SPEC_WT57`](../specs/SPEC_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md) | `high_risk`, Atomic `<= 15`, `T7 <= 2500`, C3 `<= 122880 B` (0% truncation).
- **Split (`Owner A1`)**: `WT-57 (R2..R5)` -> `WT-58 (R1 Soak)` -> `WT-59 (nautilus_engineering)` -> `NRH-2.0.0`.

## Impact Analysis
- **L1**: `telemetry_soak_gate.rs` (8-tag `@doct`, `TIER_3`, 0 deps) + thin hooks in 8 crates; `#[serde(default)]` `detected_stage`/`root_cause_bucket`; `find_session_transcript(cid)` (`Component::Normal`, rejects `:`).
- **L2**: Zero edits to `mutation_freeze_gate.rs`/`semantic_gates.rs`; `cargo-mutants --in-diff` `>= 85%`, `0` safety missed.
- **L3 (`:5442`)**: Idempotent 2x `sql/06` (`rubric_score DEFAULT 0`, `CHECK` on `defect_registry`, `known_tech_debt`, `v_defect_escape_scorecard` (`BIGINT`), clean `HL-001..009`; `sql/02` immutable); preserve `POST_SEAL_ESCAPE`/`LIVE_RUNTIME`.
- **L4**: Fail-closed `--debt-inventory`; `persist_c3_known_debt_candidates -> Result<usize>`; Watchdog `DEGRADED: TRANSCRIPT_UNBOUND`.
- **L5**: `<git-dir>/harness_state/gate_history_<wt>.jsonl` (fail-closed); `evaluate_worktree_real_rubric -> 0` on empty/unverified/corrupt; entropy I/O -> `RULES_ENTROPY_READ_FAILED`.

## Checkpoints
- [x] **CP-1..CP-3**: Prepare/Preflight, `telemetry_soak_gate.rs` + hooks, `sql/06` 2x `:5442`, 9 Always-On rules `2,255` tok (`<= 3,500`), Atlas & `TRACE_WT57.md`.
- [ ] **CP-4**: `fmt`, `clippy`, `nextest`, `--sync --verify`, `--dbtest-verify`, C3 `APPROVED` (0% truncation), CI 3/3 GREEN, `--close-prepare` -> `\vault\sign WT-57` -> `--complete-seal`.
