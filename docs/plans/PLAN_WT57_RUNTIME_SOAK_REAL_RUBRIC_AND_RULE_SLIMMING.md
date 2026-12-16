# PLAN_WT57 — Real `rubric_score`, `known_tech_debt`, Rule Budget SSOT & Watchdog

- **Spec**: [`SPEC_WT57`](../specs/SPEC_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md) | **WT**: `WT-57` (`high_risk`, Atomic `<= 15`, `T7 <= 2500`, C3 `<= 122880 B` 0% truncation).
- **Scope (`Owner A1`)**: `WT-57 (R2..R5)` -> `WT-58 (R1 Soak)` -> `WT-59 (nautilus_engineering)` -> `NRH-2.0.0` (Owner sign-off).

## Impact Analysis
- **L1 (AST)**: New P5 module `telemetry_soak_gate.rs` (8-tag `@doct`, `TIER_3`, 0 new deps) + thin hooks in 8 crates (`lib.rs`, `domain.rs`, `runtime_gates.rs`, `pg_store.rs`, `doct_scanner.rs`, `learning_release.rs`, `quality_audit.rs`, `lifecycle.rs`); `#[serde(default)]` `detected_stage`/`root_cause_bucket` on `DefectRegistryEntry`; `find_session_transcript(cid)` (`Component::Normal`, rejects `:`).
- **L2 (Hooks/Mutation)**: Zero edits to `mutation_freeze_gate.rs`/`semantic_gates.rs`; `cargo-mutants --in-diff --test-tool nextest` `>= 85%`, `0` safety missed.
- **L3 (`:5442`)**: Idempotent 2x `sql/06_harness_v2_escape_telemetry.sql` (`ALTER COLUMN rubric_score SET DEFAULT 0`, `CHECK` on `defect_registry`, `known_tech_debt`, `v_defect_escape_scorecard` (`BIGINT`, `PARTITION BY project_id`), clean `HL-001..009`; `sql/02` immutable). `pg_store.rs` preserves `POST_SEAL_ESCAPE`/`LIVE_RUNTIME`.
- **L4 (Wire/CLI)**: Fail-closed `--debt-inventory`; `persist_c3_known_debt_candidates -> Result<usize>`; Watchdog returns `DEGRADED: TRANSCRIPT_UNBOUND` (non-exiting).
- **L5 (Fail-Closed)**: Gate history in `<git-dir>/harness_state/gate_history_<wt>.jsonl` (fail-closed on non-git/I/O); `evaluate_worktree_real_rubric` returns `0` on empty/unverified/missing/corrupt findings or JSONL; Always-On entropy I/O errors -> `RULES_ENTROPY_READ_FAILED` (`Blocked`).

## Checkpoints
- [x] **CP-1**: `--prepare-wt WT-57 --risk-lane high_risk` & `--preflight-wt WT-57` PASS.
- [x] **CP-2**: Implemented `telemetry_soak_gate.rs` + thin hooks; deferred R1 to `WT-58` (Owner A1); fixed C3 Round #1/#2/#3 findings.
- [x] **CP-3**: Applied `sql/06` 2x idempotent on `:5442`; slimmed 9 Always-On rules to `2,255` tok (`<= 3,500`, 0 dupes/legacy); updated Atlas & `TRACE_WT57.md`.
- [ ] **CP-4**: `fmt`, `clippy -D warnings`, `nextest` (`T7`), `--sync --verify`, `--dbtest-verify`, `--run-c3-review` (0% truncation, `APPROVED`), Remote CI 3/3 GREEN, `--close-prepare WT-57` -> `\vault\sign WT-57` -> `--complete-seal WT-57`.
