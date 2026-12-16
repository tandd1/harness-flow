---
wt_id: WT-57
risk_lane: high_risk
target_files:
  - AGENTS.md
  - .agents/AGENTS.md
  - .agents/rules/anti-patchwork-and-symmetry.md
  - .agents/rules/credential-safety.md
  - .agents/rules/graphify.md
  - .agents/rules/living-architecture-doct.md
  - .agents/rules/maker_checker_policy.md
  - .agents/rules/ssot-and-atlas-governance.md
  - .agents/rules/token-efficiency.md
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/domain.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - sql/06_harness_v2_escape_telemetry.sql
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/specs/SPEC_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md
  - docs/plans/PLAN_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md
  - docs/traces/TRACE_WT57.md
---

# SPEC_WT57 — Real `rubric_score` & `known_tech_debt` (`RC-0C`), Rule Budget SSOT & Watchdog (`GAP-H7`), Rule Slimming (`RC-0A`)

- **Plan**: [`PLAN_WT57`](../plans/PLAN_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md) | **Roadmap**: `WT-57 (R2..R5)` -> `WT-58 (R1 Soak, Owner A1)` -> `WT-59 (nautilus_engineering)` -> `NRH-2.0.0`.
- **Scope (`G1`, `H1`)**: 1 P5 module `telemetry_soak_gate.rs` (8-tag `@doct`, `TIER_3`, 0 deps) + thin hooks (`T7 <= 2,500`, Atomic `<= 15`).

## 1. Requirements (`R2..R5`; `R1` Deferred to `WT-58`)
- **R1 (DEFERRED -> `WT-58`, Owner A1)**: Staging E2E Soak Gate (`15..=20s`) split to `WT-58` so C3 bundle stays `<= 122,880 B` (0% truncation).
- **R2 (`RC-0C`)**: Remove all 8 `rubric_score=100` (`pg_store.rs`, `sql/02` `DEFAULT 0`). Score `0` if unverified/missing/corrupt findings; else `clamp(0..=100, 100-15*c3-20*mut-25*soak-10*l2_4-5*deg)`. Persist gate history in `<git-dir>/harness_state/gate_history_<wt>.jsonl` (fail-closed I/O); refresh before `lifecycle.rs` upserts. Idempotent `sql/06`: `detected_stage`/`root_cause_bucket` (`CHECK`) + `#[serde(default)]` on `domain::DefectRegistryEntry` (preserve `POST_SEAL_ESCAPE`/`LIVE_RUNTIME` on `UPDATE`), `known_tech_debt`, `v_defect_escape_scorecard` (`PARTITION BY project_id`, `NULLIF`), clean `HL-001..009`, `validate_lesson_title_and_summary`, 6-col `score_single_lesson_row`, DBTest checks, `--debt-inventory`.
- **R3 (`GAP-H7`)**: Single SSOT `compute_always_on_budget_tokens` (`total_bytes.div_ceil(4)`), ceiling `<= 4,000` (target `<= 3,500`), delete `LEGACY_RULES_ENTROPY_OUTSIDE_WT` waiver -> `Blocked`.
- **R4 (`GAP-H7`)**: Replace `find_latest_transcript` with `find_session_transcript(cid)` (`Component::Normal`, rejects `:`); env->wt->contract->main; non-exiting `DEGRADED: TRANSCRIPT_UNBOUND`.
- **R5 (`RC-0A`)**: Slim 9 `D:\harness-flow` Always-On files `<= 3,500` tok (0 dupes/legacy), keeping Halt Protocol & `maker_checker_policy.md`.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Locked Specification | Status |
| :--- | :--- | :---: |
| **1. Origin** | CodeGraph, Graphify, `:5442`, `pg_store`/`doct_scanner`/`learning_release`/`quality_audit`/`lifecycle`/`domain`. | `RESOLVED` |
| **2. Bounds** | Always-On `<= 4,000`/`3,500`, `rubric 0..=100`, Atomic `<= 15`, T7 `<= 2,500`, C3 `<= 122,880 B`. | `RESOLVED` |
| **3. Failure (`IF`)** | Missing/corrupt findings or history I/O -> fail-closed; bad lesson -> `Err`; unbound Watchdog -> `DEGRADED`. | `RESOLVED` |
| **4. Risk** | `R1` -> `WT-58` (Owner A1); `NRH-2.0.0` deferred until Owner sign-off. | `RESOLVED` |
| **5. Cross-Domain** | Idempotent `:5442`; `D:\nautilus-rust-v2` read-only (`WT-70/71`). | `RESOLVED` |

## 3. Acceptance Criteria
1. **AC-WT57-01**: 0 hardcoded `rubric_score=100`; unverified/missing/corrupt -> `0`; 1 C3 + 1 L3 -> `75`; durable git-dir history; no clobber; `POST_SEAL_ESCAPE`/`LIVE_RUNTIME` preserved.
2. **AC-WT57-02**: `sql/06` idempotent 2x on `:5442`, `v_defect_escape_scorecard` per `project_id`, 0 `HIGH` HL, `--debt-inventory` splits In-WT vs Debt.
3. **AC-WT57-03**: Always-On `<= 3,500` tok via 1 SSOT fn; `find_session_transcript` blocks traversal/`:`; Watchdog -> `DEGRADED: TRANSCRIPT_UNBOUND`.
4. **AC-WT57-04**: `fmt`, `clippy -D warnings`, `nextest` (`T7`), `cargo-mutants` (`>= 85%`, 0 safety missed), `--sync --verify`, `--dbtest-verify`, `--audit-quality`, `--run-c3-review` (0% truncation, `APPROVED`), CI 3/3 GREEN.
