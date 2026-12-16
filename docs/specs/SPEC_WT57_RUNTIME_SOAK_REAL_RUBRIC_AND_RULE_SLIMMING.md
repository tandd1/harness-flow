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

# SPEC_WT57 — Real `rubric_score`, `known_tech_debt`, Rule Budget SSOT & Watchdog

- **Plan**: [`PLAN_WT57`](../plans/PLAN_WT57_RUNTIME_SOAK_REAL_RUBRIC_AND_RULE_SLIMMING.md) | `WT-57 (R2..R5)` -> `WT-58 (R1 Soak, Owner A1)` -> `WT-59 (nautilus_engineering)` -> `NRH-2.0.0`.
- **Budget**: `telemetry_soak_gate.rs` (8-tag `@doct`, `TIER_3`, 0 deps) + thin hooks (`T7 <= 2500`, Atomic `<= 15`).

## 1. Requirements
- **R1 (DEFERRED -> `WT-58`, Owner A1)**: Staging Soak Gate split to `WT-58` (`C3 <= 122880 B`, 0% truncation).
- **R2 (`RC-0C`)**: Remove 8 `rubric_score=100` in `pg_store.rs`; `sql/06` forward-alters `worktree_cards.rubric_score SET DEFAULT 0` (historical `sql/02` immutable, `<=15` Atomic Cap). Score `0` if unverified, empty/unverified findings, or missing/corrupt findings/history; else `clamp(0..=100, 100-15*c3-20*mut-25*soak-10*l2_4-5*deg)`. Single `<git-dir>/harness_state/gate_history_<wt>.jsonl` (fail-closed); refresh before upserts. Idempotent `sql/06`: `detected_stage`/`root_cause_bucket` (`CHECK`) + `#[serde(default)]` on `DefectRegistryEntry` (preserve `POST_SEAL_ESCAPE`/`LIVE_RUNTIME`), `known_tech_debt`, `v_defect_escape_scorecard` (`BIGINT`), clean `HL-001..009`, fail-closed lesson guard (ingestion/export/scorecard), 6-col `score_single_lesson_row`, DBTest checks, fail-closed `--debt-inventory`.
- **R3 (`GAP-H7`)**: SSOT `compute_always_on_budget_tokens` (`div_ceil(4)`), `<= 4000/3500`, delete `LEGACY_RULES_ENTROPY_OUTSIDE_WT` waiver -> `Blocked`.
- **R4 (`GAP-H7`)**: `find_session_transcript(cid)` (`Component::Normal`, rejects `:`); env->wt->contract->main; `DEGRADED: TRANSCRIPT_UNBOUND`.
- **R5 (`RC-0A`)**: Slim 9 Always-On files `<= 3500` tok (0 dupes/legacy), keeping Halt Protocol & `maker_checker_policy.md`.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Data Origin**: CodeGraph/Graphify/`:5442` (`RESOLVED`). 2. **Bounds & Units**: `<= 4000/3500` tok, `rubric 0..=100`, Atomic `<= 15`, T7 `<= 2500`, C3 `<= 122880 B` (`RESOLVED`). 3. **Failure Behavior (IF)**: Corrupt findings/history/PG -> fail-closed; bad lesson -> `Err`; unbound Watchdog -> `DEGRADED` (`RESOLVED`). 4. **Auth / Risk Boundary**: `R1` -> `WT-58` (Owner A1); `NRH-2.0.0` awaits Owner (`RESOLVED`). 5. **Cross-Domain Parity**: Idempotent `:5442`; `nautilus-rust-v2` read-only (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT57-01**: 0 `rubric_score=100`; unverified/corrupt -> `0`; 1 C3 + 1 L3 -> `75`; durable git-dir history; no clobber; `POST_SEAL_ESCAPE`/`LIVE_RUNTIME` preserved.
2. **AC-WT57-02**: `sql/06` 2x idempotent `:5442`, `v_defect_escape_scorecard`, 0 `HIGH` HL, fail-closed lesson guard & `--debt-inventory`.
3. **AC-WT57-03**: Always-On `<= 3500` tok via 1 SSOT fn; `find_session_transcript` blocks traversal/`:`; Watchdog -> `DEGRADED: TRANSCRIPT_UNBOUND`.
4. **AC-WT57-04**: `fmt`, `clippy -D warnings`, `nextest` (`T7`), `cargo-mutants` (`>= 85%`, 0 safety missed), `--sync --verify`, `--dbtest-verify`, `--audit-quality`, `--run-c3-review` (0% truncation, `APPROVED`), CI 3/3 GREEN.
