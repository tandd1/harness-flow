---
id: PLAN_WT79B_UNIVERSAL_CIA_BOUNDARIES_3_TO_6
spec: SPEC_WT79B_UNIVERSAL_CIA_BOUNDARIES_3_TO_6
milestone: WT-79B
status: IN_PROGRESS
created_at: 2027-01-01
updated_at: 2027-01-01
---

# PLAN_WT79B — Universal Aerospace CIA Boundaries 3–6

Spec: [`SPEC_WT79B`](../specs/SPEC_WT79B_UNIVERSAL_CIA_BOUNDARIES_3_TO_6.md)

## Execution Steps
1. **Provision & Pre-Flight**: Run `--prepare-wt WT-79B --risk-lane high_risk --no-db-test --deps WT-79A` and `--preflight-wt WT-79B`.
2. **Pure Boundary Classifier (`REQ-WT79B-01`)**: Extend `cia_engine.rs::ce()` to map `api8089:`/`tg:` -> `ApiUi8089`, `wire:`/`wal:`/`redis:` -> `WireContract`, and `doct:`/`SpecDoc`/`Supersedes` -> `DocSsot`, with positive/negative unit tests.
3. **Boundary 3–6 Adapter (`REQ-WT79B-02..05`)**: Create `crates/nautilus-rust-harness/src/cia_boundary_adapters.rs` (`<= 900` prod LOC, 8 `@doct` tags) implementing Config Schema, `:8089` HTTP/UI & Telegram, Wire/WAL/Redis `:6389`, and `@pillar`/`@icd_layers`/`@q2_coupling` validators + graph enrichment + comprehensive unit tests.
4. **Thin-Dispatcher Wiring (`REQ-WT79B-02/05/06`)**: Export `cia_boundary_adapters` in `lib.rs`, wire 3-line hooks in `cia_gate.rs::lr` & `architecture_db_sync.rs`, include `configs/` in `compute_live_cia_diff_fingerprint`, and wire `<= 10` lines in `doct_scanner.rs`.
5. **Verify & Seal**: Full `fmt`/`clippy`/`cargo test --workspace`/`--verify-halt-gates`/`--sync --verify`, Graphify/CodeGraph sync, C3 Arbiter, GHA CI + Mutation Offload, `--close-prepare WT-79B`, Owner `\vault\sign WT-79B`, `--complete-seal WT-79B`.
