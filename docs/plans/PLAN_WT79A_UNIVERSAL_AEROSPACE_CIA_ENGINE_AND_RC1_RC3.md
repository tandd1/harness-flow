---
id: PLAN_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3
spec: SPEC_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3
milestone: WT-79A
status: IN_PROGRESS
created_at: 2026-12-31
updated_at: 2026-12-31
---

# PLAN_WT79A — Universal Aerospace CIA Engine (Boundaries 1–2, VCRM) & `RC-1..RC-3`

Spec: [`SPEC_WT79A`](../specs/SPEC_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3.md)

## Execution Steps
1. **Provision & Pre-Flight**: `--prepare-wt WT-79A --risk-lane high_risk --deps sqlparser`, place SPEC/PLAN, run `--preflight-wt WT-79A`.
2. **SQL & Deps (`REQ-WT79A-01/03/07`)**: Add `sqlparser 0.55.0` (`std`-only) ONLY to `nautilus-rust-harness`; add `harness.architecture_columns` to `sql/08` & PG `:5442`; tighten `mutate-shard.timeout-minutes` (`<=20`) in `harness_flow_mutation_offload.yml`; enable online `--verify-supply-chain` in `harness_flow_ci.yml`.
3. **Pure CIA Engine (`REQ-WT79A-01/02`)**: Implement `cia_engine.rs` (zero I/O, bounded reverse-BFS `d<=2`, `render_vcrm_table`, `parse_graphify_rust_call_edges`).
4. **CIA Gate & AST (`REQ-WT79A-02..04`)**: Implement `cia_gate.rs` (`sqlparser` DDL incl. PK/UNIQUE/CHECK/DROP MATVIEW & fail-closed unsupported ops, `syn` edges, `pg_depend`, `--impact-check`, Gates A & B).
5. **RC-1, RC-2 & Wiring (`REQ-WT79A-04..06`)**: Add `probe_path_kind` (`architecture_db_sync.rs`), prod-only 120KB `stage1_live_prod_diff_bytes` (`git_worktree.rs`), wire CLI & Gates A/B (`lifecycle.rs`).
6. **Verify & Seal**: Full `fmt`/`clippy`/`cargo test --workspace`/`--sync --verify`/`--dbtest-verify`, C3 Arbiter, GHA CI + Mutation Offload, `--close-prepare WT-79A`, Owner `\vault\sign WT-79A`, `--complete-seal WT-79A`.
