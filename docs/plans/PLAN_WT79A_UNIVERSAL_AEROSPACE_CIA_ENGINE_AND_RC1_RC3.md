---
id: PLAN_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3
spec: SPEC_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3
milestone: WT-79A
status: IN_PROGRESS
created_at: 2026-12-31
updated_at: 2026-12-31
---

# PLAN_WT79A — Universal Aerospace CIA Engine (Boundaries 1 & 2, VCRM Gates) & Root-Cause Fixes (`RC-1..RC-3`)

Spec: [`SPEC_WT79A`](../specs/SPEC_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3.md)

## Execution Steps
1. **Provision & Pre-Flight**:
   - Run `--prepare-wt WT-79A --risk-lane high_risk --deps sqlparser` from `D:\harness-flow`, move `SPEC_WT79A` and `PLAN_WT79A` into `.worktrees\wt79A-*`, and run `--preflight-wt WT-79A`.
2. **Additive SQL & Dependency Setup (`REQ-WT79A-01`, `REQ-WT79A-03`, `REQ-WT79A-07`)**:
   - Add `sqlparser = { version = "0.55.0", default-features = false, features = ["std"] }` to workspace `Cargo.toml` and ONLY `crates/nautilus-rust-harness/Cargo.toml` (keeping `harness-core-pure` zero extra deps).
   - Add idempotent `CREATE TABLE IF NOT EXISTS harness.architecture_columns` + index to `sql/08_unified_living_architecture_ssot.sql` and apply to PG `:5442`.
   - Tighten `jobs.mutate-shard.timeout-minutes` from `45` to `20` in `.github/workflows/harness_flow_mutation_offload.yml` (`RC-3`).
3. **Pure Zero-I/O CIA Engine (`REQ-WT79A-01`, `REQ-WT79A-02`)**:
   - Create `crates/harness-core-pure/src/cia_engine.rs` (`ArchitectureColumn`, `CiaBoundary`, `CiaSeverity`, `CiaStatus`, `CiaChecklistItem`, `CiaReport`, `compute_cia_report`, `render_vcrm_table`, `parse_graphify_rust_call_edges`) using strictly bounded iterators; export in `crates/harness-core-pure/src/lib.rs`.
4. **Imperative CIA Gate, `sqlparser` & `syn` Extractors (`REQ-WT79A-02..04`)**:
   - Create `crates/nautilus-rust-harness/src/cia_gate.rs` implementing `parse_sql_schema_with_sqlparser`, `extract_rust_sql_and_icd_edges`, `query_live_pg_depend_edges`, `build_architecture_columns_upsert_sql`, `run_cia_impact_check`, `try_handle_cia_cli`, `evaluate_preflight_cia_gate_a`, and `evaluate_stage1_cia_gate_b`; export in `crates/nautilus-rust-harness/src/lib.rs`.
5. **RC-1, RC-2 & Lifecycle Wiring (`REQ-WT79A-04..06`)**:
   - `architecture_db_sync.rs`: Add shared fail-closed `PathProbeKind` + `probe_path_kind` (`RC-2`), delegate `classify_optional_path_stat`, and wire column/edge extraction into `build_live_architecture_snapshot` & `build_architecture_ssot_upsert_sql`.
   - `git_worktree.rs`: Refactor `stage1_live_prod_diff_bytes` via `compute_live_prod_diff_bytes` reusing `c3_evaluator::split_rust_diff_prod_and_inline_tests` + `probe_path_kind` (`RC-1`), and call Stage 1 Gate B when applicable.
   - `lifecycle.rs`: Wire `--impact-check` into `try_handle_fast_cli_command`, Gate A into `run_preflight_wt`, and Gate B into `run_pre_sign_audit`.
6. **Tests, Self-Audit, C3, GHA Offload & Close-Prepare**:
   - Write comprehensive inline `#[cfg(test)]` suites covering all safety branches (for `--lib` mutation kill parity) and positive/negative cases for `REQ-WT79A-01..07`; verify total `crates/` diff `<= 100 KB` (under `NRH-2.0.12` 120 KB cap) and every `.rs` `<= 2,500` prod LOC.
   - Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--verify-supply-chain`, `--sync --verify`, `--dbtest-verify WT-79A`, rebuild `graphify-out`, `--audit-quality WT-79A --pre-c3-fast`, `--run-c3-review WT-79A`, push for GHA offload, `--audit-quality WT-79A`, `--close-prepare WT-79A`, and present `\vault\sign WT-79A`.
