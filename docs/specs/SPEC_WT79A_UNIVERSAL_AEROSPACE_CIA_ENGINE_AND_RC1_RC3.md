---
id: SPEC_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3
module: nautilus_rust_harness
pillar: P1_GOVERNANCE_AND_ARCHITECTURE_SSOT
milestone: WT-79A
status: IN_PROGRESS
superseded_by: null
target_files:
  - Cargo.toml
  - Cargo.lock
  - crates/harness-core-pure/src/lib.rs
  - crates/harness-core-pure/src/cia_engine.rs
  - crates/nautilus-rust-harness/Cargo.toml
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/cia_gate.rs
  - crates/nautilus-rust-harness/src/architecture_db_sync.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - sql/08_unified_living_architecture_ssot.sql
  - .github/workflows/harness_flow_mutation_offload.yml
  - .github/workflows/harness_flow_ci.yml
  - docs/specs/SPEC_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3.md
  - docs/plans/PLAN_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3.md
  - docs/traces/TRACE_WT79A.md
created_at: 2026-12-31
updated_at: 2026-12-31
commit_binding: 8432517
---

# SPEC_WT79A — Universal Aerospace CIA Engine (Boundaries 1–2, VCRM) & `RC-1..RC-3`

Plan: [`PLAN_WT79A`](../plans/PLAN_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3.md) | Base: `8432517` | `7` `.rs` (`sqlparser 0.55.0` ONLY in `nautilus-rust-harness`, `0` extra deps in `harness-core-pure`, `0` `unsafe`, `.rs <= 2,500` prod LOC).

## Requirements (EARS)
- **REQ-WT79A-01 (Pure CIA & `architecture_columns` — `GAP-XM-01`/`DB-01`)**: `cia_engine.rs` defines `ArchitectureColumn`, `CiaBoundary`, `CiaSeverity`, `CiaStatus`, `CiaChecklistItem`, `CiaReport`, reverse-BFS `compute_cia_report` (`d<=2`), `render_vcrm_table` (`<=15` rows). `sql/08` additively creates `harness.architecture_columns` (FK `architecture_nodes`, `idx_arch_columns_project_table`).
- **REQ-WT79A-02 (Boundary 1 Rust ICD — `GAP-XM-01`)**: `parse_graphify_rust_call_edges` extracts `Calls` from `graph.json` (fail-closed on bad JSON); `extract_rust_sql_and_icd_edges` (`syn`) adds `crate::*` `Calls` and SQL literal `ReadsDb`/`WritesDb`.
- **REQ-WT79A-03 (Boundary 2 SQL AST & `pg_depend` — `GAP-DB-02/04/06`)**: `parse_sql_schema_with_sqlparser` (`sqlparser 0.55.0` `std`-only) parses PG DDL (`CREATE/ALTER/DROP TABLE/VIEW/MATVIEW`, table/col PK/FK/UNIQUE/CHECK; fail-closed on unsupported constraints/ALTER ops); `query_live_pg_depend_edges` reads `pg_depend`; `build_architecture_ssot_upsert_sql` transactionally upserts `architecture_columns`.
- **REQ-WT79A-04 (VCRM CLI & Gates A/B — `GAP-XM-01`)**: `--impact-check` runs `try_handle_cia_cli` (`<=15`-row VCRM + `cia_checklist_<wt>.json`); Gate A (`run_preflight_wt`) -> `[CIA_SCOPE_INCOMPLETE]`; Gate B (`Stage 1`/`run_pre_sign_audit`) -> `[CIA_CHECKLIST_UNRESOLVED]`.
- **REQ-WT79A-05 (`RC-1` Prod-Only `120KB` Cap)**: `stage1_live_prod_diff_bytes` splits per-file `.rs` diffs via `c3_evaluator` so ONLY prod bytes (`<=122,880 B`) count, never inline `#[cfg(test)]` or `tests/`.
- **REQ-WT79A-06 (`RC-2` `probe_path_kind`)**: `architecture_db_sync::probe_path_kind` classifies `NotFound`/`NotADirectory` -> `Missing`, I/O errors -> `Err`, reused by `git_worktree.rs` & `cia_gate.rs`.
- **REQ-WT79A-07 (`RC-3` & CI Supply-Chain)**: Tighten `harness_flow_mutation_offload.yml` `mutate-shard.timeout-minutes <= 20` (tested); allow online crates.io lookup in `harness_flow_ci.yml` (`--verify-supply-chain` without `--offline`) while keeping 14d cooldown, 40-hex pins, and `cargo-deny`.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-approved Phase 2A (`WT-79A`): `GAP-XM-01`, `GAP-DB-01/02/04/06`, `RC-1..RC-3`, GHA online supply-chain. | `RESOLVED` |
| 2. Bounds | `7` `.rs <= 2,500` LOC; VCRM `<= 15`; prod diff `<= 122,880 B`; `mutate-shard <= 20m`; `sqlparser 0.55.0` (`2025-03-05`, `std`-only). | `RESOLVED` |
| 3. Failure Behavior (IF) | Bad JSON/DDL/unsupported constraint or ALTER -> `Err`; Gate A -> `[CIA_SCOPE_INCOMPLETE]`; Gate B -> `[CIA_CHECKLIST_UNRESOLVED]`. | `RESOLVED` |
| 4. Auth | Zero test/Vault/Red-Line weakening; `harness-core-pure` keeps 0 extra deps & 0 I/O. | `RESOLVED` |
| 5. Cross-Domain Impact | Pure `D:\harness-flow` (`+0` LOC `nautilus-rust-v2`); additive PG `:5442` `harness.architecture_columns`. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT79A-01**: Unit tests cover positive & negative paths for `REQ-WT79A-01..07` (BFS `d=1/2`, Gate A/B, `graph.json`, `sqlparser` DDL + PK/UNIQUE/CHECK/unsupported constraints & ALTER ops, `syn` edges, `RC-1` +50KB inline tests PASS vs >120KB prod BLOCK, `RC-2`, `RC-3`).
- **AC-BEHAVIOR-WT79A**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, `--dbtest-verify WT-79A` exit `0`.
