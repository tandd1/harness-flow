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

# SPEC_WT79A — Universal Aerospace CIA Engine (Boundaries 1 & 2, VCRM Gates) & Root-Cause Fixes (`RC-1..RC-3`)

Plan: [`PLAN_WT79A`](../plans/PLAN_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3.md) | Base: `8432517` | `7` `.rs` files (`sqlparser = 0.55.0` ONLY in `nautilus-rust-harness`, `0` extra deps in `harness-core-pure`, `0` `unsafe`, every `.rs` `<= 2,500` prod LOC).

## Requirements (EARS)
- **REQ-WT79A-01 (Pure CIA Engine & `harness.architecture_columns` SSOT — `GAP-XM-01`, `GAP-DB-01`)**:
  - IN `crates/harness-core-pure/src/cia_engine.rs` (zero I/O, zero extra deps), THE HARNESS SHALL define `ArchitectureColumn`, `CiaBoundary`, `CiaSeverity` (`Breaking`, `ContractSync`, `VerifyOnly`), `CiaStatus` (`Open`, `Verified`, `Waived`), `CiaChecklistItem`, and `CiaReport`, plus bounded-iterator reverse-BFS `compute_cia_report` (`d=1`, `d=2`) classifying `out_of_scope_breaking` (Gate A) and `unresolved_blocking` (Gate B), and compact VCRM renderer `render_vcrm_table` (`<= 15` rows).
  - IN `sql/08_unified_living_architecture_ssot.sql`, THE HARNESS SHALL additively create `harness.architecture_columns` (idempotent `CREATE TABLE IF NOT EXISTS` with FK to `harness.architecture_nodes` and `idx_arch_columns_project_table`) without altering any existing table or view.
- **REQ-WT79A-02 (Boundary 1 Rust ICD Caller Graph — `GAP-XM-01`)**:
  - WHEN `graphify-out/graph.json` exists, `cia_engine::parse_graphify_rust_call_edges` SHALL extract deterministic `EdgeKind::Calls` edges between active `rust:<rel>` code nodes (`relation` in `calls | imports_from | depends_on | references`, `file_type == "code"`), failing closed on malformed JSON.
  - IN `cia_gate::extract_rust_sql_and_icd_edges`, THE HARNESS SHALL parse Rust source files with `syn::parse_file` + `syn::visit::Visit` to supplement `EdgeKind::Calls` for `crate::*` imports and extract SQL-bearing string literals (`SELECT`/`INSERT`/`UPDATE`/`DELETE`) into `EdgeKind::ReadsDb` and `EdgeKind::WritesDb` edges.
- **REQ-WT79A-03 (Boundary 2 SQL AST & Live `pg_depend` — `GAP-DB-02`, `GAP-DB-04`, `GAP-DB-06`)**:
  - IN `cia_gate::parse_sql_schema_with_sqlparser` (using Owner-approved `sqlparser = "0.55.0"` with `default-features = false, features = ["std"]` in `nautilus-rust-harness` ONLY), THE HARNESS SHALL parse PostgreSQL DDL (`CREATE TABLE`, `ALTER TABLE ADD/DROP/ALTER COLUMN`, `CREATE [MATERIALIZED] VIEW AS SELECT`, `DROP TABLE/VIEW`) into `ArchitectureNode`, `ArchitectureColumn`, `EdgeKind::ForeignKey`, and `EdgeKind::DependsOnView` records.
  - IN `cia_gate::query_live_pg_depend_edges` and `architecture_db_sync::build_architecture_ssot_upsert_sql`, THE HARNESS SHALL support querying live PostgreSQL `pg_depend` view dependencies and emitting idempotent transactional upserts for `harness.architecture_columns` alongside `architecture_nodes` and `architecture_edges`.
- **REQ-WT79A-04 (Aerospace VCRM CLI & Gates A/B — `GAP-XM-01`)**:
  - WHEN `--impact-check [--wt-id <WT>] [--paths a,b] [--json]` is invoked via `lifecycle::try_handle_fast_cli_command`, IT SHALL run `cia_gate::try_handle_cia_cli`, emit the `<= 15`-row VCRM checklist (and persist `docs/reports/cia_checklist_<wt>.json` when `--wt-id` is supplied).
  - IN `lifecycle::run_preflight_wt` (Gate A), WHEN any `BREAKING` downstream target impacted by `SPEC` `target_files` falls outside `task_contract.json.allowed_paths`, IT SHALL fail closed with `[CIA_SCOPE_INCOMPLETE]`.
  - IN `git_worktree::evaluate_stage1_shift_left_halt_details` and `lifecycle::run_pre_sign_audit` (Gate B), WHEN an active `WT` has unresolved `OPEN` `BREAKING` items in its CIA report, IT SHALL fail closed with `[CIA_CHECKLIST_UNRESOLVED]`.
- **REQ-WT79A-05 (`RC-1` — Stage 1 Production-Only `120 KB` Diff Cap)**:
  - IN `git_worktree::stage1_live_prod_diff_bytes` (via `compute_live_prod_diff_bytes`), THE HARNESS SHALL split multi-file `git diff` chunks per `.rs` file and reuse `c3_evaluator::find_inline_cfg_test_line` + `c3_evaluator::split_rust_diff_prod_and_inline_tests` so ONLY production diff bytes (`<= 122,880 B`) count against the Stage 1 cap while inline `#[cfg(test)]` additions (e.g., `+50 KB` unit tests) and `tests/` files do NOT trigger `[C3_BUNDLE_PROD_TRUNCATED]`.
- **REQ-WT79A-06 (`RC-2` — Shared Fail-Closed `probe_path_kind` Helper)**:
  - IN `architecture_db_sync.rs`, THE HARNESS SHALL expose `PathProbeKind` (`Missing`, `File`, `Dir`, `Other`) and `probe_path_kind(path, err_code) -> Result<PathProbeKind>` classifying `ErrorKind::NotFound` and `ErrorKind::NotADirectory` (`ENOTDIR`) as `Ok(PathProbeKind::Missing)` while failing closed (`Err`) on permission/I/O errors, reused by `classify_optional_path_stat`, `git_worktree.rs`, and `cia_gate.rs`.
- **REQ-WT79A-07 (`RC-3` — GHA `mutate-shard` `timeout-minutes: 20` & Invariant Test)**:
  - IN `.github/workflows/harness_flow_mutation_offload.yml`, THE HARNESS SHALL tighten `jobs.mutate-shard.timeout-minutes` from `45` to `20`, protected by an automated unit test verifying `timeout-minutes <= 20` on `mutate-shard`.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-approved `NRH-2.0.14` Phase 2A (`WT-79A`) per `HARNESS_CLOSED_LOOP_LEARNING_AND_DB_IMPACT_PLAN.md` covering `GAP-XM-01`, `GAP-DB-01/02/04/06`, and `RC-1..RC-3`. | `RESOLVED` |
| 2. Units & Bounds | `7` `.rs` files (`<= 7` blast radius); every `.rs` `<= 2,500` prod LOC; VCRM output `<= 15` rows; Stage 1 prod diff cap `<= 122,880 B`; `mutate-shard` `timeout-minutes <= 20`; `sqlparser = "0.55.0"` (`Apache-2.0`, published `2025-03-05`, >14d cooldown, `std`-only) in `nautilus-rust-harness` only. | `RESOLVED` |
| 3. Failure Behavior (IF) | Corrupt `graphify-out/graph.json` -> `Err`; `BREAKING` target outside `allowed_paths` -> `[CIA_SCOPE_INCOMPLETE]`; unresolved `OPEN` `BREAKING` CIA item -> `[CIA_CHECKLIST_UNRESOLVED]`; non-`NotFound`/`ENOTDIR` `fs::metadata` error -> `Err`; `sqlparser` invalid DDL -> `Err`. | `RESOLVED` |
| 4. Auth / Risk Boundary | Zero weakening of existing tests, `sql/08` legacy tables/views, Vault signing, Red Line #1/#2, or MakerChecker gates; `harness-core-pure` keeps zero extra deps and zero I/O. | `RESOLVED` |
| 5. Cross-Domain Impact | Pure `D:\harness-flow` changes (`+0` LOC in `D:\nautilus-rust-v2`); additive `harness.architecture_columns` table applied idempotently to PG `:5442`. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT79A-01**: Unit tests cover positive + negative paths for `REQ-WT79A-01`..`REQ-WT79A-07` (reverse BFS `d=1`/`d=2`, Gate A `[CIA_SCOPE_INCOMPLETE]`, Gate B `[CIA_CHECKLIST_UNRESOLVED]`, `graphify` JSON valid + corrupt, `sqlparser` `CREATE TABLE`/`ALTER TABLE`/`CREATE VIEW`/`DROP` + invalid SQL fail-closed, `syn` Rust SQL read/write + `use crate::` edges, `RC-1` +50 KB inline `#[cfg(test)]` PASS vs >120 KB prod BLOCK, `RC-2` `NotFound`/`ENOTDIR`/`File`/`Dir`/error, `RC-3` YAML `timeout-minutes <= 20`).
- **AC-BEHAVIOR-WT79A**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `harness-rust.cmd --sync --verify`, and `harness-rust.cmd --dbtest-verify WT-79A` exit `0`.
