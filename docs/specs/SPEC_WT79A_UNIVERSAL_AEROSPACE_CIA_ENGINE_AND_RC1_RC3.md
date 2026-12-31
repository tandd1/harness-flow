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

# SPEC_WT79A — Universal Aerospace CIA Engine (Boundaries 1–2, VCRM Gates) & `RC-1..RC-3`

Plan: [`PLAN_WT79A`](../plans/PLAN_WT79A_UNIVERSAL_AEROSPACE_CIA_ENGINE_AND_RC1_RC3.md) | Base: `8432517` | `7` `.rs` files (`sqlparser = 0.55.0` ONLY in `nautilus-rust-harness`, `0` extra deps in `harness-core-pure`, `0` `unsafe`, all `.rs <= 2,500` prod LOC).

## Requirements (EARS)
- **REQ-WT79A-01 (Pure CIA Engine & `harness.architecture_columns` — `GAP-XM-01`, `GAP-DB-01`)**:
  - IN `crates/harness-core-pure/src/cia_engine.rs` (zero I/O, zero extra deps), define `ArchitectureColumn`, `CiaBoundary`, `CiaSeverity` (`Breaking`/`ContractSync`/`VerifyOnly`), `CiaStatus` (`Open`/`Verified`/`Waived`), `CiaChecklistItem`, `CiaReport`, bounded reverse-BFS `compute_cia_report` (`d=1`, `d=2`) classifying `out_of_scope_breaking` (Gate A) and `unresolved_blocking` (Gate B), and compact `render_vcrm_table` (`<= 15` rows).
  - IN `sql/08_unified_living_architecture_ssot.sql`, additively create `harness.architecture_columns` (`CREATE TABLE IF NOT EXISTS`, FK to `harness.architecture_nodes`, `idx_arch_columns_project_table`) without altering existing tables/views.
- **REQ-WT79A-02 (Boundary 1 Rust ICD Caller Graph — `GAP-XM-01`)**:
  - `cia_engine::parse_graphify_rust_call_edges` extracts deterministic `EdgeKind::Calls` between `rust:<rel>` code nodes (`calls|imports_from|depends_on|references`, `file_type=="code"`), failing closed on malformed JSON.
  - `cia_gate::extract_rust_sql_and_icd_edges` parses Rust via `syn::parse_file` + `Visit` to add `EdgeKind::Calls` (`crate::*`) and SQL string-literal `ReadsDb`/`WritesDb` edges (`SELECT`/`INSERT`/`UPDATE`/`DELETE`).
- **REQ-WT79A-03 (Boundary 2 SQL AST & Live `pg_depend` — `GAP-DB-02`, `GAP-DB-04`, `GAP-DB-06`)**:
  - `cia_gate::parse_sql_schema_with_sqlparser` (`sqlparser="0.55.0"`, `std`-only in `nautilus-rust-harness`) parses PostgreSQL DDL (`CREATE/ALTER/DROP TABLE/VIEW`, `MATERIALIZED VIEW`) into `ArchitectureNode`, `ArchitectureColumn`, `ForeignKey`, and `DependsOnView`.
  - `cia_gate::query_live_pg_depend_edges` queries live `pg_depend` view dependencies; `architecture_db_sync::build_architecture_ssot_upsert_sql` emits transactional idempotent upserts for `architecture_columns` alongside `architecture_nodes`/`architecture_edges`.
- **REQ-WT79A-04 (Aerospace VCRM CLI & Gates A/B — `GAP-XM-01`)**:
  - `--impact-check [--wt-id <WT>] [--paths a,b] [--json]` (via `lifecycle::try_handle_fast_cli_command` -> `cia_gate::try_handle_cia_cli`) prints the `<= 15`-row VCRM table and persists `docs/reports/cia_checklist_<wt>.json` when `--wt-id` is set.
  - Gate A (`lifecycle::run_preflight_wt`): fail closed `[CIA_SCOPE_INCOMPLETE]` if any `BREAKING` target impacted by `SPEC` `target_files` is outside `allowed_paths`.
  - Gate B (`git_worktree::evaluate_stage1_shift_left_halt_details` & `lifecycle::run_pre_sign_audit`): fail closed `[CIA_CHECKLIST_UNRESOLVED]` if any active-WT `BREAKING` item remains `OPEN`.
- **REQ-WT79A-05 (`RC-1` — Stage 1 Prod-Only `120 KB` Diff Cap)**: `git_worktree::stage1_live_prod_diff_bytes` splits per-file `.rs` diffs via `c3_evaluator::find_inline_cfg_test_line` + `split_rust_diff_prod_and_inline_tests` so ONLY prod diff bytes (`<= 122,880 B`) count, never inline `#[cfg(test)]` or `tests/`.
- **REQ-WT79A-06 (`RC-2` — Shared `probe_path_kind`)**: `architecture_db_sync::probe_path_kind` returns `PathProbeKind::{Missing,File,Dir,Other}` (`NotFound`/`NotADirectory` -> `Missing`, I/O errors -> `Err`), reused by `classify_optional_path_stat`, `git_worktree.rs`, and `cia_gate.rs`.
- **REQ-WT79A-07 (`RC-3` & CI Supply-Chain)**: Tighten `harness_flow_mutation_offload.yml` `mutate-shard.timeout-minutes` to `<= 20` (unit-tested); allow online crates.io cooldown lookup in `.github/workflows/harness_flow_ci.yml` (`--verify-supply-chain` without `--offline`) on ephemeral GHA runners while keeping 14d cooldown, 40-hex pins, and `cargo-deny`.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-approved Phase 2A (`WT-79A`) covering `GAP-XM-01`, `GAP-DB-01/02/04/06`, `RC-1..RC-3`, and GHA online supply-chain fix. | `RESOLVED` |
| 2. Bounds | `7` `.rs` (`<= 2,500` prod LOC each); VCRM `<= 15` rows; Stage 1 prod diff `<= 122,880 B`; `mutate-shard <= 20m`; `sqlparser 0.55.0` (`Apache-2.0`, `2025-03-05`, `std`-only). | `RESOLVED` |
| 3. Failure (IF) | Corrupt `graph.json`/SQL -> `Err`; Gate A -> `[CIA_SCOPE_INCOMPLETE]`; Gate B -> `[CIA_CHECKLIST_UNRESOLVED]`; I/O stat error -> `Err`. | `RESOLVED` |
| 4. Risk Boundary | Zero test/Vault/Red-Line weakening; `harness-core-pure` keeps 0 extra deps & 0 I/O. | `RESOLVED` |
| 5. Cross-Domain | Pure `D:\harness-flow` (`+0` LOC in `D:\nautilus-rust-v2`); additive PG `:5442` `harness.architecture_columns`. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT79A-01**: Unit tests cover positive & negative paths for `REQ-WT79A-01..07` (BFS `d=1/2`, Gate A/B, valid/corrupt `graph.json`, `sqlparser` DDL + invalid SQL, `syn` SQL/ICD edges, `RC-1` +50 KB inline test PASS vs >120 KB prod BLOCK, `RC-2` stat errors, `RC-3` `timeout-minutes <= 20`).
- **AC-BEHAVIOR-WT79A**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `harness-rust.cmd --sync --verify`, and `--dbtest-verify WT-79A` exit `0`.
