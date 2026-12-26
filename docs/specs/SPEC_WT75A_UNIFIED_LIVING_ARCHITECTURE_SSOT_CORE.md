---
id: SPEC_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE
module: nautilus_rust_harness
pillar: P1_DATABASE_SCHEMA_AND_STORAGE
milestone: WT-75A
status: READY_FOR_WT75A
superseded_by: null
approved_ssot_version_bumps:
  - from: "configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml"
    to: ".agents/ast_rules/no_silent_ok_unwrap_or_default.yml"
target_files:
  - sql/08_unified_living_architecture_ssot.sql
  - crates/harness-core-pure/src/lib.rs
  - crates/harness-core-pure/src/architecture_ssot.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/architecture_db_sync.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/archify_html_compiler.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml
  - docs/specs/SPEC_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE.md
  - docs/plans/PLAN_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE.md
created_at: 2026-12-26
updated_at: 2026-12-26
commit_binding: ade09ca
---

# SPEC_WT75A — Unified Living Architecture SSOT Core: SQL `08`, Pure Engine, DB Sync, Fail-Closed 4-Marker Atlas & Project-Scoped Archify (`NRH-2.1.0` Micro-WT 1/2)

- **1:1 Implementation Plan**: [`PLAN_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE.md`](../plans/PLAN_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE.md)
- **Baseline**: `D:\harness-flow` `main` (`ade09ca`, `NRH-2.0.10`).
- **Two-Stage Split (Owner-Approved)**: Phase 1 of Unified Living Architecture SSOT (`SPEC_PLAN_UNIFIED_LIVING_SSOT.md` v2.2) is split into 2 micro-WTs for fast diff mutation & C3 verification:
  - **`WT-75A` (this WT)**: `WP-1` (SQL `08` Multi-Project & Architecture SSOT) + `WP-2` (Pure zero-I/O `architecture_ssot.rs` engine) + `WP-3` (`architecture_db_sync.rs` dual-mode PG `:5442` / `FileOnly`, Fail-Closed 4-marker `Atlas.md`, clean project-scoped `archify_html_compiler.rs`, CodeGraph/Graphify freshness, deletion of obsolete `NRH-2.0.9 -> NRH-2.0.10` bootstrap shim `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml`).
  - **`WT-75B` (next WT)**: `WP-4` (HSM8 Tombstone prune/JIT guard + `Anti-Resurrection Gate` in `ast_policy_gate.rs`) + `WP-5` (NOCA `config_pin_hash`/`monotonic_budget`, C3 raw `observation_id`, 5-Section Handoff, `--init-project`).

---

## 1. Problem Statement & Live-Measured Root Causes

1. **Hardcoded 3-Project DB Ceiling (`PG :5442`)**: Eight tables in schema `harness` (`defect_registry`, `known_tech_debt`, `lessons_learned`, `otel_trace_summaries`, `security_audit_events`, `session_handovers`, `task_execution_ledger`, `worktree_cards`) enforce `CHECK (project_id IN ('harness-flow','nautilus-rust-v2','shared'))`, blocking onboarding of any 3rd project without DDL edits.
2. **No Authoritative Code + DB + Archive Lifecycle Graph**: SQL schemas are only counted (`sql_files.len()`), and `_sql_files` is unused in `archify_html_compiler.rs`. Neither PostgreSQL `:5442` nor local fallback stores `ACTIVE / ARCHIVED / SUPERSEDED / DROPPED` tombstones across Rust modules, PG `:5442`, and TimescaleDB `:5443`.
3. **Silent Markdown Atlas Drift**: `replace_auto_block_in_file` in `doct_scanner.rs` silently returns `Ok(false)` when markers are missing. As a result, `D:\harness-flow\docs\architecture\00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` froze and missed newly added `.rs` files while `build_master_topology_mermaid` returned hardcoded static `flowchart LR` strings.
4. **Cross-Repo Contamination in Archify HTML**: `render_archify_dataflow_html` hardcodes 15 `nautilus-rust-v2` nodes (`configs/symbols/`, `module-c-learning`, `03_hsm8_learning.sql`, `sql_ts1`) even when rendering `D:\harness-flow\docs\reports\living_architecture_dataflow.html`.
5. **Obsolete 1-Release Bootstrap Shim**: `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml` was retained strictly for the `NRH-2.0.9 -> NRH-2.0.10` cutover (`SPEC_WT74B`) and is now superseded by `.agents/ast_rules/no_silent_ok_unwrap_or_default.yml`.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT75A-01` — Minimal Idempotent SQL SSOT (`sql/08_unified_living_architecture_ssot.sql`)**:
   - Create strictly **3 tables + 2 views** in schema `harness` (zero changes to existing 17 tables' columns or 5 existing views; zero `ALTER COLUMN project_id TYPE` to avoid PostgreSQL `0A000` view dependency errors):
     - `harness.project_registry` (`5` cols: `project_id VARCHAR(32) PRIMARY KEY CHECK (project_id ~ '^[a-z0-9][a-z0-9_-]{1,31}$')`, `language_stack`, `status`, `last_synced_sha`, `updated_at`). Seed `'harness-flow'`, `'nautilus-rust-v2'`, `'shared'` idempotently before dropping the 8 verified `*_project_id_check` constraints and attaching `FOREIGN KEY (project_id) REFERENCES harness.project_registry(project_id)`.
     - `harness.architecture_nodes` (`15` cols: PK `(project_id, node_key)`, `node_kind`, `storage_engine`, `pillar`, `source_path`, `status`, `introduced_wt`, `retired_wt`, `superseded_by_key`, `archive_reason`, `source_hash`, `last_commit_sha`, `metadata JSONB`, `updated_at`, plus `L5_FAIL_CLOSED` `CHECK (status = 'ACTIVE' OR (retired_wt IS NOT NULL AND length(trim(retired_wt)) > 0))`).
     - `harness.architecture_edges` (`7` cols: PK `(project_id, from_node_key, to_node_key, edge_kind)`, `evidence_path`, `last_commit_sha`, `is_active`).
     - `harness.v_archived_tombstones`: retired/archived/superseded/dropped nodes joined to `superseded_by_key` replacement path.
     - `harness.v_hsm8_stale_lesson_candidates`: cross-join of `harness.lessons_learned` (`validity_state = 'VALID'`) against non-active `harness.architecture_nodes` via `source_anchors` matching `source_path`, `node_key`, or short object name (covering both `ENGINEERING` and `QUANT_STRATEGY`).

2. **`REQ-WT75A-02` — Pure Zero-I/O Architecture SSOT Engine (`crates/harness-core-pure/src/architecture_ssot.rs`)**:
   - Strictly zero I/O and zero new external dependencies (`std`, `serde`, `serde_json` only).
   - Typed enums mirroring SQL `CHECK` constraints 1:1: `NodeKind`, `NodeStatus`, `StorageEngine`, `EdgeKind`, plus `ArchitectureNode`, `ArchitectureEdge`, `ArchitectureSnapshot`, `ArchivedTombstoneRecord`, `GraphFreshnessSummary`, `AtlasMetaSummary`, `DataflowGraphModel`.
   - Recursive SQL DDL & `-- @archived(...)` parser (`parse_sql_ddl_and_archived_annotations`): extracts `CREATE [OR REPLACE] [TEMP] TABLE|VIEW|MATERIALIZED VIEW`, `DROP TABLE|VIEW|MATERIALIZED VIEW`, and `-- @archived(wt=..., replaced_by=..., reason=...)`; assigns `storage_engine` (`timescale_5443` vs `postgres_5442`); fails closed (`FM-1`/`FM-2`) on empty SQL path, invalid/malformed `@archived(...)`, or non-active status missing `retired_wt`.
   - `@doct` lifecycle parser (`parse_doct_lifecycle_metadata`) enforcing `status != Active => retired_wt` non-empty.
   - Snapshot diff (`diff_architecture_snapshots`) promoting disappeared active nodes to `DROPPED` with mandatory `retired_wt`.
   - Dynamic Mermaid `flowchart TD` generator (`render_topology_mermaid_td`): renders active subgraphs and `SG_ARCHIVED` from snapshot nodes/edges; enforces sanitized labels `<= 42` chars, `< 160` cols per line, and `< 5 KB` total.
   - Fail-closed 4-marker Atlas helpers (`ATLAS_MANDATORY_MARKERS`: `META`, `MINDMAP-AS-CODE`, `DOCT-INVENTORY`, `ARCHIVE-TOMBSTONE`; `replace_required_auto_block` returning `Err([MISSING_ATLAS_MARKER])` on missing or inverted markers; `render_atlas_meta_block`, `render_atlas_tombstone_table`).
   - Deterministic `compute_ssot_fnv1a64_hex` & `compute_canonical_json_hash` (canonical sorted-key JSON + FNV-1a64 used for `source_hash`/`snapshot_hash`, and reused for `config_pin_hash` in `WT-75B`) and Graphify `Built from commit:` parser (`parse_graphify_built_commit`).
   - Dynamic project-scoped Archify Data-Flow graph builder (`build_project_dataflow_graph`) ensuring `FM-3` identity isolation (`0` cross-repo hardcoded nodes).

3. **`REQ-WT75A-03` — Dual-Mode DB Sync, Fail-Closed Atlas, Clean Archify & Shim Removal (`architecture_db_sync.rs`, `doct_scanner.rs`, `archify_html_compiler.rs`, `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `configs/gates/ast_rules/`)**:
   - Create `crates/nautilus-rust-harness/src/architecture_db_sync.rs` (`<= 550` prod lines) with:
     - Snapshot builder combining scanned `.rs` Doct records, recursive `sql/**/*.sql` DDL/tombstones, and `configs/**`.
     - Dual-mode sync: `StateBackend::Postgres` executes idempotent SQL upsert against PG `:5442` via existing `PgExecutor` (`0` edits to `pg_store.rs`) and writes derived `docs/architecture/living_architecture_tombstones.json`; `StateBackend::FileOnly` writes deterministic `living_architecture_tombstones.json` without touching live PostgreSQL.
     - Pure-Rust Graph freshness reader inspecting `.codegraph/codegraph.db` and `graphify-out/GRAPH_REPORT.md` vs `HEAD` commit SHA.
   - Update `doct_scanner.rs` (net negative prod lines, staying well below `2,500`):
     - Delegate `build_master_topology_mermaid` to `architecture_ssot` (`flowchart TD`, keeping `SG_CONTAINERS`/`SG_CRATES` invariant for `nautilus-rust-v2`).
     - Enforce all **4 mandatory markers** (`META`, `MINDMAP-AS-CODE`, `DOCT-INVENTORY`, `ARCHIVE-TOMBSTONE`) fail-closed (`Err`) on `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` during `--sync`.
     - Add additive `#[serde(default)]` fields (`atlas_commit_sha`, `codegraph_fresh`, `graphify_commit_sha`, `active_db_objects_count`, `archived_tombstones_count`) to `LivingAtlasStatusReport`.
     - Populate `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` in `D:\harness-flow` with all 4 markers so `--sync --verify` renders 100% of scanned `.rs` files (`<= 48,000 B`).
   - Update `archify_html_compiler.rs` (net negative prod lines):
     - Replace the 15 hardcoded `nautilus-rust-v2` nodes in `render_archify_dataflow_html` with dynamic project-scoped graph built from actual `rust_records`, `cfg_files`, and `sql_files` so `D:\harness-flow\docs\reports\living_architecture_dataflow.html` contains `0` `nautilus-rust-v2` nodes (`03_hsm8_learning.sql`, `module-c-learning`, etc.).
   - Delete obsolete `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml` transition shim now that `NRH-2.0.10` is active on `.agents/ast_rules/`.

---

## 3. Acceptance Criteria

- **`AC-WT75A-01`**: `sql/08_unified_living_architecture_ssot.sql` applies idempotently on PostgreSQL `:5442` twice in a row with zero errors; `--dbtest-verify WT-75A` passes verifying all 3 new tables (`project_registry`, `architecture_nodes`, `architecture_edges`) + 2 new views (`v_archived_tombstones`, `v_hsm8_stale_lesson_candidates`) + 6 existing harness objects; all 8 hardcoded `*_project_id_check` constraints are replaced by FKs without modifying any of the 5 pre-existing views.
- **`AC-WT75A-02`**: `crates/harness-core-pure/src/architecture_ssot.rs` passes comprehensive `FM-1..FM-6` table-driven unit tests and `>= 85%` diff mutation kill (`0` safety-branch missed).
- **`AC-WT75A-03`**: `run_doct_sync_and_verify` fails closed (`Err`) if any of the 4 mandatory markers is missing from `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`; `--sync --verify` on `D:\harness-flow` updates all 4 markers cleanly (`<= 48,000 B`), writes `living_architecture_tombstones.json`, records Graph freshness in `living_atlas_status.json`, and emits `living_architecture_dataflow.html` with `0` `nautilus-rust-v2` hardcoded nodes.
- **`AC-WT75A-04`**: `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml` is removed while `.agents/ast_rules/no_silent_ok_unwrap_or_default.yml` remains active and verified.
- **`AC-WT75A-05`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`, `--sync --verify`, `--verify-halt-gates`, `--dbtest-verify WT-75A`, `--audit-quality WT-75A`, and C3 review all pass with zero regressions and every module strictly `<= 2,500` production lines (`T7`).

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner approved splitting `SPEC_PLAN_UNIFIED_LIVING_SSOT.md` v2.2 Phase 1 on `D:\harness-flow` into 2 micro-WTs (`WT-75A` -> `WT-75B`) after `NRH-2.0.10` cutover (`ade09ca`). | `RESOLVED` |
| **2. Units & Bounds** | `7` Rust source files touched/added (`architecture_ssot.rs`, `harness-core-pure/lib.rs`, `architecture_db_sync.rs`, `nautilus-rust-harness/lib.rs`, `doct_scanner.rs`, `archify_html_compiler.rs`, `lifecycle.rs` test-only literal update); `1` SQL migration (`sql/08`); `0` new external crates; `0` edits to `pg_store.rs`/`universal_gates.rs`/`mutation_freeze_gate.rs`; every module `<= 2,500` prod lines; `Atlas.md <= 48,000 B`; Mermaid labels `<= 42` chars & `< 5 KB`. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Missing/inverted marker among the 4 Atlas markers -> `Err` Fail-Closed; non-active node without `retired_wt` -> SQL `CHECK` & Rust `Err` Fail-Closed; malformed `-- @archived(...)` -> `Err`; cross-repo node leak -> prevented by `project_id` scoping; `FileOnly` mode operates deterministically without live PG `:5442`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` lane (`sql/**`, `crates/**`, `docs/**`, `configs/gates/ast_rules/**`); requires `--dbtest-verify WT-75A`, `--audit-quality WT-75A`, independent C3 review, and Owner 2PC `\vault\sign WT-75A`. No release binary build (`NRH-2.1.0` happens only after `WT-75B` seals and with explicit Owner command). | `RESOLVED` |
| **5. Cross-Domain Impact** | Keeping `project_registry.project_id` as `VARCHAR(32)` preserves 100% of existing 17 tables & 5 views; additive `#[serde(default)]` fields on `LivingAtlasStatusReport` preserve backward JSON compatibility with `D:\nautilus-rust-v2` and prior receipts. | `RESOLVED` |
