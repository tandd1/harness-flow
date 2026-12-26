---
id: PLAN_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE
spec_id: SPEC_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE
module: nautilus_rust_harness
milestone: WT-75A
status: READY_FOR_WT75A
created_at: 2026-12-26
updated_at: 2026-12-26
---

# PLAN_WT75A — Unified Living Architecture SSOT Core: SQL `08`, Pure Engine, DB Sync, Fail-Closed 4-Marker Atlas & Project-Scoped Archify (`NRH-2.1.0` Micro-WT 1/2)

- **1:1 Authoritative Specification**: [`SPEC_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE.md`](../specs/SPEC_WT75A_UNIFIED_LIVING_ARCHITECTURE_SSOT_CORE.md)
- **Allowed Paths**: `task_contract.json`, `crates/**`, `docs/**`, `sql/**`, `configs/gates/ast_rules/**`

---

## 1. Work Packages (`WP-75A.1` .. `WP-75A.4`)

### `WP-75A.1` — Multi-Project & Architecture SSOT Migration (`sql/08_unified_living_architecture_ssot.sql`)
1. Author idempotent `sql/08_unified_living_architecture_ssot.sql` creating `harness.project_registry` (`VARCHAR(32)`), seeding `'harness-flow'`, `'nautilus-rust-v2'`, `'shared'`, dropping the 8 live-verified `*_project_id_check` constraints, attaching `FK -> harness.project_registry(project_id)`, creating `harness.architecture_nodes` (15 cols + `L5_FAIL_CLOSED` `retired_wt` `CHECK`) and `harness.architecture_edges` (7 cols), and creating views `harness.v_archived_tombstones` and `harness.v_hsm8_stale_lesson_candidates`.
2. Apply `sql/08_unified_living_architecture_ssot.sql` twice idempotently on PostgreSQL `:5442` and verify via `D:\harness-flow\harness-rust.cmd --dbtest-verify WT-75A`.

### `WP-75A.2` — Pure Zero-I/O Architecture SSOT Engine (`crates/harness-core-pure/src/architecture_ssot.rs`)
1. Implement typed SSOT domain models (`NodeKind`, `NodeStatus`, `StorageEngine`, `EdgeKind`, `ArchitectureNode`, `ArchitectureEdge`, `ArchitectureSnapshot`, `ArchivedTombstoneRecord`, `GraphFreshnessSummary`, `AtlasMetaSummary`, `DataflowGraphModel`).
2. Implement recursive SQL DDL + `-- @archived(...)` parser, `@doct` lifecycle parser, snapshot diff (`DROPPED`), dynamic `flowchart TD` Mermaid generator (`<= 42` char labels, `< 5 KB`), fail-closed 4-marker Atlas block replacer/renderers, deterministic `compute_fnv1a64_hex` + `compute_canonical_json_hash`, Graphify commit parser, and project-scoped Archify Data-Flow model builder.
3. Add table-driven unit tests covering `FM-1..FM-6` (missing markers/fields, empty/corrupt SQL/annotations, cross-repo identity isolation, deterministic canonical hashing, path traversal containment, and Mermaid label/size bounds).

### `WP-75A.3` — Dual-Mode DB Sync, Fail-Closed 4-Marker Atlas, Clean Archify & Shim Removal
1. Create `crates/nautilus-rust-harness/src/architecture_db_sync.rs` implementing snapshot construction, dual-mode `StateBackend::Postgres` (using existing `PgExecutor` with `0` edits to `pg_store.rs`) + `StateBackend::FileOnly` (`living_architecture_tombstones.json`), and pure-Rust CodeGraph/Graphify freshness inspection.
2. Update `doct_scanner.rs` (net negative prod lines) to delegate topology Mermaid rendering to `architecture_ssot`, enforce fail-closed 4-marker replacement on `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, wire `architecture_db_sync` during `--sync`, and populate additive `#[serde(default)]` fields on `LivingAtlasStatusReport` (updating the 2 test struct literals in `lifecycle.rs` per `RC-0A`).
3. Update `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` with all 4 mandatory auto-block markers (`META`, `MINDMAP-AS-CODE`, `DOCT-INVENTORY`, `ARCHIVE-TOMBSTONE`).
4. Update `archify_html_compiler.rs` (net negative prod lines) to render `living_architecture_dataflow.html` dynamically from actual `rust_records`, `cfg_files`, and `sql_files` (`0` hardcoded `nautilus-rust-v2` nodes).
5. Delete obsolete 1-release bootstrap shim `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml`.
6. Add Real-Boundary unit/integration tests covering `run_doct_sync_and_verify` fail-closed missing-marker rejection, dual-mode `FileOnly` tombstone JSON emission, and `render_archify_dataflow_html` zero cross-repo leak.

### `WP-75A.4` — Full Verification, Mutation, C3 Review & Pre-Sign Closeout
1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`.
2. Run `--sync --verify`, `--verify-halt-gates`, `--dbtest-verify WT-75A`, `--audit-quality WT-75A`, `--run-c3-review WT-75A`, and `--close-prepare WT-75A`, then halt at `[AWAITING_OWNER_APPROVAL]` for Owner `\vault\sign WT-75A`.

---

## Impact Analysis

- **Blast Radius**: `1` SQL migration (`sql/08`), `2` new focused Rust modules (`architecture_ssot.rs`, `architecture_db_sync.rs`), `5` touched Rust files (`harness-core-pure/lib.rs`, `nautilus-rust-harness/lib.rs`, `doct_scanner.rs`, `archify_html_compiler.rs`, `lifecycle.rs` test-only), `1` Atlas Markdown file, and `1` deleted bootstrap YAML shim (`0` edits to `pg_store.rs`, `universal_gates.rs`, `mutation_freeze_gate.rs`).
- **Line Budget (`T7 <= 2,500` Prod Lines)**:
  - `crates/harness-core-pure/src/architecture_ssot.rs`: `0 -> ~650` (`26%`)
  - `crates/nautilus-rust-harness/src/architecture_db_sync.rs`: `0 -> ~450` (`18%`)
  - `crates/nautilus-rust-harness/src/doct_scanner.rs`: `2,448 -> ~2,415` (net negative)
  - `crates/nautilus-rust-harness/src/archify_html_compiler.rs`: `1,956 -> ~1,850` (net negative)
  - `crates/nautilus-rust-harness/src/lifecycle.rs`: `2,111 -> 2,111` (`0` prod delta; test literals only)
- **STPA Fail-Closed Hazards (`FM-1..FM-6`)**:
  - `FM-1`: Missing Atlas marker or missing `retired_wt` on non-active node -> `Err` / SQL `CHECK` rejection.
  - `FM-2`: Malformed `-- @archived(...)` or empty SQL/UTF-8 -> `Err` rejection.
  - `FM-3`: Cross-repo `nautilus-rust-v2` nodes leaking into `harness-flow` `dataflow.html` -> eliminated by dynamic project-scoped graph builder.
  - `FM-4`: Contract/config drift on resume -> deterministic `compute_config_pin_fnv1a64` + `verify_monotonic_budget` foundation ready for `WT-75B` wiring.
  - `FM-5`: Path traversal (`..`) in SQL/source paths -> rejected fail-closed before node key construction.
  - `FM-6`: Silent bypass when PG `:5442` unavailable -> explicit `StateBackend::Postgres` fail-closed vs `StateBackend::FileOnly` deterministic fallback.
- **Rollback Strategy**: Isolated worktree `feat/wt75A-task`; SQL `08` is strictly additive (`3` new tables + `2` new views) and preserves all existing 17 tables, 5 views, and 3 seeded project IDs.

---

## 2. Acceptance Verification

```powershell
$env:CARGO_BUILD_JOBS='4'; $env:NEXTEST_TEST_THREADS='4'
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS='-D warnings'; cargo doc --no-deps --workspace
cargo nextest run --workspace --profile ci
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root D:\harness-flow\.worktrees\wt75A-task
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root D:\harness-flow\.worktrees\wt75A-task
D:\harness-flow\harness-rust.cmd --dbtest-verify WT-75A --repo-root D:\harness-flow\.worktrees\wt75A-task
D:\harness-flow\harness-rust.cmd --audit-quality WT-75A --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --run-c3-review WT-75A --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-75A --repo-root D:\harness-flow
```
