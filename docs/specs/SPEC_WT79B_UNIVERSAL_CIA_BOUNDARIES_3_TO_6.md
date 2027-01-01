---
id: SPEC_WT79B_UNIVERSAL_CIA_BOUNDARIES_3_TO_6
module: nautilus_rust_harness
pillar: P1_GOVERNANCE_AND_ARCHITECTURE_SSOT
milestone: WT-79B
status: IN_PROGRESS
superseded_by: null
target_files:
  - crates/harness-core-pure/src/cia_engine.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/cia_boundary_adapters.rs
  - crates/nautilus-rust-harness/src/cia_gate.rs
  - crates/nautilus-rust-harness/src/architecture_db_sync.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - docs/specs/SPEC_WT79B_UNIVERSAL_CIA_BOUNDARIES_3_TO_6.md
  - docs/plans/PLAN_WT79B_UNIVERSAL_CIA_BOUNDARIES_3_TO_6.md
  - docs/traces/TRACE_WT79B.md
created_at: 2027-01-01
updated_at: 2027-01-01
commit_binding: 0f5495c
---

# SPEC_WT79B — Universal Aerospace CIA Boundaries 3–6 (Configs, `:8089`/Telegram, Wire/WAL/Redis, Doct SSOT)

Plan: [`PLAN_WT79B`](../plans/PLAN_WT79B_UNIVERSAL_CIA_BOUNDARIES_3_TO_6.md) | Base: `0f5495c` | `6` `.rs` (`0` SQL migrations, `0` new deps, `0` `unsafe`, `cia_boundary_adapters.rs <= 900` prod LOC, `doct_scanner.rs <= 10` added lines).

## Requirements (EARS)
- **REQ-WT79B-01 (Pure Boundary Classification — `cia_engine.rs`)**: Extend `compute_cia_report` edge classification (`ce`) so edges targeting `api8089:*` / `tg:*` classify as `CiaBoundary::ApiUi8089` (`Breaking` at `d=1`, `ContractSync` at `d=2`), `wire:*` / `wal:*` / `redis:*` as `CiaBoundary::WireContract` (`Breaking` at `d=1`, `ContractSync` at `d=2`), and `doct:*` / `NodeKind::SpecDoc` / `EdgeKind::Supersedes` as `CiaBoundary::DocSsot` (`ContractSync` at `d=1`, `VerifyOnly` at `d=2`), preserving 100% backward compatibility for Boundaries 1–2 and `compute_cia_report` signature.
- **REQ-WT79B-02 (Boundary 3 Config Schema Adapter — `cia_boundary_adapters.rs`)**: Discover `configs/**/*.{json,yaml,yml,toml}` via `probe_path_kind` (fail-closed on I/O error or non-directory `configs` or malformed `.json` config file), register `NodeKind::ConfigFile` (`cfg:<rel>`), and emit `EdgeKind::Configures` from Rust modules referencing config paths or unique config basenames. Include `configs/` in `compute_live_cia_diff_fingerprint` (`cia_gate.rs`).
- **REQ-WT79B-03 (Boundary 4 `:8089` HTTP/UI & Telegram Adapter — `cia_boundary_adapters.rs`)**: Extract HTTP `/api/...` route declarations and JS `fetch('/api/...')` / `fetch("/api/...")` / ``fetch(`/api/...`)`` consumers plus Telegram `sendMessage` / `telegram_routing.json` surfaces into `NodeKind::WorkflowFlow` nodes (`api8089:/api/<route>`, `tg:telegram_routing`) and `EdgeKind::Calls` edges so editing a handler or Telegram config surfaces every impacted UI/consumer module.
- **REQ-WT79B-04 (Boundary 5 Wire / WAL / Redis `:6389` Adapter — `cia_boundary_adapters.rs`)**: Extract Redis pubsub/stream channels (`XADD`, `XREAD`, `PUBLISH`, `SUBSCRIBE`) into `NodeKind::WorkflowFlow` (`StorageEngine::Redis6389`, `redis:<channel>`) and WAL / cross-crate `Serialize+Deserialize` wire DTO contracts (`wal:<name>`, `wire:<StructName>`) into `NodeKind::WorkflowFlow` nodes with producer/consumer `EdgeKind::Calls` edges.
- **REQ-WT79B-05 (Boundary 6 Doct `@pillar` / `@icd_layers` / `@q2_coupling` Parity — `cia_boundary_adapters.rs`, `doct_scanner.rs`)**: Add `validate_doct_coupling_metadata` (hooked via `<= 10` lines in `doct_scanner.rs`) verifying `@pillar` (`^P[1-6]_[A-Z0-9_]+$`), `@icd_layers` canonical 7-token whitelist (`L1_AST`, `L2_CONTAINER_ENV`, `L2_SUBPROCESS_CLI`, `L2_HOT_RELOAD`, `L3_DB_SCHEMA`, `L4_JSON_WIRE`, `L5_FAIL_CLOSED`), and concrete `crates/`/`configs/`/`sql/` file paths cited in `@q2_coupling` (fail-closed on missing files, skipping globs), plus emit `DocSsot` edges into the CIA graph.
- **REQ-WT79B-06 (Thin-Dispatcher Graph Wiring — `cia_gate.rs`, `architecture_db_sync.rs`, `lib.rs`)**: Export `pub mod cia_boundary_adapters;` in `lib.rs` and invoke `enrich_architecture_graph_with_boundaries_3_to_6` from `cia_gate.rs::lr` and `architecture_db_sync.rs` (3-line hooks each) with zero SQL schema changes (`sql/08` already supports all `NodeKind`/`EdgeKind`/`StorageEngine` values).

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-approved Option A (`debt_id=22`, `WT-79B`): Universal Aerospace CIA Boundaries 3–6 on `D:\harness-flow`. | `RESOLVED` |
| 2. Bounds | `6` `.rs` files (`<= 7`); `cia_boundary_adapters.rs <= 900` prod LOC; `doct_scanner.rs <= 10` added lines; live prod diff `<= 122,880 B`; `0` new deps; `0` SQL migrations. | `RESOLVED` |
| 3. Failure Behavior (IF) | Unreadable/non-dir `configs/`, malformed `.json` config, path traversal, or invalid `@pillar`/`@icd_layers`/dangling concrete `@q2_coupling` path -> fail-closed `Err` / blocking Doct directive. | `RESOLVED` |
| 4. Auth | Zero test/Vault/Red-Line weakening; `harness-core-pure` preserves 0 extra deps, 0 I/O, and identical public function signatures. | `RESOLVED` |
| 5. Cross-Domain Impact | Pure `D:\harness-flow` (`+0` LOC `nautilus-rust-v2`); reuses `sql/08` `NodeKind` (`ConfigFile`, `WorkflowFlow`, `SpecDoc`) & `EdgeKind` (`Configures`, `Calls`, `Supersedes`) with 0 DDL changes. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT79B-01**: Unit tests cover positive, negative, and boundary paths for `REQ-WT79B-01..06` (Boundary 3 malformed JSON + config-to-Rust `Configures` + `configs/` diff fingerprint invalidation; Boundary 4 `:8089` route-to-`fetch` + Telegram `telegram_routing.json`/`sendMessage`; Boundary 5 Redis `:6389` + WAL + Wire DTOs; Boundary 6 `@pillar`, `@icd_layers`, `@q2_coupling` valid & invalid/missing paths; `cia_engine` `ApiUi8089`/`WireContract`/`DocSsot` VCRM classification).
- **AC-BEHAVIOR-WT79B**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `--sync --verify` exit `0`.
