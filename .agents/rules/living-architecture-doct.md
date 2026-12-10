---
trigger: always_on
description: Living Architecture Doct Atlas, 6-Stage Flow (G-1..G-6), 8 @doct tags, 7-Domain Pure-Rust Acceptance Matrix, and Progressive Disclosure.
---

# Living Architecture Doct Governance (`living-architecture-doct.md`)

Always-On rule for **`D:\nautilus-rust-v2`** and **`D:\harness-flow`**.

## 1. 6-Stage Lifecycle (`G-1..G-6`) & Pre-Edit Lookup
Follow `G-1 DISCOVER -> G-2 SPECIFY -> G-3 PLAN -> OWNER GATE APPROVE -> G-4 IMPLEMENT -> G-5 VERIFY -> G-6 CLOSE`. Separate read-only `Discovery Scope` from `Approved Mutation Scope` (`allowed_paths`); mark unmeasured claims `NOT_OBSERVED`.
Before editing, inspect:
1. `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` & `living_atlas_status.json`
2. `docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md` & target `dossiers/<MODULE>_DOSSIER.md`
3. **Tool Separation**: `cargo check` (L1 AST), `codegraph explore` (call-paths), `graphify` (module deps), `harness-rust.cmd --sync --verify` (8 `@doct` tags, links, token budget). If `d=1 WILL BREAK`, **HALT** for Owner.

## 2. Mandatory 8-Tag `@doct` Header (`crates/*/src/*.rs`)
```rust
//! @module: <CRATE_ENUM>
//! @pillar: <P1..P6_ENUM>
//! @icd_layers: <L1_AST, L2_*, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED>
//! @python_origin: <Legacy path in D:\nautilus-v2 or N/A (Pure-Rust)>
//! @q1_owner: <Ownership & role>
//! @q2_coupling: <Upstream callers -> Downstream crates/SQL/configs>
//! @q3_bounds: <Physical units, [min, max], Fail-Closed behavior>
//! @q4_test: <Protecting #[test] path & function name>
```
Run `D:\harness-flow\harness-rust.cmd --sync --verify` post-edit to resolve `[MISSING_DOCT_HEADER_TAGS]`, `[UNDOCUMENTED_SYMBOL]`, and `[BROKEN_FILE_LINK]`.

## 3. 7-Domain Acceptance Matrix (Pure-Rust)
| Domain | Mandatory Verification | Pass Criterion |
| :--- | :--- | :--- |
| 1. Behavioral Logic / 2. Bug Fix | `cargo test -p <crate>` (unit + regression) | Exit 0, 100% pass |
| 3. API & Wire | Contract & route tests (`shared_observability_http`) | Schema parity 100% |
| 4. Database / SQL | `psql` metadata + read-back check (`:5442`/`:5443`) | Clean schema & read-back |
| 5. Dashboard / UI | Zero-slop HTML render test + `:8089` verification | 0 stub/mock slop, valid DOM |
| 6. Architecture / Config | `harness-rust.cmd --sync --verify` | 0 broken links, 0 taxonomy violations |
| 7. Governance / Rules | Always-On `<= 8,000` tokens, Skills `<= 150` lines | Self-audit PASS |

## 4. Progressive Disclosure (`G-1..G-6`)
- `G-1`: `task_contract.json`, CodeGraph/Graphify | `G-2/G-3`: `SPEC`/`PLAN`, atlas status, outlines | `G-4`: `allowed_paths` files only | `G-5`: tests + `clippy` + `--sync --verify` | `G-6`: `TRACE_WT*.md`, `--audit-quality`, `--close-prepare`.
