---
trigger: always_on
description: Living Architecture Doct G-1..G-6 lifecycle, 8 @doct tags, and 7-domain acceptance matrix.
---

# Living Architecture Doct Governance (`living-architecture-doct.md`)

## 1. Lifecycle & Pre-Edit Checks
Follow `G-1 DISCOVER -> G-2 SPECIFY -> G-3 PLAN -> OWNER APPROVE -> G-4 IMPLEMENT -> G-5 VERIFY -> G-6 CLOSE`. Separate read-only Discovery from `allowed_paths`; mark unmeasured facts `NOT_OBSERVED`.
Verify before editing: `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `living_atlas_status.json`, `codegraph explore`, `graphify`, and `harness-rust.cmd --sync --verify`. HALT on `d=1 WILL BREAK`.

## 2. Mandatory 8-Tag `@doct` Header (`crates/*/src/*.rs`)
Every Rust module requires `@module`, `@pillar` (`P1..P6`), `@icd_layers` (`L1..L5`), `@python_origin`, `@q1_owner`, `@q2_coupling`, `@q3_bounds`, and `@q4_test`.

## 3. 7-Domain Acceptance Matrix
- **Logic / Bug Fix**: `cargo nextest run` (100% pass) | **API/Wire**: schema contract parity.
- **SQL (`:5442`/`:5443`)**: metadata + rollback/read-back check | **UI**: zero mock slop on `:8089`.
- **Architecture / Governance**: `--sync --verify` 0 broken links; Always-On `<= 4,000` hard (`<= 3,500` target), Skills `<= 150` LOC.
