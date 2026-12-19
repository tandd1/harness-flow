---
name: quant-strategy-engine
version: "2.0.0"
description: >-
  USE WHEN: Implementing or modifying strategy actors, bar aggregation, indicator math, trailing stops, or order execution in module-b-strategy-core or v7/v11 engines.
  SKIP WHEN: Non-strategy infrastructure, telemetry UI, or database migration tasks.
---

# Quant Strategy Engine & Pure-Rust Trading Core (`quant-strategy-engine`)

## Overview
Pure-Rust quantitative trading development across `D:\nautilus-rust-v2`: bar aggregation, indicators, trailing stops, order execution, actor lifecycle, and structured tracing compliance (`tracing::info!`/`warn!`/`error!`).

---

## 1. Workflow
1. Identify the exact Rust crate surface in `D:\nautilus-rust-v2`:
   - `crates/common-icd/` — Canonical 5-layer ICD wire types, `L5_FAIL_CLOSED` bounds, and serialization contracts.
   - `crates/module-a-data-plane/` — Market data ingestion, bar aggregation, microstructure snapshots.
   - `crates/module-b-strategy-core/` — Strategy actors, indicators, trailing stops, signal & exit FSMs.
   - `crates/module-e-risk-recon/` — Risk gates, fee/cost calculation, kill-switch & reconciliation.
2. Check indicator warmup/readiness and `NaN`/`Inf`/`[min, max]` finiteness guards (`L5_FAIL_CLOSED`) before emitting signals or orders.
3. Inspect existing crate patterns via `codegraph_explore` and read `crates/module-b-strategy-core/AGENTS.md` (when working in `D:\nautilus-rust-v2`) before introducing new abstractions.
4. For runtime-affecting strategy changes, follow [`platform-test-audit`](../platform-test-audit/SKILL.md) and [`harness-orchestration`](../harness-orchestration/SKILL.md).

---

## 2. Core Invariants (`DO NOT VIOLATE`)
- **Constraint #1 (No Direct DB Writes in Hot Loop)**: Strategy actors in `module-b-strategy-core` must NEVER perform blocking PostgreSQL (`:5442`/`:5443`) or Redis (`:6389`) I/O directly on the execution thread; emit typed ICD events to telemetry/persistence channels.
- **Constraint #2 (`L5_FAIL_CLOSED` Math & Symmetry)**: Every indicator, sizing, and exit calculation must reject `NaN`/`Inf`/non-positive bounds explicitly (`Result::Err`) and maintain strict LONG/SHORT symmetry.
- **Constraint #3 (Structured Tracing & Zero Secret Leakage)**: Use structured `tracing` macros (`tracing::info!(symbol = %sym, "...")`) without leaking credentials or raw DSNs; never use blocking stdout/stderr spam inside hot bar loops.
- **Constraint #4 (Read-Only Legacy Baseline)**: Legacy Python sources in `D:\nautilus-v2` are strictly read-only `@python_origin` references — never edit or link mutable paths there.

---

## 3. Canonical Verification & Architecture Anchors
- **Living Architecture Atlas**: `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`
- **Cross-Project Onboarding & Sync**: `docs/architecture/01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md`
- **Pure-Rust Strategy Crate Policy**: `D:\nautilus-rust-v2\crates\module-b-strategy-core\AGENTS.md`

```powershell
# Verify Pure-Rust Living Doct, formatting, clippy, and strategy tests
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root <REPO_ROOT>
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run -p module-b-strategy-core --profile ci
```
