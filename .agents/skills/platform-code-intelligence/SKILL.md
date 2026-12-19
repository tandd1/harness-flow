---
name: platform-code-intelligence
version: "1.0.0"
description: >-
  USE WHEN: Navigating system architecture SSOT boundaries, refactoring patterns, global knowledge graph (GKG), or wiki ingestion.
  SKIP WHEN: Simple localized file edits with known call signatures or normal test runs.
metadata:
  author: "Platform Engineering Team"
  tags: ["architecture", "code-intelligence", "gkg", "refactoring", "ssot"]
---

# Codebase Intelligence & Knowledge Graph (`platform-code-intelligence`)

## Purpose
Provide deep codebase navigation across 4 SSOT architectural tiers, AST dependency graphs (GKG), smart commit standards, and wiki ingestion.

## 4 Core SSOT Architectural Tiers

| Tier | Architectural Domain | Canonical Location | Reference Guide |
| :---: | :--- | :--- | :--- |
| **T1** | **Microstructure Core** | `crates/module-a-data-plane/` (`D:\nautilus-rust-v2`) | [`references/architecture_and_refactoring.md`](./references/architecture_and_refactoring.md) |
| **T2** | **Exchange Fee & Costs** | `crates/module-e-risk-recon/` (`D:\nautilus-rust-v2`) | [`references/architecture_and_refactoring.md`](./references/architecture_and_refactoring.md) |
| **T3** | **Position & Exit FSM** | `crates/module-b-strategy-core/` (`D:\nautilus-rust-v2`; legacy read-only `@python_origin` in `D:\nautilus-v2`) | [`references/architecture_and_refactoring.md`](./references/architecture_and_refactoring.md) |
| **T4** | **Trade Reporting & P/L** | `public.utif_trade_snapshot` (PostgreSQL `:5442` / TimescaleDB `:5443`) | [`references/architecture_and_refactoring.md`](./references/architecture_and_refactoring.md) |

## Code Intelligence Subsystems
- **Refactoring Patterns & Smart Commits**: Standards for atomic commits and structural refactoring. See [`references/architecture_and_refactoring.md`](./references/architecture_and_refactoring.md).
- **Global Knowledge Graph (GKG) & Wiki Query**: AST symbol indexing (`codegraph explore` / `graphify query`), graph navigation, and wiki ingest. See [`references/gkg_and_wiki_intelligence.md`](./references/gkg_and_wiki_intelligence.md).
- **Consolidated Legacy Runbook**: Historical full documentation. See [`references/full_code_intelligence_archive.md`](./references/full_code_intelligence_archive.md) *(> 20 KB archive — Context Hygiene: NEVER dump the full file into Main Context; search with `Select-String` or read bounded `StartLine`/`EndLine <= 150` lines)*.

## Prerequisites
- Active Harness OS / Nautilus codebase repository.
- Indexed AST graph or database connection for Tier 4 reporting queries.

## Limitations
- Architectural SSOT boundaries are invariant; cross-tier mutations require formal ADR and spec amendment.
- GKG queries require a pre-indexed graph repository.

## Troubleshooting
| Error / Symptom | Root Cause | Solution |
| :--- | :--- | :--- |
| SSOT boundary violation | Modifying domain logic outside designated tier | Re-route modification to authorized tier module |
| GKG query desync | Source files changed without updating graph index | Trigger incremental re-index via GKG update command |
| Wiki ingestion error | Invalid markdown formatting or broken relative links | Validate markdown syntax before ingestion |
