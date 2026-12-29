---
trigger: always_on
description: Maker-Checker boundaries, 5 Red Lines, single-signature discipline, and L-017 closeout audit.
---

# Maker–Checker & Post-Milestone Audit Policy (`maker_checker_policy.md`)

## 1. Roles & Ownership
- **Maker (Antigravity)**: Edits strictly inside `.worktrees/<wt>/`; never self-grades without exit-0 machine evidence.
- **Checker (`nautilus-rust-harness` + C3 Arbiter)**: Enforces AST/Doct/Mutation/Soak gates and HMAC-V2 `ReviewerAttestationReceiptV2` for `high_risk`.
- **Boundary**: `D:\harness-flow` owns `crates/nautilus-rust-harness/`, `bin/releases/NRH-*`, and runtime registry (`--build-release-binary` requires Owner authorization). Master state/lessons live in PostgreSQL `:5442` (`harness.*`).

## 2. 5 Red Lines & Single-Signature Discipline
Breach of Scope Expansion, Test Assertion Weakening, first Living Doct rejection, 2nd syntax failure, or Spec hallucination triggers immediate HALT. Under `RC-0A`, refactor the single canonical API signature directly (updating test call-sites per SPEC) rather than introducing dual-path wrappers.

## 3. Closeout & L-017 Chat Audit
Pass `--audit-quality`, `--run-c3-review`, and `--close-prepare` (`🛑 [AWAITING_OWNER_APPROVAL]`), then present Monitor Table + `\vault\sign <WT-X>`. After sealing, output the 4-Part `L-017` report (Defects, SSOT Drift, Token Telemetry, Lesson IDs + CloudHarness MCP `memories_write` for `ws_local_vuWNoL4kclYpJtHhddYUQtQ3UOmUpwy4` / `ws_local_bvP7Sv9RZkFsxNjV5F495YOR3k7P9xBo`).
