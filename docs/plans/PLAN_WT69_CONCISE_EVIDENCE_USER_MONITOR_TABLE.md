---
id: PLAN_WT69_CONCISE_EVIDENCE_USER_MONITOR_TABLE
spec_ref: docs/specs/SPEC_WT69_CONCISE_EVIDENCE_USER_MONITOR_TABLE.md
module: nautilus_rust_harness
milestone: WT-69
status: READY_FOR_WT69
created_at: 2026-12-23
updated_at: 2026-12-23
---

# PLAN_WT69 — Implementation Checklist (`NRH-2.0.6`)

- **1:1 Specification**: [`SPEC_WT69_CONCISE_EVIDENCE_USER_MONITOR_TABLE.md`](../specs/SPEC_WT69_CONCISE_EVIDENCE_USER_MONITOR_TABLE.md)

## 1. Execution Checklist

- [ ] **Step 1 — Prepare Worktree (`WT-69`)**:
  - Commit `SPEC_WT69` + `PLAN_WT69` on `D:\harness-flow` `main`.
  - Run `D:\harness-flow\harness-rust.cmd --prepare-wt WT-69 --repo-root D:\harness-flow` and `--preflight-wt WT-69`.
- [ ] **Step 2 — `REQ-WT69-01` & `REQ-WT69-02` (`quality_audit.rs`, `c3_evaluator.rs`)**:
  - Expose `verified_count`, `degraded_count`, `unverified_count`, `blocked_count` on `QualityAuditOutcome`.
  - Enrich verified C3 status string with `head=<7-hex> | P0/P1=<n>, P2=<m> | hmac=VALID | <receipt_rel_path>` while keeping `VERIFIED (C3_ARBITER ...)` prefix intact.
- [ ] **Step 3 — `REQ-WT69-03` (`lifecycle.rs`)**:
  - Implement concise inline-evidence formatter for monitor items 2–7 (reusing `vault_crypto::compute_sha256_hex` for `NEXT_AGENT_HANDOVER_BRIEF.md` and honest `SKIPPED (requires_db_test=false)` for non-SQL WTs) and align `--complete-seal` DBTest summary line.
  - Add unit test `test_wt69_concise_user_monitor_table_evidence_and_dbtest_skipped_vs_pass`.
- [ ] **Step 4 — Verification, C3 Review, Close-Prepare & Seal (`WT-69`)**:
  - Write 6-block `docs/traces/TRACE_WT69.md`, run `fmt`, `clippy`, `nextest`, `--sync --verify`, `--verify-halt-gates`, C3 review, GitHub Actions CI, and `--close-prepare WT-69`.
  - After Owner `\vault\sign WT-69`, run `--complete-seal WT-69`, merge into `main`, clean up worktree, and hand off to Owner for clean `NRH-2.0.6` release packaging.
