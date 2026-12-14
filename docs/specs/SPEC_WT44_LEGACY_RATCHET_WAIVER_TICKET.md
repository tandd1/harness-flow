---
wt_id: WT-44
status: APPROVED_FOR_EXECUTION
target_files:
  - crates/nautilus-rust-harness/src/quality_audit.rs
---

# SPEC_WT44 — Ratcheted Legacy Waiver Ticket for Quality Audit (`NRH-1.5.3`)

- **Status**: `APPROVED_FOR_EXECUTION` (Owner Option A follow-up)
- **Worktree**: `WT-44` (`D:\harness-flow\.worktrees\wt44-task`)
- **Scope**: `crates/nautilus-rust-harness/src/quality_audit.rs`

## Problem
In `NRH-1.5.2`, `execute_quality_audit_with_scope` ratchets untouched pre-existing `FAIL_OPEN_UNWRAP_OR` and `UNBOUNDED_QUERY_RISK` findings outside the active WT diff from `Blocked` to `Degraded`, but leaves `waiver_ticket: None`. `universal_gates::finalize_and_write_findings_report` auto-escalates any `Degraded` finding without a `waiver_ticket` to `Unverified`, causing a false `BLOCKED` verdict on clean diffs.

## Requirement
1. Assign `waiver_ticket = Some("LEGACY_PREEXISTING_OUTSIDE_WT_DIFF".to_string())` when `ratchet_to_wt_diff && !is_loc_in_wt_diff(...)` downgrades untouched legacy `FAIL_OPEN_UNWRAP_OR` / `UNBOUNDED_QUERY_RISK` findings to `Degraded`.
2. Keep findings inside the active WT diff strictly `Blocked` (`waiver_ticket: None`), and preserve auto-escalation of genuinely unwaived `Degraded` findings to `Unverified`.
3. Add a unit test in `quality_audit.rs` verifying both paths.
