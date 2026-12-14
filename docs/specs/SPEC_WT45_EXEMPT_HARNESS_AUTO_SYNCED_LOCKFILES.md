---
wt_id: WT-45
status: APPROVED_FOR_EXECUTION
target_files:
  - crates/nautilus-rust-harness/src/git_worktree.rs
---

# SPEC_WT45 — Exempt Harness Auto-Synced Lockfile & Handover Files from DIRTY_WORKTREE Self-Block (`NRH-1.5.4`)

## Problem
`auto_sync_runtime_pin_if_needed` writes `.agents/harness_runtime_lock.json` and `docs/reports/rust_binary_release_manifest.json` on startup, and `sync_lessons_and_handover_from_trace` writes `docs/traces/ENGINEERING_LESSONS_LEDGER.md` and `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md` during `--close-prepare`. `assert_worktree_ready_for_gate` then self-blocks `--close-prepare`, `--owner-sign`, and `--complete-seal` with `[GATE_BLOCKED: DIRTY_WORKTREE]`.

## Requirement
Exempt those 4 exact harness-managed metadata paths in `is_ephemeral_harness_receipt_path` inside `crates/nautilus-rust-harness/src/git_worktree.rs`, while keeping all source/config/spec/plan/trace/test files strictly fail-closed on `DIRTY_WORKTREE`. Add unit test assertions in `git_worktree.rs`.
