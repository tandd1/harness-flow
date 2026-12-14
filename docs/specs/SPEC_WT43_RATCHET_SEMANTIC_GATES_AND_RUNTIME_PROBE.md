---
id: SPEC_WT43_RATCHET_SEMANTIC_GATES_AND_RUNTIME_PROBE
milestone: WT-43
status: APPROVED_FOR_EXECUTION
target_files:
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - docs/specs/SPEC_WT43_RATCHET_SEMANTIC_GATES_AND_RUNTIME_PROBE.md
  - docs/plans/PLAN_WT43_RATCHET_SEMANTIC_GATES_AND_RUNTIME_PROBE.md
  - docs/traces/TRACE_WT43.md
---

# SPEC_WT43 — Diff-Ratchet Semantic Gates, `#[cfg(test)]`-Aware Sibling Literal Guard & Legacy Health SHA Handling (`NRH-1.5.2`)

- **Worktree**: `WT-43` (`D:\harness-flow`)
- **Authorization**: Owner-approved 2026-12-14 (Option A during `nautilus-rust-v2` `WT-67` `--close-prepare`).
- **Requirements**:
  1. **Diff-Ratchet (`FAIL_OPEN_UNWRAP_OR` & `UNBOUNDED_QUERY_RISK`)**: Keep any violation on added/modified lines in the active WT's `git diff` (or untracked `.rs` files) strictly `FindingSeverity::Blocked`; record untouched pre-existing legacy violations outside the WT's diff as `FindingSeverity::Degraded` (visible in `audit_findings_wt*.json`, never blocking unrelated WTs constrained by `allowed_paths`). Preserve `Blocked` when no git diff context is active (standalone unit tests). Also avoid lowercase prose false positives in `UNBOUNDED_QUERY_RISK` (require SQL context).
  2. **`#[cfg(test)]`-Aware `audit_surviving_sibling_literals`**: Track old line numbers from `git diff -U0` hunk headers against `extract_production_code_lines` of the base file (`git show <base>:<path>`) so literals deleted from `#[cfg(test)]` functions/blocks are never treated as retired production literals.
  3. **Runtime Probe `git_sha == "unknown"` Degraded Handling**: In `probe_bounded_runtime_status`, when `/api/health` returns `200 OK` with `status == "OK"` on a legacy container image whose `git_sha` is empty or `"unknown"`, log a non-blocking warning instead of failing the entire probe (preserving strict failure for non-200, `status != "OK"`, container ERROR logs, stale DBs, or fail-open auth).
  4. Add unit tests covering all 3 fixes and release `NRH-1.5.2`.
