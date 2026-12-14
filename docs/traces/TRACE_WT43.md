# TRACE_WT43 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Owner-authorized Option A (`NRH-1.5.2`) to eliminate 3 false-positive / scope-violating gate deadlocks discovered on `nautilus-rust-v2` `WT-67`:
  1. Diff-ratchet `FAIL_OPEN_UNWRAP_OR` & `UNBOUNDED_QUERY_RISK` (`Blocked` for WT diff / untracked files; `Degraded` for untouched legacy lines outside WT diff).
  2. Ignore `#[cfg(test)]` deleted lines in `audit_surviving_sibling_literals` using base-file `extract_production_code_lines` + unified diff hunk tracking.
  3. Treat `status == "OK"` + legacy `git_sha == "unknown"` on running pre-build-sha containers as warning instead of `RuntimeProbeStatus::Failed`.

## [DEFECTS_AND_BUGS_FIXED]
- **`BUG-NRH151-RATCHET`**: Full-repo scanning of `FAIL_OPEN_UNWRAP_OR` / `UNBOUNDED_QUERY_RISK` blocked WTs for legacy debt outside `allowed_paths`.
- **`BUG-NRH151-CFGTEST-DIFF`**: `audit_surviving_sibling_literals` treated deletions inside `#[cfg(test)]` helpers as retired production literals.
- **`BUG-NRH151-HEALTH-SHA`**: `probe_bounded_runtime_status` deadlocked pre-WT-69 merges when running container reported `status="OK"` with `git_sha="unknown"`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Batched parallel reads and targeted edits across 3 Rust files (`semantic_gates.rs`, `quality_audit.rs`, `runtime_gates.rs`).

## [FRICTION_TAGS]
- None recorded.

## [LESSON_CANDIDATES]
- **`L-WT43-01` (Ratchet New Violations vs Legacy Debt Across Bounded Worktrees)**: Workspace-wide semantic gates MUST ratchet new/modified lines in the active WT diff as `Blocked` while surfacing untouched legacy lines outside `allowed_paths` as `Degraded`, and diff-deletion scanners MUST exclude `#[cfg(test)]` ranges using base-commit line maps.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-43 (`D:\harness-flow`)
- Lifecycle: READY_FOR_VERIFICATION
