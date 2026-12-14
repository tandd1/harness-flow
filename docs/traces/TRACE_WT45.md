# TRACE_WT45 — Exempt Harness Auto-Synced Metadata from DIRTY_WORKTREE (`NRH-1.5.4`)

## [DECISIONS]
- D-01: Exempt `.agents/harness_runtime_lock.json`, `docs/reports/rust_binary_release_manifest.json`, `docs/traces/ENGINEERING_LESSONS_LEDGER.md`, and `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md` in `git_worktree::is_ephemeral_harness_receipt_path` so Harness OS's own auto-sync steps do not self-block `--close-prepare`, `--owner-sign`, or `--complete-seal`.

## [DEFECTS_AND_BUGS_FIXED]
- Fixed self-blocking `[GATE_BLOCKED: DIRTY_WORKTREE]` triggered immediately after `auto_sync_runtime_pin_if_needed` updated `.agents/harness_runtime_lock.json` and `docs/reports/rust_binary_release_manifest.json` on mid-WT runtime upgrades.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Surgical single-file fix in `git_worktree.rs` + unit test coverage.

## [FRICTION_TAGS]
- `NRH_SELF_DIRTY_WORKTREE`

## [LESSON_CANDIDATES]
- Any file written automatically by Harness OS during startup or `--close-prepare` (`harness_runtime_lock.json`, `rust_binary_release_manifest.json`, `ENGINEERING_LESSONS_LEDGER.md`, `NEXT_AGENT_HANDOVER_BRIEF.md`) must be recognized by `is_ephemeral_harness_receipt_path` so lifecycle gates never self-block on Harness-generated files.

## [ACCOUNTABILITY_FOOTER]
- SKIPPED: None
- UNCHECKED: None
- RISKS: None; all code, config, SQL, spec, plan, and per-WT trace files remain strictly fail-closed under `DIRTY_WORKTREE`.
