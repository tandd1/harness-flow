---
id: SPEC_WT78A_FRICTION_FIXES_AND_HOOK_HARDENING
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-78A
status: IN_PROGRESS
superseded_by: null
target_files:
  - crates/harness-core-pure/src/lib.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - .agents/hooks/stop_verify_gate.ps1
  - .agents/hooks/pre_tool_guard.ps1
  - docs/specs/SPEC_WT78A_FRICTION_FIXES_AND_HOOK_HARDENING.md
  - docs/plans/PLAN_WT78A_FRICTION_FIXES_AND_HOOK_HARDENING.md
  - docs/traces/TRACE_WT78A.md
created_at: 2026-12-30
updated_at: 2026-12-30
commit_binding: b4443b2
---

# SPEC_WT78A — Empirical NRH-2.0.12 Friction Fixes (`F1..F8`) & Hook Hardening

Plan: [`PLAN_WT78A`](../plans/PLAN_WT78A_FRICTION_FIXES_AND_HOOK_HARDENING.md) | Base: `b4443b2` | `6` `.rs`, `2` `.ps1` hooks (`0` new deps, `0` `unsafe`).

## Requirements (EARS)
- **REQ-WT78A-01 (F1 — Release Metadata Whitelist)**: Extend `is_release_metadata_only_path` in `crates/harness-core-pure/src/lib.rs` to permit `"docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"`, `"docs/architecture/living_architecture_tombstones.json"`, and single-level `docs/reports/handoff_5section_<slug>.json` (strict ASCII `[a-z0-9_-]+` slug, zero `/`/`..`/code extensions).
- **REQ-WT78A-02 (F2 — Configurable Behavioral AC Timeout)**: Add `resolve_behavioral_ac_timeout_secs(raw_env: Option<&str>) -> Result<u64, String>` in `pg_store.rs` defaulting to `300` when unset/empty and strictly enforcing `[30, 900]` (fail-closed `Err` on non-numeric or out-of-range values). Wire `HARNESS_AC_TIMEOUT_SECS` into `execute_behavioral_ac_to_evidence`.
- **REQ-WT78A-03 (F3 — C3 Re-Run Attestation Overwrite)**: In `c3_evaluator.rs::verify_c3_preconditions_before_invocation`, allow ONLY the active WT's own non-symlink `docs/reports/reviewer_attestation_<wt_slug>.json` to be dirty when untracked or tracked-modified with a non-`APPROVED` verdict (never overwriting an `APPROVED` receipt) so re-running `--run-c3-review <WT-ID>` overwrites rejected receipts cleanly without manual deletion. Preserve strict `is_ephemeral_harness_receipt_path == false` for `--close-prepare`/`--complete-seal`.
- **REQ-WT78A-04 (F4 — No Active Worktree Dirtying on Runtime Push)**: In `learning_release.rs::push_runtime_to_project`, write `harness_runtime_lock.json` and `rust_binary_release_manifest.json` ONLY to the canonical project root (`resolve_main_root(proj_root)`), never dirtying open `.worktrees/*` directories.
- **REQ-WT78A-05 (F5 + F5b — Stage 1 Live-Diff C3 Precheck & Governance Waterfill)**:
  - In `c3_evaluator.rs`, add `pub(crate) fn build_stage1_live_c3_context_bundle` (diffing `<base>` against live working tree/index) and wire `git_worktree.rs::evaluate_stage1_shift_left_halt_details` to validate live staged/working diff against the 120 KB cap so compacting an oversized earlier commit never deadlocks `pre-commit`.
  - In `c3_evaluator.rs::allocate_priority_tiered_diff_budgets`, allocate 3 strict waterfill phases: Phase 1 (`tier == 0 || (2..=4)` prod/SQL/config/hooks) -> Phase 2 (`tier == 5` governance rules `AGENTS.md`/`.agents/rules/*.md`) -> Phase 3 (`tier == 1 || tier >= 6` tests/docs), preserving `classify_c3_diff_priority_tier` unchanged.
- **REQ-WT78A-06 (F6 — Red Line #2 Base-Only Diff)**: In `quality_audit.rs::verify_candidate_diff_and_halt_gates`, check pre-existing test assertion mutations via `git diff -U0 <base_ref> -- <file>` and `git diff -U0 --cached <base_ref> -- <file>` (removing the intermediate `git diff -U0 HEAD` pass) so refactoring new tests added earlier in the same WT never triggers false Red Line #2 blocks while 100% of mutations to `<base_ref>` tests remain blocked.
- **REQ-WT78A-07 (F7 — Fast-Lane `ZERO_PROD_DIFF` Inside `--pre-c3-fast`)**: In `quality_audit.rs::execute_quality_audit_with_mode`, add `resolve_effective_pre_c3_fast(repo_root, pre_c3_fast)`: when `--pre-c3-fast` is requested on a verified `ZERO_PROD_DIFF` worktree, resolve `effective_pre_c3_fast = false` so `run_diff_mutation_gate` runs its `< 50ms` `ZERO_PROD_DIFF_MUTATION_SKIPPED` fast lane and finalizes an immediately sealable `ACCEPTED` verdict instead of `PRE_C3_FAST_PASSED`. Any production diff or classification error keeps `effective_pre_c3_fast = true` (fail-closed, preserving full CI mutation mandatory before `--close-prepare`/`--complete-seal`).
- **REQ-WT78A-08 (F8 + `GAP-BYPASS-03` — Fail-Closed Hooks)**:
  - In `.agents/hooks/stop_verify_gate.ps1`: switch outer `catch` block from fail-open `allow` to fail-closed `continue` (`STOP_GATE_INTERNAL_ERROR`, sanitized) and keep anti-loop guard (`$contActive -and $execNum -ge 2`) intact.
  - In `.agents/hooks/pre_tool_guard.ps1`: block `git -c core.hooksPath=...`, `git config ... core.hooksPath`, and PowerShell encoded commands (`-enc` / `-encodedcommand` / `-e <base64>`) in `Test-RunCommandSafety`.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-approved `NRH-2.0.13` friction-elimination batch (`F1..F8` observed during `NRH-2.0.12`, `WT-71`, `WT-70E`). | `RESOLVED` |
| 2. Units & Bounds | `6` `.rs`, `2` `.ps1`; AC timeout `300s` bounded `[30, 900]`; C3 bundle `<= 120 KB`; `0` new deps. | `RESOLVED` |
| 3. Failure Behavior (IF) | Invalid timeout/slug -> fail-closed `Err`/`false`; hook exception -> `continue`/`deny`; dirty non-active attestation -> `C3_PRECHECK_DIRTY_WORKTREE`. | `RESOLVED` |
| 4. Auth / Risk Boundary | Zero weakening of Red Line #1/#2, MakerChecker, full CI mutation on prod diffs, Vault signing, or Gate 3 provenance. | `RESOLVED` |
| 5. Cross-Domain Impact | Pure `D:\harness-flow` changes (`+0` LOC in `D:\nautilus-rust-v2`); ships in single `NRH-2.0.13` release after `WT-80`. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT78A-01**: Unit tests cover positive + negative cases for `REQ-WT78A-01`..`REQ-WT78A-08` (including live git temp-repo tests for F3, F5b, F6, F7 and PowerShell execution tests for F8/`pre_tool_guard.ps1`).
- **AC-BEHAVIOR-WT78A**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `harness-rust.cmd --sync --verify` exit `0`.
