# TRACE_WT78A — Empirical NRH-2.0.12 Friction Fixes (`F1..F8`) & Hook Hardening

## [DECISIONS]
- **REQ-WT78A-01 (F1 — Release Metadata Whitelist)**: Extended `harness_core_pure::halt_gate_rules::is_release_metadata_only_path` to whitelist `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `docs/architecture/living_architecture_tombstones.json`, and single-level `docs/reports/handoff_5section_<slug>.json` (strict ASCII `[a-z0-9_-]{1,32}`, zero `/`/`..`/uppercase/code extensions).
- **REQ-WT78A-02 (F2 — Configurable Behavioral AC Timeout)**: Added `pg_store::resolve_behavioral_ac_timeout_secs` defaulting to `300s` and strictly bounded `[30, 900]` (fail-closed `Err` on invalid/non-UTF-8/out-of-range values) and wired `HARNESS_AC_TIMEOUT_SECS` into `execute_behavioral_ac_to_evidence`.
- **REQ-WT78A-03 (F3 — C3 Re-Run Attestation Overwrite)**: Added `git_worktree::is_rerunnable_active_wt_attestation_dirty_entry` invoked by `c3_evaluator::verify_c3_preconditions_before_invocation` permitting ONLY this active WT's own non-symlink `docs/reports/reviewer_attestation_<wt_slug>.json` to be dirty when untracked or tracked-modified with a non-`APPROVED` verdict (never silently overwriting an `APPROVED` receipt), while keeping `is_ephemeral_harness_receipt_path == false` invariant for `--close-prepare`/`--complete-seal`.
- **REQ-WT78A-04 (F4 — No Active Worktree Dirtying on Runtime Push)**: Scoped `learning_release::push_runtime_to_project` writes (`harness_runtime_lock.json`, `rust_binary_release_manifest.json`) strictly to `resolve_main_root(proj_root)` so open `.worktrees/*` are never dirtied. Updated pre-existing `WT-61B` assertion in `learning_release.rs` (`wt_sub/.agents/harness_runtime_lock.json` no longer created) under Owner-approved `task_contract.json.approved_ssot_version_bumps`.
- **REQ-WT78A-05 (F5 + F5b — Stage 1 Live-Diff C3 Precheck & Governance Waterfill)**: Added `pub(crate) fn build_stage1_live_c3_context_bundle` (via internal `build_clean_c3_context_bundle_inner` and `git_worktree::{collect_live_working_diff_paths, collect_staged_paths_vs_head, fetch_c3_diff_chunk_for_mode}`, inspecting both live working tree and staged index blobs via `git show :rel` to prevent both compaction deadlock and staged-vs-working-tree smuggling) wired into `git_worktree::evaluate_stage1_shift_left_halt_details`; upgraded `allocate_priority_tiered_diff_budgets` to 3 strict phases (`tier 0, 2..=4` -> `tier 5` `.agents/rules/*.md` -> `tier 1, >= 6` tests/docs) without mutating `classify_c3_diff_priority_tier`.
- **REQ-WT78A-06 (F6 — Red Line #2 Base-Only Diff)**: Added `git_worktree::find_red_line2_disallowed_mutations_against_base` wired into `quality_audit` diffing strictly against `<base_ref>` (working tree + `--cached`) and removed the intermediate `HEAD` diff pass so intra-WT new-test refactors never false-block while 100% of `<base_ref>` assertion mutations remain blocked.
- **REQ-WT78A-07 (F7 — Fast-Lane `ZERO_PROD_DIFF` Inside `--pre-c3-fast`)**: Added `git_worktree::resolve_effective_pre_c3_fast` wired into `quality_audit::execute_quality_audit_with_mode` so `--pre-c3-fast` on a verified `ZERO_PROD_DIFF` worktree resolves `effective_pre_c3_fast = false`, executes the `< 50ms` `ZERO_PROD_DIFF_MUTATION_SKIPPED` fast lane, and produces an immediately sealable `ACCEPTED` verdict while preserving fail-closed `PRE_C3_FAST_PASSED` deferral on any production diff or classification error.
- **REQ-WT78A-08 (F8 + `GAP-BYPASS-03` — Fail-Closed Hooks)**: Switched `.agents/hooks/stop_verify_gate.ps1` outer `catch` from fail-open `allow` to fail-closed `continue` (`STOP_GATE_INTERNAL_ERROR`, sanitized via `Sanitize-StopError`, respecting the `$contActive -and $execNum -ge 2` anti-loop guard) and hardened `.agents/hooks/pre_tool_guard.ps1` against `git -c core.hooksPath=...` / `--config-env` / `git config core.hooksPath` writes and PowerShell `-e`/`-ec`/`-en`/`-enc`/`-encodedcommand` bypasses without blocking `-ExecutionPolicy` or read-only `git config --get core.hooksPath`.

## [DEFECTS_AND_BUGS_FIXED]
- `F7_PREEXISTING_TEST_INVARIANT`: Initial `record_pre_c3_fast_mutation_finding` inside `run_layer3_rust_checks_dedup` broke pre-existing `test_wt77a_layer2_reuse_layer3_dedup_and_safety_branches` (Red Line #2 invariant). Refactored to `quality_audit::resolve_effective_pre_c3_fast` at the `execute_quality_audit_with_mode` boundary, preserving all pre-existing tests 100% untouched AND upgrading `ZERO_PROD_DIFF` `--pre-c3-fast` runs to `ACCEPTED`.
- `PRE_C3_SELF_AUDIT_HARDENING`: Hardened `is_rerunnable_active_wt_attestation_dirty_entry` against symlinks, empty slugs, and untracked `APPROVED` receipts; hardened `build_stage1_live_c3_context_bundle` against staged-oversized + small-working-tree smuggling and non-UTF-8 untracked reads; hardened `pre_tool_guard.ps1` against `-ccore.hooksPath=`, `--config-env`, and PowerShell `-ec`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Scope**: `6` Rust files (`harness-core-pure/src/lib.rs`, `c3_evaluator.rs`, `git_worktree.rs`, `learning_release.rs`, `pg_store.rs`, `quality_audit.rs`), `2` PowerShell hooks (`stop_verify_gate.ps1`, `pre_tool_guard.ps1`), `SPEC_WT78A`, `PLAN_WT78A`, `TRACE_WT78A`; `0` new dependencies, `0` `unsafe`, `task_contract.json` `4,175` B (`<= 6,144` B).
- **Verification**: `--preflight-wt WT-78A` PASS (`ebf0e6fb9db329cb`), `cargo fmt --all -- --check` PASS, `cargo clippy --workspace --all-targets -- -D warnings` PASS, `cargo test --workspace` 100% PASS, `harness-rust.cmd --sync --verify` PASS (`31` Rust files, `0` broken links).

## [FRICTION_TAGS]
- `NONE`: All 8 `NRH-2.0.12` empirical frictions (`F1..F8`) resolved cleanly within `WT-78A` scope.

## [LESSON_CANDIDATES]
- Enforce `--pre-c3-fast` `ZERO_PROD_DIFF` resolution at `execute_quality_audit_with_mode` (`resolve_effective_pre_c3_fast`) so lower-level `run_layer3_rust_checks_dedup` unit contracts stay invariant while `ZERO_PROD_DIFF` worktrees still obtain immediate `ACCEPTED` verdicts.
- In Stage 1 live-diff C3 bundle checks, inspect the max of staged (`git diff --cached <base>`) and working-tree (`git diff <base>`) diffs whenever a file is staged vs `HEAD` to prevent both compaction deadlock and index-vs-worktree smuggling.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-78A
- Lifecycle: READY_FOR_PRE_C3_AUDIT_AND_REVIEW
- SKIPPED: NONE (all 8 `REQ-WT78A-01..08` requirements implemented with positive and negative tests).
- UNCHECKED: `--audit-quality WT-78A --pre-c3-fast`, `--run-c3-review WT-78A`, full `--audit-quality WT-78A` with CI mutation offload, `--close-prepare WT-78A`, Owner `\vault\sign WT-78A`, and `--complete-seal WT-78A`.
- RISKS: Ships together with `WT-78B..80` in a single consolidated `NRH-2.0.13` release cut by Owner; zero changes to `D:\nautilus-rust-v2` until then.
