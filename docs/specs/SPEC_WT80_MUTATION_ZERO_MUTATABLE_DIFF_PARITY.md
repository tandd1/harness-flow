---
id: SPEC_WT80_MUTATION_ZERO_MUTATABLE_DIFF_PARITY
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-80
status: IN_PROGRESS
superseded_by: null
target_files:
  - crates/harness-core-pure/src/mutation_policy.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - docs/specs/SPEC_WT80_MUTATION_ZERO_MUTATABLE_DIFF_PARITY.md
  - docs/plans/PLAN_WT80_MUTATION_ZERO_MUTATABLE_DIFF_PARITY.md
  - docs/traces/TRACE_WT80.md
created_at: 2026-12-31
updated_at: 2026-12-31
commit_binding: 54b04ef
---

# SPEC_WT80 — Fail-Closed Zero-Mutatable-Diff Parity & Stage-1 Release-Commit Precheck Fix

Plan: [`PLAN_WT80`](../plans/PLAN_WT80_MUTATION_ZERO_MUTATABLE_DIFF_PARITY.md) | Base: `54b04ef` | `4` `.rs` files (`<= 7`, `0` new deps, `0` `unsafe`, `0` breaking public signatures).

## Requirements (EARS)
- **REQ-WT80-01 (Pure Zero-Mutatable-Diff Classifier `harness_core_pure::mutation_policy::is_cargo_mutants_zero_mutatable_diff`)**:
  - **WHEN** `execute_cargo_mutants_once` in `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs` finds no `outcomes.json` after `cargo-mutants --in-diff` completes:
    - **THE SYSTEM SHALL** delegate to pure deterministic `harness_core_pure::mutation_policy::is_cargo_mutants_zero_mutatable_diff(exit_success, stderr)` to classify the run as a legitimate zero-mutatable-diff completion (e.g., diffs modifying only `pub const`, `macro_rules!`, doc comments, or `#[cfg(test)]` blocks) **ONLY IF** `exit_success` is `true`, `stderr` contains an explicit `cargo-mutants` zero-mutants diagnostic (`"No mutants to filter"` or `"Found 0 mutants to test"`), AND `stderr` contains zero error or panic lines (`"ERROR "`, `"error:"`, `"panicked at"`).
  - **WHEN** `exit_success` is `false`, `stderr` is empty or lacks the zero-mutants diagnostic, OR `stderr` contains any error/panic line alongside the zero-mutants marker:
    - **THE SYSTEM SHALL** remain fail-closed (`L5_FAIL_CLOSED`) and return `Blocked` finding `MUTATION_OUTCOMES_MISSING`.
- **REQ-WT80-02 (Single-SSOT `parse_and_evaluate_mutants_outcomes` Reuse in `execute_cargo_mutants_once`)**:
  - **WHEN** `is_cargo_mutants_zero_mutatable_diff` returns `true`:
    - **THE SYSTEM SHALL** evaluate the zero-mutant baseline through the single canonical `parse_and_evaluate_mutants_outcomes` (`total_viable = 0`, `kill_rate = 1.0`, `baseline_ok = true`, `baseline_skipped = true`, `is_core_crate` / `required_threshold` preserved for core vs standard crates) while keeping `mutation_freeze_gate.rs` production lines `<= 2500` (T7 anti-debt ceiling).
- **REQ-WT80-03 (Stage-1 Live C3 Diff Base Parity & `bin/releases/` Binary Exclusion)**:
  - **WHEN** a new worktree runs Stage-1 live C3 bundle precheck (`build_stage1_live_c3_context_bundle`) before its first commit (`HEAD == main`, e.g., immediately after a `release(NRH-*)` commit that added `bin/releases/NRH-*/nautilus-rust-harness.exe`):
    - **THE SYSTEM SHALL** resolve the live diff base via single canonical `resolve_diff_base_for_commit(git_dir, head_sha, allow_self_base = true)` so Stage-1 inspects the worktree's live staged/unstaged/untracked diff against `HEAD` rather than pulling `main`'s release commit via `git show HEAD`, AND exclude compiled `bin/releases/` payloads in `is_reviewable_bundle_diff_path` (while preserving Red Line 1 / `forbidden_paths: ["bin/releases/**"]` blocking and `C3_UNTRACKED_BINARY_OR_NON_UTF8` fail-closed checks on non-release binaries).

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-authorized SSOT root-cause fix (`2026-12-31`) for (a) downstream `WT-70E` `cargo-mutants` `INFO No mutants to filter` -> `MUTATION_OUTCOMES_MISSING` and (b) `NRH-2.0.13` Stage-1 live C3 precheck deadlock on worktrees branched directly from a `release(NRH-*)` commit containing `bin/releases/NRH-*/*.exe`. | `RESOLVED` |
| 2. Units & Bounds | `4 <= 7` Rust files (`mutation_policy.rs`, `mutation_freeze_gate.rs`, `git_worktree.rs`, `c3_evaluator.rs`, each prod lines `<= 2500`); `kill_rate = 1.0` for `total_viable = 0`; `required_threshold` preserves `0.85` (core) / `0.75` (standard); `0` new deps; `0` breaking public signatures. | `RESOLVED` |
| 3. Failure Behavior (IF) | Non-zero exit, missing zero-mutant diagnostic, or error/panic marker (including timestamp/logger-prefixed lines) -> fail-closed `Blocked(MUTATION_OUTCOMES_MISSING)`. Stage-1 oversized staged prod blobs (`> 120KB`) on first commit (`HEAD == main`) and non-release untracked binaries -> remain fail-closed (`STAGE 1 - C3 BUNDLE PROD TRUNCATED` / `C3_UNTRACKED_BINARY_OR_NON_UTF8`). | `RESOLVED` |
| 4. Auth / Risk Boundary | Zero weakening of Layer 2/3 `cargo test`/`clippy` gates, `ZERO_PROD_DIFF`, non-zero mutation thresholds, safety-branch checks, Red Line 1 `bin/releases/**` prohibition, C3 cross-model review, or Owner Vault Ed25519 signoff. | `RESOLVED` |
| 5. Cross-Domain Impact | Unblocks downstream `WT-70E/F/G` and eliminates first-commit pre-commit deadlock on all future `D:\harness-flow` worktrees created after any `release(NRH-*)` commit upon `NRH-2.0.14` release. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT80-01**: Unit tests in `crates/harness-core-pure/src/mutation_policy.rs` cover `is_cargo_mutants_zero_mutatable_diff` (positive diagnostics; fail-closed negatives including prefixed `"ERROR "`/`"error:"` lines), and end-to-end subprocess tests in `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs` cover `execute_cargo_mutants_once` (core/standard pass on exit 0 + fail-closed `MUTATION_OUTCOMES_MISSING` on exit 1).
- **AC-WT80-02**: Unit tests in `crates/nautilus-rust-harness/src/git_worktree.rs` verify `resolve_diff_base_for_commit` (`allow_self_base=true` vs `false`), `is_reviewable_bundle_diff_path` (`bin/releases/` exclusion), `collect_required_c3_diff_paths` / `collect_all_reviewable_diff_paths` parity on a `main` commit containing binary `bin/releases/NRH-9.9.9/nautilus-rust-harness.exe`, and `build_stage1_live_c3_context_bundle` / `evaluate_stage1_shift_left_halt_details` on a feature branch at `HEAD == main` (normal staged edit passes; oversized `>120KB` staged edit still blocks).
- **AC-BEHAVIOR-WT80**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (including T7 anti-debt ceiling), and `--sync --verify` all exit `0`.
