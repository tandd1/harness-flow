# TRACE_WT80 — Fail-Closed Zero-Mutatable-Diff Parity in `cargo-mutants` Gate

## [DECISIONS]
- **REQ-WT80-01 (`harness_core_pure::mutation_policy::is_cargo_mutants_zero_mutatable_diff`)**: Placed the pure fail-closed zero-mutant stderr classifier in `crates/harness-core-pure/src/mutation_policy.rs` recognizing `cargo-mutants` zero-mutatable-diff completion ONLY when `exit_success == true`, stderr contains `"No mutants to filter"` or `"Found 0 mutants to test"`, and stderr contains zero error/panic markers (`"ERROR "`, `"error:"`, `"panicked at"`).
- **REQ-WT80-02 (Single-SSOT Reuse in `execute_cargo_mutants_once`)**: Wired `is_cargo_mutants_zero_mutatable_diff` into `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs` delegating directly to canonical `parse_and_evaluate_mutants_outcomes` (setting `baseline_skipped = true`), preserving 100% SSOT core/standard threshold parity, keeping `mutation_freeze_gate.rs` production lines `<= 2500` (T7 anti-debt ceiling), and preserving fail-closed `MUTATION_OUTCOMES_MISSING` on non-zero exit or missing sentinel.
- **REQ-WT80-03 (Stage-1 Live C3 Diff Base Parity & `bin/releases/` Binary Exclusion)**: Extended single canonical `resolve_diff_base_for_commit(git_dir, target_sha, allow_self_base)` (`git_worktree.rs`, `c3_evaluator.rs`) so Stage-1 `live_working_tree` prechecks pass `allow_self_base = true` (diffing new-worktree first-commit changes against `HEAD` when `HEAD == main` instead of pulling `main`'s previous commit via `git show HEAD`), and excluded `bin/releases/` compiled release artifacts in both `is_reviewable_bundle_diff_path` and `is_required_c3_diff_path` while preserving Red Line 1 / `forbidden_paths` and `C3_UNTRACKED_BINARY_OR_NON_UTF8` fail-closed guards.

## [DEFECTS_AND_BUGS_FIXED]
- `NRH_2_0_13_ZERO_MUTANTS_OUTCOMES_MISSING`: Downstream `WT-70E` added `pub const` + `macro_rules!` + `#[cfg(test)]` parity assertions (zero mutatable Rust production functions). `cargo-mutants --in-diff` exited cleanly with `Some(0)` and `INFO No mutants to filter` without writing `outcomes.json`, causing `execute_cargo_mutants_once` to hard-block with `MUTATION_OUTCOMES_MISSING`. Fixed at the root cause via pure `harness-core-pure` classifier + canonical evaluator reuse.
- `C3_R1_PREFIXED_ERROR_MARKERS`: C3 Round #1 flagged `trimmed.starts_with("ERROR ")` and `trimmed.starts_with("error:")` in `is_cargo_mutants_zero_mutatable_diff` as vulnerable to timestamp/logger-prefixed stderr error lines. Hardened to `trimmed.contains("ERROR ")` and `trimmed.contains("error:")` with explicit prefixed-error negative tests in both `harness-core-pure` and `mutation_freeze_gate`.
- `NRH_2_0_13_STAGE1_BINARY_RELEASE_DEADLOCK`: Rebasing `WT-80` directly onto `2c8c7a7` (`release(NRH-2.0.13)`) revealed that `resolve_diff_base_for_commit` returned `None` when `HEAD == main`, causing Stage-1 live C3 precheck to `git show` the release commit (failing UTF-8 decode on `bin/releases/NRH-2.0.13/nautilus-rust-harness.exe`) AND leaving first-commit uncommitted diffs blind in `build_stage1_live_c3_context_bundle`. Fixed permanently via `REQ-WT80-03`; with explicit Owner authorization (Option 1), aligned `test_wt77b_stage1_shift_left_and_pre_c3_fast_verdict` (`git_worktree.rs:3519-3537`) to assert `is_none()` on a fitting 64 KB diff while asserting BOTH `stage1_live_prod_diff_bytes == 128_000` AND `C3_BUNDLE_PROD_TRUNCATED` when raw 128 KB diff + ~6 KB fixed prompt exceeds the 128 KB bundle cap.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Scope**: `4` Rust files (`crates/harness-core-pure/src/mutation_policy.rs`, `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`, `crates/nautilus-rust-harness/src/git_worktree.rs`, `crates/nautilus-rust-harness/src/c3_evaluator.rs`), `SPEC_WT80`, `PLAN_WT80`, `TRACE_WT80.md`; `0` new dependencies, `0` `unsafe`, 1 Owner-authorized pre-existing test alignment (`test_wt77b_stage1_shift_left_and_pre_c3_fast_verdict` Option 1).
- **Verification**: All modified modules (`mutation_freeze_gate.rs`, `git_worktree.rs`, `c3_evaluator.rs`) remain `<= 2500` production lines (passes T7 anti-debt ceiling); full `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `--sync --verify`.

## [FRICTION_TAGS]
- `FRICTION-WT80-01`: Initial single-file draft pushed `mutation_freeze_gate.rs` above the T7 `2500`-line production ceiling (`lifecycle_e2e_test.rs:908`); resolved cleanly by moving the pure classifier to `harness-core-pure/src/mutation_policy.rs` and reusing `parse_and_evaluate_mutants_outcomes`.
- `FRICTION-WT80-02`: Fixing `resolve_diff_base_for_commit(..., allow_self_base = true)` surfaced that `test_wt77b_stage1_shift_left_and_pre_c3_fast_verdict` relied on the old first-commit blind spot for an exact 128 KB raw diff; halted per Red Line #2 and aligned per Owner Option 1 approval.

## [LESSON_CANDIDATES]
- Place pure deterministic gate classifiers in `crates/harness-core-pure` and reuse existing canonical evaluators rather than duplicating helper structs inside `crates/nautilus-rust-harness/src/*.rs` modules near the T7 `2500`-line production ceiling.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-80
- Lifecycle: IN_PROGRESS
- SKIPPED: NONE (`REQ-WT80-01`, `REQ-WT80-02`, and `REQ-WT80-03` implemented with pure unit + live-subprocess tests).
- UNCHECKED: Pre-C3 audit, C3 cross-model review, full mutation gate (`--close-prepare WT-80`), Owner `\vault\sign WT-80`, `--complete-seal WT-80`, merge to `main`, and `NRH-2.0.14` release packaging.
- RISKS: Downstream `WT-70E` remains blocked on `MUTATION_OUTCOMES_MISSING` until `WT-80` is sealed and packaged into `NRH-2.0.14`.
