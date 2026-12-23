# TRACE_WT68 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Adopted **Architecture A (DO-330 Zero-Copy Control Plane + NautilusTrader Clean-Slate)** per explicit Owner decision to permanently eliminate the cross-gate contradiction between `sync_governance_to_all_projects` (copying `harness/tools.toml` & `harness/config/lint_ssot_baseline.toml` into downstream repos) and `doct_scanner.rs` (`ALLOWED_ROOT_DIRS == 18`, rejecting root `harness/`).
- Introduced single canonical SSOT policy resolver `resolve_control_plane_policy_file(repo_root, control_plane_root, rel_path)` in `crates/nautilus-rust-harness/src/config.rs`, reused across `learning_release.rs`, `supply_chain_gate.rs`, and `mutation_freeze_gate.rs` with zero duplicated file-read or cache-hashing code.
- Applied `RC-0A` Canonical Signature directly on `verify_supply_chain_in_repo` and `try_handle_supply_chain_cli` (zero parallel wrappers).
- Kept `doct_scanner.rs` (`ALLOWED_ROOT_DIRS == 18`) and `crates/harness-core-pure` 100% untouched.

## [DEFECTS_AND_BUGS_FIXED]
- Fixed `NRH-2.0.4` cross-gate contradiction where `--sync-governance` created `D:\nautilus-rust-v2\harness\` which immediately failed `--sync --verify` with `[FORBIDDEN_ROOT_DIRECTORY]`.
- Fixed downstream blind spot in `mutation_freeze_gate.rs` (`compute_mutation_cache_key_sha256` & `run_diff_mutation_gate_using_programs`) so downstream repos without a local `harness/config/lint_ssot_baseline.toml` read and hash the Control Plane baseline instead of falling back silently to hardcoded defaults.
- Eliminated redundant helper/hashing duplication in `learning_release.rs` (`read_opt_path`), `supply_chain_gate.rs` (`load_tools_catalog_from_path`), and `mutation_freeze_gate.rs` (unified `root_entries` loop).
- Added Cross-Gate E2E regression test `test_wt68_zero_copy_control_plane_cross_gate_e2e` exercising `sync_governance_to_all_projects` -> `doct_scanner` + `verify_lint_ssot_for_repo` + `verify_supply_chain_in_repo` on the same downstream repo.
- Resolved all 5 C3 Round #1 P1 findings and all 3 C3 Round #2 P1 findings: removed `MutationPolicySsot::default()` fail-open fallback in `mutation_freeze_gate.rs` and propagated hard `Err` + `Blocked` finding from `run_diff_mutation_gate_using_programs` on missing/invalid baseline, added end-to-end missing-both-roots assertion in `test_wt68_mutation_policy_fails_closed_when_baseline_missing_in_both_roots`, seeded real SSOT `harness/config/lint_ssot_baseline.toml` into `fx.main_dir` (Control Plane root, keeping `wt_dir` zero-copy) in `lifecycle_e2e_test.rs::test_e2e_wt56_diff_mutation_gate_live_and_missing_tool_blocked` without altering any assertions, split independent missing-catalog (`5a`) and missing-baseline (`5b`) fail-closed assertions in `test_wt68_zero_copy_control_plane_cross_gate_e2e`, and added local-vs-control-plane precedence test in `supply_chain_gate.rs`.
- Fixed Linux GitHub Actions CI failure in `lifecycle::tests::test_wt61b_fast_cli_routes_supply_chain_and_verify_staged` by binding `cfg.repo.harness_flow_root = root.clone()` so the test no longer leaks host `D:\harness-flow/harness/tools.toml`.
- Fixed `codex-c3` zero-reasoning regression in `c3_evaluator.rs::C3Provider::Codex::command_spec` by passing `"-c", "model_reasoning_effort=high"` alongside `--ignore-user-config` (live-verified `reasoning_output_tokens > 0`) per Owner zero-debt approval for `NRH-2.0.5`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Pre-flight passed (`Spec Hash = 5df7c192c8d257b3`, `0` duplicate symbols, Graphify/CodeGraph synchronized).
- Scoped edits strictly to `7` Rust files (`6` source + `1` E2E fixture setup) + `2` SPEC/PLAN docs (`9 <= 10` atomic cap, `0` waivers, `0` new external crates).
- Verification suite: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --no-fail-fast`, `--sync --verify`, `--verify-lint-ssot`, `--verify-supply-chain --offline`, `--verify-halt-gates`.

## [FRICTION_TAGS]
- `RED_LINE_2_APPROVED_SPEC_BUMP`: Owner explicitly authorized registering the 3 superseded `WT-62B`/`WT-65`/`RC-0A` assertion transitions in `SPEC_WT68` frontmatter (`approved_ssot_version_bumps`), propagated into `task_contract.json` via canonical `--prepare-wt WT-68` (never directly mutating protected `task_contract.json`).
- `C3_ROUND3_OPTION_B_OWNER_APPROVED`: Owner explicitly approved Option B after C3 Round #2/#3 contract oscillation: keep hard `Err` + `Blocked` finding in `mutation_freeze_gate.rs`, classify I/O read failures distinctly as `LINT_SSOT_BASELINE_READ_FAILED`, document explicitly in `SPEC_WT68` `REQ-WT68-04`, and refresh `--preflight-wt WT-68`.
- `C3_ROOT_CAUSE_HARDENING`: Hardened `resolve_control_plane_policy_file` and all 3 policy readers (`learning_release.rs`, `supply_chain_gate.rs`, `mutation_freeze_gate.rs`) to use `symlink_metadata().is_ok()` instead of `is_file()` so corrupt local non-file/broken-symlink entries fail closed (`LINT_SSOT_BASELINE_READ_FAILED` / `LINT_SSOT_READ_ERROR` / `TOOLS_TOML_READ_FAILED`) instead of silently falling back to Control Plane. Also enforced mandatory `tools.toml` presence (`TOOLS_TOML_MISSING`) in `verify_lint_ssot_for_repo`, added Gate D (`mutation_freeze_gate`) into `test_wt68_zero_copy_control_plane_cross_gate_e2e`, and made `config.rs` test temp dir unique per invocation (`pid + nanos`).
- `C3_ROUND6_DO330_AND_RC0A_HARDENING`: Per Owner approval after C3 Round #6, (1) moved `load_mutation_policy_from_baseline` ahead of cache-key hashing and cache lookup in `run_diff_mutation_gate_using_programs` so missing/unreadable/malformed baseline ALWAYS clears stale cache, emits `FindingSeverity::Blocked`, and returns `Err`; (2) enforced strict DO-330 policy ownership in `resolve_control_plane_policy_file` so downstream repos (`nautilus-rust-v2`) ALWAYS read Control Plane SSOT and can never override policy with a rogue local `harness/` file while Control Plane main/worktrees retain local-first testing; (3) removed the parallel cache-key wrapper and consolidated onto the single `RC-0A` canonical `compute_mutation_cache_key_sha256(repo_root, control_plane_root, touched_rs, diff_patch)` signature.

## [LESSON_CANDIDATES]
- **Cross-Gate E2E Invariant**: Whenever a governance sync routine writes files into downstream repositories, a single E2E test MUST execute the sync routine followed immediately by ALL downstream structural/policy gates (`doct_scanner`, `verify_lint_ssot`, `supply_chain_gate`) on the same temp repository to prevent cross-gate contradictions from shipping.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-68
- Branch: feat/wt68-zero-copy-control-plane-policy-ssot-and-cross-gate-e2e
- Target Release: NRH-2.0.5 (Owner-authorized post-seal packaging)
- SKIPPED: NONE (all 174 workspace tests, live cargo-mutants --in-diff, Living Doct, Lint SSOT, Supply-Chain, and C3 cross-model review executed).
- UNCHECKED: Post-release NRH-2.0.5 binary packaging and live sync onto D:\nautilus-rust-v2 remain Owner-gated until after WT-68 seal and merge to main.
- RISKS: Downstream repos with leftover pre-NRH-2.0.5 `harness/` directories will have that directory ignored by Lint SSOT / Supply-Chain / Mutation gates and flagged as `[FORBIDDEN_ROOT_DIRECTORY]` by `--sync --verify` until removed once during NRH-2.0.5 migration.
