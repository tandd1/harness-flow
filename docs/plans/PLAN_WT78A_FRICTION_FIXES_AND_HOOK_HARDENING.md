# PLAN_WT78A — Empirical NRH-2.0.12 Friction Fixes (`F1..F8`) & Hook Hardening

- **Linked Spec**: [SPEC_WT78A_FRICTION_FIXES_AND_HOOK_HARDENING.md](../specs/SPEC_WT78A_FRICTION_FIXES_AND_HOOK_HARDENING.md)
- **Worktree ID**: `WT-78A`
- **Target Branch**: `feat/wt78A-friction-fixes-and-hook-hardening`

## Impact Analysis
- **Blast Radius (`6` Rust files `<= 7`, `2` PowerShell hooks, `0` new deps, `0` breaking public signatures)**:
  1. `crates/harness-core-pure/src/lib.rs`: Extend `is_release_metadata_only_path` (`REQ-WT78A-01`).
  2. `crates/nautilus-rust-harness/src/pg_store.rs`: Add `resolve_behavioral_ac_timeout_secs` `[30, 900]` default `300s` and wire into `execute_behavioral_ac_to_evidence` (`REQ-WT78A-02`).
  3. `crates/nautilus-rust-harness/src/c3_evaluator.rs`: Exempt only active WT non-`APPROVED` attestation during `--run-c3-review` precheck (`REQ-WT78A-03`), add `pub(crate) fn build_stage1_live_c3_context_bundle` (`REQ-WT78A-05`), and enforce 3-phase waterfill protecting `.agents/rules/*.md` (`REQ-WT78A-05`).
  4. `crates/nautilus-rust-harness/src/git_worktree.rs`: Use live C3 bundle precheck in Stage 1 (`REQ-WT78A-05`).
  5. `crates/nautilus-rust-harness/src/quality_audit.rs`: Diff Red Line #2 strictly against `<base_ref>` (working tree + `--cached`) removing intermediate `HEAD` false positives (`REQ-WT78A-06`), and resolve `effective_pre_c3_fast` via `evaluate_repo_zero_prod_diff` so `ZERO_PROD_DIFF` worktrees hit `ZERO_PROD_DIFF_MUTATION_SKIPPED` -> `ACCEPTED` immediately (`REQ-WT78A-07`).
  6. `crates/nautilus-rust-harness/src/learning_release.rs`: Restrict `push_runtime_to_project` writes to canonical `main` root only (`REQ-WT78A-04`).
  7. `.agents/hooks/stop_verify_gate.ps1` + `.agents/hooks/pre_tool_guard.ps1`: Fail-closed catch block in `stop_verify_gate.ps1` + block `core.hooksPath` & PowerShell `-enc` bypasses in `pre_tool_guard.ps1` (`REQ-WT78A-08`).

## Execution Steps
1. Provision `WT-78A` via `--prepare-wt WT-78A --risk-lane high_risk` and `--preflight-wt WT-78A`, keeping `main` clean.
2. Implement `REQ-WT78A-01..04` (`harness-core-pure/src/lib.rs`, `pg_store.rs`, `c3_evaluator.rs`, `learning_release.rs`) with positive & negative unit tests.
3. Implement `REQ-WT78A-05..07` (`c3_evaluator.rs`, `git_worktree.rs`, `quality_audit.rs`) with live temp-repo tests.
4. Implement `REQ-WT78A-08` (`.agents/hooks/stop_verify_gate.ps1`, `.agents/hooks/pre_tool_guard.ps1`) + PowerShell regression tests.
5. Run clause-by-clause pre-C3 self-audit, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo nextest run --workspace`, `--sync --verify`.
6. Write 6-section `TRACE_WT78A.md`, commit, refresh Graphify, run `--audit-quality WT-78A --pre-c3-fast` -> `--run-c3-review WT-78A` (target Round #1 APPROVED) -> commit receipt -> full `--audit-quality WT-78A` -> `--close-prepare WT-78A` -> Owner `\vault\sign WT-78A` -> `--complete-seal WT-78A`.
