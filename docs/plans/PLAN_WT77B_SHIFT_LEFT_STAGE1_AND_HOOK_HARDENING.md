# PLAN_WT77B — Shift-Left Stage 1 Gates, Pre-Mutation Fast C3, HSM8 View Fix & Fail-Closed Hooks

- **Linked Spec**: [SPEC_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md](../specs/SPEC_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md)
- **Worktree ID**: `WT-77B`
- **Target Branch**: `feat/wt77B-shift-left-stage1-and-hook-hardening`

## Impact Analysis

- **Blast Radius (`7` Rust files `<= 7` threshold, `1` SQL view, `2` hooks, `7` rules, `0` breaking public signatures)**:
  1. `crates/nautilus-rust-harness/src/doct_scanner.rs`: Add pure deterministic `validate_rule_frontmatter` + `audit_rules_frontmatter_silent_drop` and wire into `audit_context_and_skill_taxonomy` (`--verify`, `< 100ms`).
  2. `crates/nautilus-rust-harness/src/quality_audit.rs`: Wire Stage 1 checks (`task_contract.json <= 6144 B`, C3 120KB bundle precheck, `harness_invariants.json` hot-policy, Silent-Drop rule frontmatter) into `verify_candidate_diff_and_halt_gates`; add `execute_quality_audit_with_mode(..., pre_c3_fast: bool)` delegating from `execute_quality_audit_detailed(..., false)` and emitting `PRE_C3_FAST_PASSED` without `audit_reuse`.
  3. `crates/nautilus-rust-harness/src/git_worktree.rs`: Extend `pub(crate) fn run_layer3_rust_checks_dedup` with `skip_mutation_for_pre_c3: bool` emitting `MUTATION_DEFERRED_FOR_PRE_C3_FAST` when `true`.
  4. `crates/nautilus-rust-harness/src/c3_evaluator.rs`: Allow `verify_c3_preconditions_before_invocation` to accept `"PRE_C3_FAST_PASSED"` alongside `"ACCEPTED"` / `"ACCEPTED_WITH_DEFERRED_FINDINGS"` when `blocked == 0 && unverified == 0 && verified > 0 && tree == HEAD^{tree}`.
  5. `crates/nautilus-rust-harness/src/lifecycle.rs`: Wire `--pre-c3-fast` flag on `--audit-quality <WT-ID>` while preserving full mutation enforcement on `--audit-quality` (default), `--close-prepare`, and `--complete-seal`; add PowerShell hook regression tests.
  6. `crates/nautilus-rust-harness/src/architecture_db_sync.rs` + `sql/08_unified_living_architecture_ssot.sql`: Append `n.project_id AS project_id` to `harness.v_hsm8_stale_lesson_candidates`, align `build_hsm8_tombstone_stale_query_sql`, and verify in live PostgreSQL `:5442` transactional canary.
  7. `crates/nautilus-rust-harness/src/learning_release.rs`: Normalize downstream `.agents/hooks.json` `Stop` hook `timeout` to `10` in `sync_governance_to_all_projects`.
  8. `.agents/hooks/pre_tool_guard.ps1` + `.agents/hooks/post_tool_lint.ps1`: Add minimal-diff outer `try/catch` fail-closed/sanitized wrappers and fix `git commit -n` regex not to cross `;|&`.
  9. `.agents/rules/*.md` (7 files): Add valid Antigravity YAML frontmatter (`trigger: always_on` / `model_decision`, keeping Always-On `<= 3,500` tokens; Owner edits the 2 immutable files).
- **Security / Invariant Preservation**:
  - `PRE_C3_FAST_PASSED` can NEVER persist `audit_reuse`, NEVER emit `ACCEPTED`, and NEVER satisfy `--close-prepare` or `--complete-seal`.
  - Red Line #1/#2, MakerChecker, full CI mutation before seal, Owner Ed25519 Vault signing, and Remote CI remain 100% enforced.

## Execution Steps

1. Run `--prepare-wt WT-77B` (`high_risk`) and `--preflight-wt WT-77B`.
2. Implement `REQ-WT77B-07` (`doct_scanner.rs` frontmatter validator) and `REQ-WT77B-06` (5 non-immutable `.agents/rules/*.md` + coordinate with Owner on the 2 immutable rules `credential-safety.md` and `ssot-and-atlas-governance.md`).
3. Implement `REQ-WT77B-01`, `REQ-WT77B-02`, and `REQ-WT77B-03` (`quality_audit.rs`, `git_worktree.rs`, `c3_evaluator.rs`, `lifecycle.rs`) with full positive + negative tests.
4. Implement `REQ-WT77B-04` (`sql/08_unified_living_architecture_ssot.sql`, `architecture_db_sync.rs` + live `:5442` canary) and `REQ-WT77B-05` (`pre_tool_guard.ps1`, `post_tool_lint.ps1`, `learning_release.rs` Stop `timeout = 10` sync + tests).
5. Run 6-axis fail-closed self-audit, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `--sync --verify`.
6. Write 6-section `docs/traces/TRACE_WT77B.md`, commit, refresh Graphify/CodeGraph, run `--dbtest-verify WT-77B`, `--audit-quality WT-77B` -> `--run-c3-review WT-77B` -> `--close-prepare WT-77B` for Owner `\vault\sign WT-77B`.
