# TRACE_WT77B — Shift-Left Stage 1 Gates, Pre-C3 Fast Reorder & Hook/Rule Hardening

## [DECISIONS]
- **REQ-WT77B-01**: Added `STAGE1_TASK_CONTRACT_MAX_BYTES` (`6144` bytes) and live + HEAD C3 120KB prod-truncation prechecks inside `quality_audit::evaluate_stage1_shift_left_halt_details`, wired into `verify_candidate_diff_and_halt_gates` (`--verify-halt-gates` / `pre-commit`).
- **REQ-WT77B-02**: Shifted `configs/gates/harness_invariants.json` hot-policy manifest evaluation (`load_repo_invariant_manifest` + `evaluate_invariant_manifest`) into Stage 1 (`evaluate_stage1_shift_left_halt_details`) so policy additions enforce in `< 1s` without recompiling the harness binary.
- **REQ-WT77B-03**: Added `--audit-quality <WT-ID> --pre-c3-fast` routed through single internal core `quality_audit::execute_quality_audit_with_mode(..., pre_c3_fast)` (preserving single `pub fn execute_quality_audit_detailed` per `LC-WT75C-02`). Passes `skip_mutation_for_pre_c3: true` into `git_worktree::run_layer3_rust_checks_dedup` (`MUTATION_DEFERRED_FOR_PRE_C3_FAST`), writes `PRE_C3_FAST_PASSED` via `finalize_quality_audit_verdict` (never `ACCEPTED`, never persists `verified_audit_reuse`), and allows `c3_evaluator::verify_c3_preconditions_before_invocation` to accept `PRE_C3_FAST_PASSED` while `--close-prepare`/`--complete-seal` strictly require full mutation `ACCEPTED`.
- **REQ-WT77B-04**: Appended trailing `n.project_id AS project_id` to `CREATE OR REPLACE VIEW harness.v_hsm8_stale_lesson_candidates` in `sql/08_unified_living_architecture_ssot.sql` and updated `architecture_db_sync::build_hsm8_tombstone_stale_query_sql` to filter `WHERE node_project_id = {proj_sql} AND lesson_project_id IN ({proj_sql}, 'shared')`, preserving existing test assertions and verifying against live PostgreSQL `:5442`.
- **REQ-WT77B-05**: Wrapped `.agents/hooks/pre_tool_guard.ps1` in an outer fail-closed `try { ... } catch { Exit-GuardDeny -Code "GUARD_INTERNAL_ERROR" ... }`, scoped the `git commit -n` / `--no-verify` regex so `-n` cannot match across `;|&` command separators, wrapped `.agents/hooks/post_tool_lint.ps1` in outer `try/catch` sanitized via `Sanitize-HookMessage`, and added `learning_release::plan_agents_hooks_stop_timeout_sync` (normalizing flat and nested `Stop` hook `timeout` to `>= 10`s across downstream projects and worktrees during `--sync-governance`).
- **REQ-WT77B-06**: Added canonical YAML frontmatter (`---` + `trigger: always_on` / `model_decision`) to all `7/7` `.agents/rules/*.md` files in `D:\harness-flow` (keeping Always-On budget `<= 3,500` tokens; 2 Owner-immutable rules `credential-safety.md` and `ssot-and-atlas-governance.md` applied by Owner).
- **REQ-WT77B-07**: Added `doct_scanner::validate_rule_frontmatter` and `audit_rules_frontmatter_silent_drop` (`< 100ms`), wired into both `--verify` (`audit_context_and_skill_taxonomy`) and Stage 1 `--verify-halt-gates` (`evaluate_stage1_shift_left_halt_details`), failing closed on missing/unclosed `---`, unknown/duplicate `trigger:`, missing `description:` for `model_decision`, or empty `globs:` for `glob`.

## [DEFECTS_AND_BUGS_FIXED]
- `T7_LINE_CEILING` (`crates/nautilus-rust-harness/src/c3_evaluator.rs`): compacted repeated `req_u64`/`req_str` field parsing inside `verify_c3_preconditions_before_invocation` so `c3_evaluator.rs` remains below the `<= 2500` production line ceiling (`2487` lines).
- `STAGE1_LIVE_STAGED_C3_PRECHECK` (`crates/nautilus-rust-harness/src/quality_audit.rs`, `doct_scanner.rs`, `learning_release.rs`): hardened Stage 1 pre-commit C3 budget check to inspect live `git diff <merge_base>` under `crates/`, failed closed on invalid `task_id` in `evaluate_stage1_shift_left_halt_details`, rejected whitespace-only `globs: [  ]` in `validate_rule_frontmatter`, and supported both flat and nested `Stop[*].hooks[*]` schemas in `plan_agents_hooks_stop_timeout_sync`.
- `MUTATION_CI_GATE_FAILED` (GHA run `52465820909`, commit `092638b`, initial `kill_rate=78.1%`, `safety_branch_missed=8`): added targeted unit tests in `git_worktree.rs` and `learning_release.rs` killing all 8 safety-branch mutants (`STAGE1_TASK_CONTRACT_MAX_BYTES == 6144`, `validate_rule_frontmatter` blank/comment/tab/indented-without-globs branches, `audit_rules_frontmatter_silent_drop` non-directory `NotFound` guard, `finalize_quality_audit_verdict` all 3 isolated failure axes) plus `evaluate_stage1_shift_left_from_repo`, exact `C3_CLEAN_BUNDLE_MAX_BYTES` boundary, `is_valid_stage1_wt_id` `-`/`_`/invalid chars, `finalize_quality_audit_and_reuse`, and downstream worktree `hooks.json` sync (re-run `52469116334` passed at `98.29%`, `0` safety-branch missed).
- `AST_FAIL_OPEN_PATH_EXISTENCE` (`crates/nautilus-rust-harness/src/git_worktree.rs:1357`): replaced fail-open `contract_path.exists()` inside `evaluate_stage1_shift_left_from_repo` with fail-closed `fs::read_to_string` matching only `ErrorKind::NotFound` explicitly and added a directory-collision negative test.
- `C3_ROUND1_PRE_TOOL_GUARD_SANITIZE` (`.agents/hooks/pre_tool_guard.ps1:809`): added secret-redacting bounded `Sanitize-GuardMessage` (`MaxChars = 500`) in outer fail-closed `catch` before passing `$safeErr` to `Exit-GuardDeny`.
- `C3_ROUND1_PRE_C3_ZERO_VERIFIED_TEST` (`crates/nautilus-rust-harness/src/c3_evaluator.rs:2259`): documented explicit `verified_count > 0` enforcement for `PRE_C3_FAST_PASSED` and added negative unit test proving `verified_count = 0` fails closed with `C3_PRECHECK_AUDIT_BLOCKED`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Scope**: 7 Rust source files (`architecture_db_sync.rs`, `c3_evaluator.rs`, `doct_scanner.rs`, `git_worktree.rs`, `learning_release.rs`, `lifecycle.rs`, `quality_audit.rs`), 1 SQL view (`sql/08_unified_living_architecture_ssot.sql`), 2 PowerShell hooks (`pre_tool_guard.ps1`, `post_tool_lint.ps1`), 7 `.agents/rules/*.md` frontmatter headers; 0 new crates, 0 `unsafe`.
- **Verification**: `cargo fmt --all -- --check` PASS, `cargo clippy --workspace --all-targets -- -D warnings` PASS, `cargo nextest run --workspace` 258/258 PASS, PowerShell AST parse PASS on both hooks.

## [FRICTION_TAGS]
- `IMMUTABLE_RULE_OWNER_HANDOFF`: `.agents/rules/credential-safety.md` and `.agents/rules/ssot-and-atlas-governance.md` are protected by `pre_tool_guard.ps1` `$immutablePatterns`; handed off cleanly to Owner for frontmatter prepend without bypassing any hook.

## [LESSON_CANDIDATES]
- When adding a Stage 1 pre-commit gate that reuses a `HEAD`-based C3 helper, pair it with a live `git diff <merge_base>` check so oversized staged diffs are caught before commit rather than only after commit.
- When syncing `.agents/hooks.json` across heterogeneous downstream repos, handle both flat `Stop[*].timeout` and nested `Stop[*].hooks[*].timeout` structures without mutating unrelated keys.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-77B
- Lifecycle: VERIFYING_MUTATION_AND_AUDIT
- SKIPPED: NONE (all 7 `SPEC_WT77B` requirements implemented, Owner-immutable rules updated, unit tests expanded to kill surviving mutants from GHA run `52465820909`).
- UNCHECKED: Re-verified GHA mutation offload, `--audit-quality WT-77B`, `--run-c3-review WT-77B`, Owner `\vault\sign WT-77B`, and unified `NRH-2.0.12` release packaging (follow in lifecycle order).
- RISKS: Once `NRH-2.0.12` activates the Stage 1 Silent-Drop Rule Gate on `D:\nautilus-rust-v2`, existing rules missing YAML frontmatter (`graphify.md`, `zero-synthetic-formula-and-engine-parity.md`) will fail `--verify` until `WT-71` adds their frontmatter.
