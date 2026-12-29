# TRACE_WT77B — Shift-Left Stage 1 Gates, Pre-C3 Fast Reorder & Hook/Rule Hardening

## [DECISIONS]
- **REQ-WT77B-01**: Enforced `STAGE1_TASK_CONTRACT_MAX_BYTES` (`6144`B) and live+HEAD C3 120KB prod-diff precheck inside `git_worktree::evaluate_stage1_shift_left_halt_details` (`--verify-halt-gates` / `pre-commit`).
- **REQ-WT77B-02**: Shifted `configs/gates/harness_invariants.json` evaluation into Stage 1 (`evaluate_stage1_shift_left_halt_details`).
- **REQ-WT77B-03**: Added `--audit-quality <WT-ID> --pre-c3-fast` via single core `execute_quality_audit_with_mode` (`MUTATION_DEFERRED_FOR_PRE_C3_FAST`, `PRE_C3_FAST_PASSED`, never persists `verified_audit_reuse`); narrowed `c3_evaluator::verify_c3_preconditions_before_invocation` to private `fn` and enforced `lifecycle::is_close_seal_accepted_verdict` (`ACCEPTED`/`ACCEPTED_WITH_DEFERRED_FINDINGS` only) for close/seal.
- **REQ-WT77B-04**: Appended `n.project_id AS project_id` to `harness.v_hsm8_stale_lesson_candidates` (`sql/08_unified_living_architecture_ssot.sql`) and scoped `build_hsm8_tombstone_stale_query_sql` by `node_project_id` / `lesson_project_id`; verified against live PG `:5442`.
- **REQ-WT77B-05**: Wrapped `pre_tool_guard.ps1` (with secret-redacting `Sanitize-GuardMessage`) and `post_tool_lint.ps1` in outer fail-closed `try/catch`, scoped `git commit -n` regex to single command segment, and added `learning_release::plan_agents_hooks_stop_timeout_sync` (`Stop` timeout `>= 10`s, fail-closed on missing/invalid timeout/schema).
- **REQ-WT77B-06**: Added YAML frontmatter (`trigger: always_on`/`model_decision`) to all `7/7` `.agents/rules/*.md` (2 immutable rules applied by Owner).
- **REQ-WT77B-07**: Added `validate_rule_frontmatter` + `audit_rules_frontmatter_silent_drop` (`< 100ms`) in `--verify` and Stage 1 `--verify-halt-gates`.

## [DEFECTS_AND_BUGS_FIXED]
- `T7_LINE_CEILING`: Compacted `verify_c3_preconditions_before_invocation` (`c3_evaluator.rs <= 2500` prod lines).
- `STAGE1_LIVE_STAGED_C3_PRECHECK`: Added live `git diff <merge_base>` check, invalid `task_id` halt, empty flow-list rejection, nested `Stop[*].hooks[*]` sync.
- `MUTATION_CI_GATE_FAILED` (`52465820909` -> `52469116334`, `98.29%`, `0` safety missed): Added boundary/negative tests in `git_worktree.rs` and `learning_release.rs`.
- `AST_FAIL_OPEN_PATH_EXISTENCE`: Replaced `.exists()` in `evaluate_stage1_shift_left_from_repo` with explicit `NotFound` match.
- `C3_ROUND1..ROUND3`: Sanitized outer guard catch; tested `PRE_C3_FAST_PASSED` `verified_count=0` rejection; failed closed on missing `.agents/rules`, linked-worktree `.git` file, and git merge-base/diff errors; executed live PG `:5442` HSM-8 query canary.
- `C3_ROUND5..ROUND8`: Failed closed on blank/missing `task_id` (Owner bump); hardened strict zero-dep YAML frontmatter parser (quotes, escapes, inline `#` comments, flow lists, wrapped `description:`, aligned `SPEC_WT77B`); removed `.unwrap_or(0)` fallback in `plan_agents_hooks_stop_timeout_sync`.
- `C3_ROUND9`: Failed closed with `[STAGE1_GIT_METADATA_MISSING]` when `.git` is missing for contract WTs and checked `m.is_dir() || m.is_file()` (Owner bump); forbade `\t` anywhere in frontmatter; narrowed `verify_c3_preconditions_before_invocation` to private `fn` and added `is_close_seal_accepted_verdict` in `lifecycle.rs`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Scope**: 7 Rust files (`architecture_db_sync.rs`, `c3_evaluator.rs`, `doct_scanner.rs`, `git_worktree.rs`, `learning_release.rs`, `lifecycle.rs`, `quality_audit.rs`), `sql/08_unified_living_architecture_ssot.sql`, 2 PS1 hooks, 7 `.agents/rules/*.md`; 0 new crates, 0 `unsafe`.
- **Verification**: `cargo fmt --check` PASS, `cargo clippy --workspace --all-targets -- -D warnings` PASS, `cargo nextest run --workspace` 259/259 PASS, Stage 1 `--verify-halt-gates` PASS (`0` truncation).

## [FRICTION_TAGS]
- `IMMUTABLE_RULE_OWNER_HANDOFF`: `.agents/rules/credential-safety.md` and `ssot-and-atlas-governance.md` updated by Owner without bypassing hooks.

## [LESSON_CANDIDATES]
- Pair `HEAD`-based C3 budget checks with live `git diff <merge_base>` in Stage 1 to catch oversized diffs before commit.
- Handle both flat `Stop[*].timeout` and nested `Stop[*].hooks[*].timeout` fail-closed when syncing downstream `hooks.json`.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-77B
- Lifecycle: VERIFYING_MUTATION_AND_AUDIT
- SKIPPED: NONE (all 7 `SPEC_WT77B` requirements implemented and unit-tested).
- UNCHECKED: Final GHA mutation offload, `--audit-quality WT-77B`, `--run-c3-review WT-77B` Round #10, Owner `\vault\sign WT-77B`, and `NRH-2.0.12` release.
- RISKS: Downstream `D:\nautilus-rust-v2` rules missing frontmatter (`graphify.md`, `zero-synthetic-formula-and-engine-parity.md`) will fail `--verify` after `NRH-2.0.12` until `WT-71` adds frontmatter.
