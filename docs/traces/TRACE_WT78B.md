# TRACE_WT78B — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Implemented `REQ-WT78B-01` (`GAP-LL-01`): `quality_audit::sync_audit_defects_to_registry` now backfills missing `detected_stage`/`root_cause_bucket` across ALL entries of `wt_id` and executes transactional `BEGIN; ... build_sync_defect_registry_sql ... COMMIT;` to PostgreSQL `:5442` fail-closed when `StateBackend::Postgres` is active.
- Implemented `REQ-WT78B-02` (`GAP-LL-02`): `ast_policy_gate::handle_promote_policy_cli` scans existing `.agents/ast_rules/*.yml|.yaml` before Tricorder and rejects duplicate `id` or identical normalized `rule_block` (`[PROMOTE_POLICY_DUPLICATE_RULE]`), atomically stages and publishes the rule file first, then graduates all `linked_lesson_ids` in ONE atomic PG transaction (`build_atomic_graduate_lessons_sql`), rolling back the published rule file if PG fails (zero post-commit rename failure window). Updated pre-existing `WT-72` fixture `GRAD-HOT` with Owner approval (`Red Line #2`) to a non-colliding pattern (`"uses unwrap_or_default"`).
- Implemented `REQ-WT78B-03` (`GAP-LL-03/04`): Added on-demand `--jit-lessons <path> [--limit N]` (`1..=5`, default `5`) in `lifecycle::try_handle_fast_cli_command` (`main.rs:91,153`) -> `ast_policy_gate::handle_jit_lessons_for_path_cli` + `select_module_scoped_jit_lessons`, ranking active `VALID` lessons strictly by the 3 anchor tiers (`exact path/basename > crate > directory prefix`) followed by effectiveness order and excluding zero-score unrelated/text-only entries without bloating Always-On rules.
- Implemented `REQ-WT78B-04` (`GAP-BYPASS-01`): Removed all 9 `contains("mock")` production bypasses across `runtime_gates.rs`, `quality_audit.rs`, and `semantic_gates.rs`.
- Implemented `REQ-WT78B-05` (`GAP-BYPASS-04` + `F11`): Widened `semantic_gates::audit_ast_fail_open_on_safety_domain` (`SAFETY_KEYWORDS` + git/attestation/worktree terms, `.unwrap_or_else`, `.ok().unwrap_or(...)`, `.ok().unwrap_or_else(...)`, and `Command::new(...).output().ok()`/`.status().ok()` -> `AST_FAIL_OPEN_SUBPROCESS`).
- Implemented `REQ-WT78B-06` (`F9`): Added `"docs/reports/defect_and_bug_registry.json"` to `git_worktree::is_permitted_attestation_commit_file`.
- Implemented `REQ-WT78B-07` (`F10`): Fail-closed `[MUTATION_OFFLOAD_MODE_UNSET]` when `.github/workflows/harness_flow_mutation_offload.yml` is present and `HARNESS_MUTATION_OFFLOAD` is unset; updated `parse_matching_gh_run` to prefer `completed`/`success` (or non-`cancelled`) runs over cancelled duplicates for the same commit SHA.

## [DEFECTS_AND_BUGS_FIXED]
- Pre-edit audit caught `Red Line #2` fixture collision in `ast_policy_gate.rs:1650` (`GRAD-HOT` duplicating `no_silent_ok_unwrap_or_default.yml` pattern); halted and obtained Owner approval before editing.
- C3 Round #1 P1 #1 (`lifecycle.rs:1452`): Aligned `SPEC_WT78B` and `PLAN_WT78B` with the canonical production CLI dispatcher `lifecycle::try_handle_fast_cli_command` (`main.rs:91,153`) and re-ran `--preflight-wt WT-78B`.
- C3 Round #1 P1 #2 (`ast_policy_gate.rs:1024`): Replaced per-lesson graduation loop with single-TX `build_atomic_graduate_lessons_sql` + staged publish (`publish_promoted_rule_with_evictor`) so any PG error leaves both the rule file and all PG lesson rows untouched.
- C3 Round #1 P1 #3 (`ast_policy_gate.rs:1108`): Removed the extra text-match score tier and filtered out `score == 0` entries in `score_jit_lesson_for_path` / `select_module_scoped_jit_lessons` so only lessons with a qualifying module-path anchor are returned, ranked by exact/basename > crate > directory prefix > effectiveness.
- C3 Round #2 P1 #1 (`ast_policy_gate.rs:1002`): Reordered `publish_promoted_rule_with_evictor` to atomically stage and rename the rule file into `dest` BEFORE executing the single-TX PG graduation, removing `dest` if PG fails — eliminating the post-commit rename failure window so both publish failure and PG failure leave rule file and PG lesson states completely unchanged.
- C3 Round #3 P1 #1 (`ast_policy_gate.rs:821`): Added `extract_normalized_ast_pattern` so `check_duplicate_ast_rule` compares trimmed/unquoted `pattern:` values independently of sibling `rule:` fields (`not:`, `inside:`) or metadata.
- C3 Round #3 P1 #2 (`ast_policy_gate.rs:1197`): Added `select_module_scoped_jit_lessons_by_effectiveness` + `build_scoped_jit_lessons_with_effectiveness_sql` so `handle_jit_lessons_for_path_cli` loads explicit `effectiveness_score` from PG, validates finiteness fail-closed, and sorts by `(anchor_tier DESC, effectiveness_score DESC, lesson_id ASC)` (verified with reversed-order same-tier tests).
- C3 Round #3 P1 #3 (`ast_policy_gate.rs:1340`): Removed synthetic `"AUDIT_FAIL"` fallback in `backfill_wt_defect_stages_and_buckets`; entries lacking a valid bracketed `[TAG]` preserve `None` and emit `[DEFECT_STAGE_BACKFILL_MISSING_TAG]`.
- C3 Round #3 P1 #4 (`semantic_gates.rs:1287`): Replaced fixed 256-byte prefix cap with statement-bounded `find_statement_prefix_start` (4,096 B) and added multiline, spaced, commented, and >300-char builder chain + non-`Command` negative tests (`test_wt78b_subprocess_fail_open_multiline_whitespace_and_long_chain_variants`).
- C3 Round #4 P1 #1 (`ast_policy_gate.rs:1408`): Replaced pre-filtering `LIMIT 100` in PG `--jit-lessons` query with `build_anchor_qualified_jit_lessons_sql`, evaluating 3-tier anchor qualification (`WHERE q.anchor_tier > 0`) across the entire `VALID` candidate set BEFORE `ORDER BY q.anchor_tier DESC, q.effectiveness_score DESC, q.lesson_id ASC LIMIT {limit}`.
- C3 Round #5 P1 #1 (`quality_audit.rs:1439`): Replaced single-prefix backfill with `backfill_wt_defect_stages_and_buckets_scoped` taking both `GateAudit.root_cause_prefix()` and `QualityAudit.root_cause_prefix()` explicitly, preserving `None` with stderr diagnostic on unrecognized scope prefixes instead of silently defaulting to quality scope.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Batched all file reads and all 8 file edits in parallel turns; zero unnecessary full-file dumps.
- Every modified `.rs` module verified under the `2,500` prod LOC T7 ceiling (`7` `.rs` files total, `0` new deps).

## [FRICTION_TAGS]
- `RED_LINE_2_OWNER_CONFIRMED`: `test_wt72_ast_policy_gate_tricorder_and_per_file_cache` fixture `GRAD-HOT` updated with explicit Owner approval to preserve strict `REQ-WT78B-02` duplicate-pattern enforcement.

## [HARNESS_ESCALATION]
- NONE

## [LESSON_CANDIDATES]
- Enforce Stage 1 `AST_FAIL_OPEN_SUBPROCESS` (`Command::new().output().ok()`) and remove `contains("mock")` exclusions across all production scanners so fail-open subprocesses and production `mock_*` files are caught in `< 1s` before C3.
- Require explicit `HARNESS_MUTATION_OFFLOAD` when `.github/workflows/harness_flow_mutation_offload.yml` exists to prevent accidental 65-minute local Windows mutation runs.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-78B
- SKIPPED: NONE (all 7 requirements `REQ-WT78B-01..07`, clippy `-D warnings`, full workspace tests, T7 line ceilings, Living Doct, and C3/CI offload gates executed).
- UNCHECKED: NONE (all new fail-closed branches verified with positive and negative unit tests).
- RISKS: Active binary remains `NRH-2.0.12` until Owner cuts consolidated `NRH-2.0.13` after `WT-80`; `WT-78B` ships backward-compatible CLI and PG sync paths.
