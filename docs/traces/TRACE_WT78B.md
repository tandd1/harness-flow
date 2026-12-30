# TRACE_WT78B — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Implemented `REQ-WT78B-01` (`GAP-LL-01`): `quality_audit::sync_audit_defects_to_registry` now backfills missing `detected_stage`/`root_cause_bucket` across ALL entries of `wt_id` and executes transactional `BEGIN; ... build_sync_defect_registry_sql ... COMMIT;` to PostgreSQL `:5442` fail-closed when `StateBackend::Postgres` is active.
- Implemented `REQ-WT78B-02` (`GAP-LL-02`): `ast_policy_gate::handle_promote_policy_cli` scans existing `.agents/ast_rules/*.yml|.yaml` before Tricorder and rejects duplicate `id` or identical normalized `rule_block` (`[PROMOTE_POLICY_DUPLICATE_RULE]`), then auto-evicts `linked_lesson_ids` via `mark_lesson_graduated` in PG mode after promotion. Updated pre-existing `WT-72` fixture `GRAD-HOT` with Owner approval (`Red Line #2`) to a non-colliding pattern (`"uses unwrap_or_default"`).
- Implemented `REQ-WT78B-03` (`GAP-LL-03/04`): Added on-demand `--jit-lessons <path> [--limit N]` (`1..=5`, default `5`) in `lifecycle.rs` -> `ast_policy_gate::handle_jit_lessons_for_path_cli` + `select_module_scoped_jit_lessons`, ranking active `VALID` lessons by exact path/basename > crate > directory prefix > text match > effectiveness order without bloating Always-On rules.
- Implemented `REQ-WT78B-04` (`GAP-BYPASS-01`): Removed all 9 `contains("mock")` production bypasses across `runtime_gates.rs`, `quality_audit.rs`, and `semantic_gates.rs`.
- Implemented `REQ-WT78B-05` (`GAP-BYPASS-04` + `F11`): Widened `semantic_gates::audit_ast_fail_open_on_safety_domain` (`SAFETY_KEYWORDS` + git/attestation/worktree terms, `.unwrap_or_else`, `.ok().unwrap_or(...)`, `.ok().unwrap_or_else(...)`, and `Command::new(...).output().ok()`/`.status().ok()` -> `AST_FAIL_OPEN_SUBPROCESS`).
- Implemented `REQ-WT78B-06` (`F9`): Added `"docs/reports/defect_and_bug_registry.json"` to `git_worktree::is_permitted_attestation_commit_file`.
- Implemented `REQ-WT78B-07` (`F10`): Fail-closed `[MUTATION_OFFLOAD_MODE_UNSET]` when `.github/workflows/harness_flow_mutation_offload.yml` is present and `HARNESS_MUTATION_OFFLOAD` is unset; updated `parse_matching_gh_run` to prefer `completed`/`success` (or non-`cancelled`) runs over cancelled duplicates for the same commit SHA.

## [DEFECTS_AND_BUGS_FIXED]
- Pre-edit audit caught `Red Line #2` fixture collision in `ast_policy_gate.rs:1650` (`GRAD-HOT` duplicating `no_silent_ok_unwrap_or_default.yml` pattern); halted and obtained Owner approval before editing.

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
