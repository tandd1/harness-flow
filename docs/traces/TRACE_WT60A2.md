# TRACE_WT60A2 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **D-01 (`R1` Single-Owner Learning CLI Consolidation)**: Moved `handle_log_defect`, `print_prepare_wt_learning_summary`, and all learning fast-CLI arms (`--score-learning`, `export-ledger`/`--export-ledger`, `--log-defect`, `--graduate-lessons`, `--mark-lesson-graduated`, plus new `--sync-lessons`, `--prune-stale-lessons`, `--validate-trade-rec`) from `lifecycle.rs` into `learning_loop_engine.rs` behind canonical `try_handle_learning_cli_command` (`lifecycle.rs = 1,946 <= 2,000` prod lines; `0` `pub use` shims; `HARNESS-LEARNING-LOOP-EDGE` updated).
- **D-02 (`R2` PG `ORDER BY 0` Fix, Anti-Truncation DB-Parity Rubric & Transactional Trace->PG Upsert)**: Eliminated invalid `ORDER BY 0 DESC` when `crate_tokens.is_empty()` in `build_jit_lessons_query_sql` (Owner-approved Red Line #2 test assertion update at `learning_loop_engine.rs:1302`); hardened `score_single_lesson_row` (unbalanced backticks, `summary == rule_text` duplication, ellipsis truncation -> `<= 40`, `needs_repair = true`, `TIER_C_CANDIDATE` strictly matching live PG `lessons_learned_lesson_tier_check`); implemented per-lesson scoped recurrence penalties + `harness.v_defect_escape_scorecard` integration; upgraded `sync_lessons_and_handover_from_trace` to transactional 2-table Trace->PG upsert (`lessons_learned` + `lesson_engineering_details`) with canonical 6-column ledger parity and `main_root`-scoped writes (preventing `.worktrees/*` `DIRTY_WORKTREE` before `\vault\sign`).
- **D-03 (`R3` Repo-Scoped Stale-Lesson Pruning & Glicko-2 Feedback)**: Implemented `prune_stale_lessons` (`--prune-stale-lessons [--dry-run]`) strictly isolated to `domain = 'ENGINEERING' AND project_id = <current_project_id> AND validity_state = 'VALID'`, evaluating authoritative `source_anchors` against disk + `syn` AST (`crates/**/*.rs`) + `graphify-out/graph.json`, soft-deprecating only all-missing-anchor rows (`DEPRECATED` / `STALE_ANCHOR:...`, zero `DELETE`, preserving 0-anchor rows); implemented fail-closed `compute_glicko2_lesson_update` (`[0.0, 1.0]`, rejecting `NaN`/`Inf`/`sigma <= 0`) wired via `run_post_audit_learning_loop` in `run_pre_sign_audit` & `run_complete_seal`.
- **D-04 (`R4` & `R5` Cross-Repo `TradeRecommendationWire` Gate & `WT-60B` C3 P2 Parity)**: Implemented `#[serde(deny_unknown_fields)] TradeRecommendationWire` matching live `public.hsm8_recommendations` (5 severities incl. `INFO`, 6 lifecycle statuses, optional `intent_id`/`strategy_version`/`evidence`/`param_changes`/`market_context`/`regret_score`) + `--validate-trade-rec --file <path>`; closed both `WT-60B` C3 P2 items (`"http://"` in `error_sanitizer.rs::DSN_SCHEMES` and `if ($MaxChars -le 0) { return "" }` in `.agents/hooks/post_tool_lint.ps1`).

## [DEFECTS_AND_BUGS_FIXED]
- **DEF-WT60A2-01 (`G1` PostgreSQL `ORDER BY 0 DESC` Regression)**: `build_jit_lessons_query_sql` emitted `ORDER BY 0 DESC` when `allowed_crate_prefix` had no concrete crate token (e.g. `crates/**`), causing PostgreSQL `:5442` to reject `--prepare-wt` with `ORDER BY position 0 is not in select list`. Fixed by omitting `{crate_boost} DESC,` when `crate_tokens.is_empty()` and updating the pre-existing unit assertion with Owner Red Line #2 approval.
- **DEF-WT60A2-02 (`G3` Non-SSOT `TIER_C_ADVISORY` vs PG `CHECK` Constraint)**: Live PG `lessons_learned_lesson_tier_check` allows only `TIER_A_HARDENED | TIER_B_VERIFIED | TIER_C_CANDIDATE`. Aligned `score_single_lesson_row` to emit `TIER_C_CANDIDATE` + `needs_repair: bool`.
- **DEF-WT60A2-03 (`G6` Worktree Dirtying During Post-Audit Learning Sync)**: `sync_lessons_and_handover_from_trace`, `evaluate_and_save_learning_scorecards`, and `analyze_rule_graduation_candidates` previously wrote reports/ledgers into `.worktrees/*`, risking `DIRTY_WORKTREE` before `\vault\sign`. Scoped all learning-loop writes strictly to `repo.main_root`.
- **DEF-WT60A2-04 (C3 Round #1 P1 & P2 Fail-Closed Remediation)**: Fixed all 3 P1s and 2 P2s from C3 Round #1: scoped `--graduate-lessons` CLI via `main_root_scoped_repo`, propagated `walk_repo_files` (`[PRUNE_WALK_ERR]`) and `syn::parse_file` (`[PRUNE_SYN_PARSE_ERR]`) fail-closed, eliminated `"UNKNOWN_HEAD"` fallback (`[PRUNE_GIT_HEAD_FAILED]`), rejected padded severity/status strings in `validate_trade_recommendation_wire`, and normalized internal whitespace in `dup_prose`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Batched parallel `read_file` & `edit_file`, verified live PostgreSQL `:5442` schema (`public.hsm8_recommendations`, `harness.v_defect_escape_scorecard`, `lessons_learned_lesson_tier_check`) before coding.
- Governed files: `4` `.rs` + `1` `.json` + `1` `.ps1` = `6 <= 10` (`0` waivers, `0` new Cargo deps, `0` SQL DDL changes).
- Production line ceilings: `lifecycle.rs = 1,946 <= 2,000`; `main.rs = 187 <= 400`; `error_sanitizer.rs = 383 <= 2,500`; `learning_loop_engine.rs <= 2,500`.

## [FRICTION_TAGS]
- `POSTGRES_ORDER_BY_POSITION_ZERO_FIXED` (G1 resolved with Owner Red Line #2 approval).
- `DB_CHECK_CONSTRAINT_TIER_PARITY` (G3 aligned `TIER_C_CANDIDATE` with live PG `:5442`).

## [LESSON_CANDIDATES]
- **`HL-063`** (`HARNESS_OS` | `HIGH`): **Verify Live PostgreSQL CHECK Constraints & Column Enums Before Locking Rust Wire Schemas** — Nguyên nhân: Giả định danh sách enum `lesson_tier` (`TIER_C_ADVISORY`) hoặc `public.hsm8_recommendations.severity` (thiếu `INFO`) theo trí nhớ gây lệch với ràng buộc thực tế trên PostgreSQL `:5442`. | Luôn kiểm tra `\d+` và `pg_constraint` trực tiếp trên PostgreSQL `:5442` trước khi chốt `SPEC_WT*` và struct `#[serde(deny_unknown_fields)]` trong Rust.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: `WT-60A2` (`feat/wt60A2-closed-loop-cli-pruning-feedback-and-trade-gate`)
- Risk Lane: `high_risk` (`requires_db_test = false`, `requires_independent_reviewer = true`)
- Acceptance Criteria: `AC-WT60A2-01`, `AC-WT60A2-02`, `AC-WT60A2-03`, `AC-WT60A2-04`, `AC-WT60A2-05`
- **SKIPPED**: None (`0` skipped tests; full workspace `cargo nextest --profile ci`, PowerShell hook parity check, `--verify`, `cargo-mutants`, and C3 adversarial review executed).
- **UNCHECKED**: Live DBTest canary (`requires_db_test = false`, zero SQL DDL changes); `WT-61` (`nautilus_engineering` supply-chain cooldown & 2PC sync) remains separate per `SPEC_WT60B` R6.
- **RISKS**: New `WT-60A2` CLI flags (`--sync-lessons`, `--prune-stale-lessons`, `--validate-trade-rec`) activate in the runtime binary after Owner-authorized release packaging (`NRH-1.5.15`).
