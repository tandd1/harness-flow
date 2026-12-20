---
wt_id: WT-60A2
risk_lane: high_risk
status: READY_AFTER_WT60B
target_files:
  - crates/nautilus-rust-harness/src/learning_loop_engine.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/error_sanitizer.rs
  - configs/gates/harness_invariants.json
  - .agents/hooks/post_tool_lint.ps1
  - docs/specs/SPEC_WT60A2_CLOSED_LOOP_CLI_PRUNING_FEEDBACK_AND_TRADE_GATE.md
  - docs/plans/PLAN_WT60A2_CLOSED_LOOP_CLI_PRUNING_FEEDBACK_AND_TRADE_GATE.md
  - docs/traces/TRACE_WT60A2.md
---

# SPEC_WT60A2 — Closed-Loop Learning CLI Consolidation, Anti-Truncation Rubric, Trace->PG Upsert, Stale-Lesson Pruning, Glicko-2 Feedback & `REC-*` Trade Gate (Stage 2b)

- **Plan**: [`PLAN_WT60A2`](../plans/PLAN_WT60A2_CLOSED_LOOP_CLI_PRUNING_FEEDBACK_AND_TRADE_GATE.md)
- **Prerequisites**: `WT-60A` (`3b4bf90`), `WT-60B` (`16e274b`), and `NRH-1.5.14` (`0b79534`) sealed & active on `main`.
- **Budget**: `4` `.rs` + `1` `.json` + `1` `.ps1` = **`6 <= 10` governed files** (`0` waivers, `0` new Cargo deps, `0` SQL DDL changes -> `--no-db-test`, target `GIT_DIFF <= 95 KB` -> `0%` C3 bundle truncation).

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`, Closing G1–G9)

### R1 — Single-Owner CLI Consolidation (`lifecycle.rs` -> `learning_loop_engine.rs`, `G8`)
1. **MOVE** `handle_log_defect`, the `run_prepare_wt` learning-summary display tail (`print_prepare_wt_learning_summary`), and the learning fast-CLI arms (`--score-learning`, `export-ledger`/`--export-ledger`, `--log-defect`, `--graduate-lessons`, `--mark-lesson-graduated`, plus new `--sync-lessons`, `--prune-stale-lessons`, `--validate-trade-rec`) from `lifecycle.rs` into `learning_loop_engine.rs` behind one canonical dispatch entrypoint `try_handle_learning_cli_command(config, store, args) -> Result<bool>` (`lifecycle.rs <= 2,000` prod lines; `learning_loop_engine.rs <= 2,300` prod lines; `main.rs <= 400` prod lines; zero `pub use` shims).
2. Verify in `main.rs` unit tests that `--sync-lessons`, `--prune-stale-lessons`, and `--validate-trade-rec` return `false` from `cli_requires_doct_scan` (fast-path CLI dispatch without Doct scan).
3. Extend `configs/gates/harness_invariants.json::HARNESS-LEARNING-LOOP-EDGE` to enforce `try_handle_learning_cli_command`, `prune_stale_lessons`, `run_post_audit_learning_loop`, and `validate_trade_recommendation_wire` in `learning_loop_engine.rs`.

### R2 — Fix PG `ORDER BY 0 DESC`, Transactional Trace->PG Upsert & Anti-Truncation Scoped Rubric (`G1`, `G3`, `G4`, `G6`, `G7`)
1. **G1 (PG `ORDER BY 0 DESC` Fix + Owner-Approved Red Line #2 Test Fix)**: In `build_jit_lessons_query_sql`, when `crate_tokens.is_empty()`, omit the `{crate_boost} DESC,` sort expression entirely so PostgreSQL `:5442` never receives `ORDER BY 0 DESC`; update the pre-existing assertion at `learning_loop_engine.rs:1302` (Owner-approved under Red Line #2) to assert valid PostgreSQL ordering without `ORDER BY 0`.
2. **G3 (DB-Parity `CHECK` Constraint & Anti-Truncation Rubric)**: Harden `score_single_lesson_row`:
   - Detect unbalanced backticks (odd `` ` `` count), `summary == rule_text` duplication (case/whitespace normalized), and truncated prose (`ends_with("...")` / `ends_with("…")` / `validate_lesson_title_and_summary` failure) -> cap `total_score <= 40` and set `grade_tier = "TIER_C_CANDIDATE"` (`NEEDS_REPAIR` indicator via `needs_repair: bool` with `#[serde(default)]`) so every emitted tier strictly satisfies live PostgreSQL `lessons_learned_lesson_tier_check` (`TIER_A_HARDENED` | `TIER_B_VERIFIED` | `TIER_C_CANDIDATE`, eliminating non-SSOT `"TIER_C_ADVISORY"`).
   - Compute per-lesson scoped recurrence penalties (`0..=25`) from `defect_and_bug_registry.json` (matching lesson ID or normalized anchor/root-cause class tokens) plus live `harness.v_defect_escape_scorecard` escape pressure when `StateBackend::Postgres` is active, without penalizing unrelated lessons globally.
3. **G4 & G6 (Transactional Trace->PG Upsert, 6-Column Parity & `main_root`-Scoped Writes)**:
   - Upgrade `sync_lessons_and_handover_from_trace` (and CLI `--sync-lessons <WT-ID>`) to parse `HL-*`/`L-*`/`LC-*` candidates from `TRACE_<WT>.md`, extract concrete `source_anchors`, execute transactional idempotent `BEGIN; INSERT INTO harness.lessons_learned ... ON CONFLICT (lesson_id) DO UPDATE ...; INSERT INTO harness.lesson_engineering_details ... ON CONFLICT (lesson_id) DO UPDATE ...; COMMIT;` in `StateBackend::Postgres` (skipping DB I/O in `FileOnly`), and emit canonical **6-column** ledger rows matching `export_ledger_to_markdown`.
   - Scope `sync_lessons_and_handover_from_trace` ledger/handover mutations, `evaluate_and_save_learning_scorecards`, `--graduate-lessons`, and `run_post_audit_learning_loop` graduation writes to `repo.main_root` (preserving direct caller contract on `analyze_rule_graduation_candidates(&repo)` for pre-existing `test_wt41_r9_rule_graduation_and_rules_entropy` while never mutating `.worktrees/*` from CLI or lifecycle hooks).

### R3 — Repo-Scoped Deterministic Stale-Lesson Pruning (`--prune-stale-lessons`) & Glicko-2 Feedback (`G5`, `G7`)
1. **G5 (`prune_stale_lessons` + `--prune-stale-lessons`)**:
   - Query strictly `domain = 'ENGINEERING' AND project_id = '<current_project_id>' AND validity_state = 'VALID'` (never touching `QUANT_STRATEGY`, `REC-*`, or other repos).
   - When `source_anchors` is non-empty, evaluate `source_anchors` authoritatively; otherwise extract candidate file/symbol anchors from prose.
   - Verify each anchor against: (a) on-disk repo paths, (b) `graphify-out/graph.json` nodes (when present), and (c) `syn` AST item/method/macro names across `crates/**/*.rs`.
   - Transition ONLY rows that have `>= 1` extracted anchor AND `0` live anchors to `validity_state = 'DEPRECATED'`, `deprecation_reason = 'STALE_ANCHOR:<anchors>'`, `deprecated_at = NOW()`, `last_verified_sha = '<head_sha>'` (**zero `DELETE`**; rows with `0` anchors stay `VALID`). Support `--dry-run` and fail closed in `FileOnly`.
2. **G7 (`run_post_audit_learning_loop` & Glicko-2 Feedback)**:
   - Implement pure bounded Bayesian/Glicko-2 effectiveness update `compute_glicko2_lesson_update(mu, sigma, volatility, outcome_score) -> Result<(f64, f64, f64, f64)>` (`L5_FAIL_CLOSED`: rejects any `NaN`/`Inf`, negative/zero `sigma` or `volatility`, or `outcome_score` outside `[0.0, 1.0]`; guarantees updated `effectiveness_score` finite in `[0.0, 1.0]` and positive bounded `sigma`).
   - Wire `run_post_audit_learning_loop` inside `lifecycle.rs` (`run_pre_sign_audit` & `run_complete_seal`): Trace->PG sync, bounded Glicko-2 effectiveness update for injected JIT lessons from the worktree's `task_contract.json`, and `main_root`-scoped `analyze_rule_graduation_candidates`.

### R4 — Cross-Repo Trade Recommendation Evidence Gate (`--validate-trade-rec`, `G2`)
1. Define `#[serde(deny_unknown_fields)] pub struct TradeRecommendationWire` matching live `public.hsm8_recommendations` and `D:\nautilus-rust-v2` `Hsm8Recommendation` 1:1:
   - Required: `recommendation_id` (`1..=64` chars, non-blank), `strategy_id` (`1..=16` chars, non-blank), `symbol` (`1..=32` chars, non-blank), `severity` (`LOW` | `MEDIUM` | `HIGH` | `CRITICAL` | `INFO`), `category` (`1..=32` chars, non-blank), `title` (`1..=128` chars, non-blank), `recommendation` (non-empty), `status` (`PENDING_REVIEW` | `QUEUED` | `IN_TESTING` | `APPLIED` | `REJECTED` | `DISMISSED`).
   - Optional (`#[serde(default)]`): `intent_id` (`<= 64`), `strategy_version` (`<= 32`), `evidence` (`Option<String>`), `param_changes` (`Option<serde_json::Value>`), `market_context` (`Option<serde_json::Value>`), `regret_score` (`Option<f64>` — when `Some`, must be finite in `[0.0, 1.0]`).
2. Implement `validate_trade_recommendation_wire(&TradeRecommendationWire) -> Result<()>`, `validate_trade_rec_json_str(&str) -> Result<TradeRecommendationWire>`, and CLI `--validate-trade-rec --file <path>` (fail-closed `[TRADE_REC_INVALID]`).

### R5 — `WT-60B` C3 P2 Error Sanitizer Parity (`G9`)
1. Add `"http://"` to `DSN_SCHEMES` in `crates/nautilus-rust-harness/src/error_sanitizer.rs` (`[&str; 11]`) and verify HTTP inline-credential redaction in unit tests.
2. Add early fail-closed guard `if ($MaxChars -le 0) { return "" }` in `.agents/hooks/post_tool_lint.ps1::Sanitize-HookMessage` for 100% parity with `error_sanitizer::sanitize_agent_error`.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Stage 2b of `WT-60` (recovered from pre-split `815b192` + forensic audit G1–G9 against live PostgreSQL `:5442` and `D:\nautilus-rust-v2`) (`RESOLVED`).
2. **Units & Bounds**: `lifecycle.rs <= 2,000`, `learning_loop_engine.rs <= 2,300`, `main.rs <= 400` prod lines; `effectiveness_score` & `regret_score` finite in `[0.0, 1.0]`; `GIT_DIFF <= 95 KB`; zero row `DELETE`s (`RESOLVED`).
3. **Failure Behavior (IF)**: Non-finite `f64`, out-of-bounds/unknown-field `REC-*`, missing/corrupt `TRACE_<WT>.md`, or `FileOnly` DB-required CLI calls -> immediate `Err` (`[L5_FAIL_CLOSED]` / `[TRADE_REC_INVALID]` / `[TRACE_NOT_FOUND]` / `[PRUNE_FILE_ONLY]`); truncated/unbalanced-backtick/`summary == rule_text` row -> `<= 40`, `TIER_C_CANDIDATE`, `needs_repair = true`; all-missing-anchor engineering rows in current repo -> soft `DEPRECATED` (`STALE_ANCHOR:...`) (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (`--no-db-test`, zero SQL DDL changes); Owner explicitly approved Red Line #2 test update at `learning_loop_engine.rs:1302` and G1–G9 scope (`RESOLVED`).
5. **Cross-Domain Impact**: `TradeRecommendationWire` matches live `public.hsm8_recommendations` (5 severities incl. `INFO`, 6 lifecycle statuses) and `D:\nautilus-rust-v2` `Hsm8Recommendation`; `--prune-stale-lessons` strictly isolates by `(domain = 'ENGINEERING', project_id)` (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT60A2-01 (T7 & Wiring)**: `lifecycle.rs <= 2,000`, `learning_loop_engine.rs <= 2,300`, `main.rs <= 400` prod lines; `0` `pub use` shims; `HARNESS-LEARNING-LOOP-EDGE` updated & passing; `--sync-lessons`, `--prune-stale-lessons`, `--validate-trade-rec` bypass Doct scan.
2. **AC-WT60A2-02 (G1/G3/G4/G6)**: `build_jit_lessons_query_sql` emits zero `ORDER BY 0`; anti-truncation rubric rejects unbalanced backticks / `summary == rule_text` / ellipsis truncation (`<= 40`, `TIER_C_CANDIDATE`, `needs_repair = true`); scoped defect penalty & 6-column Trace->PG upsert SQL verified; isolated worktree untouched by `main_root`-scoped learning sync.
3. **AC-WT60A2-03 (G5/G7)**: Stale-lesson pruning evaluates authoritative `source_anchors` against disk + `graphify-out/graph.json` + `syn` AST, restricts scope to `ENGINEERING` + current `project_id`, soft-deprecates all-missing-anchor lessons (`STALE_ANCHOR:...`, zero `DELETE`), preserves 0-anchor/live-anchor rows; Glicko-2 update stays finite in `[0.0, 1.0]` and rejects `NaN`/`Inf`/`sigma <= 0`.
4. **AC-WT60A2-04 (G2/G9)**: `TradeRecommendationWire` accepts 38-char `REC-ADVERSE_EXCURSION_EXCEEDED-SOLUSDT` and `INFO` severity, rejects unknown fields / invalid enums / non-finite `regret_score`; `http://` DSN redaction in `error_sanitizer.rs` and `$MaxChars -le 0 => ""` in `post_tool_lint.ps1` verified.
5. **AC-WT60A2-05 (Full Factory Gates)**: `cargo fmt`, `clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc`, `cargo nextest --workspace --profile ci`, `--sync --verify`, `--audit-quality WT-60A2` (`>= 85%` kill, `0` safety missed, `0` timeout saturation), C3 (`0%` truncation, `APPROVED`), Remote CI GREEN, and `--close-prepare WT-60A2` PASS.
