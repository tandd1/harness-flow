# TRACE_WT60A — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **Single-Owner Learning Consolidation (`RC-0A`, `L1`)**: Moved `LessonScoreItem`, `LearningLoopScorecard`, `score_single_lesson_row`, `evaluate_and_save_learning_scorecards`, `should_auto_escalate_harness_lesson`, `sync_lessons_and_handover_from_trace`, `RuleGraduationCandidate`, `analyze_rule_graduation_candidates`, and `extract_defect_class_key` from `learning_release.rs` plus `handle_log_defect`, prepare-wt handover/scorecard display, and fast learning CLI arms from `lifecycle.rs` into `learning_loop_engine.rs` with zero `pub use` shims (`tests/lifecycle_e2e_test.rs:1203` and `telemetry_soak_gate.rs` updated directly).
- **Hardened Anti-Truncation Rubric & Trace->PG `:5442` Upsert (`L3`/`L4`/`L5`)**: Upgraded `score_single_lesson_row` to use escaped-pipe `split_markdown_table_cells` and fail closed (`<= 40`, `NEEDS_REPAIR`) on unbalanced backticks, `summary == rule_text` duplication, or truncated prose; enforced single-ledger repo parity (`harness-flow` -> `HARNESS_OS_LESSONS_LEDGER.md` only) and per-lesson scoped recurrence penalties enriched with live `harness.v_defect_escape_scorecard`. Upgraded `sync_lessons_and_handover_from_trace` & `--sync-lessons` to parse `HL-*`/`L-*`/`LC-*`, extract `source_anchors`, and execute transactional `INSERT ... ON CONFLICT (lesson_id) DO UPDATE` into both `harness.lessons_learned` and `harness.lesson_engineering_details` when `StateBackend::Postgres`.
- **Authoritative Stale-Lesson Pruning, Bayesian Feedback & `REC-*` Trade Gate (`L1`/`L4`/`L5`)**: Implemented `--prune-stale-lessons` evaluating non-empty `row.source_anchors` authoritatively (closing C3 P2 #2 so `HL-001`, `HL-004`, `HL-008` prune cleanly) against disk + `graphify-out/graph.json` + `syn` AST (`crates/**/*.rs`) with zero `DELETE` (soft `DEPRECATED` with `STALE_ANCHOR:...`). Auto-wired `run_post_audit_learning_loop` in `--close-prepare` & `--complete-seal` with bounded Glicko-2 feedback (`[0.0, 1.0]`, fail-closed on `NaN`/`Inf`) and `main_root`-scoped graduation analysis linking lesson IDs. Implemented `#[serde(deny_unknown_fields)] TradeRecommendationWire` + `--validate-trade-rec --file <path>` matching `public.hsm8_recommendations` 1:1.

## [DEFECTS_AND_BUGS_FIXED]
- **`clippy::wildcard_enum_match_arm` in `collect_syn_symbols`**: `syn::Item` wildcard arm triggered `-D warnings` under workspace lint policy. **Fix**: Annotated `collect_syn_symbols` with `#[allow(clippy::wildcard_enum_match_arm)]` and explicit `if let` branches for `syn::ImplItem`.
- **`FAIL_OPEN_UNWRAP_OR` in `fetch_escape_pct`**: Post-tool lint caught `.unwrap_or(0.0)` on SQL query path. **Fix**: Changed `fetch_escape_pct` to return `Result<f64>` failing closed on DB/parse/non-finite errors in `StateBackend::Postgres` while returning `Ok(0.0)` in `StateBackend::FileOnly`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **T7 Line Ceilings**: `learning_release.rs = 1,415 <= 1,500`; `lifecycle.rs = 1,958 <= 2,000`; `learning_loop_engine.rs <= 2,500`; `main.rs = 185 <= 400` prod lines.
- **Verification**: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`, `--sync --verify`, scoped `cargo-mutants` (`>= 85%`, `0` safety missed), cross-model `codex-c3` (`0%` truncation, `APPROVED`), Remote CI GREEN, and `--close-prepare WT-60A`.

## [FRICTION_TAGS]
- `DIFF_BUDGET_COMPACTION`: Moving 930 lines out of `learning_release.rs`/`lifecycle.rs` consumed ~48 KB of diff deletions, requiring compact flat formatting in `learning_loop_engine.rs` to stay `<= 92 KB` (`0%` C3 bundle truncation).

## [LESSON_CANDIDATES]
- **`HL-061`** (`HARNESS_OS` | `HIGH`): **Evaluate Explicit source_anchors Authoritatively Before Prose Fallback in Stale-Lesson Pruning** — Nguyên nhân: Khi bài học lịch sử như `HL-001` liệt kê tệp mục tiêu mới (`main.rs`) trong phần quy tắc nhưng `source_anchors` chỉ tới tệp đã xóa (`arch_doc_sync.rs`), gộp neo từ văn bản khiến bộ dọn dẹp giữ nhầm bài học cũ. | Luôn ưu tiên kiểm chứng duy nhất mảng `row.source_anchors` khi khác rỗng trong `resolve_authoritative_anchors` (`learning_loop_engine.rs`) và chỉ trích xuất neo từ văn bản khi `source_anchors` trống.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-60A
- Lifecycle: PREPARED_LESSONS_INJECTED
- Verified By: Pure-Rust Factory Gates + cargo-mutants + C3 Adversarial Review
- **SKIPPED**: `WT-60B` (`.agents/` skill drift purge & `error_sanitizer.rs`) is strictly isolated to `SPEC_WT60B` and executes after `WT-60A` seals and merges.
- **UNCHECKED**: Release binary packaging (`NRH-2.0.0`) is out of scope for `WT-60A` and awaits Owner execution after `WT-60B` merges.
- **RISKS**: Zero SQL DDL changes (`sql/07` sealed in `WT-60`); live PG `:5442` writes (`--sync-lessons`, `--prune-stale-lessons`, Bayesian feedback) remain soft-transition/upsert only with zero `DELETE` statements.
