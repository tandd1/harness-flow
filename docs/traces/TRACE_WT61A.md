# TRACE_WT61A — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Split `WT-61` atomically per Owner decision into `WT-61A` (`7` governed `.rs` files `<= 10`, zero touches to `universal_gates.rs`) and `WT-61B` (`9` governed files, `cargo-nextest 0.9.152`, `harness/tools.toml`, Pure-Rust `supply_chain_gate.rs`, 2PC `--sync-governance`), with `WT-62` scheduled for `crates/harness-core-pure` workspace extraction.
- Reused `learning_loop_engine::write_file_atomic` (`pub(crate)`) across `telemetry_soak_gate.rs`, `c3_evaluator.rs`, and `mutation_freeze_gate.rs` (Ponytail Minimalist Ladder Rung #2: zero duplicate atomic IO helpers).
- Used pure-SQL `WITH updated AS (UPDATE ... WHERE status='OPEN' RETURNING debt_id) INSERT ... WHERE NOT EXISTS (SELECT 1 FROM updated)` CTE + `:line` path stripping in `sync_known_tech_debt_sql` to eliminate duplicate OPEN rows across C3 rounds with zero SQL DDL migrations (`--no-db-test`).
- Preserved backward compatibility for pre-existing `[HARNESS_OS]` trace test (`learning_loop_engine.rs:2961`) while emitting clean `HARNESS_OS` for modern `` (`HARNESS_OS` | `HIGH`) `` format.

## [DEFECTS_AND_BUGS_FIXED]
- Closed `known_tech_debt` `#2, #3` (`write_last_verify_receipt` & `update_last_verify_receipt_c3_status` `.unwrap_or(0)` clock fallback and non-fsynced PID-only temp file).
- Closed `known_tech_debt` `#4, #5` (C3 bundle 120 KB cap truncating inline `#[cfg(test)]` / large `.rs` files by splitting Tier 0 production hunks from Tier 1 `#[cfg(test)]` hunks with deterministic `fn test_*` summary).
- Closed `known_tech_debt` `#6, #7, #8` (`handle_log_defect` fail-open `store.load_cards().ok()`, duplicate C3 debt rows from shifting `:line` suffixes, and unconditional `REJECTED_P0_P1` debt persistence in `lifecycle.rs`).
- Fixed live `NRH-1.5.15` smoke-test finding where `extract_anchors_from_text` extracted bare extensions (`.cmd`), globs (`sql/*.sql`), and ALL_CAPS tokens (`GIT_DIFF`, `TIER_C_ADVISORY`), causing false-positive stale pruning.
- Fixed `--close-prepare` `[TRACE_NOT_FOUND]` when invoked from `main_root` (`run_post_audit_learning_loop` now passes `Some(wt_dir)` into `sync_lessons_and_handover_from_trace_in_dir`) and unified ephemeral receipt patterns (`ac_behavior_*.log`, `audit_findings_*.json`, `preflight_receipt_*.json`).

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Pre-flight passed cleanly (`Spec Hash = e82d99de7bf672da`, `0` duplicate symbols, Graphify/CodeGraph synchronized at `52850de`).
- Parallel batched file reads & edits kept `WT-61A` implementation compact and zero-token in piped agent mode (`emit_mutation_progress_update` writes `0` bytes to stderr when `!is_terminal()`).

## [FRICTION_TAGS]
- `CLIPPY_LINT_GUARD`: Initial `mutation_freeze_gate.rs` pipe loop hit `-D clippy::let-underscore-must-use` and `clippy::disallowed_methods` (`std::thread::sleep`), resolved immediately via explicit `.is_ok()` bindings and justified `#[allow(clippy::disallowed_methods)]` on the 200ms subprocess poll loop.

## [LESSON_CANDIDATES]
- **`HL-064`** (`HARNESS_OS` | `HIGH`): **Filter Bare Extensions, Globs, and ALL_CAPS Tokens in Lesson Anchor Extraction** — Nguyên nhân: `extract_anchors_from_text` trong `crates/nautilus-rust-harness/src/learning_loop_engine.rs` trích xuất nhầm đuôi file trần (`.cmd`), glob (`sql/*.sql`) và hằng SQL/env viết hoa (`GIT_DIFF`, `TIER_C_ADVISORY`), khiến `--prune-stale-lessons` gắn nhầm `DEPRECATED` cho bài học mới sync. | Luôn yêu cầu stem tên tệp khác rỗng không chứa `*`/`?` và ít nhất 1 ký tự thường cho symbol trong `extract_anchors_from_text` (`crates/nautilus-rust-harness/src/learning_loop_engine.rs`).

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-61A
- Lifecycle: IMPLEMENTING_VERIFIED
- Spec: `docs/specs/SPEC_WT61A_CORE_DEBT_SWEEP_ZERO_TOKEN_PROGRESS_AND_GATE_HYGIENE.md`
- Plan: `docs/plans/PLAN_WT61A_CORE_DEBT_SWEEP_ZERO_TOKEN_PROGRESS_AND_GATE_HYGIENE.md`
