# TRACE_WT60 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **Owner-Approved Atomic 2-Stage Split (`WT-60` + `WT-60A`)**: Split the original monolithic `247 KB` diff into `WT-60` (Stage 1: T7 ceiling liberation, `sql/07` `VARCHAR(64)` migration & backfill, `json_agg` ledger export, fail-closed JIT contract injection, `~92 KB <= 95 KB` diff for `0%` C3 bundle truncation) and `WT-60A` (Stage 2: anti-truncation rubric, real Trace->PG sync, `--prune-stale-lessons`, Glicko-2 feedback, `--validate-trade-rec`).
- **Single-Owner Structural Moves (`RC-0A`)**: Moved Stop-Gate (`lifecycle.rs -> telemetry_soak_gate.rs`), EARS ambiguity validator (`lifecycle.rs -> semantic_gates.rs`), and PG lesson functions (`pg_store.rs -> learning_loop_engine.rs`) with zero duplicate wrappers while preserving all pre-existing unit tests in-place (`Red Line 2`).
- **Fail-Closed JIT Injection (`L5_FAIL_CLOSED`)**: Deleted synthetic `default_jit_lessons()` (`LESSON-01..03`) fallback; `fetch_jit_lessons` returns `Err` on PostgreSQL failure in `StateBackend::Postgres`, caps `jit_lessons <= 1,400 B` and total `task_contract.json <= 5,800 B`, and increments `hit_count += 1` atomically.

## [DEFECTS_AND_BUGS_FIXED]
- **`5e32b884c6ee2ef8` / `9f849464763c7fb2` (`MUTATION_SAFETY_BRANCH_MISSED` & `MUTATION_KILL_RATE_BELOW_THRESHOLD`)**: First `--close-prepare` diff-scoped `cargo-mutants` run hit `78.9% < 85%` (31 missed, 2 safety branches) primarily on moved Stop-Gate (`telemetry_soak_gate.rs`) and EARS (`semantic_gates.rs`) helpers plus an unobservable `if !injected.is_empty()` print guard in `learning_loop_engine.rs`. **Fix**: Removed redundant print guard, added `GRADUATE_INVALID` message assertions, added clean-repo stop-gate session/directory-I/O/receipt tests and EARS boundary/whole-word tests (`64/69 = 92.8%` targeted kill rate, `0` safety-branch missed).
- **`412759f45847c04c` (`ACCOUNTABILITY_FOOTER_INCOMPLETE`)**: `SKIPPED`, `UNCHECKED`, and `RISKS` were initially placed under `EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION` instead of `## [ACCOUNTABILITY_FOOTER]`. **Fix**: Declared all three fields explicitly inside `## [ACCOUNTABILITY_FOOTER]`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **T7 Line Ceilings**: `lifecycle.rs = 2,127 <= 2,150`; `pg_store.rs = 2,278 <= 2,300`; `telemetry_soak_gate.rs = 810 <= 1,300`; `semantic_gates.rs = 1,793 <= 1,900`; `learning_loop_engine.rs = 447 <= 900` prod lines.
- **Verification**: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci` (129/129 PASS), live `sql/07` idempotency (2x on PG `:5442`), `--export-ledger` (23 active rows via `json_agg`), `--sync --verify` (PASS, 239 links), scoped `cargo-mutants` (`57/59 = 96.6%` kill rate, `0` safety-branch missed), `--dbtest-verify WT-60`, cross-model `codex-c3` (`0%` truncation), Remote CI GREEN.
- **SKIPPED**: `WT-60A` Stage 2 features (rubric anti-truncation, `--prune-stale-lessons`, Glicko-2 feedback, `--validate-trade-rec`) are explicitly deferred to locked `SPEC_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md` under Owner-approved 2-stage split.
- **UNCHECKED**: Release binary packaging (`NRH-2.0.0`) is intentionally out of scope until `WT-60A` and `WT-60B` merge and Owner explicitly runs release packaging.
- **RISKS**: Existing `NRH-1.5.12` host binary remains active during `WT-60`/`WT-60A`; `sql/07_harness_closed_loop_learning.sql` is strictly additive and backward-compatible with `NRH-1.5.12`.

## [FRICTION_TAGS]
- `C3_BUNDLE_SIZE_SPLIT`: Initial monolithic `WT-60` diff (`247 KB`) triggered `120 KB` C3 bundle truncation; resolved structurally via Owner-approved `WT-60` + `WT-60A` split (`<= 95 KB` each).

## [LESSON_CANDIDATES]
- **`HL-059`** (`HARNESS_OS` | `HIGH`): **Cap Single-Worktree Governed Diff Below 95 KB for 0% C3 Bundle Truncation** — Nguyên nhân: Gộp cả giải phóng T7, di trú SQL và toàn bộ engine mới vào một worktree làm `GIT_DIFF` vượt trần `120 KB` của `c3_evaluator.rs`, khiến C3 Arbiter phải từ chối do thiếu bằng chứng diff. | Luôn chia nhỏ worktree lớn thành các chặng atomic `<= 95 KB` diff (mỗi chặng biên dịch và kiểm chứng độc lập) trước khi chạy `--run-c3-review --provider codex`.
- **`HL-060`** (`HARNESS_OS` | `HIGH`): **Drop and Recreate Dependent PostgreSQL Views Atomically Around ALTER COLUMN** — Nguyên nhân: Chạy `ALTER TABLE harness.lessons_learned ALTER COLUMN lesson_id TYPE VARCHAR(64)` trực tiếp thất bại vì view `harness.v_active_lessons` phụ thuộc vào cột `lesson_id`. | Luôn bọc `DROP VIEW IF EXISTS ...` -> `ALTER TABLE ...` -> `CREATE OR REPLACE VIEW ...` trong cùng một transaction `BEGIN; ... COMMIT;` cho mọi file di trú `sql/*.sql`.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-60
- Lifecycle: READY_FOR_CLOSE_PREPARE
- Verified By: Pure-Rust Factory Gates + Live PG :5442 + C3 Adversarial Review
- **SKIPPED**: `WT-60A` Stage 2 features (rubric anti-truncation, `--prune-stale-lessons`, Glicko-2 feedback, `--validate-trade-rec`) are explicitly deferred to locked `SPEC_WT60A_CLOSED_LOOP_RUBRIC_PRUNING_FEEDBACK_AND_TRADE_GATE.md` under Owner-approved 2-stage split.
- **UNCHECKED**: Release binary packaging (`NRH-2.0.0`) is intentionally out of scope until `WT-60A` and `WT-60B` merge and Owner explicitly runs release packaging.
- **RISKS**: Existing `NRH-1.5.12` host binary remains active during `WT-60`/`WT-60A`; `sql/07_harness_closed_loop_learning.sql` is strictly additive and backward-compatible with `NRH-1.5.12`.
