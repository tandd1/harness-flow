# TRACE_WT58B — R1 Staging E2E Bounded Runtime Soak Gate (`runtime_soak_gate.rs`)

## [TASK_HEADER]
- **WT-ID**: `WT-58B`
- **Branch**: `feat/wt58B-staging-e2e-runtime-soak-gate`
- **Risk Lane**: `high_risk` (`requires_independent_reviewer = true`, `requires_db_test = true`)
- **SPEC / PLAN**: [`SPEC_WT58B`](../specs/SPEC_WT58B_STAGING_E2E_RUNTIME_SOAK_GATE.md) | [`PLAN_WT58B`](../plans/PLAN_WT58B_STAGING_E2E_RUNTIME_SOAK_GATE.md)
- **Active Harness Runtime**: `NRH-1.5.12` (`bb8faafa5d954f01`)

## [IMPLEMENTATION_LOG]
- Created dedicated P5 module [`runtime_soak_gate.rs`](../../crates/nautilus-rust-harness/src/runtime_soak_gate.rs) (8-tag `@doct`, `TIER_3_PRODUCTION_VERIFIED`, zero new dependencies) implementing all 6 cross-repo ICD fixes:
  1. `diff_requires_runtime_soak` & fail-closed `maybe_run_runtime_soak_for_diff` (`Err([RUNTIME_SOAK_GIT_DIFF_FAIL])` on git error; immediate `Ok(None)` skip on `is_harness_flow == true`).
  2. 7 fail-closed safety bounds in `validate_soak_bounds` (duration `15..=20s`, parameterized port vs live port, `NAUTILUS_LIVE_ORDERS_ENABLED=false`, `TELEGRAM_BROADCAST_ENABLED=false`, shared DB role collision, strict ASCII `[a-z0-9_]` `harness_soak_*` session ID, non-empty `operator_unlock_token`).
  3. Cross-repo env wiring in `build_soak_child_env` matching `nautilus-rust-node` (`NAUTILUS_NODE_ID`, `NAUTILUS_OPERATOR_UNLOCK_TOKEN`, `NAUTILUS_STAGING_SOAK=1`, safety overrides always win over Vault values) + fail-closed `load_soak_vault_envs` via `read_all_vault_secrets_with_root` + RAII `SoakChildGuard` (`Drop` kills & reaps child process).
  4. L4 HTTP validation in `validate_soak_http` parsing `/api/health` JSON (`status == "OK"`) and discriminating transport errors (`status == 0`) vs HTTP fail-open (`200`/`500`) vs expected `401`/`403` (not `DASHBOARD_UI_DISABLED`).
  5. L3 bounded SQL builders (`build_soak_drift_sql`, `build_soak_cleanup_sql`) wrapped in `BEGIN; SET LOCAL statement_timeout = '2000ms'; ...; COMMIT;` with explicit `WHERE` + `LIMIT` validated via `runtime_gates::validate_bounded_sql_query` + strict `parse_soak_count_sql_output`.
  6. Exposed `pub mod runtime_soak_gate;` in [`lib.rs`](../../crates/nautilus-rust-harness/src/lib.rs) and wired 2-line `enforce_soak_gate_for_audit` delegation into [`lifecycle.rs`](../../crates/nautilus-rust-harness/src/lifecycle.rs) (`<= 2,496 / 2,500` prod lines).

## [VERIFICATION_EVIDENCE]
- `cargo fmt --all -- --check`: **PASS** (`exit=0`).
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (`0` warnings, `7.08s`).
- `cargo nextest run --workspace`: **122/122 PASS** (`0` failed, `0` skipped, `50.12s`), including `test_wt58b_soak_bounds_http_sql_vault_and_guard_invariants`, `test_soak_child_guard_drop_kills_and_reaps_process`, and `test_t7_structural_anti_debt_line_ceilings_and_workspace_lints`.
- `D:\harness-flow\harness-rust.cmd --sync --verify`: **PASS** (`19` Rust files, `18 Tier-3 Verified`, `427` public symbols, `239` links verified, `0` broken).
- `D:\harness-flow\harness-rust.cmd --dbtest-verify WT-58B`: Verified on live PostgreSQL `:5442` (`dbtest_canary_receipt_wt58b.json`).
- Independent Cross-Model C3 Review + Remote GitHub Actions CI + `--close-prepare WT-58B` (`cargo-mutants -- --lib` under `NRH-1.5.12`).

## [DEFECTS_AND_FIXES]
- Avoided grandchild process pipe-retention pitfall on Windows in `test_soak_child_guard_drop_kills_and_reaps_process` by spawning `ping` directly instead of `cmd /c ping`, ensuring deterministic Drop termination verification.
- Verified live PostgreSQL `:5442` `-t -A -c "SET statement_timeout ...; SELECT ..."` emits `SET\n0`, motivating strict `parse_soak_count_sql_output` command-tag filtering.
- Resolved all 4 P1 defects raised by independent cross-model C3 Round #1 (`codex / codex-c3`):
  1. Replaced silent env default fallbacks with fail-closed `parse_env_port` (`[RUNTIME_SOAK_INVALID_PORT_ENV]`) and `parse_env_non_empty` (`[RUNTIME_SOAK_INVALID_ENV]`).
  2. Replaced `SystemTime` `.unwrap_or(0|1)` with fail-closed `epoch_secs_from_time` (`[RUNTIME_SOAK_SYSTEM_CLOCK_ERROR]`).
  3. Made `apply_soak_outcome_to_audit_errors` propagate gate-history write errors fail-closed (`[RUNTIME_SOAK_HISTORY_WRITE_FAIL]`) and verified real `gate_history_wt58b.jsonl` persistence in a git temp repo test.
  4. Added OS-level PID liveness check (`tasklist`/`kill -0`), pre-drop `try_wait().is_none()`, and explicit `finish_and_collect()` verification in `test_soak_child_guard_drop_kills_and_reaps_process`.
- Resolved all real hardening findings from C3 Round #2 (`codex / codex-c3`):
  1. Enforced constant `SOAK_NODE_ROLE = "RESEARCH_SHADOW_WORKER"` in both `validate_soak_bounds` (on shared DB) and `build_soak_child_env`.
  2. Replaced `CARGO_TARGET_DIR` binary guessing with authoritative `cargo build --bin nautilus-rust-node --message-format=json-render-diagnostics` + `learning_release::parse_cargo_artifact_executable`.
  3. Captured and surfaced `health_transport_err` / `cf_transport_err` in `SoakCapture` and `evaluate_soak_with_runner` rather than swallowing transport errors.
  4. Added explicit pre-drop `assert!(is_pid_alive(pid))` alongside `try_wait().is_none()` in `test_soak_child_guard_drop_kills_and_reaps_process`.
- Resolved remaining 2 real findings from C3 Round #3 (`codex / codex-c3`) under Owner-approved Option 1:
  1. Added `child_exited_early: Option<i32>` check returning `RUNTIME_SOAK_PREMATURE_EXIT` whenever the soak child exits before the `15..=20s` window completes.
  2. Made `apply_soak_outcome_to_audit_errors` return `Ok(Some(fail_soak("RUNTIME_SOAK_EXECUTION_ERROR", ...)))` on execution errors so callers never conflate errors with a skipped soak.
  3. Deferred `c3_evaluator.rs` `INLINED_OR_DOCS_PATHS_OMITTED_FROM_DIFF` (`task_contract.json`) coverage fix + `is_release_metadata_only_path` update to `WT-59` per Owner Option 1, and ran final C3 review with Owner-approved `--provider agy-pro --allow-same-family-fallback`.
- Resolved P0 + P1 + all 3 P2 findings raised by C3 `agy-pro`:
  1. **P0 (OS Pipe Buffer Deadlock)**: Added concurrent bounded pipe-drainer threads (`drain_pipe_bounded`, `MAX_SOAK_LOG_CAPTURE_BYTES = 512 KiB`) inside `SoakChildGuard::new`, joined cleanly in both `finish_and_collect()` and `Drop`, plus noisy-child unit test writing `> 64 KiB` to both stdout and stderr.
  2. **P1 (Shared Live DB Leak on Early Error)**: Added `finalize_with_guaranteed_cleanup` + `run_guaranteed_cleanup` so `harness_soak_*` rows are cleaned unconditionally even when `finish_and_collect`, `docker logs`, or `drift_sql` fails.
  3. **3× P2**: Distinguished `VarError::NotPresent` vs `VarError::NotUnicode` via `read_env_opt`, eliminated double `HARNESS_SOAK_PORT` parsing, computed drift window dynamically from `started.elapsed().as_secs() + 10`, asserted all 12 `build_soak_child_env` overrides, and added negative test for `maybe_run_runtime_soak_for_diff` (`RUNTIME_SOAK_GIT_DIFF_FAIL`).

## [LESSON_CANDIDATES]
- `[HARNESS_OS]` **Direct Child Spawn for RAII Drop Tests on Windows**: Spawning `cmd /c <subcmd>` in a Drop termination test leaves grandchild processes holding inherited stdout pipes even after killing `cmd.exe`. Always spawn the target sleeper executable (`ping -n 7 127.0.0.1` on Windows, `sleep 6` on Unix) directly so `SoakChildGuard::drop` pipe-closure assertions are 100% deterministic.

## [ACCOUNTABILITY_FOOTER]
- **SKIPPED**: Live `nautilus-rust-node` child process spawn against `D:\nautilus-rust-v2` was skipped inside `harness-flow` unit tests by design (`is_harness_flow == true` short-circuits live soak; all pure validation, SQL, Vault decryption, env override, and RAII child Drop paths are executed with real filesystem/Vault/process primitives).
- **UNCHECKED**: End-to-end live soak execution against a real `D:\nautilus-rust-v2` worktree diff will be exercised on the first downstream `nautilus-rust-v2` worktree after `NRH-2.0.0` release packaging.
- **RISKS**: `lifecycle.rs` is at `2,496 / 2,500` production lines (4 lines below the T7 2,500-line ceiling); any future feature needing > 4 lines in `lifecycle.rs` must extract a helper module first.
