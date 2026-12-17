# TRACE_WT58B — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **Dedicated P5 Soak Module (`runtime_soak_gate.rs`)**: Isolated the `15..=20s` Staging E2E Bounded Runtime Soak Gate (`G-10`) into [`runtime_soak_gate.rs`](../../crates/nautilus-rust-harness/src/runtime_soak_gate.rs) (8-tag `@doct`, `TIER_3_PRODUCTION_VERIFIED`, zero new dependencies) with 2-line thin delegation in [`lifecycle.rs`](../../crates/nautilus-rust-harness/src/lifecycle.rs) (`<= 2,500` prod lines) and `pub mod runtime_soak_gate;` in [`lib.rs`](../../crates/nautilus-rust-harness/src/lib.rs).
- **Cross-Repo ICD Alignment (`D:\nautilus-rust-v2` + `:5442`)**: Wired `NAUTILUS_NODE_ID`, `NAUTILUS_NODE_ROLE=RESEARCH_SHADOW_WORKER`, `NAUTILUS_OPERATOR_UNLOCK_TOKEN`, `NAUTILUS_LIVE_ORDERS_ENABLED=false`, `TELEGRAM_BROADCAST_ENABLED=false`, `NAUTILUS_STAGING_SOAK=1`; parsed `/api/health` JSON (`status == "OK"`); bounded SQL with `BEGIN; SET LOCAL statement_timeout = '2000ms'; ... LIMIT ...; COMMIT;` verified via `validate_bounded_sql_query`.
- **Concurrent Pipe Draining & Guaranteed Cleanup**: Added `512 KiB` bounded background pipe drainers inside `SoakChildGuard` to prevent Windows 4 KB OS pipe deadlocks, plus `finalize_with_guaranteed_cleanup` so shared `:5442` `harness_soak_*` rows are cleaned unconditionally on every error path.
- **Owner Option 1 for C3 Coverage Conflict**: Deferred the `NRH-1.5.12` `c3_evaluator.rs` `INLINED_OR_DOCS_PATHS_OMITTED_FROM_DIFF` (`task_contract.json`) coverage fix + `is_release_metadata_only_path` update to `WT-59`, using Owner-approved `--provider agy-pro --allow-same-family-fallback` (HMAC-bound `same_family_fallback_approved: true`).

## [DEFECTS_AND_BUGS_FIXED]
- **C3-Codex-R1 (4× P1)**: Replaced silent env port/container fallbacks with fail-closed `parse_env_port`/`parse_env_non_empty`; replaced `SystemTime` `.unwrap_or(0|1)` with fail-closed `epoch_secs_from_time`; propagated `record_gate_history_event` write failures fail-closed; added OS-level PID liveness check + `finish_and_collect()` verification.
- **C3-Codex-R2/R3 (6× P1)**: Enforced `SOAK_NODE_ROLE` constant; replaced `CARGO_TARGET_DIR` guessing with `parse_cargo_artifact_executable`; captured HTTP transport errors; added pre-drop `is_pid_alive(pid)`; detected premature child exit (`RUNTIME_SOAK_PREMATURE_EXIT`); returned explicit blocked report on execution errors.
- **C3-AgyPro (P0 + P1 + 3× P2)**: Fixed Windows 4 KB pipe deadlock via concurrent bounded pipe drainers (`drain_pipe_bounded` + noisy `> 64 KiB` child test); added unconditional shared-DB cleanup via `finalize_with_guaranteed_cleanup`; distinguished `VarError::NotPresent` vs `NotUnicode` (`read_env_opt`); computed dynamic drift window `started.elapsed().as_secs() + 10`; asserted all 12 env overrides + non-git `RUNTIME_SOAK_GIT_DIFF_FAIL`.
- **Close-Prepare Round 1 (3× Gate Findings)**: Updated `TRACE_WT58B.md` to exact 6 canonical DO-178C headings; wired `maybe_run_runtime_soak_for_diff` directly from `enforce_soak_gate_for_audit` (eliminating `UNWIRED_DEAD_ARTIFACT`); extracted `run_soak_poll_loop` and added `FlakyReader`, `read_env_opt`, `build_soak_drift_sql(300)`, downstream git diff, and `enforce_soak_gate_for_audit` unit tests to kill all 6 safety mutants and raise mutation kill rate above `85%`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Packaged and activated **`NRH-1.5.12`** (`bb8faafa5d954f01`, commit `065dca9`) before `WT-58B` to unlock `-- --lib` mutation testing, 6-JSON Atomic Cap exemption, and Codex JSONL C3 parsing.
- Governed file footprint: `3` `.rs` files (`<= 15` Atomic Cap, zero waiver), `19` Rust files indexed (`18 Tier-3 Verified`, `239` Markdown links verified, `0` broken), `122/122` workspace nextest PASS, `0` clippy warnings, Remote GitHub Actions CI GREEN (`1m30s`).
- Mutation speedup lesson logged for `WT-59`: isolating heavy lib tests (`runtime_gates` 21s, `telemetry_soak_gate` 10s) or filtering module tests during `--in-diff` mutation will reduce 100+ mutant runs from ~60 min to ~5 min.

## [FRICTION_TAGS]
- `C3_NRH1512_TASK_CONTRACT_INLINED_GAP`: Under `NRH-1.5.12`, `task_contract.json` was inlined in `TASK_CONTRACT` and listed under `INLINED_OR_DOCS_PATHS_OMITTED_FROM_DIFF`, causing Codex to omit it from `paths_checked`; resolved per Owner Option 1 with `--provider agy-pro --allow-same-family-fallback` and queued permanent fix for `WT-59`.
- `MUTATION_LIVE_IO_SHELL_EXTRACTION`: Inline poll loops inside `LiveSoakRunner::execute_soak` created 17 live-I/O mutants unreachable in `--lib` unit tests; resolved by extracting pure `run_soak_poll_loop` with injected clock/HTTP closures.

## [LESSON_CANDIDATES]
- **`HL-012`** `[HARNESS_OS]` **Concurrent Pipe Draining in Child Process Watchdogs**: Spawning long-running daemon children with `Stdio::piped()` without draining `stdout`/`stderr` concurrently deadlocks on Windows' 4 KB anonymous pipe buffer; always spawn bounded reader threads (`drain_pipe_bounded`) immediately inside RAII child guards and join them on `finish` and `Drop`.
- **`HL-013`** `[HARNESS_OS]` **Separate Pure Poll/State Loops from Live I/O Shells for Mutation Testing**: Placing retry/timeout poll loops inline inside live `Command`/`docker` runners lowers `cargo-mutants` kill rates below `85%`; always extract loop state machines (`run_soak_poll_loop`) with injected closures so unit tests achieve `>= 90%` kill rate in milliseconds.

## [ACCOUNTABILITY_FOOTER]
- Worktree: `WT-58B` (`feat/wt58B-staging-e2e-runtime-soak-gate`)
- SKIPPED: Live `nautilus-rust-node` execution against `D:\nautilus-rust-v2` skipped inside `harness-flow` unit tests (`is_harness_flow == true` short-circuit); permanent `c3_evaluator.rs` `REQUIRED_PATHS_CHECKED` fix & `is_release_metadata_only_path` update deferred to `WT-59` per Owner Option 1.
- UNCHECKED: End-to-end live soak against a real `D:\nautilus-rust-v2` runtime worktree diff will execute after `NRH-2.0.0` release cutover.
- RISKS: `lifecycle.rs` remains near the T7 `2,500`-line ceiling (`<= 2,500` prod lines); any future addition to `lifecycle.rs` must extract helpers into a dedicated module first.
