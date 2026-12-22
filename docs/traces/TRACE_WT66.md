# TRACE_WT66 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **Owner Approval `2026-12-22`**: Approved atomic `WT-66` (`6` governed files, `0` waivers, `0` new external crates) on `D:\harness-flow` targeting `NRH-2.0.3` to unblock `WT-69` `--close-prepare` (`5442`/`5443`/`6389` host soak port isolation, active Vault binary propagation via `HARNESS_BINARY_PATH`, deterministic persisted Living Doct `elapsed_ms`, Layer 2 `AC-BEHAVIOR` `RUST_TEST_THREADS` parity, and the 2 non-blocking `WT-65` C3 P2 hardenings).
- **Red Line #2 Preservation**: Preserved `doct_scanner.rs:2834` (`should_persist_doct_reports(&empty)`) and `doct_scanner.rs:3107` (`ALLOWED_ROOT_DIRS.len() == 18`) 100% untouched; normalized `elapsed_ms = 0` inside `write_doct_status_reports` so consecutive Living Doct runs are byte-identical on disk while preserving in-memory timing.

## [DEFECTS_AND_BUGS_FIXED]
- **`R1` (`runtime_soak_gate.rs`)**: Pinned `POSTGRES_PORT="5442"`, `TIMESCALE_PORT="5443"`, `TIMESCALEDB_PORT="5443"`, and `REDIS_PORT="6389"` inside `build_soak_child_env` so host Runtime Soak never inherits legacy `:5432`/`:5433`/`:6379` from `D:\vault\vault.enc`.
- **`R2` (`harness-rust.cmd`)**: Exported `HARNESS_BINARY_PATH=%ACTIVE_BIN%` so downstream proxies (`arch_doc_sync.rs`) always invoke the active Vault release binary rather than a stale `target/release/nautilus-rust-harness.exe`.
- **`R3` (`doct_scanner.rs`)**: Normalized `elapsed_ms = 0` in `write_doct_status_reports` to eliminate wall-clock `DIRTY_MAIN_WORKTREE` drift prior to release packaging.
- **`R4` (`pg_store.rs`)**: Inherited `resolve_workspace_test_threads(repo_root)` inside `run_command_with_timeout` for `cargo test` commands when `RUST_TEST_THREADS` is unset, matching Layer 3 concurrency parity.
- **`R5` (`crates/harness-core-pure`)**: Added `requires_v110_lint_ssot_sections` (`major > 1 || (major == 1 && minor >= 1)`) in `lib.rs` (preserving pre-existing `test_wt62b` comment-escape fixture while enforcing `[build_linker]`/`[mutation_policy]` for all semver `>= 1.1.0`, resolving C3 Round #1 P1) and rejected `"` and `\` in `mutation_policy.rs::merge_cargo_config_windows_linker`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- All 6 governed files edited in a single parallel batch (`0` wasted turns, `0` pre-existing test mutations).
- Verification batched under `rust-lld` + `sccache` + `cargo-nextest`.

## [FRICTION_TAGS]
- `STALE_TARGET_RELEASE_BINARY_TRAP`: Root-caused `arch_doc_sync.rs` delegating to a 7-day-old `target/release/nautilus-rust-harness.exe` when `HARNESS_FLOW_ROOT` was set without `HARNESS_BINARY_PATH`; permanently fixed by exporting `HARNESS_BINARY_PATH=%ACTIVE_BIN%` in `harness-rust.cmd`.

## [LESSON_CANDIDATES]
- **LC-WT66-01**: Always export `HARNESS_BINARY_PATH=%ACTIVE_BIN%` from `harness-rust.cmd` whenever `HARNESS_FLOW_ROOT` is exported, so child proxies (`arch_doc_sync.rs`) never silently fall back to an older `target/release/` build artifact.
- **LC-WT66-02**: Host-side Runtime Soak processes sharing `vault.enc` with legacy stacks must pin BOTH loopback hosts (`127.0.0.1`) AND isolated ports (`5442`/`5443`/`6389`) in memory to stay strictly aligned with `docker-compose.yml` port isolation.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-66
- Lifecycle: IMPLEMENTED_VERIFYING
- SKIPPED: None.
- UNCHECKED: Live `WT-69` `--close-prepare` soak test on `D:\nautilus-rust-v2` will execute immediately after Owner packages `NRH-2.0.3` from merged `main`.
- RISKS: Minimal — 6 localized changes covered by unit tests, workspace `nextest`, diff mutation gate, DBTest canary, C3 review, and Remote GitHub Actions CI.
