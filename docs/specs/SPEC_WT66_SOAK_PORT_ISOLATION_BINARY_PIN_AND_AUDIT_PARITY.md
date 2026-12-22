---
id: SPEC_WT66_SOAK_PORT_ISOLATION_BINARY_PIN_AND_AUDIT_PARITY
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES, P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: WT-66
status: READY_FOR_WT66
superseded_by: null
target_files:
  - harness-rust.cmd
  - crates/nautilus-rust-harness/src/runtime_soak_gate.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/harness-core-pure/src/lib.rs
  - crates/harness-core-pure/src/mutation_policy.rs
  - docs/specs/SPEC_WT66_SOAK_PORT_ISOLATION_BINARY_PIN_AND_AUDIT_PARITY.md
  - docs/plans/PLAN_WT66_SOAK_PORT_ISOLATION_BINARY_PIN_AND_AUDIT_PARITY.md
created_at: 2026-12-22
updated_at: 2026-12-22
commit_binding: 6faeba9
---

# SPEC_WT66 — Host Soak Port Isolation (`5442`/`5443`/`6389`), Active Vault Binary Pin (`HARNESS_BINARY_PATH`), Deterministic Living Doct & `WT-65` P2 Hardening (`NRH-2.0.3`)

- **1:1 Implementation Plan**: [`PLAN_WT66_SOAK_PORT_ISOLATION_BINARY_PIN_AND_AUDIT_PARITY.md`](../plans/PLAN_WT66_SOAK_PORT_ISOLATION_BINARY_PIN_AND_AUDIT_PARITY.md)
- **Baseline**: `D:\harness-flow` `main` (`6faeba9`, `NRH-2.0.2`), targeting patch release **`NRH-2.0.3`**.
- **Atomic Scope**: `5` Rust source files + `1` CLI router script (`6 <= 10` governed files, `0` waivers, `0` new external crates, `0` pre-existing test mutations).

---

## 1. Empirical Root Causes Observed in `WT-65` & `WT-69` (Machine-Verified)

1. **`R1` — Host Runtime Soak Legacy Port Leak (`runtime_soak_gate.rs`)**:
   - During `--close-prepare WT-69` on `D:\nautilus-rust-v2`, `LiveSoakRunner` spawned `nautilus-rust-node` on `127.0.0.1:18089`, which exited immediately (`code=1`) with: `Prohibited live PostgreSQL port 5432 in postgres_dsn. Must use 5442`.
   - **Root Cause**: `build_soak_child_env` rewrote `POSTGRES_HOST`, `TIMESCALE_HOST`, and `REDIS_HOST` to `"127.0.0.1"`, but did NOT pin `POSTGRES_PORT="5442"`, `TIMESCALE_PORT="5443"`, `TIMESCALEDB_PORT="5443"`, and `REDIS_PORT="6389"` (unlike `D:\nautilus-rust-v2\docker-compose.yml:143,148,153`). When `D:\vault\vault.enc` contains legacy `POSTGRES_PORT=5432`, host soak fails closed.
2. **`R2` — Stale `target/release/nautilus-rust-harness.exe` Delegation Bug (`harness-rust.cmd`)**:
   - During `WT-69`'s `living_doct_gate`, `harness-rust.cmd` exported `HARNESS_FLOW_ROOT=D:\harness-flow` without exporting `HARNESS_BINARY_PATH`. Downstream proxy `arch_doc_sync.rs:96-113` preferred `D:\harness-flow\target\release\nautilus-rust-harness.exe` (7 days stale, `4.4 MB`, pre-`WT-64`) over `rust_runtime_registry.json`'s active Vault binary `NRH-2.0.2` (`9.77 MB`), falsely flagging `.harness/` as `[FORBIDDEN_ROOT_DIRECTORY]`.
   - **Root Cause**: `harness-rust.cmd` resolved `ACTIVE_BIN` from `rust_runtime_registry.json` but did not export `set "HARNESS_BINARY_PATH=%ACTIVE_BIN%"` to child processes.
3. **`R3` — Wall-Clock `elapsed_ms` Drift in Tracked Living Doct JSON (`doct_scanner.rs`)**:
   - Re-running `harness-rust.cmd` wrote a new wall-clock `"elapsed_ms"` (`777 -> 485`) into tracked `docs/architecture/living_atlas_status.json` and `docs/reports/migration_audit_summary.json`, causing `PRE_RELEASE_GATE_3_FAILED: DIRTY_MAIN_WORKTREE` right before `NRH-2.0.2` packaging.
   - **Root Cause**: `write_doct_status_reports` serialized the runtime wall-clock `report.elapsed_ms` directly to tracked Git files instead of normalizing persisted `elapsed_ms = 0` (while keeping real `outcome.report.elapsed_ms` in memory).
4. **`R4` — Layer 2 `AC-BEHAVIOR` `RUST_TEST_THREADS` Concurrency Parity (`pg_store.rs`)**:
   - Layer 3 (`universal_gates.rs:2411`) bounds `cargo test` via `resolve_workspace_test_threads(repo_root)`, whereas Layer 2 (`pg_store.rs::run_command_with_timeout`) ran `cargo test --workspace` with unbounded threads, causing CPU-contention flakes (`test_wt20_sla4` p99 > 500us) during `WT-69`.
   - **Root Cause**: `run_command_with_timeout` did not inherit `resolve_workspace_test_threads(repo_root)` for `cargo test` commands when `RUST_TEST_THREADS` is unset.
5. **`R5` — `WT-65` C3 Non-Blocking P2 Hardening (`crates/harness-core-pure`)**:
   - `crates/harness-core-pure/src/lib.rs:1848`: Generalize `schema_version == "1.1.0"` to `schema_version != "1.0.0"` (with fail-closed empty/malformed check) so `1.2.0+` schemas never silently skip `[build_linker]` / `[mutation_policy]`.
   - `crates/harness-core-pure/src/mutation_policy.rs:325`: Reject `"` and `\` in `merge_cargo_config_windows_linker` to prevent TOML string escaping corruption.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT66-01` (`runtime_soak_gate.rs`)**:
   - `build_soak_child_env` MUST unconditionally override `POSTGRES_PORT="5442"`, `TIMESCALE_PORT="5443"`, `TIMESCALEDB_PORT="5443"`, and `REDIS_PORT="6389"` alongside loopback host overrides (`127.0.0.1`), guaranteeing Vault values can never route host soak to legacy ports `5432`/`5433`/`6379`.
2. **`REQ-WT66-02` (`harness-rust.cmd`)**:
   - Export `set "HARNESS_BINARY_PATH=%ACTIVE_BIN%"` before executing `"%ACTIVE_BIN%" %*` so all downstream proxies (`arch_doc_sync.rs`, hooks, tests) invoke the exact active Vault release binary.
3. **`REQ-WT66-03` (`doct_scanner.rs`)**:
   - `write_doct_status_reports` MUST clone `report` and set `elapsed_ms = 0` before serializing `living_atlas_status.json` and `migration_audit_summary.json`, guaranteeing byte-identical tracked files across consecutive runs with zero changes to `should_persist_doct_reports` or `ALLOWED_ROOT_DIRS` pre-existing tests.
4. **`REQ-WT66-04` (`pg_store.rs`)**:
   - Extract a pure helper `should_apply_workspace_test_threads(tokens: &[String]) -> bool` returning `true` for `cargo test ...` (including `cargo.exe`), and inside `run_command_with_timeout` set `RUST_TEST_THREADS` from `crate::universal_gates::resolve_workspace_test_threads(repo_root)` when unset in `std::env::var_os("RUST_TEST_THREADS")`.
5. **`REQ-WT66-05` (`crates/harness-core-pure`)**:
   - In `lint_ssot::parse_lint_ssot_baseline`, reject empty/whitespace `schema_version` fail-closed and derive `requires_v110_lint_ssot_sections(schema_version)` via `(major, minor, patch)` parsing (`major > 1 || (major == 1 && minor >= 1)`) so all semver `>= 1.1.0` (`1.1.0`, `1.2.0`, `2.0.0+`) enforce `[build_linker]` and `[mutation_policy]`, while keeping legacy `1.0.x` and pre-existing `test_wt62b` comment-escape fixture (`1.0#\"a`) 100% invariant (Red Line #2).
   - In `mutation_policy::merge_cargo_config_windows_linker`, reject `windows_linker` containing `"` or `\` (in addition to ASCII control characters or empty/whitespace-only strings) with `[CARGO_CONFIG_INVALID_LINKER]`.

---

## 3. Acceptance Criteria

- **`AC-WT66-01`**: Unit tests in `runtime_soak_gate.rs` prove legacy Vault ports (`5432`/`5433`/`6379`) are overridden to `5442`/`5443`/`6389`.
- **`AC-WT66-02`**: `harness-rust.cmd` exports `HARNESS_BINARY_PATH=%ACTIVE_BIN%` before invoking `%ACTIVE_BIN%`.
- **`AC-WT66-03`**: Unit test in `doct_scanner.rs` proves `write_doct_status_reports` persists `"elapsed_ms": 0` even when in-memory `report.elapsed_ms > 0`.
- **`AC-WT66-04`**: Unit test in `pg_store.rs` proves `should_apply_workspace_test_threads` matches `cargo test` and rejects non-test commands.
- **`AC-WT66-05`**: Unit tests in `harness-core-pure` prove `schema_version = "1.2.0"` enforces `v1.1.0` sections and `merge_cargo_config_windows_linker` rejects `"` and `\`.
- **`AC-WT66-06`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --no-fail-fast`, `--sync --verify`, `--verify-lint-ssot`, `--audit-quality WT-66`, C3 review, and Remote CI all PASS (`0` pre-existing assertions modified).

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

- **Origin**: Empirical failures observed in `WT-69` (`--close-prepare WT-69` legacy port `5432` leak from `vault.enc`, `arch_doc_sync.rs` delegating to 7-day-old `target/release/nautilus-rust-harness.exe`, Layer 2 `AC-BEHAVIOR` unbounded `RUST_TEST_THREADS`), `NRH-2.0.2` (`elapsed_ms` drift in tracked Living Doct JSON), and `WT-65` C3 Round #2 non-blocking P2 items (`lib.rs` `schema_version` + `mutation_policy.rs` linker quote/backslash guard).
- **Units & Bounds**: Isolated host soak ports pinned to exact integers `5442` (PostgreSQL), `5443` (TimescaleDB + `TIMESCALEDB_PORT`), `6389` (Redis); persisted Living Doct `elapsed_ms == 0` (`u128`); `schema_version` must be non-empty and any semver `major.minor.patch >= 1.1.0` (`major > 1 || (major == 1 && minor >= 1)`) enforces `[build_linker]` & `[mutation_policy]`; `windows_linker` rejects control chars, `"`, and `\`; `RUST_TEST_THREADS` bounded via existing `resolve_workspace_test_threads(repo_root)`.
- **Failure Behavior (IF)**: All guards remain strictly `L5_FAIL_CLOSED`: invalid `schema_version` or unsafe `windows_linker` returns `Err(...)`; soak child ports unconditionally override Vault legacy ports in memory; pre-existing tests (`should_persist_doct_reports(&empty)` and `ALLOWED_ROOT_DIRS.len() == 18`) remain 100% invariant (Red Line #2).
- **Auth / Risk Boundary**: `high_risk` lane (`crates/nautilus-rust-harness/**` + `harness-rust.cmd`); strictly scoped to `6` governed files inside `D:\harness-flow` (`0` edits to `D:\vault\vault.enc` or `D:\nautilus-rust-v2`); `NRH-2.0.3` release packaging remains Owner-only (Red Line #1).
- **Cross-Domain Impact**: Unblocks `D:\nautilus-rust-v2` `WT-69` `--close-prepare` immediately after `NRH-2.0.3` packaging, ensures all governed repos invoke the exact active Vault binary via `HARNESS_BINARY_PATH`, and keeps `main` clean across consecutive Living Doct runs (`0` open questions — Owner explicitly approved on `2026-12-22`).
