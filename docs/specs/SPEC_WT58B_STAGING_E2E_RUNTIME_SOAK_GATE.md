---
wt_id: WT-58B
risk_lane: high_risk
target_files:
  - crates/nautilus-rust-harness/src/runtime_soak_gate.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/specs/SPEC_WT58B_STAGING_E2E_RUNTIME_SOAK_GATE.md
  - docs/plans/PLAN_WT58B_STAGING_E2E_RUNTIME_SOAK_GATE.md
  - docs/traces/TRACE_WT58B.md
---

# SPEC_WT58B — R1 Staging E2E Bounded Runtime Soak Gate (`runtime_soak_gate.rs`)

- **Plan**: [`PLAN_WT58B`](../plans/PLAN_WT58B_STAGING_E2E_RUNTIME_SOAK_GATE.md) | Roadmap: `WT-58` (`NRH-1.5.12`, sealed) -> `WT-58B (G-10 R1 Soak Gate)` -> `WT-59 (nautilus_engineering)` -> `NRH-2.0.0` (Owner-approved).
- **Budget**: `3` `.rs` files (`runtime_soak_gate.rs`, `lib.rs`, `lifecycle.rs` <= `2,498 / 2,500` prod lines), `0` waivers (`<= 15` Atomic Cap), C3 bundle `< 45 KB` (`0%` truncation), zero new Cargo dependencies.

## 1. Requirements

- **R1 — Dedicated P5 Module, Diff Trigger & Bounds Validation (`L1`, `L2`, `L5`)**:
  1. Create `crates/nautilus-rust-harness/src/runtime_soak_gate.rs` (8-tag `@doct`, `TIER_3_PRODUCTION_VERIFIED`, exposed via `pub mod runtime_soak_gate;` in `lib.rs`) implementing the `15..=20s` Staging E2E Runtime Soak Gate for downstream trading repositories (`!config.repo.is_harness_flow`).
  2. `diff_requires_runtime_soak(changed: &[String]) -> bool` MUST trigger when any changed path touches `crates/nautilus-rust-node/`, `crates/module-a-data-plane/`, `crates/module-d-telemetry/`, `crates/module-e-risk-recon/`, or `sql/` (after backslash normalization and `./` trimming).
  3. `maybe_run_runtime_soak_for_diff()` MUST immediately return `Ok(None)` when `config.repo.is_harness_flow == true`, and MUST fail closed (`Err([RUNTIME_SOAK_GIT_DIFF_FAIL])`) if `git diff --name-only main...HEAD` fails or exits non-zero (never silently swallow errors with `.ok()`).
  4. `validate_soak_bounds()` MUST enforce fail-closed: `duration_secs in 15..=20` (`RUNTIME_SOAK_INVALID_BOUNDS`), `port != 0 && port != live_port` (`RUNTIME_SOAK_LIVE_PORT_COLLISION`, parameterized via `HARNESS_SOAK_PORT` default `18089` and `HARNESS_LIVE_OBSERVABILITY_PORT` default `8089`), `live_orders_enabled == false` (`RUNTIME_SOAK_LIVE_ORDERS_FORBIDDEN`), `telegram_broadcast_enabled == false` (`RUNTIME_SOAK_TELEGRAM_FORBIDDEN`), `!(shared_live_db && node_role.eq_ignore_ascii_case("LIVE_UNIFIED_HOT_PATH"))` (`RUNTIME_SOAK_LIVE_ROLE_COLLISION`), `session_id` starting with `harness_soak_` containing only ASCII `[a-z0-9_]` (`RUNTIME_SOAK_INVALID_SESSION_ID`), and non-empty `operator_unlock_token` (`RUNTIME_SOAK_INVALID_UNLOCK_TOKEN`).

- **R2 — Cross-Repo Env Parity, Fail-Closed Vault & RAII `SoakChildGuard` (`L2`, `L5`)**:
  1. `load_soak_vault_envs(vault_root: &Path)` MUST require `vault_root/vault.enc` to exist (`[RUNTIME_SOAK_VAULT_MISSING]`) and decrypt via `vault_crypto::read_all_vault_secrets_with_root(&vf, vault_root)` propagating every decryption/MAC error fail-closed (`[RUNTIME_SOAK_VAULT_DECRYPT_FAIL]`, never `if let Ok(...)`).
  2. Child process spawn MUST wire real `nautilus-rust-node` environment variables: `NAUTILUS_EXECUTION_MODE=DAEMON`, `NAUTILUS_NODE_ID=<session_id>`, `NAUTILUS_NODE_ROLE=RESEARCH_SHADOW_WORKER`, `NAUTILUS_OBSERVABILITY_PORT=<port>`, `NAUTILUS_DASHBOARD_ENABLED=true`, `NAUTILUS_DASHBOARD_UI_ENABLED=true`, `NAUTILUS_OPERATOR_UNLOCK_TOKEN=<ephemeral_soak_token>`, `NAUTILUS_LIVE_ORDERS_ENABLED=false`, `TELEGRAM_BROADCAST_ENABLED=false`, `NAUTILUS_SESSION_ID=<session_id>`, `NAUTILUS_STAGING_SOAK=1`, and `NAUTILUS_VERIFY_LIVE_TCP=1`.
  3. Wrap the spawned `std::process::Child` in RAII `SoakChildGuard` implementing `Drop` (killing and reaping on early return/panic) plus `finish_and_collect(self)` for normal shutdown; unit-test `Drop` on a real child process to guarantee zero orphaned processes and kill the `Drop` safety mutant.

- **R3 — L4 HTTP Health JSON & Auth Transport/Status Discrimination (`L4`, `L5`)**:
  1. `validate_soak_http(health_status, health_body, cf_status, cf_body)` MUST discriminate:
     - `health_status == 0` -> `RUNTIME_SOAK_HEALTH_TRANSPORT_ERROR`
     - `health_status != 200` -> `RUNTIME_SOAK_HEALTH_FAIL`
     - `health_body` invalid JSON or missing/non-`"OK"` `status` field -> `RUNTIME_SOAK_HEALTH_PAYLOAD_INVALID`
     - `cf_status == 0` -> `RUNTIME_SOAK_AUTH_TRANSPORT_ERROR`
     - `cf_status` not in `401 | 403` -> `RUNTIME_SOAK_AUTH_FAIL_OPEN`
     - `cf_body.contains("DASHBOARD_UI_DISABLED")` -> `RUNTIME_SOAK_UI_DISABLED_FALSE_403`
  2. `soak_report_to_finding(report, port)` MUST format `location` dynamically as `127.0.0.1:{port}`.

- **R4 — L3 Bounded SQL, Parameterized Containers & Lifecycle Wiring (`L3`, `L5`)**:
  1. `build_soak_drift_sql(window_secs)` and `build_soak_cleanup_sql(session_id)` MUST execute inside `BEGIN; SET LOCAL statement_timeout = '2000ms'; ...; COMMIT;` with explicit `WHERE` + `LIMIT` bounds AND pass `runtime_gates::validate_bounded_sql_query()` (`L3_NO_FULL_TABLE_SCAN`).
  2. `parse_soak_count_sql_output(raw: &str)` MUST filter exact psql command status lines (`BEGIN`, `SET`, `COMMIT`), require exactly one numeric line, and fail closed on empty/multiple/non-numeric output.
  3. Docker log inspection MUST use parameterized `config.pg.docker_container` and `HARNESS_TS_CONTAINER` (default `"nautilus-rust-v2-timescale"`), scanning process + DB logs with `scan_soak_logs()` for `ClockDrift`, `password authentication failed`, `639.90`, `90005.0`, `FATAL`, ` ERROR `, `ERROR:`.
  4. Wire `enforce_soak_gate_for_audit(config, &target_git_dir, wt_id, &mut audit_errors)?` in `lifecycle.rs::run_pre_sign_audit` (`<= +3` prod lines, keeping `lifecycle.rs <= 2,498 / 2,500`), recording `soak_gate` into `gate_history_<wt>.jsonl` on both pass and fail/error so `evaluate_worktree_real_rubric()` reflects real soak history.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]

1. **Data Origin**: Cross-repo ICD verified directly against `D:\nautilus-rust-v2\crates\nautilus-rust-node\src\main.rs`, `shared_observability_http.rs`, live PostgreSQL `:5442` (`nautilus_trading_v2_clean`), and archived `wt58_r1_soak_code.rs` (`RESOLVED`).
2. **Bounds & Units**: Soak duration `15..=20s`; SQL `statement_timeout = '2000ms'`; drift subquery `LIMIT 1000`; cleanup batch `LIMIT 10000`; HTTP read cap `65,536 B`; `lifecycle.rs` prod ceiling `<= 2,500` lines (`RESOLVED`).
3. **Failure Behavior (IF)**: Missing/corrupt Vault -> `Err([RUNTIME_SOAK_VAULT_*])`; `git diff` error -> `Err([RUNTIME_SOAK_GIT_DIFF_FAIL])`; transport error (`status == 0`) -> `RUNTIME_SOAK_*_TRANSPORT_ERROR`; bad `/api/health` JSON -> `RUNTIME_SOAK_HEALTH_PAYLOAD_INVALID`; unauth fail-open -> `RUNTIME_SOAK_AUTH_FAIL_OPEN`; DB drift > 0 -> `SOAK_SESSION_ID_HARDCODE_DRIFT`; any soak failure -> `BLOCKED` in `audit_errors` + `soak_gate=false` in `gate_history_<wt>.jsonl` (`RESOLVED`).
4. **Auth / Risk Boundary**: Soak always forces `NAUTILUS_LIVE_ORDERS_ENABLED=false`, `TELEGRAM_BROADCAST_ENABLED=false`, `NAUTILUS_NODE_ROLE=RESEARCH_SHADOW_WORKER`, isolated port (`!= 8089`), and ephemeral `NAUTILUS_OPERATOR_UNLOCK_TOKEN`; skipped on self-repo `harness-flow` (`RESOLVED`).
5. **Cross-Domain Parity**: Matches `nautilus-rust-node` `/api/health` JSON (`{"status":"OK",...}`), `shared_observability_http.rs` `NAUTILUS_OPERATOR_UNLOCK_TOKEN`, `public.rejected_signals`/`public.strategy_sessions` schema on `:5442`, and `telemetry_soak_gate.rs` `gate_history_<wt>.jsonl` (`"soak_gate"`) (`RESOLVED`).

## 3. Acceptance Criteria

1. **AC-WT58B-01**: Unit tests prove `diff_requires_runtime_soak`, all 7 `validate_soak_bounds` guards (duration, port collision, live orders, telegram, live role, unsafe session_id, empty unlock token), `validate_soak_http` (transport 0 vs HTTP error vs invalid JSON vs `status != OK` vs auth fail-open vs `DASHBOARD_UI_DISABLED` vs clean `200+OK / 401|403`), `scan_soak_logs`, `soak_report_to_finding` dynamic port, and `evaluate_soak_with_runner` pass/drift/anomaly paths.
2. **AC-WT58B-02**: Unit tests prove `build_soak_drift_sql` and `build_soak_cleanup_sql` both pass `validate_bounded_sql_query` (`L3_NO_FULL_TABLE_SCAN`) and reject unsafe `session_id`; `parse_soak_count_sql_output` parses `BEGIN\nSET\n42\nCOMMIT\n` and rejects empty/multi-line/non-numeric output; `load_soak_vault_envs` fails closed on missing and corrupted `vault.enc`; `build_soak_child_env` injects all required `nautilus-rust-node` env vars.
3. **AC-WT58B-03**: Automated `test_soak_child_guard_drop_kills_and_reaps_process` proves `SoakChildGuard::drop` actively terminates and reaps a real running child process within bounded time; `enforce_soak_gate_for_audit` skips on `is_harness_flow == true`.
4. **AC-WT58B-04**: `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest`, `--sync --verify`, `cargo-mutants -- --lib` (`>= 85%`, `0` safety missed), C3 (`0%` truncation, `APPROVED`), Remote CI 3/3 GREEN, `--close-prepare WT-58B` `ACCEPTED`.
