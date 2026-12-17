# PLAN_WT58B — R1 Staging E2E Bounded Runtime Soak Gate (`runtime_soak_gate.rs`)

- **Spec**: [`SPEC_WT58B`](../specs/SPEC_WT58B_STAGING_E2E_RUNTIME_SOAK_GATE.md) | `high_risk`, `3` `.rs` files (`<= 15` Atomic Cap under `NRH-1.5.12`, zero waiver), `lifecycle.rs <= 2,498 / 2,500` prod lines, C3 bundle `< 45 KB` (`0%` truncation), zero new dependencies.

## Impact Analysis

- **L1 (AST & Code)**:
  - New `crates/nautilus-rust-harness/src/runtime_soak_gate.rs` (8-tag `@doct`, `TIER_3_PRODUCTION_VERIFIED`): `diff_requires_runtime_soak`, `SoakGateConfig`, `SoakGateReport`, `soak_report_to_finding`, `validate_soak_bounds`, `validate_soak_http`, `scan_soak_logs`, `build_soak_drift_sql`, `build_soak_cleanup_sql`, `parse_soak_count_sql_output`, `load_soak_vault_envs`, `build_soak_child_env`, RAII `SoakChildGuard`, `LiveSoakRunner`, `execute_bounded_runtime_soak_gate`, `maybe_run_runtime_soak_for_diff`, `enforce_soak_gate_for_audit`.
  - `crates/nautilus-rust-harness/src/lib.rs`: expose `pub mod runtime_soak_gate;`.
  - `crates/nautilus-rust-harness/src/lifecycle.rs`: import & call `enforce_soak_gate_for_audit(config, &target_git_dir, wt_id, &mut audit_errors)?` in `run_pre_sign_audit` (`<= +3` prod lines -> `<= 2,498 / 2,500`).
- **L2 (Container & Environment)**:
  - Parameterized `HARNESS_SOAK_PORT` (default `18089`), `HARNESS_LIVE_OBSERVABILITY_PORT` (default `8089`), `HARNESS_TS_CONTAINER` (default `"nautilus-rust-v2-timescale"`), `config.pg.docker_container`.
  - Child env wired to real `nautilus-rust-node` contract (`NAUTILUS_NODE_ID`, `NAUTILUS_NODE_ROLE=RESEARCH_SHADOW_WORKER`, `NAUTILUS_OPERATOR_UNLOCK_TOKEN`, `NAUTILUS_LIVE_ORDERS_ENABLED=false`, `TELEGRAM_BROADCAST_ENABLED=false`, `NAUTILUS_STAGING_SOAK=1`).
  - Fail-closed Vault decryption via `read_all_vault_secrets_with_root` + RAII `SoakChildGuard` Drop cleanup.
- **L3 (DB Schema)**:
  - Zero DDL changes (`sql/` untouched).
  - Read/cleanup SQL targets `public.rejected_signals` and `public.strategy_sessions` on `config.pg` (`nautilus_trading_v2_clean` `:5442`) inside `BEGIN; SET LOCAL statement_timeout = '2000ms'; ...; COMMIT;` with explicit `WHERE` + `LIMIT` verified by `validate_bounded_sql_query()`.
- **L4 (JSON Wire)**:
  - Parses `/api/health` JSON asserting `status == "OK"`, discriminates `0` transport errors vs HTTP `200`/`500` fail-open vs expected `401`/`403` (not `DASHBOARD_UI_DISABLED`).
  - Emits `"soak_gate"` events to `gate_history_<wt>.jsonl` consumed by `telemetry_soak_gate::evaluate_worktree_real_rubric`.
- **L5 (Fail-Closed)**:
  - Zero swallowed Vault/git/DB/process errors; zero orphaned child processes; zero weakened pre-existing tests; skipped cleanly on `is_harness_flow == true`.

## Checkpoints

- [ ] **CP-1**: `--prepare-wt WT-58B --risk-lane high_risk` + copy SPEC/PLAN into worktree & remove untracked copies on `main` + `--preflight-wt WT-58B` (`PASS`).
- [ ] **CP-2**: Implement `runtime_soak_gate.rs`, wire `lib.rs` & `lifecycle.rs` (`<= 2,498 / 2,500` prod lines), write comprehensive unit tests (including `SoakChildGuard` Drop test) and 6-block `TRACE_WT58B.md`.
- [ ] **CP-3**: `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest`, `--sync --verify`, rebuild Graphify after commit, `--preflight-wt WT-58B` (`PASS`).
- [ ] **CP-4**: `--run-c3-review WT-58B` (`APPROVED`, `0%` truncation), commit attestation, push -> Remote CI 3/3 GREEN, clean `docs/reports/` temp logs, `--close-prepare WT-58B` (`ACCEPTED`, fast `-- --lib` mutation under `NRH-1.5.12`), clean temp logs -> Owner `\vault\sign WT-58B` -> `--complete-seal WT-58B` -> merge `--no-ff` -> `--reconcile-main` -> push & cleanup.
