---
id: PLAN_WT66_SOAK_PORT_ISOLATION_BINARY_PIN_AND_AUDIT_PARITY
spec_ref: docs/specs/SPEC_WT66_SOAK_PORT_ISOLATION_BINARY_PIN_AND_AUDIT_PARITY.md
module: nautilus_rust_harness
milestone: WT-66
status: READY_FOR_WT66
created_at: 2026-12-22
updated_at: 2026-12-22
---

# PLAN_WT66 — Implementation Checklist (`NRH-2.0.3`)

- **1:1 Specification**: [`SPEC_WT66_SOAK_PORT_ISOLATION_BINARY_PIN_AND_AUDIT_PARITY.md`](../specs/SPEC_WT66_SOAK_PORT_ISOLATION_BINARY_PIN_AND_AUDIT_PARITY.md)

## 1. Execution Checklist

- [ ] **Step 1 — Prepare Worktree (`WT-66`)**:
  - Commit `SPEC_WT66` + `PLAN_WT66` on `D:\harness-flow` `main`.
  - Run `D:\harness-flow\harness-rust.cmd --prepare-wt WT-66 --branch feat/wt66-soak-port-isolation-binary-pin-and-audit-parity` and `--preflight-wt WT-66`.
- [ ] **Step 2 — `R1` Host Soak Port Isolation (`crates/nautilus-rust-harness/src/runtime_soak_gate.rs`)**:
  - In `build_soak_child_env`, add overrides `("POSTGRES_PORT", "5442")`, `("TIMESCALE_PORT", "5443")`, `("TIMESCALEDB_PORT", "5443")`, `("REDIS_PORT", "6389")`.
  - Add unit test `test_wt66_soak_child_env_pins_isolated_db_and_redis_ports`.
- [ ] **Step 3 — `R2` Active Vault Binary Pin (`harness-rust.cmd`)**:
  - Add `set "HARNESS_BINARY_PATH=%ACTIVE_BIN%"` immediately before `"%ACTIVE_BIN%" %*`.
- [ ] **Step 4 — `R3` Deterministic Persisted Living Doct (`crates/nautilus-rust-harness/src/doct_scanner.rs`)**:
  - In `write_doct_status_reports`, clone `report` with `elapsed_ms = 0` before `serde_json::to_string_pretty`.
  - Add unit test `test_wt66_write_doct_status_reports_normalizes_elapsed_ms_to_zero`.
- [ ] **Step 5 — `R4` Layer 2 `AC-BEHAVIOR` `RUST_TEST_THREADS` Parity (`crates/nautilus-rust-harness/src/pg_store.rs`)**:
  - Add pure helper `should_apply_workspace_test_threads(tokens: &[String]) -> bool`.
  - Inside `run_command_with_timeout`, if `should_apply_workspace_test_threads(&tokens)` and `std::env::var_os("RUST_TEST_THREADS").is_none()`, apply `crate::universal_gates::resolve_workspace_test_threads(repo_root)`.
  - Add unit test `test_wt66_should_apply_workspace_test_threads`.
- [ ] **Step 6 — `R5` `WT-65` C3 P2 Hardening (`crates/harness-core-pure/src/{lib.rs,mutation_policy.rs}`)**:
  - `lib.rs`: Replace `schema_version == "1.1.0"` with `let requires_v110_sections = schema_version != "1.0.0";` and validate `schema_version` has 3 numeric dot-separated components.
  - `mutation_policy.rs`: Reject `"` and `\` in `merge_cargo_config_windows_linker`.
  - Add unit tests covering `schema_version = "1.2.0"` and `"` / `\` rejection.
- [ ] **Step 7 — Full Verification, Audit, C3 & Close-Prepare**:
  - Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps`, `cargo nextest run --workspace --no-fail-fast`, `--sync --verify`, `--verify-lint-ssot`, `--verify-halt-gates`.
  - Write 6-block `docs/traces/TRACE_WT66.md` (`SKIPPED:`/`UNCHECKED:`/`RISKS:`, `- NONE` under `[HARNESS_ESCALATION]`).
  - Commit, rebuild `graphify`/`codegraph`, run `--run-c3-review WT-66`, push feature branch for Remote CI, run `--audit-quality WT-66`, and run `--close-prepare WT-66` (`🛑 [AWAITING_OWNER_APPROVAL]`).
- [ ] **Step 8 — Post-Sign Seal, Merge, `NRH-2.0.3` Owner Release & `WT-69` Close-Prepare**:
  - After Owner `\vault\sign WT-66`: `--complete-seal WT-66`, merge `--no-ff` to `main`, cleanup, reconcile, push `origin/main`, sync MCP.
  - Hand over short CMD lines for Owner to package **`NRH-2.0.3`**.
  - Immediately run `--preflight-wt WT-69` + `--close-prepare WT-69` on `D:\nautilus-rust-v2` under `NRH-2.0.3`.
