# PLAN_WT63 — Release Hygiene (`NRH-*` Zero-Friction Packaging), Stop Gate Parity, Windows Timer Flake Elimination & `cargo-nextest 0.9.152` Floor

- **Spec**: [`SPEC_WT63`](../specs/SPEC_WT63_RELEASE_HYGIENE_STOP_GATE_PARITY_AND_NEXTEST_0_9_152.md)
- **Risk Lane**: `high_risk` (`--no-db-test`) | **Governed Files**: `7 <= 10` (`DEGRADED=0`, `0` waivers, `0` new external Cargo deps, `0` SQL DDL) | **Diff Target**: `<= 25 KB`.

## Impact Analysis

- **Blast Radius**:
  - `crates/nautilus-rust-harness/src/runtime_soak_gate.rs`: Raise `poll_ok` mock deadline `60ms -> 500ms` (eliminating Windows 15.6ms timer-jitter flake) and clean line 688 `std::thread::sleep` -> `thread::sleep`.
  - `crates/nautilus-rust-harness/src/runtime_gates.rs`, `crates/nautilus-rust-harness/src/lib.rs`: Clean lines 1069–1070 `std::collections::BTreeMap` -> `BTreeMap` and delete both temporary `#[allow(unused_qualifications)]` module attributes from `lib.rs`.
  - `.gitignore`, `crates/nautilus-rust-harness/src/learning_release.rs`: Add `.harness/last_verify_receipt.json` & `.harness/session_verify_state.json` to `D:\harness-flow\.gitignore` and guard `sync_governance_to_all_projects` `.gitignore` sync with `proj_path != repo.harness_flow_root` (preventing release-commit Red Line #1 collisions).
  - `.agents/hooks/stop_verify_gate.ps1`, `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`: Align Stop Gate path exclusions symmetrically on `.agents/harness_runtime_lock.json`, `harness/config/rust_runtime_registry.json`, and `bin/releases/`.
  - `harness/tools.toml`, `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`, `.github/workflows/harness_flow_ci.yml`: Bump `cargo_nextest` `0.9.150 -> 0.9.152` using `NRH-2.0.0`'s automated SPEC-YAML `approved_ssot_version_bumps` propagation.
- **Line Budget**: Every file changes by `<= 15` lines (`universal_gates.rs` & `main.rs` untouched; all files safely `<= 2,500` prod lines).
- **6-Mode Hazard Matrix (`FM-1..FM-6`)**:
  - `FM-1` (Stop Gate exclusion weakens guard on real code/config): Exclude ONLY the 3 exact release packaging artifacts (`.agents/harness_runtime_lock.json`, `harness/config/rust_runtime_registry.json`, `bin/releases/`); unit tests assert `crates/a.rs` & `harness/tools.toml` remain guarded `true`.
  - `FM-2` (`sync_governance_to_all_projects` stops syncing downstream `.gitignore`): Guard strictly on `proj_path != repo.harness_flow_root` so downstream projects (`D:\nautilus-rust-v2`) still receive ephemeral `.gitignore` entries while `D:\harness-flow` is untouched; covered by unit test.
  - `FM-3` (`cargo_nextest` bump `0.9.150 -> 0.9.152` trips Red Line #2): Verified end-to-end via `SPEC_WT63` YAML `approved_ssot_version_bumps` auto-copied by `NRH-2.0.0 --prepare-wt WT-63` into `task_contract.json`.
  - `FM-4` (Removing `#[allow(unused_qualifications)]` reveals another qualification): Verified by `cargo clippy --workspace --all-targets -- -D warnings`.
  - `FM-5` (Raising `poll_ok` mock deadline slows down tests): Mock succeeds on iteration 3 (`<= 30ms` wall time), so 500ms ceiling adds `0ms` latency on success while eliminating timer-jitter flakes.
  - `FM-6` (Mutation testing misses `proj_path != repo.harness_flow_root` or `is_stop_gate_code_config_sql_path` exclusions): Unit tests explicitly assert both positive and negative paths for every new branch (`0` safety missed).
- **Rollback Strategy**: Pure Git revert of merge commit (`0` SQL DDL; `0` external Cargo deps).

## 1. 5-Layer ICD Checklist

- [ ] **CHK-01 (SPEC/PLAN Commit, Provision & Preflight)**: Commit `SPEC_WT63`/`PLAN_WT63` on `main`, push `origin/main`, run `--prepare-wt WT-63 --risk-lane high_risk --no-db-test` (verifying `NRH-2.0.0` auto-populates `approved_ssot_version_bumps` in `task_contract.json`), rebuild graphify, and pass `--preflight-wt WT-63`.
- [ ] **CHK-02 (`L1`/`L5` Release Hygiene & Stop Gate Parity)**: Update `.gitignore`, `learning_release.rs` (`proj_path != repo.harness_flow_root`), `.agents/hooks/stop_verify_gate.ps1`, and `telemetry_soak_gate.rs` (symmetric release-metadata exclusions + unit tests).
- [ ] **CHK-03 (`L1`/`L5` Flake Fix, Zero-Allow Lint Cleanup & `cargo_nextest 0.9.152` Floor)**: Update `runtime_soak_gate.rs` (`500ms` deadline + `thread::sleep`), `runtime_gates.rs` (`BTreeMap`), `lib.rs` (delete both `#[allow(unused_qualifications)]`), `harness/tools.toml`, `mutation_freeze_gate.rs`, and `.github/workflows/harness_flow_ci.yml`.
- [ ] **CHK-04 (Full Verification, C3 Review, Audit & Close-Prepare)**: Pass `fmt`, `clippy --all-targets -- -D warnings`, `rustdoc`, `cargo deny check`, `nextest`, `--verify-lint-ssot`, `--verify-supply-chain --offline`, `--verify-halt-gates`, C3 Adversarial Review (`agy-pro` -> `APPROVED`), `--audit-quality WT-63` (`ACCEPTED`, `DEGRADED=0`), and `--close-prepare WT-63`.
