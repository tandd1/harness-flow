# PLAN_WT61B — Pure-Rust Supply-Chain Cooldown, `harness/tools.toml` (`cargo-nextest 0.9.152`), GHA SHA Pinning & 2PC Governance Sync

- **Spec**: [`SPEC_WT61B`](../specs/SPEC_WT61B_SUPPLY_CHAIN_COOLDOWN_TOOLS_TOML_AND_2PC_GOVERNANCE_SYNC.md)
- **Risk Lane**: `high_risk` (`--no-db-test`) | **Governed Files**: `9 <= 10` (`0` waivers, `0` new deps, `0` SQL DDL) | **Diff Target**: `<= 95 KB`.

## Impact Analysis

- **Blast Radius**:
  - `harness/tools.toml`: Central SSOT catalog pinning `rust_toolchain = "1.88.0"`, `cargo_nextest = "0.9.152"`, `cargo_mutants = "27.1.0"`, `supply_chain_cooldown_days = 14`, `gha_cooldown_days = 14`.
  - `crates/nautilus-rust-harness/src/supply_chain_gate.rs` + `lib.rs` + `main.rs` + `semantic_gates.rs`: Pure-Rust `Cargo.lock` full-`[[package]]` cooldown verifier, shallow-clone & missing-metadata fail-closed guards, PID-checked atomic cache lock, and GHA 40-hex SHA + 14-day cooldown validator (`--verify-supply-chain`).
  - `crates/nautilus-rust-harness/src/learning_release.rs`: 2PC staged atomic `--sync-governance` with backup/rollback and `--verify-staged` Git index blob check (`git show :<path>`).
  - `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`, `tests/skill_ssot_hygiene_test.rs`, `.github/workflows/harness_flow_ci.yml`, `configs/gates/harness_invariants.json`: Align `cargo-nextest 0.9.152` and enforce `tools.toml` + supply-chain invariants.
- **Line Budget**: `universal_gates.rs` untouched (`2,494/2,500`); `supply_chain_gate.rs <= 650` prod lines; `main.rs <= 400`.
- **6-Mode Hazard Matrix (`FM-1..FM-6`)**:
  - `FM-1` (shallow clone): fail-closed `[SUPPLY_CHAIN_SHALLOW_CLONE]`.
  - `FM-2` (missing/stale metadata cache): fail-closed unless explicit non-expired waiver.
  - `FM-3` (diff context truncation bypass): full `[[package]]` TOML parse of `<base>:Cargo.lock` vs `HEAD`.
  - `FM-4` (stale lock / crashed process): PID-liveness + TTL check with atomic `pid+nanos+sync_all+rename`.
  - `FM-5` (unpinned GHA action tag): strict 40-hex regex + cooldown enforcement.
  - `FM-6` (partial `--sync-governance` write or stale staged index blob): 2PC staging + rollback + `git show :<path>`.
- **Rollback Strategy**: Pure Git revert of merge commit (`0` SQL DDL; `0` Cargo deps).

## 1. 5-Layer ICD Checklist

- [ ] **CHK-01 (Prerequisite & Provision)**: Confirm `WT-61A` merged, upgrade host `cargo-nextest` to `0.9.152`, run `--prepare-wt WT-61B --risk-lane high_risk --no-db-test` + `--preflight-wt WT-61B`.
- [ ] **CHK-02 (`L1`/`L5` `harness/tools.toml` & `nextest 0.9.152`)**: Create `harness/tools.toml`, sync `0.9.152` across CI/code/tests, enforce SSOT parity.
- [ ] **CHK-03 (`L2`/`L5` `supply_chain_gate.rs`)**: Implement `Cargo.lock` cooldown (patching all 4 upstream bugs) + GHA full-SHA/cooldown gate + `--verify-supply-chain` fast CLI.
- [ ] **CHK-04 (`L2`/`L4` 2PC `--sync-governance` & `--verify-staged`)**: Implement staged 2PC swap/rollback and `git show :<path>` verification in `learning_release.rs`.
- [ ] **CHK-05 (Adversarial TDD, Audit & Closure)**: Run adversarial tests, targeted `cargo mutants --re`, full `--audit-quality WT-61B`, C3 `APPROVED`, `--close-prepare WT-61B` -> `\vault\sign WT-61B`.
