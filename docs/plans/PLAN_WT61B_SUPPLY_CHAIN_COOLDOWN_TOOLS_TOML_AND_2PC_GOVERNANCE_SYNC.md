# PLAN_WT61B — Pure-Rust Supply-Chain Cooldown, `harness/tools.toml` (`cargo-nextest 0.9.152`), GHA SHA Pinning, 2PC Governance Sync & Group-A Root-Cause Hardening

- **Spec**: [`SPEC_WT61B`](../specs/SPEC_WT61B_SUPPLY_CHAIN_COOLDOWN_TOOLS_TOML_AND_2PC_GOVERNANCE_SYNC.md)
- **Risk Lane**: `high_risk` (`--no-db-test`) | **Governed Files**: `10 <= 10` (`0` waivers, `0` new deps, `0` SQL DDL) | **Diff Target**: `<= 95 KB`.

## Impact Analysis

- **Blast Radius**:
  - `harness/tools.toml`: Central SSOT catalog pinning `rust_toolchain = "1.88.0"`, `cargo_nextest = "0.9.150"` (floor; host verified `0.9.152 >= 0.9.150`), `cargo_mutants = "27.1.0"`, `cargo_deny = "0.22.3"`, `supply_chain_cooldown_days = 14`, `gha_cooldown_days = 14`, and verified `[gha_pins]` (`40-hex SHA -> RFC-3339 commit timestamp`).
  - `crates/nautilus-rust-harness/src/supply_chain_gate.rs` + `lib.rs` + `lifecycle.rs` + `semantic_gates.rs` + `configs/gates/harness_invariants.json`: Pure-`std` `Cargo.lock` full-`[[package]]` cooldown verifier, shallow-clone & missing-metadata/expired-waiver fail-closed guards, PID-liveness/TTL atomic cache lock, GHA 40-hex SHA + 14-day cooldown validator (`--verify-supply-chain`), high-risk registration, and call-edge invariant.
  - `crates/nautilus-rust-harness/src/learning_release.rs`: 2PC staged atomic `--sync-governance` with backup/rollback, updated `5 Red Lines` + full `.gitignore` patterns, `--verify-staged` Git index blob check (`git show :<path>`), `ensure_runtime_binary_auto_synced` malformed-path/case-insensitive guard + atomic writes, and `is_release_metadata_only_path` Living Atlas allowlist.
  - `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`, `tests/skill_ssot_hygiene_test.rs`, `tests/lifecycle_e2e_test.rs`, `.github/workflows/harness_flow_ci.yml`: Align `cargo-nextest 0.9.152` with zero hardcoded `"0.9.150"` literals, add `\x1b[K` to `format_mutation_progress_tty`, pin all 12 CI `uses:` actions to 40-hex SHAs (`>= 14d` old), and run `--verify-supply-chain --offline` in CI Job 2.
  - `.githooks/pre-commit`, `.githooks/pre-merge-commit`, `.agents/hooks/stop_verify_gate.ps1`: Permanent Windows MSYS2 `cmd.exe //c` + `cygpath -w` hook fix and lockfile exclusion in Stop gate.
- **Line Budget**: `universal_gates.rs` untouched (`2,494/2,500`); `main.rs` untouched (`187/400`); `lifecycle.rs <= 2,000` prod lines; `supply_chain_gate.rs <= 900` prod lines; `learning_release.rs <= 2,100` prod lines.
- **6-Mode Hazard Matrix (`FM-1..FM-6`)**:
  - `FM-1` (shallow clone / missing base-ref): fail-closed `[SUPPLY_CHAIN_SHALLOW_CLONE]`.
  - `FM-2` (missing `published_at` or expired waiver): fail-closed `[SUPPLY_CHAIN_METADATA_MISSING]` / `[SUPPLY_CHAIN_WAIVER_EXPIRED]`.
  - `FM-3` (diff context truncation bypass): full `[[package]]` pure-`std` parse of `<base>:Cargo.lock` vs `HEAD`.
  - `FM-4` (stale lock / crashed process): PID-liveness + TTL check with atomic `write_file_atomic` (`pid+nanos+sync_all+rename`).
  - `FM-5` (unpinned GHA action tag or `< 14d` SHA): strict 40-hex check + `[gha_pins]` timestamp age validation.
  - `FM-6` (partial `--sync-governance` write, stale staged blob, malformed `--repo-root`, or release Gate 3 false block): 2PC staging/rollback + `git show :<path>` + `is_dir()`/case-insensitive registry guard + Living Atlas metadata allowlist + `cmd.exe //c`.
- **Rollback Strategy**: Pure Git revert of merge commit (`0` SQL DDL; `0` Cargo deps).

## 1. 5-Layer ICD Checklist

- [ ] **CHK-01 (Prerequisite & Provision)**: Confirm `WT-61A` merged, host `cargo-nextest 0.9.152` + `cargo-deny 0.22.3` installed, commit updated `SPEC_WT61B`/`PLAN_WT61B` on `main`, run `--prepare-wt WT-61B --risk-lane high_risk --no-db-test` + `--preflight-wt WT-61B`.
- [ ] **CHK-02 (`L1`/`L5` `harness/tools.toml`, `nextest 0.9.152` & TTY `\x1b[K`)**: Create `harness/tools.toml` with `[tools]`, `[supply_chain]`, `[gha_pins]`; sync `0.9.152` across CI, `mutation_freeze_gate.rs`, `skill_ssot_hygiene_test.rs`, `lifecycle_e2e_test.rs`; add `\x1b[K` to `format_mutation_progress_tty`.
- [ ] **CHK-03 (`L2`/`L5` Pure-Rust `supply_chain_gate.rs` & GHA Pinning)**: Implement `Cargo.lock` cooldown (patching all 4 upstream bugs) + GHA 40-hex SHA/14-day cooldown gate + `--verify-supply-chain` fast CLI + `semantic_gates.rs`/`harness_invariants.json` wiring + pin all 12 CI `uses:` steps.
- [ ] **CHK-04 (`L2`/`L4` 2PC `--sync-governance`, `--verify-staged` & Group-A Root Causes)**: Implement staged 2PC swap/rollback, `--verify-staged`, `ensure_runtime_binary_auto_synced` guard, `is_release_metadata_only_path` Living Atlas allowlist in `learning_release.rs`, plus `.githooks/*` & `stop_verify_gate.ps1`.
- [ ] **CHK-05 (Adversarial TDD, Audit & Closure)**: Run adversarial tests, `cargo deny check`, `--verify-supply-chain --offline`, `--verify-staged`, full `--audit-quality WT-61B` (`>= 85%` kill, `0` safety missed), C3 `APPROVED`, `--close-prepare WT-61B` -> `\vault\sign WT-61B`.
