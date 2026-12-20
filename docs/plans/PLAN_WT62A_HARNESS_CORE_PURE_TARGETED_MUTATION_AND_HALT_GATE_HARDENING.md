# PLAN_WT62A — Pure Core Sub-Crate Extraction (`crates/harness-core-pure`), Targeted Pass-2 Mutation Fallback, Release/SSOT Halt-Gate Fixes & `WT-61B` C3 P2 Closure

- **Spec**: [`SPEC_WT62A`](../specs/SPEC_WT62A_HARNESS_CORE_PURE_TARGETED_MUTATION_AND_HALT_GATE_HARDENING.md)
- **Risk Lane**: `high_risk` (`--no-db-test`) | **Governed Files**: `10 <= 10` (`0` waivers, `0` new external Cargo deps, `0` SQL DDL) | **Diff Target**: `<= 95 KB`.

## Impact Analysis

- **Blast Radius**:
  - `Cargo.toml`, `Cargo.lock`, `crates/harness-core-pure/Cargo.toml`, `crates/harness-core-pure/src/lib.rs`, `crates/nautilus-rust-harness/Cargo.toml`: Add pure zero-I/O workspace member `harness-core-pure` (`serde` + `serde_json` only) containing `domain`, `error_sanitizer`, `mutation_planner`, and `halt_gate_rules` with full inline tests and 8-tag Living Doct header.
  - `crates/nautilus-rust-harness/src/domain.rs`, `crates/nautilus-rust-harness/src/error_sanitizer.rs`: Convert production bodies to `pub use harness_core_pure::{domain, error_sanitizer}::*;` while keeping pre-existing `#[cfg(test)] mod tests` verbatim (`0` Red Line #2 test deletions, `0` breaking API changes).
  - `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`: Canonical `build_cargo_mutants_invocation` (`examine_re: Option<&str>`), targeted Pass-2 missed-only fallback (`--re` + fail-closed merge), and `out_dir/tmp` (`TMP`/`TEMP`/`TMPDIR`) RAII cleanup guard preventing `C:` temp leaks.
  - `crates/nautilus-rust-harness/src/quality_audit.rs`: Wire `halt_gate_rules` for verified Owner `main`-branch `NRH-*` release commits (keeping non-main branches 100% blocked) and `task_contract.json.approved_ssot_version_bumps` Red Line #2 hunk matching.
  - `crates/nautilus-rust-harness/src/supply_chain_gate.rs`, `crates/nautilus-rust-harness/src/learning_release.rs`: Close all 3 `WT-61B` C3 Round #4 P2 fail-closed items (`--git-common-dir` error propagation, `verify_staged_git_blobs` deleted-file `[STAGED_BLOB_DRIFT]`, and `vault_manifest_path` `NotFound`-only fallback).
- **Line Budget**: `universal_gates.rs` untouched (`2,494/2,500`); `main.rs` untouched (`187/400`); `quality_audit.rs <= 2,475/2,500` prod lines; `mutation_freeze_gate.rs <= 2,290/2,500` prod lines; `crates/harness-core-pure/src/lib.rs <= 1,800/2,500` prod lines.
- **6-Mode Hazard Matrix (`FM-1..FM-6`)**:
  - `FM-1` (Duplicate symbol or Living Doct taxonomy break on new crate): Single `crates/harness-core-pure/src/lib.rs` with 8-tag header + `pub use` re-exports in `nautilus-rust-harness` -> verified by `--preflight-wt` & `--sync --verify` (`0` duplicate symbols).
  - `FM-2` (Red Line #2 false trip when migrating `domain.rs`/`error_sanitizer.rs`): Keep existing `#[cfg(test)] mod tests` untouched in both facade files; add unit tests inside `harness-core-pure` for standalone fast mutation execution.
  - `FM-3` (Targeted Pass-2 regex misses a mutant or overflows Windows CLI length): Escape all regex metacharacters, cap length fail-closed (`max_regex_len = 4000` -> falls back to full Pass 2), and fail-closed on `baseline_ok == false` or missing Pass-2 outcomes.
  - `FM-4` (Pass-2 merge hides a Pass-1 safety failure or double-counts): Preserve Pass-1 `caught`/`timeout`/`unviable` counts, add Pass-2 newly caught/timeout, and keep only Pass-2 surviving `missed_mutants` (recomputing `kill_rate` and `safety_missed` fail-closed).
  - `FM-5` (Release commit exemption opens a loophole on feature branches or partial/tampered binaries): Enforce `branch == "main" || branch == "master"`, require `bin/releases/NRH-*/nautilus-rust-harness.exe`, verify every modified file is in the strict release allowlist, and verify `runtime_manifest.json` + `runtime_manifest.fnv1a64` existence and checksum parity.
  - `FM-6` (Red Line #2 SSOT-version-bump exemption allows assertion weakening): Require identical assertion macro on `-` and `+` lines in the same hunk with exact `from -> to` token substitution declared in `task_contract.json.approved_ssot_version_bumps`.
- **Rollback Strategy**: Pure Git revert of merge commit (`0` SQL DDL; `0` external Cargo deps).

## 1. 5-Layer ICD Checklist

- [ ] **CHK-01 (Provision & Preflight)**: Commit `WT-61B` post-sync docs + `SPEC_WT62A`/`PLAN_WT62A` on `main`, push `origin/main`, run `--prepare-wt WT-62A --risk-lane high_risk --no-db-test` + `--preflight-wt WT-62A`.
- [ ] **CHK-02 (`L1`/`L5` Pure Sub-Crate Extraction)**: Create `crates/harness-core-pure` (`domain`, `error_sanitizer`, `mutation_planner`, `halt_gate_rules`), re-export cleanly from `nautilus-rust-harness`, verify `cargo clippy --workspace --all-targets -- -D warnings` & `cargo nextest run --workspace`.
- [ ] **CHK-03 (`L2`/`L5` Targeted Pass-2 Mutation Fallback & `D:` Temp Hygiene)**: Update `mutation_freeze_gate.rs` with `--re` canonical invocation, targeted Pass-2 missed-only re-verification + merge, and `out_dir/tmp` RAII cleanup guard.
- [ ] **CHK-04 (`L1`/`L5` Halt-Gate Hardening & `WT-61B` C3 P2 Closure)**: Wire `halt_gate_rules` in `quality_audit.rs` (Owner `main` release commit + SSOT-version-bump) and close all 3 C3 P2 items in `supply_chain_gate.rs` and `learning_release.rs`.
- [ ] **CHK-05 (Pinpoint Mutation, C3 Review, Audit & Close-Prepare)**: Run pinpoint `cargo-mutants` (`CARGO_TARGET_DIR=target`) on all new/edited safety functions, run **C3 Adversarial Review BEFORE `--audit-quality WT-62A`**, pass `--audit-quality WT-62A`, and run `--close-prepare WT-62A`.
