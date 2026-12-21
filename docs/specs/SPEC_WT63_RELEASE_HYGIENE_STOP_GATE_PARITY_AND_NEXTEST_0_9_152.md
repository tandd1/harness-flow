---
wt_id: WT-63
risk_lane: high_risk
status: READY
approved_ssot_version_bumps:
  - from: "0.9.150"
    to: "0.9.152"
target_files:
  - .gitignore
  - .agents/hooks/stop_verify_gate.ps1
  - .github/workflows/harness_flow_ci.yml
  - harness/tools.toml
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - crates/nautilus-rust-harness/src/runtime_soak_gate.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - docs/specs/SPEC_WT63_RELEASE_HYGIENE_STOP_GATE_PARITY_AND_NEXTEST_0_9_152.md
  - docs/plans/PLAN_WT63_RELEASE_HYGIENE_STOP_GATE_PARITY_AND_NEXTEST_0_9_152.md
  - docs/traces/TRACE_WT63.md
---

# SPEC_WT63 — Release Hygiene (`NRH-*` Zero-Friction Packaging), Stop Gate Parity, Windows Timer Flake Elimination & `cargo-nextest 0.9.152` Floor

- **Plan**: [`PLAN_WT63`](../plans/PLAN_WT63_RELEASE_HYGIENE_STOP_GATE_PARITY_AND_NEXTEST_0_9_152.md)
- **Prerequisites**: `WT-62B` sealed & merged to `main` (`7824a66`), `NRH-2.0.0` released & pushed (`7f948bd`).
- **Budget**: `1` `.toml` + `6` `.rs` = **`7 <= 10` governed files** (zero `ATOMIC_SCOPE_ADVISORY`, `DEGRADED=0`, `0` waivers, `0` new external Cargo crates, `0` SQL DDL changes -> `--no-db-test`, `0` touches to `universal_gates.rs` and `main.rs`).

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)

### R1 — Eliminate Windows 15.6ms Timer-Jitter Flake in `runtime_soak_gate.rs` Pre-Release Gate 2
1. In `crates/nautilus-rust-harness/src/runtime_soak_gate.rs::test_wt58b_soak_bounds_http_sql_vault_and_guard_invariants`, increase `poll_ok` mock deadline from `Duration::from_millis(60)` to `Duration::from_millis(500)` while keeping `poll_interval = Duration::from_millis(5)` and every existing assertion verbatim (eliminating the `(200, 0, None) != (200, 403, None)` flake when two Windows 15.6ms–31ms timer ticks exceed 60ms under parallel `cargo test`).

### R2 — Prevent `--build-release-binary` / `--sync-governance` From Dirtying `D:\harness-flow\.gitignore`
1. Add `.harness/last_verify_receipt.json` and `.harness/session_verify_state.json` explicitly to `D:\harness-flow\.gitignore` (matching the canonical ephemeral receipt patterns synced to downstream projects).
2. In `crates/nautilus-rust-harness/src/learning_release.rs::sync_governance_to_all_projects`, guard `.gitignore` auto-append with `if proj_path != repo.harness_flow_root && gitignore_path.is_file()` so `sync_governance_to_all_projects` (invoked during `--build-release-binary`) never dirties `D:\harness-flow\.gitignore` on `main` while still syncing downstream registered projects (and keeping Zero-Touch `D:\nautilus-v2` untouched).
3. Add unit test coverage proving `hf_root/.gitignore` is untouched while downstream `proj_root/.gitignore` receives the ephemeral entries.

### R3 — Rust <-> PowerShell Stop Gate Release-Artifact Parity (`stop_verify_gate.ps1` + `telemetry_soak_gate.rs`)
1. Update `.agents/hooks/stop_verify_gate.ps1::Test-IsCodeConfigSqlPath` and `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs::is_stop_gate_code_config_sql_path` identically to exclude release packaging metadata paths:
   - `.agents/harness_runtime_lock.json`
   - `harness/config/rust_runtime_registry.json`
   - `bin/releases/` (prefix)
   so Owner release builds on `main` never trip `STOP_GATE_BLOCKED` while all source code, Cargo/SQL/config edits remain 100% guarded fail-closed.
2. Add unit test assertions in `telemetry_soak_gate.rs` verifying all 3 release metadata exclusions return `false` while `crates/a.rs` and `harness/tools.toml` still return `true`.

### R4 — Bump `cargo_nextest` Floor `0.9.150 -> 0.9.152` Using `NRH-2.0.0` Automated SPEC-YAML `approved_ssot_version_bumps`
1. Declare `approved_ssot_version_bumps: [{ from: "0.9.150", to: "0.9.152" }]` in `SPEC_WT63` YAML frontmatter so `NRH-2.0.0 --prepare-wt WT-63` auto-populates `task_contract.json.approved_ssot_version_bumps` with zero manual JSON editing.
2. Update `cargo_nextest` uniformly from `"0.9.150"` to `"0.9.152"` across:
   - `harness/tools.toml` (`cargo_nextest = "0.9.152"`),
   - `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs` (`NAUTILUS_PINNED_NEXTEST_VERSION = "0.9.152"` and pinned-version unit test assertion line 3433),
   - `.github/workflows/harness_flow_ci.yml` (`cargo-nextest@0.9.152` in Jobs 1 & 3).

### R5 — Close `WT-62B` C3 P2 #1: Remove Module-Level `#[allow(unused_qualifications)]` From `lib.rs`
1. Remove redundant path qualifications in `crates/nautilus-rust-harness/src/runtime_gates.rs:1069-1070` (`std::collections::BTreeMap` -> `BTreeMap`) and `crates/nautilus-rust-harness/src/runtime_soak_gate.rs:688` (`std::thread::sleep` -> `thread::sleep`).
2. Delete both `#[allow(unused_qualifications)]` module attributes from `crates/nautilus-rust-harness/src/lib.rs` so 100% of all 21 production modules enforce all 28 `base_rust` lints cleanly with zero module-level `#[allow]` waivers.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Direct root-cause findings from Owner's `NRH-2.0.0` release packaging (`runtime_soak_gate.rs:1370` 60ms Windows timer flake, `.gitignore` dirtying during `--build-release-binary`, `stop_verify_gate.ps1` missing `bin/releases/` & `rust_runtime_registry.json` exclusions) plus deferred `cargo_nextest 0.9.152` bump and `WT-62B` C3 P2 #1 (`RESOLVED`).
2. **Units & Bounds**: Exact `7 <= 10` governed files (`1` `.toml` + `6` `.rs`, `0` advisory degraded, `0` waivers); `0` new external Cargo crates; `0` SQL DDL; `poll_ok` mock deadline `500ms` (poll interval `5ms`); `cargo_nextest = "0.9.152"`; every Rust module stays safely `<= 2,500` prod lines (`RESOLVED`).
3. **Failure Behavior (IF)**: Any non-release `.rs`/`.sql`/`.json`/`.toml`/`.ps1`/`.yml` modification still triggers `STOP_GATE_BLOCKED`; any unapproved test assertion mutation still halts fail-closed on Red Line #2; any downstream project missing ephemeral `.gitignore` patterns still receives them via 2PC sync (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (`--no-db-test`, `0` SQL DDL changes); all mutations bounded strictly to `D:\harness-flow` worktree `WT-63` (Zero-Touch `D:\nautilus-v2` and `D:\nautilus-rust-v2`); Red Line #1 `bin/releases/**` blocking on worktrees remains 100% enforced by `quality_audit.rs` and `pre_tool_guard.ps1` (`RESOLVED`).
5. **Cross-Domain Impact**: Packaged into `NRH-2.0.1` so future `NRH-*` releases pass Pre-Release Gate 2 and `git commit` with zero friction, and `cargo_nextest 0.9.152` aligns across host, CI, and downstream `D:\nautilus-rust-v2` (`WT-70`) (`RESOLVED`).

## 3. Verification & Acceptance Criteria
- `cargo fmt --all -- --check` -> Exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings` -> Exit 0 (0 module-level `#[allow(unused_qualifications)]` in `lib.rs`).
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` -> Exit 0.
- `cargo deny check` -> Exit 0.
- `cargo nextest run --workspace --no-fail-fast` -> 100% PASS (including `skill_ssot_hygiene_test` `0.9.152` parity and `telemetry_soak_gate` Stop Gate release-path parity).
- `D:\harness-flow\harness-rust.cmd --verify-lint-ssot` -> PASS.
- `D:\harness-flow\harness-rust.cmd --verify-supply-chain --offline` -> PASS.
- `D:\harness-flow\harness-rust.cmd --verify-halt-gates` -> `✅ [HALT_GATES_PASS]` (proving `NRH-2.0.0` automated SPEC-YAML `approved_ssot_version_bumps` end-to-end!).
- C3 Adversarial Review (`agy-pro`) -> `APPROVED` (`P0/P1 = 0`).
- `D:\harness-flow\harness-rust.cmd --audit-quality WT-63` -> `ACCEPTED` (`VERIFIED=10+, DEGRADED=0, UNVERIFIED=0, BLOCKED=0`, `0` safety missed, `GRAPH_INDEX_FRESH`).
- `D:\harness-flow\harness-rust.cmd --close-prepare WT-63` -> `READY_FOR_OWNER_SIGN` (`AWAITING_OWNER_APPROVAL`).
