---
wt_id: WT-50
risk_lane: high_risk
target_files:
  - .github/workflows/harness_flow_ci.yml
  - .agents/hooks/post_tool_lint.ps1
  - harness/FLOW.md
  - harness/src/**
  - harness/tests/**
  - harness/config/runtime_registry.yaml
  - harness/config/deployment_topology.yaml
  - tools/harness/**
  - scripts/guards/**
  - scripts/bin/**
  - harness.cmd
  - harness.ps1
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md
---

# SPEC_WT50 — Physical Removal of Legacy Python Runtime & 100% Pure-Rust CI (`L1/L2/L4`)

## 1. Objective & Owner Authorization
- **Worktree ID**: `WT-50`
- **Branch**: `feat/wt50-task`
- **Risk Lane**: `high_risk` (physically deletes 369 retired legacy Python/wrapper files with explicit Owner approval per `harness/FLOW.md`, updates CI workflow and post-tool hook; requires independent C3 Arbiter attestation + Owner Ed25519 signoff).

## 2. Requirements (`R1..R4`)

### R1 — Physical Deletion of 369 Retired Legacy Python & Wrapper Files
Delete the following Owner-approved legacy Python paths so `D:\harness-flow` is 100% Pure-Rust with zero Python God Nodes in CodeGraph/Graphify:
- `harness/src/**` (238 files)
- `harness/tests/**` (70 files)
- `tools/harness/**` (38 files)
- `scripts/guards/**` (15 files)
- `scripts/bin/**` (4 files: retired `harness-cli.exe`, `nautilus-harness-runtime.exe`, `runtime_manifest.json`)
- `harness.cmd` (1 file) & `harness.ps1` (1 file)
- `harness/config/runtime_registry.yaml` (1 file) & `harness/config/deployment_topology.yaml` (1 file)

### R2 — 100% Pure-Rust GitHub Actions CI (`.github/workflows/harness_flow_ci.yml`)
- Replace retired Python commands in Job 2 (`lint-and-aerospace-governance`: `ruff` + `scripts/guards/aerospace_icd_guard.py`) and Job 3 (`unit-test-canary`: `pytest harness/tests/unit`) with 100% Pure-Rust verification (`--verify` + `--audit-rules-entropy` in Job 2; `cargo test --test lifecycle_e2e_test` in Job 3), preserving all 3 canonical Job IDs required by `runtime_gates.rs` (`NRH-1.5.8`) with zero Python dependencies.
- Retain Pure-Rust Job 1 (`rust-harness-build-clippy-test`: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --lib --bins`).

### R3 — Post-Tool Hook Parity (`.agents/hooks/post_tool_lint.ps1`)
- Exempt self-scanner Rust modules (`main.rs`, `doct_scanner.rs`, `quality_audit.rs`, `semantic_gates.rs`, `universal_gates.rs`) from pattern-literal false positives on `todo!()` / `.unwrap()`.
- Generalize `#[cfg(test)]` chunk split to handle any `mod <ident>` declaration cleanly.

### R4 — Living Architecture & Canonical Flow SSOT Sync (Zero Broken Links)
- Update `harness/FLOW.md` to declare `D:\harness-flow\harness-rust.cmd` as the sole canonical Pure-Rust entrypoint (removing retired `harness-cli` / PyInstaller / `runtime_registry.yaml` instructions).
- Update `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` Mermaid diagram & module inventory to link directly to `harness-rust.cmd` and `crates/nautilus-rust-harness/src/*.rs` (zero dead Python links).
- Convert the 3 historical legacy script `file:///` links in `docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md` into inline backtick spans to preserve historical accuracy with 0 broken file links.
- Rebuild CodeGraph & Graphify and confirm 0 Python God Nodes remain.

## 3. Acceptance Criteria
1. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass 100% (`95/95` tests).
2. `D:\harness-flow\harness-rust.cmd --sync --verify` passes with **0 broken links**.
3. `D:\harness-flow\harness-rust.cmd --dbtest-verify WT-50` passes on live PostgreSQL `:5442`.
4. `.github/workflows/harness_flow_ci.yml` runs clean Pure-Rust CI on `ubuntu-latest` and passes 100% GREEN.
5. `codegraph sync` & `graphify update .` report 0 Python God Nodes from `harness/src`, `harness/tests`, `tools/harness`, or `scripts/guards`.
6. Independent C3 Arbiter (`Model: pro`) attests `APPROVED` / `APPROVED_WITH_DEFERRED_FINDINGS`.
