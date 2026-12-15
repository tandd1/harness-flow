---
wt_id: WT-51
risk_lane: high_risk
target_files:
  - harness/__init__.py
  - harness/engine/**
  - harness/scripts/**
  - harness/config/release/**
  - harness/config/subagents/**
  - harness/config/workflows/**
  - harness/config/*.yaml
  - scripts/**
  - tests/**
  - scratch/**
  - tools/data/**
  - docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md
  - docs/specs/SPEC_12_HARNESS_GOVERNANCE_ROUTING_CONTRACT_AND_EVIDENCE_RECONCILIATION.md
  - docs/**
---

# SPEC_WT51 — Final Legacy Python, Scratch, `tools/data` & Unused `harness/config` YAML Purge (`L1/L2/L4`)

## 1. Objective & Explicit Owner Authorization
- **Worktree ID**: `WT-51`
- **Risk Lane**: `high_risk` (Owner explicitly authorized physical deletion of Group A legacy Python/PS1/scratch files, `tools/data/`, and all 74 unused YAML/JSON legacy configs under `harness/config/`, preserving strictly `harness/config/rust_runtime_registry.json` and `harness/config/owner_public_key.pem`; requires independent C3 Arbiter attestation + Owner Ed25519 signoff).

## 2. Requirements (`R1..R3`)

### R1 — Zero-Reference Verification & Physical Deletion of Legacy Python, Scratch & `tools/data`
Pre-deletion audit confirmed **0 references** across `crates/nautilus-rust-harness/**`, `.agents/hooks/*`, `.githooks/*`, and `.github/workflows/*` to any deleted file. Physically remove:
- `harness/__init__.py`, `harness/engine/**` (5 `.py` files)
- `harness/scripts/**` (12 `.py` files including `release/`)
- `scripts/**` (`architecture_guard.py`, `checklist_guard.py`, `sync_spec_worktree.py`, `harness_db_inspector.py`, `harness_flow.ps1`, `harness_pipeline.ps1`, plus untracked `__pycache__`)
- `tests/**` (`test_jit_cognitive_retrieval.py`, `test_plan_quality_guard.py`, `tests/governance/test_bidirectional_spec_sync.py`)
- `scratch/**` (`check_counts.py`, `check_ops.py`, `sample_hsm8.py`, `sample_trades.py`, `issues_summary.json`)
- `tools/data/**` (`migrate_colab_ssot_to_timescale.py`, `seed_calibration_snapshots.py`)
- Untracked Python tool caches (`.ruff_cache/`, `.pytest_cache/`, `**/__pycache__/`)

### R2 — Purge 74 Unused Legacy YAML/JSON Configs in `harness/config/` (Preserve Active SSOT Only)
- Physically remove all 74 legacy Python runtime configs under `harness/config/` (`*.yaml`, `release/**`, `subagents/**`, `workflows/**`), verified 0 Rust references.
- **Strictly preserve** the 2 active Pure-Rust SSOT files:
  - `harness/config/rust_runtime_registry.json`
  - `harness/config/owner_public_key.pem`

### R3 — Zero Broken Links & Pure-Rust Graph Verification
- Convert the 2 remaining historical `file:///` links pointing to deleted Python scripts (`SPEC_03`: `contamination_watchdog.py`; `SPEC_12`: `scripts/sync_spec_worktree.py`) into inline code spans.
- Pass `--sync --verify` (0 broken links), `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (95/95 tests), `--dbtest-verify WT-51`, CodeGraph & Graphify rebuild (0 Python files in repo!), and 3/3 Pure-Rust GitHub Actions CI.

## 3. Acceptance Criteria
1. `0` `.py` files remain tracked in `D:\harness-flow`.
2. `harness/config/` contains strictly `rust_runtime_registry.json` and `owner_public_key.pem`.
3. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass 100% (95/95 tests).
4. `D:\harness-flow\harness-rust.cmd --sync --verify` exits 0 with 0 broken links.
5. `D:\harness-flow\harness-rust.cmd --dbtest-verify WT-51` passes on live PostgreSQL `:5442`.
6. Remote GitHub Actions CI (3/3 Pure-Rust jobs) passes GREEN and Independent C3 Arbiter (`Model: pro`) attests `APPROVED`.
