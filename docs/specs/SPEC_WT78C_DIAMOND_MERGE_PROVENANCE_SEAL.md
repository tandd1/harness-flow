---
id: SPEC_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-78C
status: READY_FOR_WT78C
superseded_by: null
target_files:
  - docs/specs/SPEC_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md
  - docs/plans/PLAN_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md
  - docs/traces/TRACE_WT78C.md
created_at: 2026-12-31
updated_at: 2026-12-31
commit_binding: 8432517
---

# SPEC_WT78C — Owner Ed25519 Linear Provenance Seal for Diamond Merge `WT-79` + `WT-78B` (`NRH-2.0.13` Gate 3)

- **1:1 Implementation Plan**: [`PLAN_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md`](../plans/PLAN_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md)
- **Baseline**: `D:\harness-flow` `main` (`8432517`, containing diamond merge `b842a4b` of two individually Owner-signed `CLOSED_WITH_EVIDENCE` worktrees: `WT-79` commit `f179e2d` and `WT-78B` commit `0484d4f`, both building on sealed `WT-78A` commit `8717610`).
- **Atomic Scope**: Docs-only micro-worktree (`0` Rust source files, `0` SQL DDL migrations, `0` config files, `0` new external crates, `standard` risk lane, exact precedent of `SPEC_WT74C_README_PRIVACY_SIGNING`) attesting the merged `main` tree (`8432517`) under a single linear Owner-signed Ed25519 `CLOSED_WITH_EVIDENCE` seal so `NRH-2.0.12` Pre-Release Gate 3 passes cleanly for `NRH-2.0.13`.

---

## 1. Root Cause & Objective

1. **Pre-Release Gate 3 False-Positive on Diamond Merge (`RC-6`)**: `learning_release.rs` (`NRH-2.0.12`) verifies `git diff --name-only <single_sealed_sha>..HEAD` against one sealed card at a time. On `main` `8432517`, commit `b842a4b` merges two individually Owner-signed sealed branches (`WT-79` `f179e2d` and `WT-78B` `0484d4f`). Comparing `0484d4f..8432517` surfaces `WT-79`'s 7 signed files (`git_worktree.rs`, `SPEC/PLAN/TRACE/handoff/attestation_wt79`, `task_contract.json`), causing `UNSEALED_OR_UNSIGNED_RELEASE_CODE` even though 100% of code was Owner-signed.
2. **Immediate Clean Unlock (`WT-78C`)**: Seal the linear merged tree (`8432517`) via a docs-only micro-worktree signed by Owner via `\vault\sign WT-78C`, unlocking `NRH-2.0.13` (which activates `HARNESS_AC_TIMEOUT_SECS` from `WT-78A` and 3-phase Tier-0 C3 bundling + `F9..F11` from `WT-78B`).
3. **Permanent Structural Fix (`RC-6` in `WT-80`)**: Logged for `WT-80` so Gate 3 natively verifies multi-parent Ed25519 sealed merge-commits without needing manual linear consolidation.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT78C-01` — Strictly Zero Code or Schema Drift**:
   - `git diff --name-only 8432517..HEAD` MUST contain exclusively `docs/specs/SPEC_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md`, `docs/plans/PLAN_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md`, `docs/traces/TRACE_WT78C.md`, and `task_contract.json` (`0` `.rs`, `0` `.sql`, `0` `.toml`, `0` `.ps1`, `0` `.yml` files modified).
2. **`REQ-WT78C-02` — 1:1 Governance Documentation & Living Doct Parity**:
   - `SPEC_WT78C`, `PLAN_WT78C`, and 6-block `TRACE_WT78C.md` MUST pass `--preflight-wt WT-78C`, `--sync --verify`, `--verify-halt-gates`, `--audit-quality WT-78C`, and `--close-prepare WT-78C` with zero errors.
3. **`REQ-WT78C-03` — Linear Ed25519 Tree Coverage for `NRH-2.0.13` Gate 3**:
   - After Owner `\vault\sign WT-78C`, `--complete-seal WT-78C`, and `--no-ff` merge into `main`, `git diff --name-only <wt78c_sealed_sha>..main` MUST contain `0` non-metadata files so Owner's `--build-release-binary --release-id NRH-2.0.13` passes Pre-Release Gate 3 (`Sealed WT & Ed25519 Provenance Gate`).

---

## 3. Acceptance Criteria

- **`AC-WT78C-01`**: `git diff --name-only 8432517..HEAD` contains exclusively `WT-78C` governance docs (`SPEC_WT78C`, `PLAN_WT78C`, `TRACE_WT78C`, `task_contract.json`).
- **`AC-WT78C-02`**: `--sync --verify`, `--verify-halt-gates`, `--preflight-wt WT-78C`, `--audit-quality WT-78C`, and `--close-prepare WT-78C` all succeed cleanly (`🛑 [AWAITING_OWNER_APPROVAL]`).
- **`AC-WT78C-03`**: After Owner `\vault\sign WT-78C`, `--complete-seal WT-78C`, and merge to `main`, `0` unapproved non-metadata files exist above `WT-78C`'s sealed commit.

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner explicitly approved Option 1 (`NRH-2.0.13`) and `WT-78C` docs-only provenance seal on `2026-12-31 15:38+07:00`, following canonical precedent `SPEC_WT74C_README_PRIVACY_SIGNING`. | `RESOLVED` |
| **2. Units & Bounds** | `0` Rust source files; `0` SQL migrations; `0` external crates; `3` governance docs (`SPEC_WT78C`, `PLAN_WT78C`, `TRACE_WT78C`) + `task_contract.json` (`<= 15` atomic cap). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Any modification outside `docs/**` or `task_contract.json` fails closed immediately in `--verify-halt-gates` and `--audit-quality WT-78C`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `standard` risk lane (`requires_db_test: false`, `requires_independent_reviewer: false`); final tree seal requires Owner 2PC `\vault\sign WT-78C` and `--complete-seal WT-78C`; `NRH-2.0.13` release build remains strictly Owner-executed (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Zero impact on `crates/**`, `sql/**`, `configs/**`, `:8089` UI, Telegram, WAL/Redis, or consumer repo `D:\nautilus-rust-v2`; strictly linearizes Ed25519 tree provenance for already-signed `WT-78A + WT-79 + WT-78B` on `D:\harness-flow\main`. | `RESOLVED` |
