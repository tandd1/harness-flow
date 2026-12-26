---
id: SPEC_WT74C_README_PRIVACY_SIGNING
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-74C
status: READY_FOR_WT74C
superseded_by: null
target_files:
  - README.md
  - docs/specs/SPEC_WT74C_README_PRIVACY_SIGNING.md
  - docs/plans/PLAN_WT74C_README_PRIVACY_SIGNING.md
created_at: 2026-12-26
updated_at: 2026-12-26
commit_binding: ddbdf6b
---

# SPEC_WT74C — Owner Ed25519 Provenance Attestation for Redacted `README.md` (`NRH-2.0.10` Gate 3)

- **1:1 Implementation Plan**: [`PLAN_WT74C_README_PRIVACY_SIGNING.md`](../plans/PLAN_WT74C_README_PRIVACY_SIGNING.md)
- **Baseline**: `D:\harness-flow` `main` (`ddbdf6b`, containing sealed `WT-74B` commit `0695020` merged onto Owner's direct GitHub privacy redaction commit `9781a1f`).
- **Atomic Scope**: Docs-only micro-worktree (`0` Rust source files, `0` SQL DDL migrations, `0` new external crates, `standard` risk lane) attesting the empty 0-byte state of `README.md` (`9781a1f`) under an Owner-signed Ed25519 `CLOSED_WITH_EVIDENCE` worktree tree so Pre-Release Gate 3 passes cleanly for `NRH-2.0.10`.

---

## 1. Root Cause & Objective

1. **Pre-Release Gate 3 Block (`UNSEALED_OR_UNSIGNED_RELEASE_CODE`)**: Commit `9781a1fd5b1a94156a55fa3bcec4c4dbd924f6cc` (*"Revise README for harness-flow project"*) blanked `README.md` directly on GitHub `main` (`15` lines removed -> `0` bytes) to prevent disclosing repository architecture details while `tandd1/harness-flow` was temporarily `Public` for GHA offload runs.
2. **Fail-Closed Provenance Enforcement**: `learning_release.rs` Gate 3 verifies `git diff --name-only <last_sealed_sha>..HEAD` and rejects any non-metadata file delta above the latest Ed25519-signed `CLOSED_WITH_EVIDENCE` worktree (`WT-74B`, `0695020`).
3. **Owner Decision (Option B)**: Retain `README.md` as an empty 0-byte file and seal the repository tree via an explicit docs-only micro-worktree (`WT-74C`) signed by Owner via `\vault\sign WT-74C`.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT74C-01` — Preserve Empty `README.md` State**:
   - The repository tree of `WT-74C` MUST retain `README.md` at `0` bytes (exact byte parity with `main` commit `ddbdf6b` / `9781a1f`).
   - Zero Rust source files (`crates/**`), zero scripts, zero configs, and zero SQL schemas MUST be modified.
2. **`REQ-WT74C-02` — 1:1 Governance Documentation & Living Doct Parity**:
   - `SPEC_WT74C_README_PRIVACY_SIGNING.md`, `PLAN_WT74C_README_PRIVACY_SIGNING.md`, and `TRACE_WT74C.md` MUST pass `--preflight-wt WT-74C`, `--sync --verify`, `--verify-halt-gates`, `--audit-quality WT-74C`, and `--close-prepare WT-74C` with zero broken links and zero warnings.
3. **`REQ-WT74C-03` — Ed25519 Sealed Tree Coverage for `NRH-2.0.10` Gate 3**:
   - Upon Owner `\vault\sign WT-74C`, `--complete-seal WT-74C`, and `--no-ff` merge into `main`, `git diff --name-only <wt74c_sealed_sha>..main` MUST contain `0` non-metadata files so `harness-rust.cmd --build-release-binary` passes Pre-Release Gate 3 (`Sealed WT & Ed25519 Provenance Gate`).

---

## 3. Acceptance Criteria

- **`AC-WT74C-01`**: `README.md` in `WT-74C` is strictly `0` bytes and `git diff --name-only ddbdf6b..HEAD` contains exclusively `docs/**` files (`SPEC_WT74C`, `PLAN_WT74C`, `TRACE_WT74C`).
- **`AC-WT74C-02`**: `--sync --verify`, `--verify-halt-gates`, `--preflight-wt WT-74C`, `--audit-quality WT-74C`, and `--close-prepare WT-74C` all succeed cleanly (`🛑 [AWAITING_OWNER_APPROVAL]`).
- **`AC-WT74C-03`**: After Owner `\vault\sign WT-74C` and `--complete-seal WT-74C`, merging `feat/wt74C-task` into `main` yields `0` unapproved non-metadata file differences above `WT-74C`'s signed tree.

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner explicitly selected Option B (`phương án b`) to keep `README.md` empty (`0` bytes) and sign the updated repository tree via a docs-only micro-WT (`WT-74C`) rather than reverting commit `9781a1f`. | `RESOLVED` |
| **2. Units & Bounds** | `0` Rust source files modified; `0` SQL migrations; `0` external dependencies; `3` docs files (`SPEC_WT74C`, `PLAN_WT74C`, `TRACE_WT74C`); `README.md` remains `0` bytes (`<= 15` atomic cap). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | If any file outside `docs/**` or `README.md` is modified, `--verify-halt-gates` and `--audit-quality` fail closed immediately. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `standard` risk lane (docs-only, `requires_db_test: false`, `requires_independent_reviewer: false`); final tree seal requires Owner 2PC `\vault\sign WT-74C` and `--complete-seal WT-74C`; release build (`NRH-2.0.10`) remains strictly Owner-executed (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Zero impact on `crates/**`, `D:\nautilus-rust-v2`, or runtime binary code; unblocks Pre-Release Gate 3 (`Sealed WT & Ed25519 Provenance Gate`) for `NRH-2.0.10`. | `RESOLVED` |
