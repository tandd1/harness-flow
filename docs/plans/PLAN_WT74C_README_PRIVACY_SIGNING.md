---
id: PLAN_WT74C_README_PRIVACY_SIGNING
spec_id: SPEC_WT74C_README_PRIVACY_SIGNING
module: nautilus_rust_harness
milestone: WT-74C
status: READY_FOR_WT74C
created_at: 2026-12-26
updated_at: 2026-12-26
---

# PLAN_WT74C — Owner Ed25519 Provenance Attestation for Redacted `README.md` (`NRH-2.0.10` Gate 3)

- **1:1 Authoritative Specification**: [`SPEC_WT74C_README_PRIVACY_SIGNING.md`](../specs/SPEC_WT74C_README_PRIVACY_SIGNING.md)
- **Allowed Paths**: `task_contract.json`, `README.md`, `docs/**`

---

## 1. Work Packages (`WP-74C.1` .. `WP-74C.2`)

### `WP-74C.1` — Author 1:1 Governance Documentation & Refresh Contract (`docs/**`)
1. Author `SPEC_WT74C_README_PRIVACY_SIGNING.md`, `PLAN_WT74C_README_PRIVACY_SIGNING.md`, and complete 6-block `TRACE_WT74C.md`.
2. Re-run `harness-rust.cmd --prepare-wt WT-74C --no-db-test --risk-lane standard --force-contract` to bind `SPEC_WT74C`, `PLAN_WT74C`, and narrowed `allowed_paths` (`README.md`, `docs/**`) into `task_contract.json`.
3. Verify `README.md` remains `0` bytes with zero Rust/config/SQL modifications.

### `WP-74C.2` — Verification, Audit, 2PC Close-Prepare & Seal
1. Commit `docs/specs/SPEC_WT74C_README_PRIVACY_SIGNING.md`, `docs/plans/PLAN_WT74C_README_PRIVACY_SIGNING.md`, and `docs/traces/TRACE_WT74C.md` on `feat/wt74C-task` and push to `origin/feat/wt74C-task` (so Remote Canary CI verifies `HEAD`).
2. Refresh Graphify index (`graphify update .`) if needed, then run `--sync --verify`, `--verify-halt-gates`, `--preflight-wt WT-74C`, `--audit-quality WT-74C`, and `--close-prepare WT-74C`.
3. Halt at `🛑 [AWAITING_OWNER_APPROVAL]` for Owner `\vault\sign WT-74C`, then complete `--complete-seal WT-74C` and `--no-ff` merge into `main`.

---

## Impact Analysis

- **Blast Radius**: `3` documentation files (`SPEC_WT74C`, `PLAN_WT74C`, `TRACE_WT74C`); `0` Rust source files, `0` config files, `0` SQL schemas; `README.md` preserved unchanged at `0` bytes.
- **Line Budget (`T7 <= 2,500` Prod Lines)**: `0` net production line changes across all `crates/**`.
- **STPA Fail-Closed Hazards**:
  - `FM-1` (Accidental code change sneaking into a `standard`-lane docs WT): Mitigated by narrowing `task_contract.json.allowed_paths` strictly to `README.md` and `docs/**`, verified by `--verify-halt-gates` and `--audit-quality WT-74C`.
- **Rollback Strategy**: Isolated branch `feat/wt74C-task`; zero runtime or schema mutations.

---

## 2. Acceptance Verification

```powershell
D:\harness-flow\harness-rust.cmd --prepare-wt WT-74C --no-db-test --risk-lane standard --force-contract --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root D:\harness-flow\.worktrees\wt74C-task
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root D:\harness-flow\.worktrees\wt74C-task
D:\harness-flow\harness-rust.cmd --preflight-wt WT-74C --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --audit-quality WT-74C --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-74C --repo-root D:\harness-flow
```
