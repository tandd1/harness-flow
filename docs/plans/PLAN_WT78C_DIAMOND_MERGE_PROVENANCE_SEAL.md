---
id: PLAN_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL
spec_id: SPEC_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL
module: nautilus_rust_harness
milestone: WT-78C
status: READY_FOR_WT78C
created_at: 2026-12-31
updated_at: 2026-12-31
---

# PLAN_WT78C — Owner Ed25519 Linear Provenance Seal for Diamond Merge `WT-79` + `WT-78B` (`NRH-2.0.13` Gate 3)

- **1:1 Authoritative Specification**: [`SPEC_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md`](../specs/SPEC_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md)
- **Allowed Paths**: `task_contract.json`, `docs/**`

---

## 1. Work Packages (`WP-78C.1` .. `WP-78C.2`)

### `WP-78C.1` — Author 1:1 Governance Documentation & Refresh Contract (`docs/**`)
1. Author `SPEC_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md`, `PLAN_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md`, and complete 6-block `TRACE_WT78C.md`.
2. Re-run `harness-rust.cmd --prepare-wt WT-78C --no-db-test --risk-lane standard --force-contract --repo-root D:\harness-flow` to bind `SPEC_WT78C`, `PLAN_WT78C`, and narrowed `allowed_paths` (`docs/**`) into `task_contract.json`.
3. Verify zero Rust/config/SQL files are modified.

### `WP-78C.2` — Verification, Audit, 2PC Close-Prepare & Seal
1. Commit `docs/specs/SPEC_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md`, `docs/plans/PLAN_WT78C_DIAMOND_MERGE_PROVENANCE_SEAL.md`, and `docs/traces/TRACE_WT78C.md` on `feat/wt78C-task` and push to `origin/feat/wt78C-task`.
2. Refresh Graphify index (`graphify update . --force` after removing stale state if needed), then run `--sync --verify`, `--verify-halt-gates`, `--preflight-wt WT-78C`, `--audit-quality WT-78C`, and `--close-prepare WT-78C`.
3. Halt at `🛑 [AWAITING_OWNER_APPROVAL]` for Owner `\vault\sign WT-78C`, then complete `--complete-seal WT-78C`, `--no-ff` merge into `main`, and `--reconcile-main WT-78C`.

---

## Impact Analysis

- **Blast Radius**: `3` documentation files (`SPEC_WT78C`, `PLAN_WT78C`, `TRACE_WT78C`) + `task_contract.json`; `0` Rust source files, `0` config files, `0` SQL schemas.
- **Line Budget (`T7 <= 2,500` Prod Lines)**: `0` net production line changes across all `crates/**`.
- **STPA Fail-Closed Hazards**:
  - `FM-1` (Accidental code change sneaking into a `standard`-lane docs WT): Mitigated by narrowing `task_contract.json.allowed_paths` strictly to `docs/**`, verified by `--verify-halt-gates` and `--audit-quality WT-78C`.
- **Rollback Strategy**: Isolated branch `feat/wt78C-task`; zero runtime or schema mutations.

---

## 2. Acceptance Verification

```powershell
D:\harness-flow\harness-rust.cmd --prepare-wt WT-78C --no-db-test --risk-lane standard --force-contract --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root D:\harness-flow\.worktrees\wt78C-task
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root D:\harness-flow\.worktrees\wt78C-task
D:\harness-flow\harness-rust.cmd --preflight-wt WT-78C --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --audit-quality WT-78C --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-78C --repo-root D:\harness-flow
```
