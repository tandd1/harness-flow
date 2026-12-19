## Section: Pure-Rust Harness Runtime Fix (`harness-rust.cmd`)

# Harness Runtime Fix

Use this runbook to make runtime and governance fixes hard to complete incorrectly.

## Mandatory Flow
1. Author or verify symmetric 1:1 `SPEC_WT<X>_<TOPIC>.md` and `PLAN_WT<X>_<TOPIC>.md`.
2. Provision isolated worktree via `D:\harness-flow\harness-rust.cmd --prepare-wt <WT-ID> --risk-lane high_risk`.
3. Refresh AST indexes (`codegraph sync .` and `graphify update .`) and run bidirectional impact analysis (`codegraph_explore` / `graphify query`) before editing.
4. Run `--preflight-wt <WT-ID>` and verify `PASS` (`preflight_receipt_wt<x>.json`).
5. Make the smallest scoped code change strictly within `task_contract.json.allowed_paths` (zero hardcoded WT/task/release IDs in control flow or path construction — `GAP-08`).
6. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --profile ci`, and `D:\harness-flow\harness-rust.cmd --sync --verify`.
7. Recreate only affected Docker containers via `docker compose up -d --no-deps <service>` (never `docker restart`) and inspect `docker logs --since 1m`.
8. Document all 6 mandatory blocks in `docs/traces/TRACE_WT<X>.md` and log any defects via `--log-defect <WT-ID>`.
9. Execute `--audit-quality <WT-ID>`, `--run-c3-review <WT-ID>` (high-risk), and `--close-prepare <WT-ID>` -> **STOP at `[AWAITING_OWNER_APPROVAL]`**.
10. After Owner signs via `\vault\sign <WT-ID>`, push branch, verify Remote CI GREEN, run `--cicd-verify <WT-ID>`, `--complete-seal <WT-ID>`, merge `--no-ff` to `main`, run `--reconcile-main`, and `--export-ledger`.

## Required Commands

```powershell
# Pre-flight & AST impact
codegraph sync . ; graphify update .
D:\harness-flow\harness-rust.cmd --preflight-wt <WT-ID>

# Build, lint, test & Living Doct parity
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --profile ci
D:\harness-flow\harness-rust.cmd --sync --verify

# Audit, C3, 2PC closure & ledger sync
D:\harness-flow\harness-rust.cmd --audit-quality <WT-ID>
D:\harness-flow\harness-rust.cmd --run-c3-review <WT-ID>
D:\harness-flow\harness-rust.cmd --close-prepare <WT-ID>
# MAKER STOP HERE ([AWAITING_OWNER_APPROVAL]) — Wait for Owner `\vault\sign <WT-ID>`
D:\harness-flow\harness-rust.cmd --cicd-verify <WT-ID>
D:\harness-flow\harness-rust.cmd --complete-seal <WT-ID>
D:\harness-flow\harness-rust.cmd --export-ledger
```

## Stop Conditions
Stop before closing if:
- Graphify/CodeGraph index is stale (`GRAPH_INDEX_STALE`) or `--preflight-wt` did not PASS.
- `TRACE_WT<X>.md` is incomplete or `defect_and_bug_registry.json` diverges (`DISHONEST_TRACE_RECONCILIATION`).
- Owner Ed25519 signature (`\vault\sign <WT-ID>`) is absent or `HEAD^{tree}` drifted.
- Fresh container logs still show the fixed error or any unmasked secret appears in logs/code.
- Any `clippy` warning, test failure, or mutation `BLOCKED` finding remains unresolved.

---
