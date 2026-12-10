---
name: harness-core
version: "2.0.0"
description: >-
  USE WHEN: Executing Harness OS lifecycle commands (prepare-wt, audit-quality, close-prepare, sync/verify), NRH release packaging, or continuity checkpointing.
  SKIP WHEN: Normal read-only exploration without running Harness CLI or packaging release binaries.
---

# Harness Core Lifecycle Engine (`harness-core`)

## 1. Canonical Entrypoint & Registry SSOT
- **Pure-Rust CLI**: Execute via `D:\harness-flow\harness-rust.cmd` (resolves active verified binary from `harness/config/rust_runtime_registry.json` -> `bin/releases/NRH-*/nautilus-rust-harness.exe`).
- **Retired Legacy Wrappers (Forbidden)**: Never invoke `harness.cmd`, `tools/harness/harness_flow.py`, `agent_assistant.py`, `import_story.py`, or `import_trace.py`.
- **DB SSOT**: PostgreSQL `:5442` (`harness.worktree_cards`, `harness.lessons_learned`, `harness.worktree_receipts`).

## 2. Standard Worktree Lifecycle (`G-1..G-6`)
```powershell
# G-1: Create worktree, task_contract.json, DB card, JIT lessons, SPEC/PLAN/TRACE scaffolds
D:\harness-flow\harness-rust.cmd --prepare-wt WT-X --repo-root <REPO_ROOT>

# G-5: Verify Living Doct, 8 @doct tags, links, Always-On token budget & skill taxonomy
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root <REPO_ROOT>

# G-6: 5-layer quality audit + pre-sign dry-run (halts with [AWAITING_OWNER_APPROVAL])
D:\harness-flow\harness-rust.cmd --audit-quality WT-X --repo-root <REPO_ROOT>
D:\harness-flow\harness-rust.cmd --close-prepare WT-X --repo-root <REPO_ROOT>
```

## 3. Two-Phase Owner Signoff (`2PC`) & Reviewer Gate
- After `--close-prepare` emits `🛑 [AWAITING_OWNER_APPROVAL]`, Maker MUST STOP and present **only** `\vault\sign <WT-X>` + the verbatim 4-part monitor table (never raw `--owner-sign` flags or passphrase requests).
- For `high_risk` worktrees (or `requires_independent_reviewer: true`), an independent `ReviewerAttestationReceipt` (`reviewer_role != maker_role`, matching `reviewed_head_sha`, verdict `APPROVED` / `APPROVED_WITH_DEFERRED_FINDINGS`) is required before closeout.
- Never run `cargo build --release` or `--build-release-binary` without explicit Owner authorization (`Red Line #1`).

## 4. Deep Reference
- NRH release packaging checklist, completion gate items, and continuity notes: [`references/release-and-continuity.md`](references/release-and-continuity.md).
