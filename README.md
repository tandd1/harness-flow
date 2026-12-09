# harness-flow — Pure-Rust Harness OS

Standalone Aerospace-Grade Engineering Governance & Worktree Lifecycle Engine for the Tri-Repository Ecosystem (`D:\nautilus-rust-v2`, `D:\harness-flow`, read-only `D:\nautilus-v2`).

## Core Entrypoints
- **Production CLI**: `D:\harness-flow\harness-rust.cmd` (dispatches active verified release from `harness/config/rust_runtime_registry.json`).
- **Source Workspace**: `crates/nautilus-rust-harness/` (100% Pure-Rust).
- **SSOT Persistence**: PostgreSQL `:5442` (`harness.worktree_cards`, `harness.lessons_learned`, `harness.worktree_receipts`).

## Key Capabilities
- **Worktree Lifecycle (`G-1..G-6`)**: `--prepare-wt`, `--audit-quality`, `--close-prepare`, `--owner-sign` (2PC + HMAC vault signature), `--export-ledger`.
- **Living Architecture & Context Hygiene (`--sync --verify`)**: Enforces 8-tag DO-178C `@doct` headers, zero broken links, Always-On token ceiling (`<= 8,000` tokens), and Lazy Skill taxonomy (`USE WHEN`/`SKIP WHEN`, `<= 150` lines) across both `nautilus-rust-v2` and `harness-flow` itself.
- **Deterministic Hooks**: `.agents/hooks/pre_tool_guard.ps1` (Pre-Tool `task_contract.json` & Zero-Secrets barrier) and `.agents/hooks/post_tool_lint.ps1` (Post-Tool `.rs`/`.ps1`/`.json` lint), wired via `.cloud-harness/hooks.json`.
- **Independent Reviewer Gate**: Validates `ReviewerAttestationReceipt` for `high_risk` worktrees before closeout.

See [`AGENTS.md`](AGENTS.md) for governance rules and [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md) for the Living Architecture Atlas.
