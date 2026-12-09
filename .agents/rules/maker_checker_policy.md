# Maker–Checker & Post-Milestone Audit Policy (`maker_checker_policy.md`)

## 1. Division of Labor & Repository Boundary
- **Maker (Antigravity)**: Crafts code inside `.worktrees/<wt>/` using native file tools; never self-grades without machine verifier output (`exit 0`).
- **Checker (`nautilus-rust-harness` + CloudHarness MCP + C3 Arbiter)**: Independent AST/Doct auditor, test runner, and `high_risk` reviewer attestation gate (`ReviewerAttestationReceipt`).
- **Central Harness OS (`D:\harness-flow`)**: Sole owner of `crates/nautilus-rust-harness/`, `bin/releases/NRH-*`, and `harness/config/rust_runtime_registry.json`. `--build-release-binary` runs ONLY on `D:\harness-flow` with explicit Owner authorization.
- **Target Project (e.g., `D:\nautilus-rust-v2`)**: Owns domain crates, 5-folder `configs/`, and `.agents/harness_runtime_lock.json`. Master worktree state & lessons live in PostgreSQL `:5442` schema `harness` (`harness.worktree_cards`, `harness.lessons_learned`).

## 2. Interactive Halt Gate (The 4 Red Lines)
HALT immediately and consult Owner on any breach:
1. **Scope Expansion**: Never run `cargo build --release`, package `NRH-*`, or mutate outside `allowed_paths` without Owner approval.
2. **Test Mutation**: Pre-existing test assertions are invariant.
3. **Gate/Doct Violation**: Stop on the first `arch_doc_sync` or taxonomy rejection; present 2 options.
4. **1-Fail Rule**: Max 1 quick syntax repair (`attempt <= 2`); halt on 2nd failure or any contract/architecture error.

## 3. Worktree Invariants & Closeout Protocol
1. **G-1 Registration**: `harness-rust.cmd --prepare-wt WT-X` creates worktree, registers 11-field card in PostgreSQL `:5442`, injects JIT lessons, and scaffolds `SPEC_WT<X>_*.md`, `PLAN_WT<X>_*.md`, `TRACE_WT<X>.md` (6 DO-178C blocks).
2. **Pre-Sign Audit & Dry-Run (`L-062`)**: Pass `harness-rust.cmd --audit-quality WT-X` and `--close-prepare WT-X` until `🛑 [AWAITING_OWNER_APPROVAL]` prints. Present ONLY `\vault\sign <WT-X>` + verbatim 4-part monitor table (never raw `--owner-sign` or passphrase prompts).
3. **Post-Milestone 4-Part Chat Audit & MCP Sync (`L-017`)**: Report (1) Defects/Bugs, (2) SSOT Drift/Bridge Flows, (3) Token/Context Telemetry, (4) Lesson IDs (`L-XXX`) & CloudHarness MCP `memories_write` key (`ws_local_bvP7Sv9RZkFsxNjV5F495YOR3k7P9xBo` for `nautilus-rust-v2`; `ws_local_vuWNoL4kclYpJtHhddYUQtQ3UOmUpwy4` for `harness-flow`).
