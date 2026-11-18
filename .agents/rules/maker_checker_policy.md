# Maker – Checker & Post-Milestone Audit Policy (Antigravity + CloudHarness)

## 1. Division of Labor & Strict Repository Boundary (`D:\harness-flow` $\neq$ `Target Project`)
- **Maker (Antigravity)**: Sole code crafter using native file tools (`write_file`, `edit_file`). Never self-grades without machine verifier output (`exit code 0`).
- **Checker (CloudHarness MCP + `nautilus-rust-harness.exe`)**: Independent AST/Doct auditor, test verifier, and control-plane memory store.
- **Central Harness OS (`D:\harness-flow`)**: Sole owner of `crates/nautilus-rust-harness/` (`nautilus-rust-harness.exe` engine source), `bin/releases/NRH-*` Vault, and `harness/config/rust_runtime_registry.json`. `--build-release-binary` MUST only run with `--repo-root D:\harness-flow`. Never write project worktree states (`WT-1..WT-6`) or project handover tables into `D:\harness-flow`.
- **Target Project (e.g., `D:\nautilus-rust-v2`)**: Sole owner of its domain crates, 5-folder `configs/` (`0` `configs/runtime/`), runtime lock at `.agents/harness_runtime_lock.json`. Master worktree state and lessons are persisted directly in PostgreSQL :5442 schema `harness` (`harness.worktree_cards`, `harness.lessons_learned`), with local ledgers serving strictly as read-only exports.

## 2. Interactive Halt Gate & The 4 Red Lines (Zero Silent Self-Healing)
On encountering any Red Line below, immediately **HALT** and consult the Owner (`ask_question` + Friction Log):
1. **Scope Expansion**: Never run `cargo build --release`, package `NRH-*` binaries, or edit files outside `allowed_paths` without explicit Owner approval.
2. **Test Mutation**: Pre-existing test assertions are invariant. Never weaken or delete assertions to force green tests.
3. **Gate/Doct Violation**: Stop on the first `arch_doc_sync` or taxonomy rejection; present 2 structural/naming options.
4. **1-Fail Rule**: At most 1 quick syntax fix; halt on the 2nd failure or any architectural/logic error.

## 3. Mandatory Post-Milestone Chat Audit Report, Learning Loop & MCP Sync (`L-017`)
At the end of every Worktree/Milestone (`--pipeline <WT-X>` Pass 1 & Pass 2), writing `docs/traces/TRACE_WT<X>.md` on disk is **NOT sufficient**. The Maker MUST execute all 3 steps before ending the turn:
1. **Print the 4-Part Audit Report Directly in Chat**:
   - **Part 1 (`Defects & Bugs`)**: Compiler/test defects (`0` or exact count), failed tool calls, and engine nuances.
   - **Part 2 (`SSOT Drift & Bridge Flows`)**: Verify `0` stray files outside SSOT and list any Additive Bridge structs preserving `d=1` call-graphs.
   - **Part 3 (`Token & Context Telemetry`)**: Report `C_h`, `S_churn` (`File Churn = 1x`), Parallel Reads (`<= 800` lines), Command Batching, and next-milestone token optimizations.
   - **Part 4 (`Learning Loop, Audit Loop & MCP Sync`)**: Confirm lesson IDs (`L-XXX`) and MCP memory keys written.
2. **Sync Intra-Project Learning & Handover Ledgers**: Ensure new `## [LESSON_CANDIDATES]` from `TRACE_WT<X>.md` are synced to `docs/traces/ENGINEERING_LESSONS_LEDGER.md` and `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md` across `<PROJECT_ROOT>` and all `<PROJECT_ROOT>\.worktrees\wt*`.
3. **Record Snapshot in CloudHarness MCP & Mandatory Skill Routing**:
   - Call `memories_write` (`wt<X>-<slug>-sealed-ledger`) on `cloud-harness` MCP (`workspaceId: "ws_local_bvP7Sv9RZkFsxNjV5F495YOR3k7P9xBo"` for `D:\nautilus-rust-v2`, or `"ws_local_vuWNoL4kclYpJtHhddYUQtQ3UOmUpwy4"` for `D:\harness-flow`).
   - **Mandatory Pre-Execution Skill Routing (`RC-01`)**: Before mutating `crates/**`, `sql/**`, or `configs/**` in any worktree (`WT-1..WT-N`), the Maker MUST read `.agents/skills/rust-aerospace-porting/SKILL.md` (and `D:\harness-flow\.agents\skills\platform-test-audit\SKILL.md` when authoring tests) and validate `task_contract.json.task_id == <WT-X>` without self-mutating `task_contract.json`.

## 4. The 4 Invariant Worktree Rules & Pre-Sign Dry-Run (`L-062` / `ESC-011`)
1. **Mandatory Card Registration at G-1 PREPARE**: In PostgreSQL :5442 `harness.worktree_cards`, schema must contain all 11 fields (`wt_id`, `worktree_dir_name`, `branch_name`, `allowed_crate_prefix`, `requires_db_test`, `lifecycle_state: "PREPARED_LESSONS_INJECTED"`, `dbtest_verified: false`, `cicd_verified: false`, `defects_logged: 0`, `owner_signature_hash: ""`, `merged_main_sha: ""`) before any code editing.
2. **1:1 Naming Invariant From Day 1**: `SPEC_WT<X>_<TOPIC>.md`, `PLAN_WT<X>_<TOPIC>.md`, and short `TRACE_WT<X>.md` (containing all 6 standard DO-178C blocks).
3. **Dynamic Onboarding & Trace Generation (`NRH-1.2.12+`)**: `harness-cli --prepare-wt WT-X` auto-detects git branch, persists card to DB, injects JIT scoped lessons from `harness.v_active_lessons`, and generates `TRACE_WT<X>.md` template if absent.
4. **Mandatory Quality Audit & Pre-Sign Dry-Run (`L-062`)**: Maker MUST pass `harness-cli --audit-quality <WT-X>` (5-layer audit: clippy/panic, duplication, SSOT taxonomy, token waste, and new file reuse-first) and execute `harness-cli --close-prepare <WT-X>` successfully displaying `🛑 [AWAITING_OWNER_APPROVAL]` before notifying Owner to sign. Any premature sign command fails closed with `[SIGN_BLOCKED]`.
