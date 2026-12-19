---
name: ops-harness-task-prep
version: "2.0.0"
description: >-
  USE WHEN: Provisioning canonical task worktrees, syncing runtime binary SSOT, linking environment junctions, or sealing context manifests.
  SKIP WHEN: Local development inside existing worktrees or read-only queries without task provisioning.
metadata:
  author: "Harness OS Team"
  tags: ["harness", "task-prep", "worktree", "pure-rust"]
---

# Ops Harness Task & Worktree Preparation (`ops-harness-task-prep`)

## Purpose
Provision canonical Pure-Rust task worktrees, verify active `NRH-*` runtime binary SSOT, bind `task_contract.json`, and inject JIT cognitive lessons from PostgreSQL `:5442` before Fresh Agent execution.

---

## 1. Activation Trigger
Activate strictly when:
- A new `WT-X` has a symmetric 1:1 `SPEC_WT<X>_<TOPIC>.md` and `PLAN_WT<X>_<TOPIC>.md` ready for implementation.
- Provisioning or attaching a canonical worktree under `<REPO_ROOT>\.worktrees\<wt-slug>`.
- Generating a clean `task_contract.json` (`allowed_paths`, `risk_lane`, `requires_db_test`) and 6-block `docs/traces/TRACE_WT<X>.md` without polluting Main Context.

---

## 2. Core Non-Negotiable Invariants (`L5_FAIL_CLOSED`)
1. **Canonical Branch Parity (`current_branch == contract.branch_name`)**:
   - Worktree branch must match `task_contract.json.branch_name` (`feat/wt<N>-<slug>` across `D:\harness-flow` and `D:\nautilus-rust-v2`). Never switch branches manually mid-WT (`BRANCH_BOUNDARY_VIOLATION`).
2. **Runtime Binary SSOT (`harness/config/rust_runtime_registry.json`)**:
   - Always invoke ONLY `D:\harness-flow\harness-rust.cmd <command> ...` (resolves `latest_active_runtime` `NRH-*` and verifies SLSA L3 FNV1a-64 hash in `.agents/harness_runtime_lock.json`).
   - Never invoke archived `nautilus-rust-harness.exe` binaries directly and never run `cargo build --release` without explicit Owner approval.
3. **Zero Plaintext Secrets & Clean Worktree Environment**:
   - Never copy plaintext `.env` files into worktrees; inject secrets strictly in RAM via `D:\harness-flow\harness-rust.cmd --vault-run -- <cmd>`.
   - Keep `graphify-out/` and `.codegraph/` synchronized (`codegraph sync .` and `graphify update .`) before preflight.
4. **PostgreSQL `:5442` Card Registration & JIT Memory Injection**:
   - `--prepare-wt WT-X` registers the `WorktreeHarnessCardState` in PostgreSQL `:5442` (`harness.worktree_cards`, `PREPARED_LESSONS_INJECTED`), generates `task_contract.json` and 6-block `TRACE_WT<X>.md`, and fail-closed injects Top-K active JIT lessons via `learning_loop_engine.rs`.
5. **Pre-Flight Gate (`--preflight-wt`)**:
   - Run `--preflight-wt WT-X` to verify 1:1 `SPEC`/`PLAN`, Graphify/CodeGraph freshness, and zero duplicate SSOT symbols before any production code edit.
6. **Targeted Verification Discipline (Anti-Sweep)**:
   - Mutate strictly within `task_contract.json.allowed_paths` and run targeted `cargo nextest run` / `cargo clippy --workspace --all-targets -- -D warnings` / `cargo fmt --all -- --check` before full-suite and `--audit-quality`.

---

## 3. Canonical Pure-Rust Commands

```powershell
# 1. Provision worktree, task_contract.json, TRACE_WT<X>.md, and JIT lessons
D:\harness-flow\harness-rust.cmd --prepare-wt WT-X --risk-lane high_risk [--no-db-test] --repo-root <REPO_ROOT>

# 2. Refresh AST graphs & pass Pre-Flight gate (unlocks G-4 implementation)
codegraph sync . ; graphify update .
D:\harness-flow\harness-rust.cmd --preflight-wt WT-X --repo-root <REPO_ROOT>

# 3. Verify, audit, cross-model C3 review & prepare 2PC closure
D:\harness-flow\harness-rust.cmd --audit-quality WT-X --repo-root <REPO_ROOT>
D:\harness-flow\harness-rust.cmd --run-c3-review WT-X --repo-root <REPO_ROOT>
D:\harness-flow\harness-rust.cmd --close-prepare WT-X --repo-root <REPO_ROOT>
# STOP at [AWAITING_OWNER_APPROVAL] -> Owner runs `\vault\sign WT-X`
D:\harness-flow\harness-rust.cmd --cicd-verify WT-X --repo-root <REPO_ROOT>
D:\harness-flow\harness-rust.cmd --complete-seal WT-X --repo-root <REPO_ROOT>
```

---

## 4. Compact Handoff Contract (Fresh Agent Dispatch)
When handing off to a fresh agent, never copy chat transcripts. Provide only:
- `WT_ID`, `REPO_ROOT`, `WORKTREE` (`<REPO_ROOT>\.worktrees\<wt-slug>`), `BRANCH` (`feat/wt<N>-<slug>`), `RISK_LANE`.
- Canonical `SPEC`/`PLAN`/`TRACE` paths and `task_contract.json.allowed_paths`.
- Exact verification gates (`cargo fmt`, `clippy`, `nextest`, `--sync --verify`, `--audit-quality`, `--run-c3-review`).

---

## 5. Pre-Dispatch Checklist
- [ ] Worktree exists at `<REPO_ROOT>\.worktrees\<wt-slug>` on matching `feat/wt<N>-<slug>` branch.
- [ ] `task_contract.json` and 6-block `docs/traces/TRACE_WT<X>.md` exist inside the worktree.
- [ ] `--preflight-wt WT-X` returned `PASS` (`preflight_receipt_wt<x>.json` issued).
- [ ] Active runtime lock `.agents/harness_runtime_lock.json` matches `harness/config/rust_runtime_registry.json`.
