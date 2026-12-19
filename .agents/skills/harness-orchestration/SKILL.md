---
name: harness-orchestration
version: "1.0.0"
description: >-
  USE WHEN: Orchestrating Harness OS implementation tasks, worktree provisioning, swarm/single-agent routing, or phase evidence attestation across D:\harness-flow and D:\nautilus-rust-v2 worktrees.
  SKIP WHEN: Read-only exploration without task orchestration or phase attestation.
metadata:
  author: "Harness OS Team"
  tags: ["harness", "orchestration", "worktree", "attestation", "swarm"]
---

# Harness Task Orchestration & Attestation (`harness-orchestration`)

## Purpose
Unified coordinator for autonomous implementation tasks, worktree lifecycle, swarm/single-agent execution paths, and evidence-gated phase attestation.

## 5 Core Orchestration Invariants
1. **SSOT Primacy**: All active tasks register through canonical YAML manifests; no out-of-band state.
2. **Worktree Isolation**: Every implementation executes in an isolated canonical task worktree.
3. **Evidence-Gated Progression**: Advancing across phases requires deterministic test traces and receipts.
4. **Independent Verification**: C3 Arbiter / Checker review must be independent of Maker implementation.
5. **Fail-Closed 2PC**: Unattested changes fail closed and cannot commit to the baseline.

## Unified 6-Phase Worktree Execution Flow

| Phase | Name | Primary Actions | Output / Gate |
| :---: | :--- | :--- | :--- |
| **P1** | **Ingestion & Worktree** | Parse contract, evaluate risk, provision git worktree | Isolated worktree ready |
| **P2** | **Implementation** | Execute task via Single-Agent ($R_1$) or Swarm ($R_2$) | Modified source code |
| **P3** | **Layer 1 Verification** | Run deterministic test suite and compiler gates | Test pass traces |
| **P4** | **Arbiter Review** | Independent C3 Arbiter verification | Review approval verdict |
| **P5** | **Evidence Receipt** | Generate evidence receipt and commit candidate | Signed receipt artifact |
| **P6** | **2PC Fast-Resume** | Commit candidate closure and baseline sync | Certified task merge |

## Specialized Subsystem Runbooks
For deep phase-specific procedures, refer to on-demand references:
- **Implementation Changes**: [`references/implementation_change_runbook.md`](./references/implementation_change_runbook.md)
- **Phase Evidence Attestation**: [`references/phase_evidence_attestation.md`](./references/phase_evidence_attestation.md)
- **Runtime Fix & Approval**: [`references/runtime_fix_procedure.md`](./references/runtime_fix_procedure.md)
- **Complete Legacy Archive**: [`references/full_legacy_orchestration.md`](./references/full_legacy_orchestration.md) *(> 20 KB archive — Context Hygiene: NEVER dump the full file into Main Context; search with `Select-String` or read bounded `StartLine`/`EndLine <= 150` lines)*.

## Prerequisites
- Active Harness OS workspace with Git worktree support and PostgreSQL `:5442` (`harness.*`).
- Pure-Rust `D:\harness-flow\harness-rust.cmd` (`NRH-*`), Rust `1.88.0`, and Windows PowerShell 5.1+.

## Limitations
- Swarm paths ($R_2$) require multi-agent capability and sufficient token budget.
- Runtime binary updates require owner cryptographic signature before baseline merge.

## Troubleshooting
| Error / Symptom | Root Cause | Solution |
| :--- | :--- | :--- |
| Worktree creation collision | Stale branch or locked directory from prior task | Run `git worktree prune` and verify task branch naming |
| Evidence gate failure | Missing required test receipts or altered assertions | Re-run test suite; consult [`references/phase_evidence_attestation.md`](./references/phase_evidence_attestation.md) |
| Runtime fix blocked | Missing Owner Ed25519 signature (`pre_sign_tree_hash`) | Run `--close-prepare <WT-X>` and await Owner approval via `\vault\sign <WT-X>` |
