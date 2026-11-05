---
name: harness-orchestration
description: Task execution orchestration: worktree management, mutation boundaries, capability routing, and phase evidence attestation.
---

# Harness Task Orchestration & Attestation (`harness-orchestration`)

## Overview
Autonomous task implementation orchestration across C1-C3 capabilities and R0-R3 risk tiers, boundary enforcement, runtime incident response, and deterministic phase evidence attestation.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `ops-harness-orchestrate`
- `ops-harness-implementation-change`
- `ops-phase-evidence-attestation`
- `ops-harness-runtime-fix`

---

## Section: Source `ops-harness-orchestrate`

# Ops: Autonomous Implementation Orchestrator (`ops-harness-orchestrate`)

## 1. Overview & Trigger Context

This skill governs **Sub-Gate 1 (Implementation)** of the Nautilus Harness OS lifecycle.
It is invoked immediately after the user provides a Specification/Plan, runs `/compact` to reset the agent context, and commands the Agent to implement code changes.

Instead of relying on a single agent to sequentially modify files and self-evaluate, this orchestrator:
1. Classifies beads and sub-tasks across a **2-axis matrix: Capability ($C_1$–$C_3$) $\times$ Risk ($R_0$–$R_3$)**.
2. Decides the execution topology: **Single-Agent Path** (for bounded $\le 2$ files, $R_1$) vs **Swarm Worktree Path** (for $\ge 3$ files or multi-domain, $R_2$).
3. Strictly isolates worker subagents within ephemeral Git worktrees (`.worktrees/task-<ID>-worker-<N>`).
4. Enforces the **Floor-Raising Invariant**: risk signals can only escalate tiers ($R_1 \to R_2 \to R_3$), never de-escalate.
5. Runs deterministic **Injection Fixture Checks** and **Blast Radius Checks** via `tools/harness/orchestrator_guard.py`.
6. Concludes with an **Independent C3 Arbiter Review** (fresh context, zero-collusion) before producing the clean candidate commit for the Harness Pipeline.

---

## 2. The 5 Core Invariants

1. **Durable State Invariant (Bất Biến Lưu Trữ):**
   Input is read exclusively from `task_contract.json` and `docs/Specs/*SPEC.md`. Output must be crystallized into Git commits and `reports/<TASK_ID>/orchestration_receipt.json`. No reliance on ephemeral chat memory.
2. **Floor-Raising Invariant (Bất Biến Thắt Chặt Đơn Hướng):**
   AI signals from workers, watchers, or coordinators can ONLY raise capability or risk tiers ($R_1 \to R_2$, $C_2 \to C_3$). Any signal attempting to relax risk is rejected. An escalated task loses automatic commit authority and requires C3 Arbiter validation.
3. **Hermetic Local Execution (Bảo Mật Cục Bộ):**
   Zero external SaaS dependencies (e.g. Jev / TypeSafe API). 100% of reasoning and verification executes via local models and local machine verifiers (`pytest`, `verify_candidate_diff.py`, `architecture_guard.py`, `orchestrator_guard.py`), adhering to `Default-Deny Network` and `Zero Secrets`.
4. **Strict Worktree Boundary (Cô Lập Nhánh Tuyệt Đối):**
   Parallel worker subagents operate exclusively within dedicated worktrees (`.worktrees/task-<ID>-worker-<N>`), with write-access restricted to their assigned file slice within `allowed_paths`.
5. **Zero-Collusion Arbiter Review (Maker–Checker Khách Quan):**
   The C3 Arbiter MUST be instantiated with a clean context, evaluating only `SPEC.md`, `task_contract.json`, and `git diff HEAD`. It must never share conversational context with the worker that implemented the changes.

---

## 3. Capability $\times$ Risk Routing Matrix

### 3.1 Capability Tiers
| Tier | Name | Target Capabilities | Model Class | Scope of Work |
| :--- | :--- | :--- | :--- | :--- |
| **`C1`** | Throughput | Fast scanning, grep, log summary, syntax checks | Flash / Haiku | Discovery, doc inspection, pre-checks |
| **`C2`** | Delivery | Multi-file implementation, edge cases, unit tests | Flash / Sonnet / Codex | Feature code, bug fixes, test authoring |
| **`C3`** | Judgment | Deep architectural reasoning, security audit, Arbiter | Pro / Opus | Diff approval, conflict resolution, Arbiter |

### 3.2 Risk Tiers
| Tier | Impact Level | Minimum Controls | Escalation Action |
| :--- | :--- | :--- | :--- |
| **`R0`** | Read-Only | Read-only commands, no filesystem writes | Fast pass |
| **`R1`** | Scoped Write | Modifies $\le 2$ files in `allowed_paths`, non-core | Single-Agent fast track |
| **`R2`** | Isolated Write | Modifies $\ge 3$ files or crosses architectural domains | Ephemeral Git Worktree + C3 Arbiter |
| **`R3`** | Destructive / Trading | Live trading, database migration, secret handling | **EMERGENCY STOP**, Owner 2PC required |

---

## 4. Unified 6-Phase Worktree-First Execution Flow

### Phase 1 — Ingestion, Routing & Canonical Task Worktree Provisioning (Stage 1–3)
1. Load `phase_packages/<TASK_ID>/v1.0.0/task_contract.json` and inspect `allowed_paths`, `risk_lane`, and `task_id`.
2. Classify Capability ($C_1$–$C_3$) $\times$ Risk ($R_0$–$R_3$) deterministically via the OpenJev (`SemIf`) closed-set classifier (`--classify-tier`):
   ```powershell
   python tools/harness/orchestrator_guard.py --classify-tier --task-id <TASK_ID> --worktree D:\nautilus-v2\.worktrees\task-<TASK_ID>
   ```
   - `OPT_A_READ_ONLY` (`C1`, `R0`, `SINGLE_AGENT`) / `OPT_B_SCOPED_SINGLE` (`C2`, `R1`, `SINGLE_AGENT` for $\le 2$ files).
   - `OPT_C_MULTI_FILE_SWARM` (`C2`, `R2`, `SWARM_WORKTREE`) / `OPT_D_HIGH_RISK_ARCHITECTURAL` (`C3`, `R2`, `SWARM_WORKTREE` for $\ge 3$ files, `high_risk`, or multi-domain).
   - `OPT_E_DESTRUCTIVE_2PC_STOP` (`C3`, `R3`, `EMERGENCY_STOP_2PC` for live DB migration or credential boundary).
3. Provision (or attach to) the **Canonical Task Worktree** at `.worktrees/task-<TASK_ID>` (branch `task/<TASK_ID>`) and initialize `reports/<TASK_ID>/orchestrate_state.json`:
   ```powershell
   python tools/harness/orchestrator_guard.py --init-task-worktree --task-id <TASK_ID> --mode <SINGLE_AGENT|SWARM_WORKTREE> --capability <C2|C3> --risk <R1|R2>
   ```
   *(All subsequent file edits, tests, and commits for `<TASK_ID>` MUST happen inside `D:\nautilus-v2\.worktrees\task-<TASK_ID>`, keeping root `D:\nautilus-v2` on `main` 100% clean for concurrent tasks).*

### Phase 2 — Implementation Execution (Stage 4–5)

#### Path A: Single-Agent Path (`SINGLE_AGENT`, $R_1$, $\le 2$ files)
- Edit authorized files directly inside `D:\nautilus-v2\.worktrees\task-<TASK_ID>`.
- Enforce Zero Hardcoded Task/Phase IDs (`GAP-08`) and Zero Secrets.
- If scope expands to $\ge 3$ files or crosses domains, immediately escalate the floor via:
  ```powershell
  python tools/harness/orchestrator_guard.py --raise-floor --task-id <TASK_ID> --worktree D:\nautilus-v2\.worktrees\task-<TASK_ID> --capability C3 --risk R2 --reason "Scope expanded to multi-file/multi-domain"
  ```

#### Path B: Swarm Worktree Path (`SWARM_WORKTREE`, $R_2$, $\ge 3$ files)
1. Spawn **sibling** worker worktrees from `task/<TASK_ID>` (never nested inside `.worktrees/task-<TASK_ID>`):
   ```powershell
   git worktree add -b "task/<TASK_ID>/worker-1" "D:\nautilus-v2\.worktrees\task-<TASK_ID>-worker-1" "task/<TASK_ID>"
   ```
2. Dispatch bounded worker subagents (`invoke_subagent` with `TypeName: "self"`, `Model: "flash"` — **never leave `Model` as `"inherit"`** unless explicitly requested by the User), each restricted to its disjoint file slice inside `D:\nautilus-v2\.worktrees\task-<TASK_ID>-worker-<N>`.
3. Each worker runs its targeted unit tests and commits its slice to `task/<TASK_ID>/worker-<N>`.
4. Merge worker branches into `D:\nautilus-v2\.worktrees\task-<TASK_ID>` (`git merge task/<TASK_ID>/worker-1 --no-edit`) and remove the sibling worker worktrees before Phase 3:
   ```powershell
   git worktree remove --force "D:\nautilus-v2\.worktrees\task-<TASK_ID>-worker-1"
   git branch -D "task/<TASK_ID>/worker-1"
   ```

### Phase 3 — Deterministic Layer 1 Verification (`bestagentkits/orchestrate` Stage 6 Layer 1 — Runs BEFORE Arbiter)
Inside `D:\nautilus-v2\.worktrees\task-<TASK_ID>`, run all deterministic machine verifiers **before** spawning the C3 Arbiter.
- **Token-Efficiency Batching Rule**: Execute all Layer 1 checks (`pytest`, `orchestrator_guard.py --run-layer1-checks` which automatically runs `--sync-kg-meta` on pass, `verify_candidate_diff.py`, `architecture_guard.py --verify`) in a **single batched `run_command` call** rather than 4–5 separate turns:
  ```powershell
  pytest <target_test_files> -q; if ($LASTEXITCODE -eq 0) { python tools/harness/orchestrator_guard.py --run-layer1-checks --task-id <TASK_ID> --worktree D:\nautilus-v2\.worktrees\task-<TASK_ID> --base HEAD } ; if ($LASTEXITCODE -eq 0) { python tools/harness/verify_candidate_diff.py --contract phase_packages/<TASK_ID>/v1.0.0/task_contract.json } ; if ($LASTEXITCODE -eq 0) { python scripts/architecture_guard.py --verify }
  ```
- **Closed-Set Failure Signature Triage (`--triage-failure`)**: If any Layer 1 check fails, classify the error via `FailureClassifier` SSOT (`PRIMARY_FAILURE_CODES_PRECEDENCE`) and enforce the 2-retry cap per `failure_signature_hash`:
  ```powershell
  python tools/harness/orchestrator_guard.py --triage-failure "<error_signal>" --task-id <TASK_ID> --worktree D:\nautilus-v2\.worktrees\task-<TASK_ID>
  ```
  *(If the same `failure_signature_hash` exceeds 2 attempts, `--triage-failure` trips `CIRCUIT_BREAKER_CONTAMINATION_TRIPPED` and flushes `aerr_checkpoint.json` via `ContaminationWatchdog`).*

### Phase 4 — Independent C3 Arbiter Review (`bestagentkits/orchestrate` Stage 6 Layer 3 + `cursor/plugins` Thermos/Advisor)
1. Spawn an independent subagent with a clean context (`TypeName: "research"`, `Role: "Independent Code Arbiter"`, `Model: "pro"`).
2. **Strict Turn Budget ($\le 3$ Turns) & Closed-Set Dual Thermos Rubric**: Instruct the Arbiter in its prompt to:
   - **Turn 1**: Read `docs/Specs/*SPEC.md` and `task_contract.json` in parallel (`read_file` up to 800 lines per call) + run a single `git diff main...HEAD` (or `git diff HEAD`) inside `D:\nautilus-v2\.worktrees\task-<TASK_ID>`. Do NOT read individual files one-by-one across dozens of turns.
   - **Turn 2**: Evaluate two orthogonal closed-set rubrics (`SemIf` enum choices):
     - *Rubric A (Correctness & Security)*: `PASS_CLEAN` | `FAIL_AC_GAP` | `FAIL_SECURITY_OR_GAP08` (`AC-01`..`AC-N`, `GAP-08`, Zero Secrets, 5-Layer ICD alignment).
     - *Rubric B (Unslop & Symmetry)*: `PASS_CLEAN` | `FAIL_ORPHAN_OR_BLOAT` | `FAIL_ASYMMETRY` (Zero orphaned symbols, zero single-use wrapper bloat, bidirectional symmetry, and `dirty_unverified == false` in `orchestrate_state.json`).
     - *Decision Choice*: `A_APPROVE` | `B_REJECT_REPAIRABLE` | `C_ESCALATE_ARCHITECTURAL`.
     Immediately return `STATUS: APPROVED` (or `STATUS: REJECTED`) with the 3 closed-set enum values.
3. Only when the Arbiter returns `STATUS: APPROVED` (`PASS_CLEAN`, `PASS_CLEAN`, `A_APPROVE`) may execution proceed to Phase 5.

### Phase 5 — Receipt Generation, Candidate Commit & Phase Evidence Attestation
1. **Batch Receipt Generation & Verification** inside the task worktree in a single command (including closed-set C3 rubric flags `--c3-rubric-a`, `--c3-rubric-b`, `--c3-choice`):
   ```powershell
   python tools/harness/orchestrator_guard.py --generate-receipt --task-id <TASK_ID> --mode <SINGLE_AGENT|SWARM_WORKTREE> --capability <C2|C3> --risk <R1|R2> --workers <N> --c3-status APPROVED --c3-rubric-a PASS_CLEAN --c3-rubric-b PASS_CLEAN --c3-choice A_APPROVE --output D:\nautilus-v2\.worktrees\task-<TASK_ID>\reports\<TASK_ID>\orchestration_receipt.json; if ($LASTEXITCODE -eq 0) { python tools/harness/orchestrator_guard.py --verify-receipt D:\nautilus-v2\.worktrees\task-<TASK_ID>\reports\<TASK_ID>\orchestration_receipt.json }
   ```
2. Stage **only** the authorized `required_deliverables` / `allowed_paths` files inside `D:\nautilus-v2\.worktrees\task-<TASK_ID>` (keep `reports/` git-ignored/untracked so `working_tree_sha256` and `writeset_reconciliation` remain 100% pure), commit the Candidate Commit to `task/<TASK_ID>`, sync `graphify-out/meta.json` to the new `HEAD` (`--sync-kg-meta`), and generate the cryptographic Phase Evidence Attestation receipt (`checker_acceptance_evidence.json`) in a single batched command:
   ```powershell
   git add <allowed_files>; git commit -m "feat/fix(<scope>): <concise description>"; if ($LASTEXITCODE -eq 0) { python tools/harness/orchestrator_guard.py --sync-kg-meta --task-id <TASK_ID> --worktree D:\nautilus-v2\.worktrees\task-<TASK_ID> } ; if ($LASTEXITCODE -eq 0) { python D:\nautilus-v2\.agents\skills\ops-phase-evidence-attestation\scripts\verify_phase_evidence.py --worktree D:\nautilus-v2\.worktrees\task-<TASK_ID> --root D:\nautilus-v2 --task <TASK_ID> }
   ```

### Phase 6 — Unified Continuous Harness Pipeline & 2PC Fast-Resume
1. Invoke the single canonical pipeline entrypoint from `D:\nautilus-v2`:
   ```powershell
   .\harness.cmd pipeline -TaskId <TASK_ID>
   ```
   - **Pass 1 (Pre-Signature)**: `harness_pipeline.ps1` attaches in-place to `.worktrees/task-<TASK_ID>` (without wiping it), runs Gate 1–3 (`prepare`, `cycle --until READY_FOR_OWNER_REVIEW`, `verify_phase_evidence.py`), runs `close --action prepare` to generate `run_seal.json` and `docs/governance/approvals/<TASK_ID>_APPROVAL.json`, and pauses cleanly at **`Exit Code 2 ([AWAITING_OWNER_APPROVAL])`**, printing a cross-shell forward-slash signing command.
2. After the Owner signs `<TASK_ID>_APPROVAL.json` using `sign_approval.py`, re-run the exact same command:
   ```powershell
   .\harness.cmd pipeline -TaskId <TASK_ID>
   ```
   - **Pass 2 (Post-Signature Fast-Resume)**: `harness_pipeline.ps1` detects the valid 64-byte Owner Ed25519 signature + matching `run_seal.json` at `HEAD`, fast-resumes directly to `close --action seal` $\to$ `complete` $\to$ `score-trace` $\to$ `import_trace.py` $\to$ merges `task/<TASK_ID>` into `main` $\to$ removes `.worktrees/task-<TASK_ID>` and branch `task/<TASK_ID>`.

---

## Section: Source `ops-harness-implementation-change`

# Ops: Harness Implementation Change & Update Procedure

Use this procedure whenever code, strategy plugins, cell configurations, or test suites change mid-way during a task execution phase before Harness closure.

## Workflow Steps

### Step 0 — Evidence-Gated Preflight (Mandatory; No Mutation Before PASS)

**Purpose:** Establish workspace identity, evidence freshness, bidirectional impact, authority, and a valid mutation boundary before changing any file or state.

#### 0.1 Establish the baseline

Record:

- Repository root, workspace ID, branch, and HEAD.
- Task/phase identity and governing contract.
- Tracked modifications, staged changes, and all untracked files.
- Explicit `allowed_paths`, prohibited paths, and authorized capabilities.
- Required acceptance checks and evidence outputs.

Do not reset, clean, stash, overwrite, delete, or relocate pre-existing work.

If workspace identity or write authorization is ambiguous, STOP.

#### 0.2 Verify dependency-evidence freshness

Inspect GitNexus status when it is part of the required evidence path:
```powershell
npx gitnexus status
```
Record the current commit, indexed commit, reported freshness, and command output.

If stale or unavailable:
- Mark dependent impact analysis `NOT_OBSERVED/BLOCKED`.
- Do not infer zero impact and do not mutate files that require that analysis.
- Do not run an index refresh automatically. First verify that the operation is authorized, determine its effects and scope, and record the baseline. Refresh only when explicitly permitted. Re-check status afterward and verify that the index matches the intended revision.
- *A stale index is not repaired by documenting that it is stale.*

*Alternative Evidence Source*: If an approved task explicitly permits an alternative source of dependency evidence (e.g. CodeGraph DB or manual reference audit), that alternative may be used only when its coverage, revision, and retrieval method are verifiable. If equivalence cannot be proven, the check must remain `NOT_OBSERVED/BLOCKED`.

#### 0.3 Perform bidirectional impact analysis & 5-Layer Aerospace ICD Audit (DO-178C §6.4.4.2)

For every proposed file or behavior change, inspect across 3 mandatory AST/Declarative scopes AND the 5-Layer Cross-Boundary Interface Control Document (ICD) contract (`.agents/skills/ops-aerospace-assurance/SKILL.md` §6):
1. **Upstream AST Scope**: Mandatory inspection of direct callers (`d=1` WILL BREAK) and transitive callers (`d=2` LIKELY AFFECTED) via `codegraph_explore`, `npx gitnexus impact -t <target> -d upstream`, or `python scripts/architecture_guard.py --impact <target>`.
2. **Downstream AST Scope**: Mandatory inspection of callees, imported interfaces, and library dependencies via `codegraph_explore` or `npx gitnexus impact -t <target> -d downstream`.
3. **Non-AST Declarative & Live Cross-Boundary ICD Scope (NASA ICD / DO-178C §6.4.4.2 / STPA)**:
   - **Process & Container Topology**: Verify which container/process executes the Producer vs. Consumer in `docker-compose-postgres.yml`, verify shared volume mounts (`./data`, `./logs`, `./reports`), periodic in-memory reload hooks (`reload_if_updated`), and controlling `.env` variables.
   - **Live Database Schema & Data Format**: Verify every SQL column name against live `information_schema.columns` (PostgreSQL 5432 / TimescaleDB 5433) and sample row values (`SELECT ... LIMIT 5`) to detect unit/format mismatches (e.g., `'BTCUSDT-PERP.BINANCE'` vs `'BTCUSDT'`).
   - **Serialization & Envelope Contract**: Verify JSON/Dict key nesting (`event["payload"]`) and dynamic path patterns (`reports/<task_id>/<run_id>/`).
   - **Zero Silent Fallback**: Verify no `except Exception:` block silently converts SQL/IO schema errors into fake `0.0` defaults or `True`.
   - **`[SPEC_AMENDMENT_REQUIRED]` Halt Rule**: If the preflight/prepare audit uncovers any discrepancy between `SPEC.md` and the live DB schema, container topology, or payload format, **STOP IMMEDIATELY (`HALT — [SPEC_AMENDMENT_REQUIRED]`)**, report the exact ICD mismatch to the Owner/BA, and update `SPEC.md` + `task_contract.json` before writing any production code.

Determine whether the change affects: contracts, schemas, registries, specs, callers, consumers, runtime wiring, entry points, tests, guards, workflows, CI, derived state, other tasks/worktrees, backward compatibility, migrations, and rollback.

Record evidence references, affected artifacts, uncovered areas, and unresolved questions.

Classify impact findings as:
- `NONE`: Verified no relevant impact across all 3 scopes.
- `MINOR_AMENDMENT`: Bounded amendment preserving approved intent and lifecycle semantics.
- `MAJOR_SUPERSEDING`: Change to approved intent, authority, interface, compatibility, or lifecycle semantics.
- `NOT_OBSERVED/BLOCKED`: Evidence is insufficient or an in-scope dependency cannot be verified.

*Fail-Closed Rule*: A missing result is not proof of no dependency. Classification is descriptive, not authorization.

#### 0.4 Predecessor Lineage Reconciliation

Reconcile relevant predecessor decisions, lifecycle state, and superseding relationships using authoritative sources identified by the task contract or registry:
- `docs/registry/phase_registry.md`: Canonical phase lifecycle status.
- `docs/Traces/`: Structured execution traces of predecessor tasks.
- `phase_packages/`: Versioned task manifests and frozen task contracts.

*Note*: The mere presence of predecessor files does not prove that a predecessor is approved or complete. Lineage reconciliation is an independent verification step separate from dependency impact analysis.

#### 0.5 Verify amendment authority

Before changing a specification, registry, contract, phase record, workflow, or other authoritative artifact, verify:
1. The artifact is within `task_contract.json.allowed_paths`.
2. The governing contract/process authorizes the exact amendment.
3. Required Owner or governance approval exists before implementation.
4. Required migration, compatibility, rollback, and acceptance evidence is defined.

If any condition is unmet, create an **Amendment Proposal** (`PROPOSAL_PENDING_APPROVAL`) only if that output is authorized. Otherwise, **STOP** and request authorization. Never amend governance artifacts to create permission for the current task.

#### 0.6 Establish gate-level verdicts & terminal semantics

Record an explicit verdict and evidence reference for each applicable gate:
- Workspace/baseline verified.
- Contract, authority, and write-set verified.
- Required freshness verified.
- Upstream and downstream impact verified (AST $d=1/d=2$ and Declarative).
- Relevant predecessor lineage reconciled.
- Acceptance commands and evidence defined.
- No unresolved conflict, prohibited scope expansion, or invariant violation.

Use only these gate-level statuses:
- `PASSED`: Directly verified with clean machine execution evidence.
- `WAIVED`: Valid, unexpired waiver explicitly matching requirement, scope, environment, and approver.
- `FAILED`: Violated requirement or unmet criteria.
- `NOT_OBSERVED/BLOCKED`: Insufficient evidence or unverified dependency.
- `EXPIRED_WAIVER`: Outdated waiver treated as failed.

**Terminal Verdict Semantics for Mutation Clearance**:
- *Unqualified PASS*: 100% of mandatory gates are `PASSED` directly.
- *Waiver-Qualified Execution*: Permitted ONLY IF the governing pipeline explicitly defines and supports a formal waiver-qualified terminal verdict (e.g. `PASS_WITH_WAIVERS`), explicitly permits that exact waiver class/scope, and preserves all non-waivable invariants. Never invent or use `PASS_WITH_WAIVERS` if the active pipeline does not define and support it.
- If any mandatory gate is `FAILED`, `NOT_OBSERVED`, `BLOCKED`, or has an invalid/expired waiver, mutation is strictly prohibited.

#### 0.7 Enforce the approved mutation boundary

Before the first write, enumerate the intended files and confirm that each is inside the authorized write-set (`allowed_paths`).

Do not modify runtime behavior, databases, generated state, indexes, shared services, protected governance artifacts, or other workspaces unless explicitly authorized.

Use the canonical Harness entry point and preserve its guards. A specialized command is permitted only when the task contract or authoritative runbook allows it and required controls remain in force.

If the actual change requires additional files, capabilities, approvals, or a wider write-set, **STOP** and request an approved contract amendment.

#### 0.8 Produce the preflight decision record

Record:
- Baseline and workspace identity.
- Freshness evidence and any limitations.
- Upstream/downstream impact findings across 3 scopes.
- Predecessor lineage reconciliation outcome.
- Amendment classification and authority verification.
- Gate-by-gate verdicts and evidence.
- Authorized write-set.
- Final decision: `READY`, `BLOCKED`, or `FAILED`.

`READY` means the required preflight evidence is complete; it does not mean the implementation is approved, tested, accepted, or authorized for commit/merge.

**No mutation is permitted before a valid `READY` decision.**

---

### Step 1. Code & Strategy Registry Updates (Within Authorized Write-Set)
* Edit source code strictly within `task_contract.json.allowed_paths` (e.g. `runtime/` or `strategies/<plugin>/`).
* **Zero Hardcoded Phase/Task/Release IDs (`GAP-08`)**: Never hardcode specific Task IDs (`TASK-*`, `story-*`), Phase IDs (`WP*`, `P1-*`), or Release IDs (`NHR-1.1.14`) — including compile-time string concatenation (`"NHR" + "-1.1.14"`) — inside control-flow conditions (`if`/`while`) or filesystem path construction (`Path` `/`, `os.path.join`) in production, runtime, verifier, or guard code. All checks and stages must be contract-driven and self-adaptive across any phase/task.
* If adding/modifying strategy plugins, update `runtime/strategy_registry.yaml` and `runtime/cells/*.yaml` only if those files are permitted by the active contract.
* Ensure `strategy_id` and `order_id_tag` are unique and non-overlapping.

### Step 2. Test Suite & Command Manifest Update
* Add or update test files under `tests/` strictly within `allowed_paths`. Ensure tests validate generic contract-driven behavior across synthetic/parameterized task contracts rather than hardcoding a single phase/task ID just to pass green.
* Update `phase_packages/<task_id>/v1.0.0/command_manifest.yaml` only if authorized by the contract migration scope.
* If authorized, execute contract migration to update package manifest hashes:
  ```powershell
  .\harness.cmd migrate-contract --task <TASK_ID>
  ```

### Step 3. Automated Test Verification
* Run the authorized verification commands defined in `command_manifest.yaml` (e.g. pytest):
  ```powershell
  python -m pytest tests/path/to/test.py -v
  ```
* Verify terminal output shows clean PASS with 0 failures and 0 errors.

### Step 4. Bounded Implementation Commit & Contract Binding
* Stage **ONLY** individual files explicitly permitted in `task_contract.json.allowed_paths`. Never use directory-wide `git add` and never stage unrelated untracked files (intentionally created new files within `allowed_paths` may be staged):
  ```powershell
  git add <allowed_path_1> <allowed_path_2>
  ```
* **Commit Authority Verification**: Having files inside `allowed_paths` authorizes editing, but does NOT automatically authorize committing to Git. Execute `git commit` ONLY when explicitly authorized by the active task contract, workflow profile, or governing runbook:
  ```powershell
  git commit -m "feat(<scope>): update implementation & test suite"
  ```
* **If commit authority is absent**: STOP at working-tree diff and hand over to the Checker.
* Obtain the new 40-character implementation commit SHA (`git rev-parse HEAD`).
* Update `approved_execution_input_commit` in task contracts ONLY when authorized by the governing migration procedure.

### Step 5. Pre-Harness Execution Gate & Diagnostics
* Verify runtime health and projection freshness via doctor:
  ```powershell
  .\harness.cmd doctor --task <TASK_ID>
  ```
* Synchronize SQLite projection only when authorized by task workflow:
  ```powershell
  .\harness.cmd projection sync
  ```
* **Lock Safety Invariant**: Never delete `workspace_freeze.lock` blindly using raw scripts or shell commands. If an unexpected lock exists, verify active leases via `.\harness.cmd doctor` or execute the authorized lock recovery procedure under Owner supervision.

### Step 6. Canonical 2PC Closure & Certification Flow
* **Step A (Pre-Close Verification)**: Ensure all code changes are committed within `allowed_paths`, working tree is clean, and run `.\harness.cmd doctor --task <TASK_ID>`.
* **Step B (Prepare Seal)**: Run close prepare to establish baseline commit and output the seal SHA256:
  ```powershell
  .\harness.cmd --non-interactive close --task <task_id> --action prepare
  ```
* **Step C (Maker–Checker Boundary — MAKER STOP)**:
  - The Maker records and reports `approved_run_id` and `approved_run_seal_sha256` to the Owner/Checker.
  - **Maker MUST NOT create, forge, or commit the Owner Approval artifact.**
  - The designated Owner independently reviews the candidate run and commits `docs/governance/approvals/<TASK_ID>_APPROVAL.json`.
* **Step D (Seal Phase Close — Requires Authorization & Precondition Verification)**:
  - Execute seal ONLY WHEN ALL of the following conditions are verified:
    1. Owner Approval artifact explicitly matches `task_id`, `run_id`, contract, and `seal_sha256`;
    2. All mandatory gates have passed directly or been validly waived;
    3. Working tree meets clean requirements (zero uncommitted or unexpected diffs);
    4. The active task contract or governing process explicitly authorizes the Maker to execute the seal transition.
  - *If authorization is lacking, STOP and hand over to Owner/Checker.*
  ```powershell
  .\harness.cmd --non-interactive close --task <task_id> --action seal --approval docs/governance/approvals/<TASK_ID>_APPROVAL.json
  ```
* **Step E (Complete Phase — Requires Explicit Authorization)**:
  - Execute complete ONLY WHEN explicitly authorized by task contract/workflow:
  ```powershell
  .\harness.cmd --non-interactive complete --task <task_id> --run-id <run_id> --outcome completed
  ```
  - *If authorization is lacking, STOP and hand over to Owner/Checker.*

---

## Section: Source `ops-phase-evidence-attestation`

# Nautilus Phase Evidence Attestation (`ops-phase-evidence-attestation` v2.2.0)

Standardizes aerospace-grade, zero-drift acceptance evidence generation, independent Checker verification, and Antigravity IDE lifecycle hook enforcement (`PreToolUse` / `Stop`) in a **single canonical in-repo Python engine (`.agents/skills/ops-phase-evidence-attestation/scripts/verify_phase_evidence.py`)** so that **Maker** (Antigravity) and **Checker** (CloudHarness / Independent Verifier) share a 100% traceable, fail-closed chain of custody:

`Task Contract → Command Manifest → Read-Verified Instructions → Deterministic Execution (P0-B) → Computed Evidence Bundle (Point C) → Independent Verification (P0-A) → PreToolUse Gate (P0-C & Point B) → Phase Closure`

## Single True SSOT Architecture (`scripts/verify_phase_evidence.py` v2.2.0 — Point B)

The canonical source of truth is version-controlled in Git at `.agents/skills/ops-phase-evidence-attestation/scripts/verify_phase_evidence.py`:
- **Global Hook Dispatcher (`antigravity-evidence-hook.cmd`)**: Routes `--hook PreToolUse` and `--hook Stop` directly to the canonical in-repo script first, falling back to the global mirror only when outside the worktree.
- **Automated SHA-256 Drift Lock (`verify_skill_script_ssot_parity`)**: On every CLI and Hook invocation, compares the SHA-256 of `.agents/skills/ops-phase-evidence-attestation/scripts/verify_phase_evidence.py` with `C:\Users\daodu\.gemini\config\skills\ops-phase-evidence-attestation\scripts\verify_phase_evidence.py`. If the two hashes ever diverge, execution fails closed immediately with `SKILL_SCRIPT_DRIFT_BLOCKED`.

## Core Invariants Enforced (`v2.2.0`)

1. **P0-A — Strict Verifier Lock & Git-Ignored Guard Receipt Immutability (`evaluate_live_vs_receipt_strict`)**:
   - Rejects (`FAIL_CLOSED`, exit code `2`) if `task_id`, `phase_id`, `head_commit`, `gitnexus_last_commit`, `manifest_sha256`, or `contract_sha256` in the receipt do not match the live repository state.
   - Rejects (`FAIL_CLOSED`) if **any** command in `task_contract.json["verification_command_ids"]` is missing, has a non-zero `exit_code`, or fails to match the receipt's `exit_code`, `argv_sha256`, `stdout_sha256`, or `stderr_sha256`.
   - **Pre-Audit vs Post-Audit Cryptographic Snapshot Proof (`capture_full_audit_state_snapshot`)**: In `--read-only` mode, snapshots `HEAD`, `git status --porcelain -uall`, `.gitnexus/meta.json`, `command_manifest.yaml`, `task_contract.json`, the acceptance receipt, **and** git-ignored `reports/checklist_guard_receipt.json` + `reports/architecture_guard_receipt.json` **before** and **after** running all commands and self-tests, proving mathematically (`overall_snapshot_sha256` equality) that zero disk mutations occurred.

2. **P0-B — Deterministic Windows Python Subprocess Resolution (`resolve_deterministic_python_env`)**:
   - Explicitly verifies and binds `executable=str(venv_python)` (`D:\nautilus-v2\.venv\Scripts\python.exe`), `VIRTUAL_ENV`, `PYTHONPATH` (`D:\nautilus-v2\.venv\Lib\site-packages`), and `PYTHONDONTWRITEBYTECODE=1` while keeping `cmd_argv[0] == "python"` unchanged (preserving 100% `argv_sha256` compatibility with `command_manifest.yaml`).

3. **P0-C — Fail-Closed `PreToolUse` Closure Gate (`handle_pre_tool_use`)**:
   - Intercepts all 4 Harness entrypoints (`harness.cmd`, `harness.ps1`, `scripts/harness_pipeline.ps1`, `harness-cli.exe` / `nautilus-harness-runtime.exe`) and all task flag variants (`--task`, `-TaskId`, `-task`, `--task=`).
   - Dynamically discovers active worktrees via `toolCall.args.Cwd` and `git worktree list --porcelain`. If `matched_wt is None` for any closure command, fails closed immediately (`decision: "deny"`, `UNVERIFIABLE_TASK_OR_WORKTREE`).

4. **Point C — Computed, Non-Boilerplate `evidence_bundle` (`load_and_verify_instructions` & `compute_evidence_bundle`)**:
   - `instructions_loaded`: Only marks `read_verified: true` after opening, reading, decoding UTF-8, parsing structure, and computing SHA-256 of `AGENTS.md`, `task_contract.json`, `command_manifest.yaml`, `.gitnexus/meta.json`, and `SKILL.md`.
   - `checks`: Populated directly from live command execution and mandatory gate evaluations.
   - `decision`: Deterministically computed without any default `PASS` branch (`BLOCKED`, `NOT_VERIFIED`, `FAIL`, `PASS_WITH_DISCLOSED_WAIVERS` when `waived_count > 0`, or `PASS` only when `waived_count == 0` and all gates pass).
   - **8 Built-in Negative Self-Tests (`run_fail_closed_self_tests`)**: Verifies P0-A (tampered hash, wrong type), P0-B (isolated missing PyYAML, invalid interpreter), P0-C (tampered receipt, unknown task/direct binary), Point B (`SKILL_SCRIPT_DRIFT_BLOCKED`), and Point C (`BLOCKED`, `NOT_VERIFIED`, `FAIL`, `PASS_WITH_DISCLOSED_WAIVERS`, `PASS` decision matrix).

## One-Command Usage

### 1. Checker Read-Only Full Audit & Safety Case (0 Disk Writes, Works Directly in `cloud-harness` MCP `exec_run`)
```json
{
  "workspaceId": "ws_local_cw_JZ_7q0JJZDwsQ3G4vXHuMOKxKdVdV",
  "cwd": ".",
  "command": "python D:/nautilus-v2/.agents/skills/ops-phase-evidence-attestation/scripts/verify_phase_evidence.py --worktree D:/nautilus-v2/.worktrees/task-<TASK_ID> --root D:/nautilus-v2 --task <TASK_ID> --read-only"
}
```

### 2. Maker Evidence Receipt Generation (Inside Canonical Task Worktree Before Requesting Checker Review)
```powershell
python D:\nautilus-v2\.agents\skills\ops-phase-evidence-attestation\scripts\verify_phase_evidence.py `
  --worktree D:\nautilus-v2\.worktrees\task-<TASK_ID> `
  --root D:\nautilus-v2 `
  --task <TASK_ID>
```

---

## Section: Source `ops-harness-runtime-fix`

# Harness Runtime Fix

Use this skill to make runtime fixes hard to complete incorrectly.

## Mandatory Flow

1. Create or confirm a GitHub issue.
2. Start or verify the Story/Task Contract via `.\harness.cmd start` / `analyze` / `specify`.
3. Verify GitNexus index freshness (`.gitnexus/meta.json` `lastCommit == HEAD`) and run bidirectional GitNexus impact (`upstream` `d=1/d=2` and `downstream`) for every indexed symbol that will be edited.
4. Run `ops-container-log-triage` for the current incident.
5. Make the smallest scoped code change strictly within `task_contract.json.allowed_paths` (zero hardcoded task/phase/release IDs in control flow or path construction — `GAP-08`).
6. Run targeted tests and compile checks.
7. Recreate only affected containers (never use `docker restart`).
8. Verify fresh logs after container recreate.
9. Write a structured trace under `docs/Traces/` with `## Decisions`, `## Friction tags`, and `## Lesson candidates`.
10. Execute `.\harness.cmd doctor --task <TASK_ID>`, `prepare`, and `cycle --until READY_FOR_OWNER_REVIEW`.
11. Run `.\harness.cmd close --task <TASK_ID> --action prepare` and **STOP at `[AWAITING_OWNER_APPROVAL]` (Exit Code 2)** for Owner 2PC signature and commit.
12. After Owner approval is committed, run `close --action seal`, `complete`, `.\harness.cmd score-trace`, and `python tools/harness/import_trace.py docs/Traces/<TRACE>.md`.
13. Close the GitHub issue only after verification, 2PC seal, and trace scoring pass.

## Required Commands

```powershell
.\harness.cmd start --issue "<issue>" --title "<title>" --risk-lane "<tiny|normal|high_risk>" --objective "<objective>"
.\harness.cmd analyze --issue "<issue>"
.\harness.cmd specify --issue "<issue>"
```

Before editing (after verifying `.gitnexus/meta.json` `lastCommit == HEAD`):

```powershell
npx gitnexus status
npx gitnexus impact -t <symbol> -d upstream
npx gitnexus impact -t <symbol> -d downstream
```

After editing:

```powershell
python -m py_compile <changed-python-files>
python -m pytest <targeted-tests> -q
docker compose -f docker-compose-postgres.yml up -d --no-deps <affected-service>
docker logs --since 1m <container> 2>&1 | Select-String -Pattern "<fixed-error-pattern>"
```

Closure & Completion (with Maker–Checker 2PC Boundary):

```powershell
.\harness.cmd doctor --task <task_id>
.\harness.cmd prepare --task <task_id>
.\harness.cmd --non-interactive cycle --task <task_id> --until READY_FOR_OWNER_REVIEW
.\harness.cmd --non-interactive close --task <task_id> --action prepare
# MAKER STOP HERE ([AWAITING_OWNER_APPROVAL], Exit Code 2) — Wait for Owner to sign & commit docs/governance/approvals/<task_id>_APPROVAL.json
.\harness.cmd --non-interactive close --task <task_id> --action seal --approval docs/governance/approvals/<task_id>_APPROVAL.json
.\harness.cmd --non-interactive complete --task <task_id> --run-id <run_id> --outcome completed
.\harness.cmd score-trace --task <task_id>
python tools/harness/import_trace.py docs/Traces/<trace_file>.md
```

## Stop Conditions

Stop before closing the issue if:

- GitNexus index is stale (`lastCommit != HEAD`) and no authorized equivalent evidence was verified.
- No trace exists or `score-trace` does not reach `detailed (3/3)`.
- Owner 2PC approval artifact (`<task_id>_APPROVAL.json`) is still `PENDING_SIGNATURE`.
- Fresh container logs still show the fixed error.
- A secret appears in logs, trace, or touched files.
- Import/test/tool warnings appeared and were not fixed or recorded with root cause, candidate fix, and backlog link.

---
