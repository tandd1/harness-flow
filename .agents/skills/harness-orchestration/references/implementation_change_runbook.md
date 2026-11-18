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
