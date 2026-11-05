# AGENTS.md — Repository Governance Contract

`AGENTS.md` is the stable root constitution. Keep it short, version-neutral, and authoritative.
Detailed rules: [`.agents/rules/ssot-and-atlas-governance.md`](.agents/rules/ssot-and-atlas-governance.md) | [`.agents/rules/token-efficiency.md`](.agents/rules/token-efficiency.md) | [`.agents/rules/anti-patchwork-and-symmetry.md`](.agents/rules/anti-patchwork-and-symmetry.md) | [`.agents/rules/maker_checker_policy.md`](.agents/rules/maker_checker_policy.md) | [`.agents/rules/credential-safety.md`](.agents/rules/credential-safety.md).

## 1. Authority Hierarchy & Conflict Resolution
Root Security Invariants, Credential Protection, Zero Secrets, and Fail-Closed Runtime Immutability defined in this file are **absolute and non-overridable** by any Issue, Story, Plan, or Task Contract.
1. **Root Security and Safety Invariants** (Immutable).
2. **Authorized Task Contract and Command Manifest** (`task_contract.json`, `command_manifest.yaml`).
3. **Approved Technical Specifications & Implementation Plans** (`docs/Specs/`, `docs/Implementation_Plans/`).
4. **Architecture Decisions & Registries** (ADRs, `phase_registry.md`, strategy registries).
5. **Issues, Stories, Playbooks & Notes**.
*Lower artifacts MUST NOT weaken higher invariants. On unresolvable conflict, report `AMBIGUOUS_PEER_CONFLICT`.*

## 2. The 5 Immutable Invariants of GASD-P & AERR
1. **Durable State is Authoritative**: Git commits, Worktrees, Checkpoint JSON, DB records are single source of truth.
2. **Claims are Not Evidence**: Zero weight until verified by machine execution (`pytest`, guards). "No Output = No Pass".
3. **Context Contamination Requires Fresh-Agent Recovery**: Checkpoint, terminate, and restart with clean agent.
4. **Bounded Failure-Signature Retries**: Maximum 2 repair attempts per failure class (`failure_signature_hash`).
5. **Capability Boundary Defense**: Respect 4 layers: Command Denylist, Credential Isolation, Default-Deny Net, DB Rollback.
- **Zero-Poll Invariant**: NEVER poll in a loop (`sleep`/`status`). Await reactive wakeup.
- **Zero-Secrets Invariant**: Mask credentials (`*_PASSWORD`, `*_TOKEN`, `*_DSN`) as `***`.

## 3. Mutation Boundary & Preflight Clearance
- High-risk changes require: `Issue -> Story -> Spec -> Owner Approval -> Frozen Contract -> Implementation`.
- Actual write-set MUST be a strict subset of `task_contract.json.allowed_paths` (excludes `docs/governance/**`).
- **Mandatory Preflight**: CodeGraph/Graphify freshness -> 3-scope impact (Upstream AST, Downstream AST, Declarative configs) -> `READY` decision.
- **Code Change Rules**: Root cause first, non-test functional diffs required, zero orphaned additions, zero hardcoded Task/Phase/Release IDs (`GAP-08`), bidirectional symmetry (`anti-patchwork-and-symmetry.md`), and Docker recreate protocol (`docker compose up -d --no-deps --force-recreate <svc>`).

## 4. Canonical Harness Lifecycle Flow (`harness.cmd` -> `harness-cli`)
- **Single Authorized Entrypoint**: Always use `.\harness.cmd` (loads `.env`, delegates via `harness.ps1` to active `NHR-*`).
- **Fast Continuous Pipeline**: `.\harness.cmd pipeline -TaskId <TASK_ID>`
- **Step-by-Step Flow**:
  1. `harness.cmd start --issue <ID> --title "<T>" --risk-lane <lane> --objective "<OBJ>"`
  2. `harness.cmd analyze --issue <ID>` & `harness.cmd specify --issue <ID>`
  3. Bounded implementation within `allowed_paths` -> candidate commit clean to Git HEAD.
  4. `harness.cmd prepare --task <TASK_ID>`
  5. `harness.cmd --non-interactive cycle --task <TASK_ID> --until READY_FOR_OWNER_REVIEW`
  6. **2PC Close**: `close --action prepare` -> **MAKER STOP (`[AWAITING_OWNER_APPROVAL]`)** -> Owner signs via `python scripts/sign_approval.py --task <TASK_ID>` -> `close --action seal`
  7. `harness.cmd --non-interactive complete --task <TASK_ID> --run-id <RUN_ID> --outcome completed`
  8. `harness.cmd score-trace --task <TASK_ID>` & `python tools/harness/import_trace.py docs/Traces/<TRACE>.md`

## 5. Maker–Checker Separation & Closure
- Antigravity is Maker; Machine verifiers, CloudHarness, and Owner are Checker.
- Phase closure requires: valid sealed run, matching Owner Ed25519 signature, passing phase validation, score-trace detailed (>= 3/3: Decisions, Friction tags, Lesson candidates), and Postgres HSM8 ingestion.
- Subagents execute bounded slices and report machine evidence; they never re-run preflight or pipeline.

<!-- BEGIN GENERATED HARNESS POLICY -->

## Harness Runtime

Use only:

```powershell
harness-cli <command> ...
```

Do not invoke `nautilus-harness-runtime.exe` directly, nor source modules, migration scripts, retired wrappers, or scratch scripts directly during normal task execution.

The active runtime is resolved exclusively through the canonical Harness router and registry.

Never invoke versioned runtime binaries, source modules, source mode, or legacy archive files during normal tasks.

See: `harness/FLOW.md`

<!-- END GENERATED HARNESS POLICY -->
