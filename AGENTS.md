# AGENTS.md — Repository Governance Contract

`AGENTS.md` is the stable root constitution. Keep it short, version-neutral, and authoritative.
Detailed rules: [`.agents/rules/ssot-and-atlas-governance.md`](.agents/rules/ssot-and-atlas-governance.md) | [`.agents/rules/token-efficiency.md`](.agents/rules/token-efficiency.md) | [`.agents/rules/anti-patchwork-and-symmetry.md`](.agents/rules/anti-patchwork-and-symmetry.md) | [`.agents/rules/maker_checker_policy.md`](.agents/rules/maker_checker_policy.md) | [`.agents/rules/credential-safety.md`](.agents/rules/credential-safety.md).

## 1. Authority Hierarchy & Conflict Resolution
Root Security Invariants, Credential Protection, Zero Secrets, and Fail-Closed Runtime Immutability defined in this file are **absolute and non-overridable** by any Issue, Story, Plan, or Task Contract.
1. **Root Security and Safety Invariants** (Immutable).
2. **Authorized Task Contract and Command Manifest** (`task_contract.json`, `command_manifest.yaml`).
3. **Approved Technical Specifications & Implementation Plans** (`docs/specs/`, `docs/plans/`, `docs/architecture/`, `docs/decisions/`, `docs/traces/`, `docs/reports/`).
   - **1:1 Spec ⟷ Plan Symmetric Naming Invariant**: Every Specification and Implementation Plan MUST be placed in `docs/specs/` and `docs/plans/` and share the **exact same identifier `<ID>` and `<TOPIC>`**:
     - Numbered milestone pair: `docs/specs/SPEC_<NN>_<TOPIC>.md` ⟷ `docs/plans/PLAN_<NN>_<TOPIC>.md` (where `<NN> = max(existing_SPEC_NN, existing_PLAN_NN) + 1`, never allowing `SPEC_NN` and `PLAN_MM` numbers to diverge).
     - Worktree / Escalation pair: `docs/specs/SPEC_<WT_OR_ESC_ID>_<TOPIC>.md` ⟷ `docs/plans/PLAN_<WT_OR_ESC_ID>_<TOPIC>.md` (e.g., `SPEC_WT19_<TOPIC>.md` ⟷ `PLAN_WT19_<TOPIC>.md`).
   - **Canonical Short Trace Syntax**: `docs/traces/TRACE_<WT_ID>.md` (e.g., `docs/traces/TRACE_WT25.md`) is mandatory. It MUST contain all 6 standard DO-178C blocks (`[DECISIONS]`, `[DEFECTS_AND_BUGS_FIXED]`, `[EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]`, `[FRICTION_TAGS]`, `[LESSON_CANDIDATES]`, `[ACCOUNTABILITY_FOOTER]`) for automated Harness OS recognition.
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
- **Mandatory Preflight**:
  1. **Cloud-Harness Targeted Skill Routing (Zero Skill Bloat)**: Call `cloud-harness` MCP `skill_suggest` once at the start of a Phase/Task. `skill_suggest` enforces `USE WHEN` / `SKIP WHEN` and returns **at most 1 best-fit skill** (`suggested.name`) or `NONE`. Only call `skills_read` on that single matched skill when `fit >= 0.50`; **NEVER** dump `skills_list` or read unrelated `SKILL.md` files into context.
  2. **AST Impact Check**: CodeGraph/Graphify freshness -> 3-scope impact (Upstream AST, Downstream AST, Declarative configs) -> `READY` decision.
- **Code Change Rules**: Root cause first, non-test functional diffs required, zero orphaned additions, zero hardcoded Task/Phase/Release IDs (`GAP-08`), bidirectional symmetry (`anti-patchwork-and-symmetry.md`), and Docker recreate protocol (`docker compose up -d --no-deps --force-recreate <svc>`).

## 4. Canonical Harness Lifecycle Flow (`harness.cmd` -> `harness-cli`)
- **Single Authorized Entrypoint**: Always use `.\harness.cmd` (loads `.env`, delegates via `harness.ps1` to active `NHR-*`).
- **Unified 1-Line Flow (`flow`)**:
  - Start: `.\harness.cmd flow --issue <ID> --title "<T>" --risk-lane <lane>` (Auto pulls main, triages, bootstraps story, specifies contract, and provisions worktree with 4-tier slicing).
  - Finish: `.\harness.cmd flow --finish --task <TASK_ID>` (or `.\harness.cmd pipeline -TaskId <TASK_ID>`).
- **Fast Continuous Pipeline**: `.\harness.cmd pipeline -TaskId <TASK_ID>`
- **Step-by-Step Flow**:
  1. `harness.cmd start --issue <ID> --title "<T>" --risk-lane <lane> --objective "<OBJ>"`
  2. `harness.cmd analyze --issue <ID>` & `harness.cmd specify --issue <ID>`
  3. Bounded implementation within `allowed_paths` -> candidate commit clean to Git HEAD.
  4. `harness.cmd prepare --task <TASK_ID>` (Enforces Card Invariant: Worktree Card registered in PostgreSQL :5442 `harness.worktree_cards`; auto-onboarded by `NRH-1.2.12+`; JIT Memory injected from `harness.v_active_lessons` scoped strictly to `project_id`).
  5. `harness.cmd --non-interactive cycle --task <TASK_ID> --until READY_FOR_OWNER_REVIEW`
  6. **Mandatory Post-Execution Quality Audit & 2PC Close (`L-062`)**:
     - Pre-condition: Execute `harness-cli --audit-quality <WT_ID>` (Enforces 5 layers: Defect/Panic, Anti-Slop/Concurrent Duplication, SSOT Architecture Taxonomy, Token Waste & In-Codebase Reuse Gate).
     - Agent MUST execute `close --action prepare` (or `harness-cli --close-prepare <WT_ID>`) successfully displaying `🛑 [AWAITING_OWNER_APPROVAL]`. Never notify Owner to sign prior to a successful dry-run!
     - Once confirmed, prompt Owner to sign via `python scripts/sign_approval.py --task <TASK_ID>` (or `\vault\sign <WT_ID>`).
     - Agent executes `close --action seal` (or `harness-cli --complete-seal <WT_ID>`), automatically sinking lessons to `harness.lessons_learned` and sealing `harness.worktree_cards`.
  7. `harness.cmd --non-interactive complete --task <TASK_ID> --run-id <RUN_ID> --outcome completed`
  8. `harness.cmd score-trace --task <TASK_ID>` & `python tools/harness/import_trace.py docs/Traces/<TRACE>.md`

## 5. Maker–Checker Separation & Closure
- Antigravity is Maker; Machine verifiers, CloudHarness, and Owner are Checker.
- **Closed-Loop Memory SSOT**: PostgreSQL :5442 schema `harness` (`harness.lessons_learned`, `harness.worktree_cards`) is the Authoritative Durable SSOT. **Agents are strictly forbidden from manually modifying `ENGINEERING_LESSONS_LEDGER.md` or `worktree_harness_state.json`**. Markdown ledgers are generated read-only views via `harness-cli export-ledger`.
- Phase closure requires: valid sealed run, matching Owner Ed25519 signature, passing phase validation, passing `--audit-quality`, score-trace detailed (>= 3/3: Decisions, Friction tags, Lesson candidates), and Postgres HSM8 ingestion.
- Subagents execute bounded slices and report machine evidence; they never re-run preflight or pipeline.

## 6. Multi-Repository Target Boundary (`D:\harness-flow` <-> `D:\nautilus-rust-v2` <-> `D:\nautilus-v2`)
- **`D:\harness-flow`**: Standalone Harness OS repository (`repository_id: harness-flow`, schemas `harness` + `ops` in `os_services_v2_clean`).
- **`D:\nautilus-v2`**: Frozen Python/Cython 1.228.0 baseline (**Zero-Touch Read-Only Reference** during Rust migration).
- **`D:\nautilus-rust-v2`**: 100% Pure-Rust execution workspace (`0` `.py` files, `0` `harness/` directories). Whenever orchestrating or verifying tasks targeting `D:\nautilus-rust-v2`, agents MUST obey [`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md) and [`D:\nautilus-rust-v2\.agents\rules\living-architecture-doct.md`](file:///D:/nautilus-rust-v2/.agents/rules/living-architecture-doct.md), including running `cargo run --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync -- --sync --verify` and resolving any `🚨 [AGENT_DOCT_ACTION_REQUIRED]` directives before task closure.

## 7. Zero Silent Assumptions & Interactive Halt Protocol (The 5 Red Lines)
Whenever an agent encounters any of the following 5 conditions, it MUST immediately **HALT execution** and prompt the User/Owner (via `ask_question` or interactive prompt with a structured Friction Log) rather than attempting silent self-healing or unprompted actions:
1. **Scope Expansion (No Unapproved Release Builds)**: Bounded exclusively to crate code and unit tests within `task_contract.json.allowed_paths`. Never execute `cargo build --release`, package release binaries (`NRH-*`), or touch cross-crate code without explicit Owner authorization.
2. **Test Mutation (Pre-Existing Tests Are Invariant)**: Never mutate assertions, remove tests, or weaken verification checks in existing suites to force a pass. On conflict, HALT and report the exact environmental/configuration conflict for Owner decision.
3. **Gate/Doct Architecture Violation (Stop on First Breach)**: On the very first Living Doct or taxonomy rejection, HALT immediately. Analyze root cause and present 2 standard structural/naming alternatives to the Owner rather than trial-and-error renaming.
4. **1-Fail Rule on Compilation/Testing**: Permitted at most ONE (1) rapid attempt for basic syntax fixes. If the second attempt fails or the error is architectural/logic, HALT immediately, emit a Friction Log, and request guidance.
5. **Anti-Hallucinated Spec & Worktree Spec Invariant**: Never reconstruct, hallucinate, or rewrite a Spec or Plan solely based on branch names or directory names. If a worktree lacks the expected spec or if requirements appear missing: HALT immediately, run `.\harness.cmd sync-spec`, verify parent repository untracked files and session history, and prompt the Owner. Branch names are not specs; claims are not evidence.

## 8. Bidirectional Spec Sync Invariant & Concurrent Thinking Protection
Whenever the User or Agent requests to update or synchronize specs/plans ("cập nhật và đồng bộ spec/plan"):
- The Agent **MUST** synchronize BOTH Main and Worktree via `.\harness.cmd sync-spec` (or `python scripts/sync_spec_worktree.py`).
- Never update only one side and leave the other stale.
- **Additive-Only Union Rule**: All requirements, analysis points, and checklist items from both Main and Worktree must be merged into the unified SSOT document. Deleting requirements without explicit Owner cancellation is strictly prohibited.
- Before Station 5 closure (`close --action prepare`), the Agent must verify that all checklist items in `CHECKLIST.md` or the spec are accounted for.

## 9. The 4 Invariant Worktree Rules (ESC-011 / L-062)
To eliminate worktree lifecycle drift and unvetted sign requests:
1. **Mandatory Card Registration at G-1 PREPARE**: When provisioning any new Worktree (`WT-X`), the Agent MUST verify that its Card is registered in PostgreSQL :5442 `harness.worktree_cards` (with `wt_id`, `worktree_dir_name`, `branch_name`, `allowed_crate_prefix`, `requires_db_test`, `lifecycle_state: "PREPARED_LESSONS_INJECTED"`, `dbtest_verified: false`, `cicd_verified: false`, `defects_logged: 0`, `owner_signature_hash: ""`, `merged_main_sha: ""`) before any other operation.
2. **1:1 Naming Invariant From Day 1**: Every worktree MUST strictly enforce symmetric naming: `docs/specs/SPEC_WT<X>_<TOPIC>.md`, `docs/plans/PLAN_WT<X>_<TOPIC>.md`, and short `docs/traces/TRACE_WT<X>.md` (containing all 6 standard DO-178C sections).
3. **Automated Dynamic Onboarding & Trace Generation (`NRH-1.2.12+`)**: `harness-cli --prepare-wt WT-X` automatically discovers the Git branch, registers the Card if absent, and auto-generates the `TRACE_WT<X>.md` template, eliminating bail errors and preventing resets to `WT-1..WT-6`.
4. **Pre-Sign Dry-Run Rule (`L-062`)**: The Agent MUST execute `--close-prepare WT-X` (or `harness.cmd close --action prepare`) successfully displaying `🛑 [AWAITING_OWNER_APPROVAL]` before notifying the Owner with the sign command. Any attempt to invoke `--owner-sign` prior to this state fails closed with `[SIGN_BLOCKED]`.

## 10. Execution Contract & Verifiable Governance Gate (`NRH-1.3.1` / `SPEC_19`)
- **Unbreakable Governance Chain**: `Locked Spec` $\to$ `Locked Plan` $\to$ `Execution Contract` $\to$ `Implementation` $\to$ `AC Verification` $\to$ `Physical Evidence` $\to$ `Owner Close`.
- **4 Deterministic Terminal States**: Execution Contracts and Work Packages must end in exactly one of 4 standardized terminal states: `ACCEPTED`, `ACCEPTED_WITH_DEFERRED_FINDINGS`, `BLOCKED`, `REJECTED`. Ambiguous claims ("almost complete", "fake pass") are strictly rejected.
- **Physical Evidence Hash Linking**: Every Acceptance Criterion (AC) must specify `evidence_path` within `reports/` and a verifiable SHA-256 hash. Station 5 `--close-prepare` and `--audit-quality` fail closed if any evidence file is missing, empty (0 bytes), or has mismatched hash.
- **Surgical Diff & Soft Blast Radius Boundary**: Mutation boundary is strictly bounded to `task_contract.json.allowed_paths`. Touching > 7 source files mandates an explicit `## Impact Analysis` in `PLAN.md` with Architectural Justification, AST Blast Radius, and Owner Approval.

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
