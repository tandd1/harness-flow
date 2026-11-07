# Default Harness Release & Architecture Flow

## Agent Rules

Agent MUST use only:

```text
harness-cli <command> ...
```

`harness-cli` is the sole canonical public entrypoint for all control, preflight, phase validation, and execution plane commands.
`tools/harness/harness_flow.py` has been formally retired and fail-closed tombstoned in WP12 (`exit 1`).

Agent MUST NOT directly:

```text
- invoke retired harness_flow.py wrapper
- run PyInstaller manually
- run Authenticode signing manually
- invoke release_build.py, release_certify.py or release_promote.py directly
- edit candidate_registry.yaml manually
- edit runtime_registry.yaml manually
- copy or delete files in build/candidates/ or bin/releases/
- modify source or tests after SOURCE_FROZEN
- start certification before build completion
- use archived legacy files under archive/harness_legacy/ or archive/incidents/
```

## Authoritative WP8–WP12 Sealed State Recording

- **WP8–WP12 Status**: **CLOSED and SEALED**.
- **Sealed Commit Tags**:
  - `wp10-sealed` (`490d990375f3a21d7a2d1c96120ac1d63013b1d8`)
  - `wp11-sealed` (`d8a8d90ab77606732ed72dbb858a8422e6043fb6`)
  - `wp12-sealed` (`be6a5efa834cc5db8c6618cd04fac3417a30c64d`)
- **`WP8_OWNER_APPROVAL.json`**: Approves code implementation checkpoint `c3e12fd7` only.
- **Commit `8725a1d0` Incident Evidence**: `WP8_PHASE_CLOSEOUT.md` and `WP8_SEAL.json` from commit `8725a1d0e527ed23b01a182aeebc4613ff1ef80a` are classified as `INVALID_SUPERSEDED` incident evidence archived in `archive/incidents/wp8-invalid-closeout-8725a1d0/`. Operational use of archived incident evidence is strictly prohibited.
- **`TASK-WP8-INCIDENT-001`**: Unit test fixture identifier for `test_vnext_invariants.py`. Classified as `TEST_ONLY`. It must never be used as an operational task ID.

## WP8–WP12 Transition Gates

```text
WP8 - WP10  : Implementation Checkpoints (CLOSED/SEALED)
WP11 Gate   : Controlled Cutover to Canonical vNext Runtime Flow (harness-cli) (CLOSED/SEALED)
WP12 Gate   : Legacy Compatibility Retirement & Zero-Reference Cleanup (CLOSED/SEALED)
```

* **Public Entrypoint**: `harness-cli` (Sole canonical public entrypoint).
* **Physical Deletion Rule**: Physical deletion of quarantined items may only be proposed with explicit, separate Owner approval.

## Preflight Contract (Specification)

```text
harness-cli preflight --operation <prepare|execute|verify|status|close> --task <REAL_TASK_ID>
```

**Expected JSON Response Format**:
```json
{
  "task_id": "<REAL_TASK_ID>",
  "selected_run_id": "<SELECTED_RUN_ID>",
  "task_contract_sha256": "<CONTRACT_SHA>",
  "command_manifest_sha256": "<MANIFEST_SHA>",
  "runtime_release_id": "<RELEASE_ID>",
  "binary_sha256": "<BINARY_SHA>",
  "release_manifest_sha256": "<RELEASE_MANIFEST_SHA>",
  "database_profile": "postgresql://...",
  "operation_eligibility": "ELIGIBLE | BLOCKED",
  "missing_prerequisites": []
}
```

## Explicit Operational Prohibitions

1. Agent-selected source or binary execution paths.
2. Operational use of `TASK-WP*-INCIDENT-*` identifiers.
3. Fixture-based status, close, or seal actions.
4. Database migration or `GRANT` statements used to bypass a gate.
5. Router modification used to bypass a gate.
6. Self-generated approval, seal, or closeout artifacts.
7. Claiming WP closure from code implementation approval.
8. Rewriting Git history to conceal the WP8 incident.
9. Decoupled Manifest Injection: Pointing `command_manifest.yaml` verification commands to dummy governance fixtures while modifying production source code under `src/` or `runtime/`.
10. Uncontained Hot-Loop Invocation: Calling auxiliary or experimental calculation modules from trading execution hot-loops without a fail-safe Fault Containment Zone (`try/except` fallback).
11. Untested Cross-Engine Wiring: Modifying cross-engine data coupling without production-fixture integration tests (DO-178C §6.4.4.2).

---

## Default Release Flow

```text
CHANGE_CLASSIFIED
→ SOURCE_VERIFIED
→ SOURCE_FROZEN
→ BUILT_CANDIDATE
→ SIGNED_CANDIDATE
→ ARTIFACT_VERIFIED
→ CERTIFIED
→ WAITING_FOR_OWNER_APPROVAL
```

The command MUST stop at `WAITING_FOR_OWNER_APPROVAL`.

Promotion is a separate owner-authorized action:

```text
OWNER_APPROVED
→ PROMOTION_STARTED
→ ACTIVE
→ POST_PROMOTION_SMOKE
→ SEALED
```

## Failure & Repair Rules

When a stage fails, the agent MUST stop and report failure details. No source, test, or registry mutations are permitted during failure recovery.

---

## AK-Vault Secrets Execution Flow (`harness-rust.cmd --vault-run`)

For running tests, containers, or commands requiring credentials:
```text
D:\harness-flow\harness-rust.cmd --vault-run -- <COMMAND> [ARGS...]
```
- **Single Source of Truth**: All secrets reside in encrypted Master Vault at `D:\vault\vault.enc`.
- **In-Memory Injection**: Secrets are injected into the child process environment in RAM; zero plaintext on disk.
- **Detailed Operations Guide**: [`docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md`](file:///D:/harness-flow/docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md)
