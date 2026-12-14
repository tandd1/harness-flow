# AGENTS.md — Repository Governance Contract (`D:\harness-flow`)

`AGENTS.md` is the stable root constitution. Keep it short (`<= 1,500 tokens`), version-neutral, and authoritative.
Detailed rules: [`.agents/rules/ssot-and-atlas-governance.md`](.agents/rules/ssot-and-atlas-governance.md) | [`.agents/rules/token-efficiency.md`](.agents/rules/token-efficiency.md) | [`.agents/rules/anti-patchwork-and-symmetry.md`](.agents/rules/anti-patchwork-and-symmetry.md) | [`.agents/rules/maker_checker_policy.md`](.agents/rules/maker_checker_policy.md) | [`.agents/rules/credential-safety.md`](.agents/rules/credential-safety.md).

## 1. Authority Hierarchy & Conflict Resolution
Root Security Invariants, Credential Protection, Zero Secrets, and Fail-Closed Runtime Immutability are **absolute and non-overridable**.
1. **Root Security and Safety Invariants** (Immutable).
2. **Authorized Task Contract & Command Manifest** (`task_contract.json`, `command_manifest.yaml`).
3. **Approved Specs & Plans (`1:1` Symmetric Naming)**: `docs/specs/SPEC_<ID>_<TOPIC>.md` ⟷ `docs/plans/PLAN_<ID>_<TOPIC>.md`, plus 6-block DO-178C `docs/traces/TRACE_<WT_ID>.md`.
4. **ADRs & Registries** (`docs/decisions/`, `phase_registry.md`).
5. **Issues, Stories & Notes**.
*Lower artifacts MUST NOT weaken higher invariants. On conflict, report `AMBIGUOUS_PEER_CONFLICT`.*

## 2. The 5 Immutable Invariants (GASD-P & AERR)
1. **Durable State is Authoritative**: Git commits, Worktrees, PostgreSQL `:5442` (`harness.*`), and Checkpoint JSON are SSOT.
2. **Claims are Not Evidence**: Machine execution output only (`cargo test`, `clippy`, guards). "No Output = No Pass".
3. **Context Contamination Requires Fresh-Agent Recovery**: Checkpoint, compact/terminate, restart cleanly.
4. **Bounded Failure-Signature Retries**: Maximum 2 repair attempts per `failure_signature_hash`.
5. **Capability Boundary Defense**: Command Denylist, Credential Isolation, Default-Deny Net, DB Rollback.
- **Zero-Poll & Zero-Secrets**: Never poll in a loop; mask `*_PASSWORD`, `*_TOKEN`, `*_DSN` as `***`.

## 3. Mutation Boundary & Preflight
- Write-set MUST stay strictly inside `task_contract.json.allowed_paths` (excludes `docs/governance/**`).
- **Preflight**: Check CodeGraph/Graphify AST impact (`d=1 WILL BREAK` $\to$ HALT) and route at most 1 matched Lazy Skill (`fit >= 0.50`, `USE WHEN` / `SKIP WHEN`).
- **Code Rules**: Root cause first, zero orphaned additions, zero hardcoded Task/Phase/Release IDs (`GAP-08`), bidirectional symmetry (`anti-patchwork-and-symmetry.md`).

## 4. Canonical Pure-Rust Harness Lifecycle (`harness-rust.cmd`)
- **Single Authorized Entrypoint**: Always use `D:\harness-flow\harness-rust.cmd` (resolves active `NRH-*` binary). Do not run legacy Python `import_trace.py` or `sign_approval.py`.
- **Standard 2PC Flow**:
  1. `harness-rust.cmd --prepare-wt <WT-ID>` (Creates isolated worktree, auto-registers PostgreSQL `:5442` card & `TRACE_<WT-ID>.md`, injects JIT lessons).
  2. Implement strictly within `allowed_paths` + run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace`.
  3. `harness-rust.cmd --audit-quality <WT-ID>` & `harness-rust.cmd --close-prepare <WT-ID>` (Must display `🛑 [AWAITING_OWNER_APPROVAL]` before prompting Owner; high-risk lanes require independent Reviewer/C3 Arbiter `reviewer_attestation_<wt>.json`).
  4. Owner signs via 16-char shortcut: `\vault\sign <WT-ID>` (Never display raw `--owner-sign` flags or request passphrases).
  5. `harness-rust.cmd --complete-seal <WT-ID>` (Sinks lessons to PostgreSQL `:5442` and seals `harness.worktree_cards`).

## 5. Maker–Checker, Closed-Loop Memory & Governance Gates
- Antigravity is Maker; Machine verifiers, C3 Arbiter, and Owner are Checker.
- **Closed-Loop Memory SSOT**: PostgreSQL `:5442` (`harness.lessons_learned`, `harness.worktree_cards`) is Master SSOT; never manually edit generated Markdown ledgers (use `export-ledger`).
- **4 Deterministic Terminal States**: `ACCEPTED`, `ACCEPTED_WITH_DEFERRED_FINDINGS`, `BLOCKED`, `REJECTED`. Every AC must have physical `evidence_path` + SHA-256 parity.
- **Bidirectional Spec Sync**: Keep Main and Active Worktree specs/plans synced using Additive-Only Union (never silently drop requirements).

## 6. Tri-Repository Boundary (`D:\harness-flow` <-> `D:\nautilus-rust-v2` <-> `D:\nautilus-v2`)
- **`D:\harness-flow`**: Standalone Pure-Rust Harness OS (`repository_id: harness-flow`).
- **`D:\nautilus-v2`**: Frozen Python/Cython baseline (**Zero-Touch Read-Only**).
- **`D:\nautilus-rust-v2`**: 100% Pure-Rust trading workspace (`0` `.py`, `0` `harness/`). Obey [`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md) and pass `--sync --verify`.

## 7. Zero Silent Assumptions & Interactive Halt Protocol (The 5 Red Lines)
Immediately **HALT** and consult Owner with a structured Friction Log on any of:
1. **Scope Expansion**: Never run `cargo build --release`, package `NRH-*`, or edit outside `allowed_paths` without Owner authorization.
2. **Test Mutation**: Pre-existing tests are invariant; never weaken assertions to force a pass.
3. **Gate/Doct Violation**: Stop on first Living Doct or taxonomy breach; present 2 standard alternatives.
4. **1-Fail Rule**: Max 1 rapid retry for localized syntax/type errors; HALT on 2nd failure or architectural conflict.
5. **Anti-Hallucinated Spec**: Never invent a Spec/Plan from branch/folder names; verify parent untracked files and ask Owner.

<!-- BEGIN GENERATED HARNESS POLICY -->

## Harness Runtime

Use only:

```powershell
D:\harness-flow\harness-rust.cmd <command> ...
```

Do not invoke `nautilus-harness-runtime.exe` directly, nor source modules, migration scripts, retired wrappers, or scratch scripts directly during normal task execution.

The active runtime is resolved exclusively through the canonical Harness router and registry.

Never invoke versioned runtime binaries, source modules, source mode, or legacy archive files during normal tasks.

See: `harness/FLOW.md`

<!-- END GENERATED HARNESS POLICY -->
