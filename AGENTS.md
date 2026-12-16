# AGENTS.md — Repository Governance Constitution (`D:\harness-flow`)

Compact root constitution (`<= 4,000` hard / `<= 3,500` target Always-On tokens). Rules: [`.agents/rules/`](.agents/rules/).

## 1. Authority & 5 Immutable Invariants
Root Security, Zero Secrets, and `L5_FAIL_CLOSED` are non-overridable:
1. Root Safety & Security -> 2. `task_contract.json` -> 3. `1:1` `SPEC`/`PLAN` + 6-block `TRACE_<WT_ID>.md` -> 4. ADRs/Registries -> 5. Notes. (Conflict -> `AMBIGUOUS_PEER_CONFLICT`).
- **Durable SSOT**: Git, Worktrees, PostgreSQL `:5442` (`harness.*`), Checkpoint JSON.
- **No Output = No Pass**: Machine logs only (`cargo nextest`, `clippy`, guards).
- **Fresh Recovery & Bounded Retries**: Max 2 retries per `failure_signature_hash`; zero polling; mask secrets as `***`.

## 2. Canonical Pure-Rust Lifecycle (`harness-rust.cmd`)
1. `harness-rust.cmd --prepare-wt <WT-ID>` + `--preflight-wt <WT-ID>`.
2. Implement strictly within `allowed_paths`; pass `cargo fmt`, `clippy --all-targets -- -D warnings`, `nextest`, `--sync --verify`.
3. `harness-rust.cmd --audit-quality <WT-ID>`, `--run-c3-review <WT-ID>` (high-risk), `--close-prepare <WT-ID>` (`🛑 [AWAITING_OWNER_APPROVAL]`).
4. Owner signs via `\vault\sign <WT-ID>` (never show raw `--owner-sign` or ask passphrases) -> `--complete-seal <WT-ID>`.

## 3. Tri-Repo Boundary & Zero Silent Assumptions (Interactive Halt Protocol — 5 Red Lines)
- `D:\harness-flow` (Pure-Rust Harness OS) | `D:\nautilus-v2` (Frozen Read-Only) | `D:\nautilus-rust-v2` (100% Pure-Rust trading).
Immediately **HALT** with Friction Log on:
1. **Scope Expansion**: No `--release`, `NRH-*` packaging, or out-of-scope edits without Owner approval.
2. **Test Mutation & Canonical Signature (`RC-0A`)**: Never weaken/delete assertions; when a SPEC updates a signature, edit the single canonical function directly and update legacy test call-sites instead of adding parallel wrappers.
3. **Gate/Doct Violation**: Stop on first Living Doct/taxonomy rejection; offer 2 standard options.
4. **1-Fail Rule**: Max 1 quick syntax repair; HALT on 2nd fail or architectural conflict.
5. **Anti-Hallucinated Spec**: Never invent SPEC/PLAN from branch names; ask Owner.

<!-- BEGIN GENERATED HARNESS POLICY -->
## Harness Runtime
Use only `D:\harness-flow\harness-rust.cmd <command> ...`. Never invoke versioned `nautilus-rust-harness.exe` binaries or archived wrappers directly. See `harness/FLOW.md`.
<!-- END GENERATED HARNESS POLICY -->
