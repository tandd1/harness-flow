# Default Pure-Rust Harness Release & Architecture Flow (`D:\harness-flow`)

## 1. Canonical Entrypoint & Agent Rules

Agent MUST use only the single authorized Pure-Rust router:

```powershell
D:\harness-flow\harness-rust.cmd <command> ...
```

`harness-rust.cmd` resolves the active `NRH-*` Pure-Rust binary exclusively from `harness/config/rust_runtime_registry.json` (fail-closed if missing or corrupt). The retired legacy Python runtime (`harness/src`, `tools/harness`, `scripts/guards`, `harness.cmd`, `harness.ps1`) has been physically removed in `WT-50`.

Agent MUST NOT directly:

```text
- invoke versioned runtime binaries under bin/releases/ directly during normal tasks
- edit task_contract.json directly (provision exclusively via --prepare-wt)
- run --build-release-binary or cargo build --release without explicit Owner approval
- bypass .githooks/pre-commit or .githooks/pre-merge-commit (Ed25519 provenance)
- mutate pre-existing test assertions to force a pass
- display raw --owner-sign flags or request passphrases (present only \vault\sign <WT-X>)
```

## 2. Standard Pure-Rust 2PC Worktree Lifecycle

```text
1. --prepare-wt <WT-X> [--risk-lane standard|high_risk] [--force-contract]
   -> Creates isolated worktree, registers PostgreSQL :5442 card, generates TRACE_WT<X>.md & task_contract.json
2. --preflight-wt <WT-X>
   -> Verifies SPEC/PLAN 1:1 parity, YAML target_files, fresh CodeGraph/Graphify, 0 open escalations
3. Implement strictly within allowed_paths + cargo fmt + cargo clippy --all-targets -- -D warnings + cargo test --workspace
4. --sync --verify & --dbtest-verify <WT-X>
   -> Living Architecture 8-tag @doct parity + live PostgreSQL :5442 rollback canary
5. Independent C3 Arbiter attestation (`docs/reports/reviewer_attestation_<wt>.json`) for high_risk lanes
6. --audit-quality <WT-X> & --close-prepare <WT-X>
   -> 5-Layer Fail-Closed Audit -> halts at `🛑 [AWAITING_OWNER_APPROVAL]`
7. Owner signs via 16-char shortcut: `\vault\sign <WT-X>` (Ed25519 signature over `HEAD^{tree}`)
8. --complete-seal <WT-X>
   -> Verifies remote GitHub Actions CI + Ed25519 signature -> seals `CLOSED_WITH_EVIDENCE`
9. git merge --no-ff <branch> into main (verified by `.githooks/pre-merge-commit`) + --reconcile-main
```

## 3. Release Packaging Flow (Owner-Authorized Only)

```text
CLEAN_MAIN (Ed25519-verified CLOSED_WITH_EVIDENCE HEAD)
-> Gate 1: cargo clippy --all-targets -- -D warnings
-> Gate 2: cargo test --workspace
-> Gate 3: Sealed WT & Ed25519 Provenance Gate
-> Release build (`bin/releases/NRH-<X.Y.Z>/nautilus-rust-harness.exe`)
-> Registry promotion (`harness/config/rust_runtime_registry.json`) & governance sync
```

## 4. AK-Vault Secrets Execution & Hardened v2 Flow

For running commands requiring encrypted credentials:
```powershell
D:\harness-flow\harness-rust.cmd --vault-run -- <COMMAND> [ARGS...]
```
- **Single Source of Truth**: All secrets reside in encrypted Master Vault (`<vault_root>\vault.enc`, default `D:\vault\vault.enc`).
- **v2 Crypto Hardening**: ChaCha20 + HKDF-SHA256 + constant-time HMAC-SHA256 (`--vault-migrate-v2` performs atomic decrypt-first backup + `.vault.key` provisioning + read-back verification).
- **In-Memory Injection**: Secrets are injected into the child process environment in RAM; zero plaintext on disk.
- **Detailed Operations Guide**: [`docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md`](file:///D:/harness-flow/docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md)
