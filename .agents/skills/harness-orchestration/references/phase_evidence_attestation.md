## Section: Pure-Rust Phase Evidence Attestation (`harness-rust.cmd`)

# Nautilus Pure-Rust Phase Evidence Attestation

Standardizes aerospace-grade, zero-drift acceptance evidence generation, independent cross-model C3 verification, and Antigravity IDE lifecycle hook enforcement (`PreToolUse` / `PostToolUse` / `Stop`) in the **single canonical Pure-Rust Harness OS engine (`D:\harness-flow\harness-rust.cmd`)**:

`Task Contract -> Pre-Flight Receipt -> Pure-Rust Implementation -> Local CI & Mutation Gate (--audit-quality) -> Cross-Model C3 Receipt (--run-c3-review) -> Close-Prepare (--close-prepare) -> Owner Ed25519 Signature (\vault\sign) -> Remote CI (--cicd-verify) -> Sealed Closure (--complete-seal)`

## Single True SSOT Architecture (`NRH-*` Binary Lock)
- **Canonical Entrypoint**: Always invoke `D:\harness-flow\harness-rust.cmd <command> ...`. Direct execution of archived binaries or legacy wrappers is forbidden (`AGENTS.md`).
- **Cryptographic Runtime Lock**: `.agents/harness_runtime_lock.json` pins the active `NRH-*` version and SLSA L3 FNV1a-64 digest matching `harness/config/rust_runtime_registry.json`.
- **Native Antigravity Hooks**: `.agents/hooks/pre_tool_guard.ps1`, `.agents/hooks/post_tool_lint.ps1` (with `Sanitize-HookMessage`), and `.agents/hooks/stop_verify_gate.ps1` enforce immutable files, Zero Secrets, Red Line #2 test invariance, and dirty-state verification.

## Core Invariants Enforced (`L5_FAIL_CLOSED`)
1. **Strict Receipt & Tree Hash Binding**: `--close-prepare` binds `pre_sign_tree_hash` to live `HEAD^{tree}`; Owner signs via `\vault\sign <WT-X>` (Ed25519); `--complete-seal` fails closed on any tree/hash/signature mismatch.
2. **Deterministic Rust Verification**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`, and incremental `cargo-mutants` (`>= 85%` core kill rate, `0` safety-branch missed, `0` timeout saturation).
3. **Independent C3 Arbiter Attestation (`ReviewerAttestationReceiptV2`)**: High-risk WTs require an independent C3 `APPROVED` receipt (`0%` bundle truncation, `delta <= 1` commit) generated exclusively by `harness-rust.cmd --run-c3-review`.
4. **PostgreSQL `:5442` Authoritative State**: Worktree lifecycle state (`harness.worktree_cards`) and active lessons (`harness.lessons_learned`) persist authoritatively in PostgreSQL `:5442`.

## Canonical Attestation Commands

```powershell
# 1. Pre-flight verification (unlocks G-4 implementation)
D:\harness-flow\harness-rust.cmd --preflight-wt <WT-ID> --repo-root <REPO_ROOT>

# 2. Quality, semantic, and incremental mutation audit (G-5)
D:\harness-flow\harness-rust.cmd --audit-quality <WT-ID> --repo-root <REPO_ROOT>

# 3. Cross-model adversarial C3 review (high_risk lane)
D:\harness-flow\harness-rust.cmd --run-c3-review <WT-ID> --repo-root <REPO_ROOT>

# 4. Pre-sign audit & 2PC stop at [AWAITING_OWNER_APPROVAL]
D:\harness-flow\harness-rust.cmd --close-prepare <WT-ID> --repo-root <REPO_ROOT>
# Owner signs via: \vault\sign <WT-ID>

# 5. Post-sign Remote CI parity & Ed25519 sealed closure
D:\harness-flow\harness-rust.cmd --cicd-verify <WT-ID> --repo-root <REPO_ROOT>
D:\harness-flow\harness-rust.cmd --complete-seal <WT-ID> --repo-root <REPO_ROOT>
```

---
