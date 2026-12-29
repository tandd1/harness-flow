---
trigger: always_on
description: Zero secret discovery, AK Vault RAM-only injection, and fail-closed auth         
        boundary.
---

# Credential Safety & AK Vault Protocol (`credential-safety.md`)

- **Zero Secret Discovery**: Never search `.env*`, shell/git history, or OS stores for passwords/tokens, and never pass inline DSN credentials in commands.
- **Unit Tests**: Run `cargo nextest run --workspace` with zero DB secrets.
- **Auth Failure (Fail-Closed)**: On `FATAL: password authentication failed`, HALT immediately and report `CREDENTIAL_AUTHENTICATION_REQUIRED` to Owner.
- **Central Vault SSOT**: `D:\vault\vault.enc` only (zero repo `.env` copies). Inject RAM-only via `D:\harness-flow\harness-rust.cmd --vault-run -- <cmd>`; mask all logs as `***`. Manage keys via `--vault-set KEY VALUE`. Guide: [`02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md`](file:///D:/harness-flow/docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md).
