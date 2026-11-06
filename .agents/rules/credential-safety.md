# Credential Safety Policy & Agent Protocol

## 1. Absolute Prohibition on Password Searching
- **NEVER Search for Passwords**: Agent is strictly forbidden from searching files, `.env`, `.env.*`, scripts, git history, shell history, or OS credential stores to find DB passwords or secret tokens.
- **NEVER Pass Passwords in Commands**: Agent MUST NEVER construct or pass inline DSN passwords or password environment variables (e.g., inline connection URIs containing credentials) in terminal commands.

## 2. Standard Agent Execution Protocol

### A. Unit Tests (Primary Verification Path)
- Run unit tests directly using standard pytest:
  ```powershell
  pytest tests/unit -v
  ```
- Unit tests use mocks and fake objects. They require **ZERO database credentials**.

### B. Integration / Harness Commands
- Run commands using password-less DSN URIs or environment defaults already configured on the system:
  ```powershell
  harness.cmd status --task <TASK_ID>
  ```
- The underlying libpq / psycopg2 library will automatically resolve credentials from the system's `pgpass.conf` or `PGPASSFILE` under the service account.

### C. Authentication Failure Protocol (FAIL-CLOSED)
- If a database command fails with `FATAL: password authentication failed for user ...`:
  - **STOP IMMEDIATELY**.
  - Report `CREDENTIAL_AUTHENTICATION_REQUIRED` to the Owner.
  - **DO NOT** attempt to search for passwords, edit `.env`, or retry with alternate credentials.

### D. Pure-Rust Harness Vault (`harness-rust.cmd --vault-run`)
- To execute any test, docker, or service needing credentials:
  ```powershell
  D:\harness-flow\harness-rust.cmd --vault-run -- cargo test --workspace
  ```
- All secret credentials (`POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `BINANCE_*`) are decrypted in memory only and injected via `process::Command::envs`.
- Zero plaintext on disk. Zero secrets logged or printed. All display/logs are masked as `***`.
