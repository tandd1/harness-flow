# Token & Execution Efficiency Policy (`token-efficiency.md`)

Enforces token hygiene, model-tier pinning, and zero-friction execution across Pure-Rust Harness OS workflows.

## 1. Subagent Model Pinning & C3 Budget
- **Discovery / Research / Bounded Worker (`C1`/`C2`)**: Always explicitly pass `Model: "flash"` (or `"flash_lite"`). Never leave `Model: "inherit"` on a heavy parent model.
- **Independent Code Arbiter (`C3`)**: `Model: "pro"` with strict **`<= 3` LLM turns** (Turn 1: parallel read of `SPEC`, `task_contract.json`, `git diff`; Turn 2: `APPROVED` / `REJECTED` verdict + concise findings).

## 2. Structural File Reads & DB Metadata Guard
- Batch parallel `read_file` calls; read source code up to `800` lines/call (no 50–100 line slicing).
- **Large Data/Schema Guard (`.sql`, `.json`, `.jsonl`, `.yaml`, `.csv`, `.lock` > 16 KB)**: Read bounded slices (`<= 150` lines), structural regexes (`Select-String`), or delegate to `research(Model="flash")`.
- **Live DB Guard**: Query schema metadata (`information_schema`, `pg_catalog`) or `LIMIT <= 5` with `statement_timeout <= 3s`. Never run unconstrained `SELECT *`.
- **CodeGraph / Graphify First**: Query symbols/call-paths before broad grep.

## 3. Command Batching, Zero-Poll & Compaction
- Batch verification (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `harness-rust.cmd --sync --verify`) into 1–2 shell calls.
- **Zero-Poll**: Never poll background tasks/subagents in a loop; rely on reactive wakeup.
- **Compaction Checkpoint (`200k` ceiling)**: Auto-compaction runs at `200k` (`AGY_CLI_AUTO_COMPACT_OVERRIDE=200K`); consider `/compact` at `>= 140k` tokens or clean Work Package boundaries.

## 4. Operational Hygiene & Circuit Breaker
- **Ports SSOT**: PostgreSQL `:5442` (`nautilus_user` / `nautilus_trading_v2_clean`, password via env only), TimescaleDB `:5443`, Redis `:6389`. Never probe `:5432` or hardcode passwords/hashes.
- **Worktree-First & Scratch Scripts**: Never mutate production code on `main`; put multi-line helper scripts in `<artifact-dir>/scratch/*.ps1` rather than complex inline quotes.
- **Handoff Circuit Breaker (`<= 2` rounds)**: If two peer/arbiter rounds fail to converge with machine evidence, HALT with `AMBIGUOUS_PEER_CONFLICT` for Owner arbitration.
