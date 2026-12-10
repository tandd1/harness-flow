# CLAUDE.md

Canonical workflow, architecture, and governance rules live in [`./AGENTS.md`](AGENTS.md).

## Instructions

- **Authority**: Always read and follow [`./AGENTS.md`](AGENTS.md) before taking action.
- **Canonical Entrypoint**: Invoke the Pure-Rust Harness OS via `D:\harness-flow\harness-rust.cmd` (or `cargo run --bin nautilus-rust-harness -- ...`).
- **Prohibited Legacy Wrappers**: Direct execution of retired Python wrappers (`harness.cmd`, `agent_assistant.py`, `import_story.py`, `import_trace.py`) is forbidden.
- **Security**: Never write credentials, tokens, real DSNs, or passwords to code, docs, tests, logs, or evidence.
- **Task Flow**: All mutations inside managed repositories require a worktree `task_contract.json` (`allowed_paths`) and explicit Owner approval before closing (`--close-prepare` -> `\vault\sign <WT-X>`).

<!-- graphify:start -->
## Graphify & CodeGraph

- **CodeGraph**: Use `codegraph_explore` (MCP) or `codegraph explore "<query>"` before grep/find.
- **Graphify**: Use `graphify query "<question>"`, `graphify path "<A>" "<B>"`, or `graphify explain "<symbol>"`; run `graphify update .` after code changes.
<!-- graphify:end -->
