# CLAUDE.md

Canonical workflow, architecture, and governance rules live in `./AGENTS.md`.

## Instructions for Claude

- **Authority**: Always read and follow `./AGENTS.md` before taking action.
- **Canonical Entrypoint**: Agents must invoke only `harness-cli` commands.
- **Prohibited Wrappers**: Direct execution of retired legacy wrappers (`agent_assistant.py`, `import_story.py`, `import_trace.py` or legacy harness scripts) or unmanaged scratch scripts is strictly forbidden.
- **Security**: Never write credentials, tokens, real DSNs, or passwords to code, docs, tests, logs, or evidence.
- **Task Flow**: All high_risk or normal tasks require an active Issue/Task Contract and explicit Owner approval before implementation.

<!-- graphify:start -->
# Graphify & CodeGraph — Code Knowledge Graph

This project is indexed by Graphify at `graphify-out/` and CodeGraph at `.codegraph/`.

## Always Do

- **CodeGraph**: For code symbols, definitions, and call paths, use `codegraph_explore` MCP tool or `codegraph explore "<query>"` before grep/find.
- **Graphify**: For codebase architecture, relationships, and queries:
  - CLI: `graphify query "<question>"` or `graphify path "<A>" "<B>"` / `graphify explain "<concept>"`.
  - Visual: Open `graphify-out/graph.html` or `graphify-out/nautilus-v2-callflow.html` in browser via `file:///`.
- **Index Freshness**: Verify `graphify-out/meta.json` (`lastCommit == HEAD`).
- **Update**: Run `graphify update .` after code modifications to keep the knowledge graph current (AST-only, local).

## Never Do

- NEVER commit before verifying index freshness and change assurance gates.
- NEVER rely on plain grep when CodeGraph or Graphify can provide graph-aware caller/callee context.
<!-- graphify:end -->
