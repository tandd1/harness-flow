---
trigger: model_decision
description: Query or refresh the Graphify AST knowledge graph when graphify-out/graph.json exists.
---

# Graphify Knowledge Graph (`graphify.md`)

When `graphify-out/graph.json` exists:
- Query architecture/deps via `graphify query "<q>"`, `graphify path "<A>" "<B>"`, or `graphify explain "<concept>"` before broad grep or reading `GRAPH_REPORT.md`.
- Navigate `graphify-out/wiki/index.md` when present.
- After code edits, run `graphify update .` (AST-only, zero API cost).
