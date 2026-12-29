---
trigger: always_on
description: Subagent flash model pinning, parallel reads, DB metadata guard, batching, and port/circuit-breaker rules.
---

# Token & Execution Efficiency Policy (`token-efficiency.md`)

- **Model Pinning**: Pass `Model: "flash"` (or `"flash_lite"`) for `research`/`self` subagents; reserve `Model: "pro"` (`<= 3` turns) strictly for Independent C3 Arbiter.
- **Reads & DB Guard**: Batch parallel `read_file` up to `800` lines/call for code. For data/schema files `> 16 KB`, read bounded slices (`<= 150` lines) or delegate to `research(flash)`. Query DB via `information_schema` or `LIMIT <= 5` (`statement_timeout <= 3s`).
- **Batching & Zero-Poll**: Combine verification commands into 1–2 shell calls; never poll background tasks/subagents. Auto-compaction runs at `200k`; consider `/compact` at milestone boundaries.
- **Ports & Circuit Breaker**: SSOT ports `:5442` (Postgres `nautilus_trading_v2_clean`), `:5443` (Timescale), `:6389` (Redis); never probe `:5432`. Halt with `AMBIGUOUS_PEER_CONFLICT` if 2 arbiter rounds fail to converge.
