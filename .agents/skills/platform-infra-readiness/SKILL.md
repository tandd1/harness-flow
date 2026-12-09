---
name: platform-infra-readiness
version: "2.0.0"
description: >-
  USE WHEN: Triaging Docker container logs, verifying PostgreSQL/TimescaleDB/Redis readiness, scanning for secrets, or managing environment configs.
  SKIP WHEN: Pure in-memory unit logic without container, database, or environment configuration interaction.
---

# Platform Infrastructure & Data Pipeline Readiness (`platform-infra-readiness`)

## 1. Service Ports & Endpoints SSOT
- **PostgreSQL (Control Plane / Harness SSOT)**: `:5442` (`nautilus_user` / `nautilus_trading_v2_clean`). Never probe `:5432`.
- **TimescaleDB (Data Plane / Ticks)**: `:5443` (`nautilus_user` / `nautilus_timescale`).
- **Redis**: `:6389`.
- **Observability HTTP**: `:8089` (loopback-only guard when UI disabled).

## 2. Container Log Triage Procedure
1. List containers: `docker ps --format "{{.Names}} {{.Status}}"`.
2. Scan recent errors narrowly:
   ```powershell
   docker logs --since 24h <container> 2>&1 | Select-String -Pattern "ERROR|CRITICAL|PANIC|timeout|unreachable|refused"
   ```
3. Classify severity (`P0` runtime/order-routing down, `P1` worker/pipeline/secret breach, `P2` recovered warning, `P3` noise) and map to code via `codegraph explore`.
4. Apply restart rule: mounted config/SQL -> restart only; compiled Rust binary/Dockerfile/compose -> rebuild (with Owner approval if release).
5. Verify zero recurring error lines via `docker logs --since 1m <container>`.

## 3. Data Pipeline Readiness & Secret Hygiene
- Check upstream DB tables (`cvd_realtime`, `market_depth`, `market_bars_1m`) and Redis keys (`hmm:regime:*`, `market_state:*`, `portfolio_risk:*`) before blaming downstream consumers.
- Always bound DB checks (`LIMIT <= 5`, `statement_timeout <= 3s`, or `information_schema` metadata only).
- **Zero-Secrets Redaction**: Never paste tokens (`api.telegram.org/bot...`), DSNs with passwords, API keys, or private keys into chat, traces, or logs; reference env var names only (`POSTGRES_PASSWORD`, `BINANCE_API_KEY`, etc.).

## 4. Deep Reference
- Ready-to-run SQL readiness probes, Redis key list, and triage output template: [`references/sql-and-redis-probes.md`](references/sql-and-redis-probes.md).
