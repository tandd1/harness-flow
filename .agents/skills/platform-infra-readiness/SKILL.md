---
name: platform-infra-readiness
version: "1.0.0"
description: >-
  USE WHEN: Triaging Docker container logs, verifying PostgreSQL/TimescaleDB/Redis readiness, scanning for secrets, or managing environment configs.
  SKIP WHEN: Pure in-memory unit logic without container, database, or environment configuration interaction.
---

# Platform Infrastructure & Data Pipeline Readiness (`platform-infra-readiness`)

## Overview
Infrastructure health verification, container log triage, real-time feature store & market state readiness, secret scanning before commits, and environment configuration management.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `ops-container-log-triage`
- `ops-data-pipeline-readiness`
- `ops-secret-log-scan`
- `platform-configuration`

---

## Section: Source `ops-container-log-triage`

# Container Log Triage

Use this skill before fixing any runtime incident that starts from Docker logs.

## Output Contract

Always summarize each finding with:

```text
Container:
Severity: P0 | P1 | P2 | P3
Symptom:
Root Cause:
Affected Files:
Tests Needed:
Runtime Verification:
Suggested Fix:
```

## Procedure

1. List running containers:
   ```powershell
   docker ps --format "{{.Names}}"
   ```
2. Scan recent logs with a narrow pattern:
   ```powershell
   docker logs --since 24h <container> 2>&1 | Select-String -Pattern "ERROR|CRITICAL|Traceback|Exception|TypeError|RuntimeWarning|timeout|unreachable|refused|No .* data"
   ```
3. Never paste secret-bearing log lines. Redact:
   - `api.telegram.org/bot...`
   - DSNs with passwords
   - API keys, tokens, secrets, chat IDs
4. Separate signal from noise:
   - P0: container termination, degraded trading runtime, order routing risk
   - P1: repeated worker error, data pipeline missing required input, secret leak
   - P2: fallback recovered, warning needs follow-up
   - P3: normal operational noise
5. Map each actionable error to code:
   - Use GitNexus query/context/impact when symbol is indexed.
   - Use `rg` for untracked or not-yet-indexed files.
6. Propose the smallest safe fix and the exact restart rule:
   - Python/SQL/config mounted dirs: restart only.
   - Dependencies/Dockerfile/compose topology: rebuild.

## Verification

After the fix, restart only affected containers and run:

```powershell
docker logs --since 1m <container> 2>&1 | Select-String -Pattern "<fixed-error-pattern>"
```

The fixed error pattern should return zero matches after the container has loaded the new code.

The above content shows the entire, complete file contents of the requested file.

---

## Section: Source `ops-data-pipeline-readiness`

# Data Pipeline Readiness

Use this skill when the system is running but downstream data is empty or suspect.

## Readiness Checklist

Check the source before blaming the consumer:

```sql
SELECT symbol, count(*), min(time), max(time)
FROM cvd_realtime
WHERE time > now() - interval '1 hour'
GROUP BY symbol;

SELECT symbol, count(*), min(time), max(time)
FROM market_depth
WHERE time > now() - interval '1 hour'
GROUP BY symbol;

SELECT symbol, count(*), min(time), max(time)
FROM market_bars_1m
WHERE time > now() - interval '1 day'
GROUP BY symbol;

SELECT symbol, count(*), min(time), max(time)
FROM v7_feature_store
WHERE time > now() - interval '1 hour'
GROUP BY symbol;
```

Redis keys to inspect:

```text
hmm:regime:{symbol}
market_state:{symbol}
portfolio_risk:state
portfolio_risk:research_report
v11:active_positions
v11:portfolio_state
```

## Output

Report:

```text
Pipeline:
Missing Source:
First Broken Stage:
Likely Owner:
Fix Direction:
Verification Query:
```

---

## Section: Source `ops-secret-log-scan`

# Secret Log Scan

Run this whenever logs, traces, Docker config, notification code, or runtime errors are touched.

## What To Catch

- Telegram bot tokens and `api.telegram.org/bot...` URLs with literal tokens
- DSNs with password literals
- Hardcoded database passwords
- API keys, API secrets, GitHub tokens, Cloudflare tokens
- Secret values copied into traces or markdown

## Command

```powershell
python tools/guards/check_secret_logs.py <paths>
```

Examples:

```powershell
python tools/guards/check_secret_logs.py scripts src docs/Traces
python tools/guards/check_secret_logs.py scripts/centralized_tele_reporter.py docs/Traces/latest.md
```

## Rules

- Do not print secret values in summaries.
- Prefer env var names over values.
- If a secret was logged, record it as `mcp_permission` or `tool_failure` only when the tooling caused it; otherwise use a bug/security follow-up issue.

The above content shows the entire, complete file contents of the requested file.

---

## Section: Source `platform-configuration`

# Configuration System

## Environment Variables

**File**: `.env` (copy from `.env.example`)

**Database**: `src/config.py` (Pydantic Settings)

**Key Variables**:
- `BINANCE_API_KEY`, `BINANCE_API_SECRET` - Binance API
- `BINANCE_TESTNET=true` - Paper trading (false=live)
- `POSTGRES_*` - PostgreSQL connection
- `REDIS_*` - Redis cache

## Strategy Configs

**Pattern**: Pydantic `StrategyConfig` classes

**Example**: `configs/hybrid_v7_paper_config.py`

**Key Parameters**:
- `trend_ema_period` - EMA for trend detection
- `adx_threshold` - Regime detection threshold
- `risk_percentage` - Risk per trade (e.g., 0.01 = 1%)
- `trailing_atr_dist` - Trailing stop distance (ATR multiplier)

## Engine Configs

**Backtest**: `configs/backtest_config.py`
- Fill models, fee models, latency simulation

**Sandbox**: `configs/sandbox_config.py`
- Paper trading configuration

**Live**: `configs/live_config.py`
- Live trading configuration

**Last Updated**: 2026-03-03

---
