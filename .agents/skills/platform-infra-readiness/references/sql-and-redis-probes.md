# SQL Readiness Probes, Redis Keys & Triage Templates

## Container Triage Output Contract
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

## TimescaleDB (`:5443`) Bounded Readiness Probes
```sql
SET statement_timeout = '3000';
SELECT symbol, count(*), min(time), max(time) FROM cvd_realtime WHERE time > now() - interval '1 hour' GROUP BY symbol LIMIT 10;
SELECT symbol, count(*), min(time), max(time) FROM market_depth WHERE time > now() - interval '1 hour' GROUP BY symbol LIMIT 10;
SELECT symbol, count(*), min(time), max(time) FROM market_bars_1m WHERE time > now() - interval '1 day' GROUP BY symbol LIMIT 10;
```

## Redis (`:6389`) Keys to Inspect
- `hmm:regime:{symbol}`
- `market_state:{symbol}`
- `portfolio_risk:state`
- `portfolio_risk:research_report`
- `v11:active_positions`
- `v11:portfolio_state`

## Secret Scan Checklist
Catch and redact before any commit:
- Telegram bot tokens (`api.telegram.org/bot<redacted>`)
- DSN strings containing literal passwords (`postgres://user:<redacted>@host`)
- Cloud/Git API keys/secrets and PEM private keys.
