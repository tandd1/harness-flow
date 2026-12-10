# Symbol Onboarding Schema, Grid Ranges & SQL Checks

## Per-Symbol Calibration Parameter Schema (`configs/symbols/<SYMBOL>.json`)
```json
{
  "symbol": "BTCUSDT",
  "optimized_at": "2026-05-07T10:00:00Z",
  "validate_objective": 1.847,
  "params": {
    "obi_threshold": 0.3,
    "spike_threshold": 2.0,
    "min_confidence": 0.4,
    "sl_atr_mult": 1.0,
    "trail_atr_mult": 1.5,
    "base_risk_pct": 0.015
  }
}
```

## Standard Walk-Forward Grid Space (972 Combinations)
- `obi_threshold`: `[0.2, 0.3, 0.4]`
- `spike_threshold`: `[1.5, 2.0, 2.5]`
- `min_confidence`: `[0.3, 0.4, 0.5]`
- `sl_atr_mult`: `[0.75, 1.0, 1.5]`
- `trail_atr_mult`: `[1.0, 1.5, 2.0]`
- `base_risk_pct`: `[0.01, 0.015, 0.02]`

## Bounded Verification Queries (`:5442` / `:5443`)
```sql
-- TimescaleDB (:5443) data coverage
SELECT symbol, COUNT(*), MIN(time), MAX(time)
FROM v11_kline_features
GROUP BY symbol
LIMIT 20;

-- PostgreSQL (:5442) onboarding audit log
SELECT symbol, status, days_fetched, completed_at
FROM v11_symbol_onboarding_log
ORDER BY started_at DESC
LIMIT 10;
```
