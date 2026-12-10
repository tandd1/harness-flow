---
name: quant-symbol-onboarding
version: "2.0.0"
description: >-
  USE WHEN: Onboarding new trading symbols into the Rust portfolio, running walk-forward calibration, or updating configs/symbols/ and configs/universe/.
  SKIP WHEN: General code refactoring unrelated to symbol onboarding or parameter calibration.
---

# Symbol Onboarding & Walk-Forward Calibration (`quant-symbol-onboarding`)

## 1. Pipeline Overview (3 Phases)
1. **Phase A — Historical Data Ingestion**: Fetch historical 1m klines (CVD proxy via taker buy volume + ATR), Open Interest, and Funding Rate into TimescaleDB `:5443` (`v11_kline_features` / canonical tick tables).
2. **Phase B — Walk-Forward Optimization**: Rolling `90d` train -> `30d` validate (slide `30d`, minimum `>= 120` days of history); maximize `Sharpe * log(n_trades) * win_rate * stability` (reject `< 10` trades).
3. **Phase C — Config Registry Persistence**: Persist validated per-symbol JSON under `configs/symbols/` and register symbol in `configs/universe/`, keeping `configs/calibration/` aligned.

## 2. Canonical Exit & Sizing Invariants
- **Hard SL**: `entry +/- ATR * sl_atr_mult`
- **Trailing Stop**: `high_water - ATR * trail_atr_mult` (symmetric for `LONG`/`SHORT`)
- **Stop-Based Sizing**: `size = risk_amount / stop_distance` (never confidence-only sizing)
- **Fail-Closed Bounds**: Reject `NaN`, `Inf`, non-positive ATR/stop distance, or out-of-range parameters.

## 3. Operational Gotchas
- Verify TimescaleDB schema exists before fetching (`sql/timescale_ticks/`).
- Adding a brand-new symbol requires updating the correlation matrix / universe config (`configs/universe/`).
- Restart or trigger hot-reload verification on `nautilus-rust-node` (`shared_sim2real_onboarding_worker`) and confirm via `/api/config_hub` & `/api/policy_matrix`.

## 4. Deep Reference
- Parameter JSON schema, grid search ranges, and SQL verification commands: [`references/params-and-sql-checks.md`](references/params-and-sql-checks.md).
