---
name: quant-symbol-onboarding
version: "1.0.0"
description: >-
  USE WHEN: Onboarding new trading symbols into V11 portfolio, running walk-forward grid optimization, or updating configs/symbols/ and configs/universe/.
  SKIP WHEN: General code refactoring unrelated to symbol onboarding or parameter calibration.
---

# V11 Symbol Onboarding Pipeline (`quant-symbol-onboarding`)

## Overview
End-to-end V11 symbol onboarding pipeline: historical data retrieval, grid-search walk-forward optimization, validation, and auto-injection into canonical config registries.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `quant-v11-onboarding`

---

## Section: Source `quant-v11-onboarding`

# V11 Symbol Onboarding Skill

Khi thêm coin mới vào V11, chạy pipeline này để fetch 90 ngày data lịch sử và tìm optimal params — không cần chờ realtime accumulation.

---

## Khi nào dùng skill này

- Thêm symbol mới vào V11 portfolio
- Re-optimize params sau 1 tháng/quý
- Hỏi về cách onboard coin, walk-forward, grid search V11
- Debug tại sao params V11 chưa được optimize

---

## Architecture tóm tắt

```
scripts/v11_onboard_symbol.py SYMBOL
    │
    ├── Phase A: HistoricalDataFetcher
    │   Binance REST → TimescaleDB (v11_kline_features)
    │   klines 1m → CVD proxy + ATR
    │   openInterestHist → OI interpolated
    │   fundingRate → funding interpolated
    │
    ├── Phase B: ParamOptimizer
    │   Walk-forward rolling: 90d train → 30d validate (slide 30d)
    │   Grid: 972 combinations × 3 windows ≈ 2 phút
    │   Objective: Sharpe × log(n_trades) × win_rate × stability
    │
    └── Phase C: SymbolParamsLoader.save()
        configs/v11_symbol_params/SYMBOL.json
        SymbolEngine auto-load khi restart
```

**Chiến lược exit chuẩn** (không dùng fixed TP):
- Hard SL: `entry ± ATR × sl_atr_mult`
- Trailing stop: `high_water - ATR × trail_atr_mult`
- Sizing: `size = risk_amount / stop_distance` (stop-based, không phải confidence-based)

---

## Thứ tự sử dụng

### Lần đầu setup (1 lần)

```bash
# Tạo bảng TimescaleDB
docker exec -i nautilus-timescaledb psql -U nautilus -d nautilus \
  < sql/timescale/06_v11_kline_features.sql
```

### Onboard symbol (~5 phút/symbol)

```bash
# Full pipeline (fetch + optimize + save)
python scripts/v11_onboard_symbol.py BTCUSDT

# Chỉ optimize lại (data đã có)
python scripts/v11_onboard_symbol.py BTCUSDT --skip-fetch

# Fetch 60 ngày thay vì 90
python scripts/v11_onboard_symbol.py ETHUSDT --days 60

# Dry run (không lưu params)
python scripts/v11_onboard_symbol.py SOLUSDT --dry-run

# Batch
for sym in BTCUSDT ETHUSDT SOLUSDT; do
    python scripts/v11_onboard_symbol.py $sym
done
```

### Thêm symbol mới vào V11

```bash
# 1. Onboard
python scripts/v11_onboard_symbol.py AVAXUSDT

# 2. Thêm vào configs/hybrid_v7_paper_config.py
#    symbols: tuple = ("BTCUSDT", "ETHUSDT", "SOLUSDT", "AVAXUSDT")

# 3. Restart Actor
docker-compose -f docker-compose-postgres.yml restart sandbox
```

### Re-optimize định kỳ

```bash
# Hàng tháng: skip fetch nếu data đủ mới
python scripts/v11_onboard_symbol.py BTCUSDT --skip-fetch

# Hàng quý: fetch lại toàn bộ 90d
python scripts/v11_onboard_symbol.py BTCUSDT --days 90
```

### Tóm tắt flow

```
Lần đầu:     SQL schema → Onboard từng symbol → Restart Actor
Thêm symbol: Onboard → Thêm vào config → Restart Actor
Re-optimize: v11_onboard_symbol.py SYMBOL --skip-fetch → Restart Actor
```

---

## Files quan trọng

| File | Vai trò |
|------|---------|
| `scripts/v11_onboard_symbol.py` | CLI entry point |
| `src/v11_portfolio/onboarding/historical_fetcher.py` | Fetch Binance → TimescaleDB |
| `src/v11_portfolio/onboarding/offline_backtester.py` | Replay + simulate trades |
| `src/v11_portfolio/onboarding/param_optimizer.py` | Walk-forward grid search |
| `src/v11_portfolio/onboarding/params_loader.py` | Load/save JSON per-symbol |
| `src/v11_portfolio/portfolio/exit_manager.py` | ATR SL + trailing stop |
| `sql/timescale/06_v11_kline_features.sql` | Schema TimescaleDB |
| `configs/v11_symbol_params/SYMBOL.json` | Output params files |

---

## Params được optimize per-symbol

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

Grid search space (972 combinations):
```python
{
    "obi_threshold":   [0.2, 0.3, 0.4],
    "spike_threshold": [1.5, 2.0, 2.5],
    "min_confidence":  [0.3, 0.4, 0.5],
    "sl_atr_mult":     [0.75, 1.0, 1.5],
    "trail_atr_mult":  [1.0, 1.5, 2.0],
    "base_risk_pct":   [0.01, 0.015, 0.02],
}
```

---

## Kiểm tra và debug

```bash
# Xem params đã lưu
cat configs/v11_symbol_params/BTCUSDT.json

# Xem lịch sử onboarding
docker exec nautilus-postgres psql -U nautilus -d nautilus \
  -c "SELECT symbol, status, days_fetched, completed_at \
      FROM v11_symbol_onboarding_log ORDER BY started_at DESC LIMIT 10"

# Verify data trong TimescaleDB
docker exec nautilus-timescaledb psql -U nautilus -d nautilus \
  -c "SELECT symbol, COUNT(*), MIN(time), MAX(time) \
      FROM v11_kline_features GROUP BY symbol"

# Chạy backtest nhanh với params hiện tại (không lưu)
python scripts/v11_onboard_symbol.py BTCUSDT --skip-fetch --dry-run
```

---

## Gotchas

1. **`v11_kline_features` phải tạo trước** khi fetch — chạy SQL script một lần
2. **CVD proxy từ klines** — dùng `taker_buy_base_asset_volume` field [9], không phải aggTrade
3. **Walk-forward cần ≥ 120 ngày data** để có ít nhất 1 window (90d train + 30d validate)
4. **Correlation matrix** — khi add symbol hoàn toàn mới (ngoài BTC/ETH/SOL/BNB), cần update `StaticCorrelationProvider`
5. **Restart bắt buộc** sau khi save params — `SymbolEngine` load params tại `__init__`, không hot-reload
6. **Objective = -inf nếu < 10 trades** — tăng `days` hoặc giảm `min_confidence` nếu symbol ít hoạt động

---

## Liên quan

- **Wiki**: `D:\Obsidian\MyVault\10_Projects\Nautilus_v2\wiki\v11-symbol-onboarding-pipeline.md`
- **Tests**: `tests/test_v11_exit_logic.py` (19), `tests/test_v11_backtester.py` (16)
- **Skill liên quan**: `/workflows`, `/architecture`

---
