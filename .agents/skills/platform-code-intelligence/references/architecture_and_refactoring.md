## Section: Source `platform-architecture`

# NautilusTrader V2 Architecture & State Machine SSOT

Tài liệu này cung cấp toàn bộ kiến thức chuẩn hóa về Kiến trúc Hệ thống NautilusTrader V2, luồng dữ liệu, máy trạng thái, và các nguyên tắc Single Source of Truth (SSOT) bắt buộc tuân thủ.

---

## 1. Quick Reference & Canonical Documents

- **State Machine SSOT**: [docs/STATE_MACHINE_DIAGRAM.md](../../../docs/STATE_MACHINE_DIAGRAM.md) — Toàn bộ các máy trạng thái vị thế, khớp lệnh, vi cấu trúc VP 6 vùng, chuỗi lọc Gate, và đối soát Reconciliation.
- **Architecture Flow SSOT**: [docs/ARCHITECTURE_FLOW_DIAGRAM.md](../../../docs/ARCHITECTURE_FLOW_DIAGRAM.md) — Luồng luân chuyển dữ liệu từ Binance WS/REST qua Shared Core, Dual Strategy, tới Database, Telegram, và Dashboard.

---

## 2. Ranh giới 4 Tầng SSOT Cốt Lõi (Mandatory Core Domains)

Khi phân tích, sửa lỗi hoặc phát triển, **tuyệt đối không suy diễn cục bộ trên các module vệ tinh**. Mọi thông tin cốt lõi bắt buộc phải xuất phát từ các nguồn SSOT sau:

### Tầng 1: Microstructure Core SSOT (`src/shared/microstructure/`)
* **Chủ thể sở hữu duy nhất**: `UnifiedMicrostructureEngine` (`src/shared/microstructure/unified_engine.py`).
* **Các thành phần con**:
  * `VolumeProfileEngine`: Tính toán POC, VAH, VAL, và 6 trạng thái `VolumeProfilePositionState`.
  * `ProspectiveOBIEngine`: Tính toán OBI đa tầng (L1, L5, Smooth OBI), độ dày tường giá (`wall_strength`), spread BPS.
  * `HawkesEngine`: Đo lường tần suất/cường độ luồng lệnh (order arrival rate & intensity ratio), rủi ro cụm lệnh (`cluster_risk`).
  * `DeltaProfileEngine` & `TradeFlowAccumulator`: Tính toán CVD lũy kế, vận tốc CVD (`cvd_velocity`), tỷ lệ phe chủ động (`aggression_ratio`), điểm hấp thụ (`absorption_score`).
* **Quy tắc cấm**: Cấm tạo hoặc duy trì các file analyzer riêng lẻ (như `orderflow_analyzer.py` cũ) trong các thư mục chiến lược. Mọi chiến lược (`v7_refactored`, `v11_portfolio`) đều phải trích xuất qua `microstructure.get_snapshot()`.

### Tầng 2: Exchange Fee & Cost SSOT (`src/shared/execution_costs/`)
* **Chủ thể sở hữu duy nhất**: `BinanceUSDMFeeProvider` (`src/shared/execution_costs/binance_usdm_fee_provider.py`).
* **Chức năng**:
  * Kết nối trực tiếp endpoint Binance Futures `GET /fapi/v1/commissionRate` để lấy Maker/Taker rate thực tế theo từng cặp tiền và cấp VIP của tài khoản.
  * Cung cấp số liệu cho `CostService` để tính toán hoa hồng (commission), funding rate và slippage thực tế.
* **Quy tắc cấm**: Cấm dùng hằng số phí tĩnh hoặc tự tạo class `FeeEngine` cô lập không kết nối với `BinanceUSDMFeeProvider`.

### Tầng 3: Position & Exit State Machine SSOT (`src/v11_portfolio/portfolio/exit_manager.py`)
* **Chủ thể sở hữu duy nhất**: `ExitManager` và bảng `public.canonical_position_state`.
* **Quy tắc thoát lệnh Dynamic Fee Breakeven**:
  * Phí 2 chiều (roundtrip): `roundtrip_fee = 2 * taker_fee` (VD: 0.10%).
  * Kích hoạt bảo vệ: Khi vị thế đạt `peak_pnl_pct >= max(0.40%, roundtrip_fee * 4.0)`.
  * Sàn khóa lợi nhuận: Kẹp Stop Loss tối thiểu `pnl_pct >= max(0.20%, roundtrip_fee * 2.0)` để đảm bảo Net PnL luôn dương sau khi trừ phí sàn.
* **Quy tắc cấm**: Cấm tự viết các điều kiện `is_breakeven_hit` hoặc `is_fee_shield_hit` tĩnh với các con số cố định như `<= 0.12%` hay `<= 0.10%` trong `telegram_reporter.py` hoặc `shadow_position_tracker.py`.

### Tầng 4: Trade Reporting & P/L SSOT (24h Sync) (`public.utif_trade_snapshot`)
* **Bảng dữ liệu chuẩn duy nhất**: `public.utif_trade_snapshot` trong PostgreSQL (`nautilus_trading_v2_clean`).
* **Cấu trúc Schema Chuẩn (Bắt buộc dùng đúng tên cột khi query DB)**:
  * `id` (BIGINT / BIGSERIAL PK) — **KHÔNG dùng `trade_id`** (nếu cần UUID/ID từ bot dùng `source_trade_id`).
  * `strategy_id` (VARCHAR) — `'V7'` hoặc `'V11'` — **KHÔNG dùng `client_id`**.
  * `net_pnl_usd` / `gross_pnl_usd` / `pnl_usd` (DOUBLE PRECISION) — **KHÔNG dùng `net_pnl`**.
  * `entry_time` / `exit_time` / `created_at` (TIMESTAMPTZ) — **KHÔNG dùng `updated_at`**.
  * `entry_price` / `exit_price` / `direction` (`'LONG'`/`'SHORT'`) / `exit_reason`.
* **Đồng bộ 24h**:
  * Cả Dashboard (`/api/v1/analytics/equity`) và Telegram Centralized Reporter (`scripts/centralized_tele_reporter.py`) đều truy vấn theo khung thời gian rolling 24 giờ (`exit_time >= NOW() - INTERVAL '24 hours'`).
  * Tiêu đề báo cáo Telegram định kỳ: `📊 Trading Audit Report (24h) - Period: Last 24 Hours`.
  * Phân loại lệnh thắng/thua: Lệnh chỉ được coi là `[WIN]` khi **Net PnL > 0** (sau khi trừ phí hoa hồng sàn).

---

## 3. Data & Execution Flow Summary

```
Binance WS/REST
      │
      ▼
TickFeeder / MTFAnalyzer
      │
      ▼
src/shared/microstructure/ (UnifiedMicrostructureEngine)
      │
      ├──> V7 Live Strategy (BNBUSDT) ──> Binance Execution ──┐
      │                                                        │
      └──> V11 Shadow Strategy (Multi-Asset) ──────────────────┤
                                                               │
                                                               ▼
                                                  public.utif_trade_snapshot (SSOT)
                                                               │
                                         ┌─────────────────────┴─────────────────────┐
                                         ▼                                           ▼
                            Centralized Telegram Reporter              Observability Dashboard API
                              (Rolling 24-Hour Report)                    (Rolling 24-Hour View)
```

---

## Section: Source `platform-refactoring-patterns`

# Refactoring Patterns

## Two-Layer Architecture

**Pattern**: Separate Analysis from Execution

```python
def on_bar(self, bar: Bar):
    if bar.bar_type == self.analysis_bar_type:  # 15m
        self._on_analysis_bar(bar)  # Update indicators, set bias
    elif bar.bar_type == self.execution_bar_type:  # 1m
        self._on_execution_bar(bar)  # Check filters, execute
```

**Benefits**:
- Analysis on higher timeframe (less noise)
- Execution on lower timeframe (precise entries)
- Clear separation of concerns

## Configuration Simplification

**Bad**: 60+ flat parameters
**Good**: Group by responsibility

```python
class MyStrategyConfig(StrategyConfig):
    # SIGNAL GENERATION
    trend_ema_period: int = 140
    adx_threshold: float = 35.0

    # RISK MANAGEMENT  
    risk_percentage: float = 0.01
    trailing_atr_dist: float = 3.0

    # ENTRY FILTERS
    use_volume_delta: bool = True
```

## Component Extraction

**Pattern**: Reusable helper classes

```python
class SignalGenerator:
    def generate_signal(self, bar, regime):
        # Pure signal logic, no trading
        return bias, reason
```

**Benefits**: Testable in isolation, reusable across strategies

## Eliminate Backtest/Live Branching

**Anti-pattern**:
```python
if self.config.backtest_mode:
    self.ema.update_raw(bar.close)
else:
    # Auto-registered
```

**Better**: Use auto-registration for both

**Last Updated**: 2026-03-03

---

## Section: Source `platform-smart-commits`

# Smart Commits

Turn the current working tree into one or more coherent commits, then push when the repository has a configured remote. This skill is for committing existing work. It must not become a feature-editing session.

## Core Rules

- Never edit product code or docs just to make a commit easier. If validation exposes a real blocker, report it and keep the working tree intact unless the user explicitly asks for a fix.
- Never stash, reset, checkout away, overwrite, or revert unrelated changes. In multi-agent repos, treat every existing change as intentional work unless the user explicitly asks otherwise.
- Preserve the user's requested boundary. If they say to leave a path, topic, or change set alone, do not stage it.
- Stage exact files or hunks intentionally. Avoid `git add .` unless the whole tree has been inspected and belongs in one commit group.
- Prefer conventional commit messages with a useful body explaining why the group belongs together.
- Push after committing when a remote/upstream exists. If n
<truncated 210 bytes>
   git remote -v
   git diff --stat
   git diff --cached --stat
   ```
2. Read enough representative diffs and files to understand intent. Include staged, unstaged, untracked, deleted, and renamed files.
3. Identify commit groups by product intent, not by file type:
   - foundational/configuration changes before dependent feature changes
   - source and directly coupled tests together when they prove one behavior
   - docs as a separate commit only when they are independently meaningful
   - generated artifacts only when they are part of the requested deliverable
4. Run appropriate quality gates before committing when code changed. Use the repo's own checks first. If checks are unavailable, expensive, or already known broken, record that in the final response.
5. Commit one group at a time:
   ```bash
   git add <specific files>
   git commit -m "<type>(<scope>): <subject>" -m "<body>"
   ```
6. After each commit, re-run `git status --porcelain=v1` and continue until all in-scope changes are committed.
7. Push:
   ```bash
   git push
   ```
   If the branch lacks an upstream, use `git push -u origin <branch>` only when the remote and branch name are clearly correct.

## Grouping Guidance

Good groups:

1. `refactor(auth): extract token validation helper`
2. `feat(users): add email verification endpoint`
3. `test(users): cover email verification flow`

Bad groups:

1. `chore: update files`
2. `docs: update docs and app code`
3. `test: update tests` when the tests prove multiple unrelated features

## Final Response

Report the commits created, push result, validation run, and any remaining out-of-scope or uncommitted files. If the tree is already clean when invoked, verify the latest relevant commit and say no new commit was needed.

The above content shows the entire, complete file contents of the requested file.

---
