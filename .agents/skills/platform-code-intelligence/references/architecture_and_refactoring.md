## Section: Source `platform-architecture`

# NautilusTrader V2 Architecture & State Machine SSOT

Tài liệu này cung cấp toàn bộ kiến thức chuẩn hóa về Kiến trúc Hệ thống NautilusTrader V2, luồng dữ liệu, máy trạng thái, và các nguyên tắc Single Source of Truth (SSOT) bắt buộc tuân thủ.

---

## 1. Quick Reference & Canonical Documents

- **Master Living Architecture Atlas SSOT**: [docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md](../../../../docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md) — Bản đồ kiến trúc 6 trụ cột, máy trạng thái, và ranh giới SSOT toàn workspace.
- **Canonical Harness Flow SSOT**: [harness/FLOW.md](../../../../harness/FLOW.md) — Luồng vòng đời Pure-Rust 2PC, C3 Arbiter, và đối soát chứng từ.

---

## 2. Ranh giới 4 Tầng SSOT Cốt Lõi (Mandatory Core Domains)

Khi phân tích, sửa lỗi hoặc phát triển, **tuyệt đối không suy diễn cục bộ trên các module vệ tinh**. Mọi thông tin cốt lõi bắt buộc phải xuất phát từ các nguồn SSOT sau:

### Tầng 1: Microstructure Core SSOT (`crates/module-a-data-plane/`)
* **Chủ thể sở hữu duy nhất**: Pure-Rust Data Plane & Microstructure Engine trong `D:\nautilus-rust-v2\crates\module-a-data-plane\` (kế thừa `@python_origin` read-only từ `D:\nautilus-v2`).
* **Các thành phần con**:
  * `VolumeProfileEngine`: Tính toán POC, VAH, VAL, và 6 trạng thái `VolumeProfilePositionState`.
  * `ProspectiveOBIEngine`: Tính toán OBI đa tầng (L1, L5, Smooth OBI), độ dày tường giá (`wall_strength`), spread BPS.
  * `HawkesEngine`: Đo lường tần suất/cường độ luồng lệnh (order arrival rate & intensity ratio), rủi ro cụm lệnh (`cluster_risk`).
  * `DeltaProfileEngine` & `TradeFlowAccumulator`: Tính toán CVD lũy kế, vận tốc CVD (`cvd_velocity`), tỷ lệ phe chủ động (`aggression_ratio`), điểm hấp thụ (`absorption_score`).
* **Quy tắc cấm**: Cấm tạo bộ phân tích trùng lặp trong crate chiến lược. Mọi chiến lược trong `crates/module-b-strategy-core/` đều đọc snapshot chuẩn từ `crates/common-icd/`.

### Tầng 2: Exchange Fee & Cost SSOT (`crates/module-e-risk-recon/`)
* **Chủ thể sở hữu duy nhất**: Pure-Rust Fee & Cost Provider trong `crates/module-e-risk-recon/`.
* **Chức năng**:
  * Đồng bộ Maker/Taker rate thực tế theo từng cặp tiền và cấp VIP của tài khoản, cung cấp cho Risk & Cost Engine để tính hoa hồng, funding rate và slippage.
* **Quy tắc cấm**: Cấm dùng hằng số phí tĩnh hoặc tự tạo struct `FeeEngine` cô lập ngoài `crates/module-e-risk-recon/`.

### Tầng 3: Position & Exit State Machine SSOT (`crates/module-b-strategy-core/`)
* **Chủ thể sở hữu duy nhất**: Pure-Rust Exit Manager trong `crates/module-b-strategy-core/` và bảng `public.canonical_position_state` (PostgreSQL `:5442`).
* **Quy tắc thoát lệnh Dynamic Fee Breakeven**:
  * Phí 2 chiều (roundtrip): `roundtrip_fee = 2 * taker_fee` (VD: 0.10%).
  * Kích hoạt bảo vệ: Khi vị thế đạt `peak_pnl_pct >= max(0.40%, roundtrip_fee * 4.0)`.
  * Sàn khóa lợi nhuận: Kẹp Stop Loss tối thiểu `pnl_pct >= max(0.20%, roundtrip_fee * 2.0)` để đảm bảo Net PnL luôn dương sau khi trừ phí sàn.
* **Quy tắc cấm**: Cấm tự viết các điều kiện `is_breakeven_hit` hoặc `is_fee_shield_hit` tĩnh trong telemetry hoặc shadow tracker.

### Tầng 4: Trade Reporting & P/L SSOT (24h Sync) (`public.utif_trade_snapshot`)
* **Bảng dữ liệu chuẩn duy nhất**: `public.utif_trade_snapshot` trong PostgreSQL `:5442` (`nautilus_trading_v2_clean`).
* **Cấu trúc Schema Chuẩn (Bắt buộc dùng đúng tên cột khi query DB)**:
  * `id` (BIGINT / BIGSERIAL PK) — **KHÔNG dùng `trade_id`** (nếu cần UUID/ID từ bot dùng `source_trade_id`).
  * `strategy_id` (VARCHAR) — `'V7'` hoặc `'V11'` — **KHÔNG dùng `client_id`**.
  * `net_pnl_usd` / `gross_pnl_usd` / `pnl_usd` (DOUBLE PRECISION) — **KHÔNG dùng `net_pnl`**.
  * `entry_time` / `exit_time` / `created_at` (TIMESTAMPTZ) — **KHÔNG dùng `updated_at`**.
  * `entry_price` / `exit_price` / `direction` (`'LONG'`/`'SHORT'`) / `exit_reason`.
* **Đồng bộ 24h**:
  * Cả Telemetry Dashboard API và Telegram Reporter (`crates/module-d-telemetry/`) đều truy vấn theo khung thời gian rolling 24 giờ (`exit_time >= NOW() - INTERVAL '24 hours'`).
  * Tiêu đề báo cáo Telegram định kỳ: `📊 Trading Audit Report (24h) - Period: Last 24 Hours`.
  * Phân loại lệnh thắng/thua: Lệnh chỉ được coi là `[WIN]` khi **Net PnL > 0** (sau khi trừ phí hoa hồng sàn).

---

## 3. Data & Execution Flow Summary

```
Binance WS/REST
      │
      ▼
crates/module-a-data-plane/ (TickFeeder & Microstructure SSOT)
      │
      ├──> crates/module-b-strategy-core/ (Strategy & Exit FSM) ──> crates/module-e-risk-recon/ ──┐
      │                                                                                            │
      └──> crates/module-c-learning-loop/ (Closed-Loop Evaluation) ────────────────────────────────┤
                                                                                                   ▼
                                                                      public.utif_trade_snapshot (PG :5442)
                                                                                                   │
                                                                                                   ▼
                                                                      crates/module-d-telemetry/ (Dashboard & Alerts)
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
