---
name: platform-code-intelligence
description: Codebase intelligence: CodeGraph navigation, Graphify relationships, refactoring patterns, and smart commit management.
---

# Codebase Intelligence & Knowledge Graph (`platform-code-intelligence`)

## Overview
Codebase architecture exploration via CodeGraph AST navigation, Graphify persistent relationships, proven refactoring patterns, atomic git commits, and Obsidian wiki querying.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `platform-architecture`
- `platform-refactoring-patterns`
- `platform-smart-commits`
- `platform-gkg`
- `platform-wiki-query`
- `platform-wiki-ingest`
- `platform-xia`

---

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

## Section: Source `platform-gkg`

# gkg

If `.khuym/onboarding.json` is missing or stale for the current repo, stop and invoke `khuym:khuym-using` first.

## Start With The Repo Scout

Do not start with `which gkg` or any imagined `gkg <subcommand>` discovery flow.

Run:

```bash
node .codex/khuym_status.mjs --json
```

Use the scout output as the source of truth for this repo:

- `gkg_readiness.supported_repo = false`: do not force gkg; use the fallback section below.
- `gkg_readiness.server_reachable = false`: gkg is not ready for query work yet.
- `gkg_readiness.project_indexed = false`: do not pretend MCP discovery is ready. Hand back to `khuym:khuym-using` readiness or follow the scout's `recommended_action`.
- If readiness is green, use MCP tools for discovery. Do not switch back to a CLI-shaped discovery workflow.

In this repo, readiness is exposed through the scout. Treat that as the normal operator path.

## What Is Reliable Here

use platform-gkg as a discovery accelerator, not as a replacement for reading files.

Strong, normal-path tools in this repo:

- `list_projects`
- `index_project`
- `repo_map`
- `search_codebase_definitions`
- `read_definitions`

Helper-only tool:

- `import_usage`

Non-core, lower-confidence tools:

- `get_references`
- `get_definition`

The practical rule is simple: use `repo_map` plus `search_codebase_definitions` plus `read_definitions` first, then fall back to local inspection whenever symbol-linking looks thin or suspicious.

## Primary Discovery Path

Use this path by default during Khuym planning and other codebase discovery work.

### 1. `repo_map`

Use first for unfamiliar areas. It is the best starting point for a compact architecture snapshot.

Use it to answer:

- which directories and files matter for this feature
- which files expose the main definitions in a target area
- how the local repo slice is shaped before deeper reads

When discovery is being written down for planning, save the result or summary to `history/<feature>/discovery.md` under `## Architecture Snapshot`.

### 2. `search_codebase_definitions`

Use next to find candidate symbols, classes, functions, constants, or handlers related to the feature.

Good uses:

- find auth entry points
- find route handlers
- find data access helpers
- find existing naming and pattern anchors before proposing a new approach

Keep search terms concrete and code-shaped. Prefer symbol names or narrow domain phrases over prose.

### 3. `read_definitions`

Use immediately after `search_codebase_definitions` to read the strongest matches in full.

This is the main evidence-gathering step. It is usually better than hopping file-to-file manually because it keeps discovery centered on actual definitions instead of filenames alone.

When planning writes formal discovery output, summarize the findings in `history/<feature>/discovery.md` under `## Existing Patterns`.

## Tool Guidance

### `list_projects`

Use as a light sanity check when the scout says gkg should work and you want to confirm the repo is present in the index.

Do not treat this as the primary readiness check. The scout comes first.

### `index_project`

Use to refresh an indexed project when the index is stale or after significant repo changes.

Do not use this as the first response to `project_indexed = false` in the scout unless the surrounding readiness workflow explicitly called for it. In this repo, first-time indexing is surfaced by the scout and typically handled by the scout's recommended action.

### `import_usage`

Use only as a helper for importer discovery.

Good uses:

- find who imports a package or module
- check whether a dependency is used broadly or only in one slice
- identify a likely entry file after a package-level search

Do not use it as a general substitute for `repo_map` or `search_codebase_definitions`.

### `get_references`

Treat as non-core and low-confidence in this repo.

Use it only when:

- you already know the exact definition to inspect
- you want a quick inbound-usage hint
- you are prepared to verify the answer with local file reads or `rg`

If it misses callers, gives a thin set, or returns ambiguous results, fall back immediately to `rg -n "<symbol>"` and nearby file inspection.

### `get_definition`

Treat as non-core and low-confidence in this repo.

Use it only as a quick jump helper from a known call site to a likely definition. Always confirm with `read_definitions` or a direct file read before relying on it.

If it cannot resolve the symbol cleanly, do not fight it. Fall back to `search_codebase_definitions`, `read_definitions`, and `rg`.

## Khuym Workflow Fit

Use this skill mainly during `khuym:khuym-planning` discovery work.

- `repo_map` feeds the architecture snapshot.
- `search_codebase_definitions` plus `read_definitions` feed the existing-pattern evidence.
- `import_usage` can help confirm importer spread when that matters to the approach.
- `get_references` and `get_definition` are optional spot tools, not the backbone of the workflow.

If planning is producing `history/<feature>/discovery.md`, keep the saved output concise and evidence-based:

- `## Architecture Snapshot`
- `## Existing Patterns`
- `## Dependency Notes` when importer or caller evidence materially affects the plan

Do not dump raw tool output when a short grounded summary will do.

## Practical Fallback Without gkg

If the scout says gkg is unsupported or not ready, use local inspection with `rg`.

Useful fallbacks:

- file inventory: `rg --files`
- narrow slice inventory: `rg --files | rg 'auth|router|db|queue'`
- symbol search: `rg -n "MySymbol|myFunction|authMiddleware" .`
- importer search: `rg -n "^import .*from ['\"].*target|require\\(.*target" .`
- definition search: `rg -n "export (async )?function|class |const .*=" .`

Then read the relevant files directly.

If planning is writing discovery output, note the fallback plainly in `history/<feature>/discovery.md`, for example:

> gkg was unavailable or not ready for this repo/session, so discovery used `rg` and direct file inspection.

## Guardrails

- Do not describe the workflow as `gkg repo_map`, `gkg search`, `gkg deps`, or `gkg context`. Those are not the discovery interface this repo relies on.
- Do not skip the scout-based readiness check.
- Do not let symbol-linking tools outrank direct file evidence.
- Do not use `import_usage` as a general architecture mapper.
- Do not rely on `get_references` or `get_definition` without a fallback plan.
- Do not skip reading the actual files before code changes.

---

## Section: Source `platform-wiki-query`

# Wiki Query Skill

Search Obsidian wiki trước khi đọc code hoặc fetch web.

**Trigger khi:**
- User hỏi về concept, thuật toán, chiến lược
- Trước khi research topic mới
- "Tại sao X", "X hoạt động thế nào", "best practice Y"

---

## Quy Trình

### 1. Search wiki (Obsidian)

```bash
scripts/qmd.cmd search "từ khóa"
```

### 2. Search docs repo (nếu wiki không có)

```bash
scripts/qmd.cmd search "từ khóa" --collection nautilus-docs
```

### 3. Đánh giá và trả lời

| Kết quả | Hành động |
|---------|-----------|
| Score > 40%, nội dung relevant | Đọc wiki page → trả lời có trích dẫn |
| Score thấp / không có | Báo "Wiki chưa có" → hỏi có tạo mới không |
| Cần web research | Jina Reader → `/platform-wiki-ingest` sau khi xong |

Luôn trích dẫn: *"Theo [[wiki/ten-trang]]..."*

---

## Cheat Sheet — Wiki Pages Hiện Có

| Muốn biết về | Search term | Wiki page |
|-------------|-------------|-----------|
| V7 strategy, filter chain, params | "hybrid v7 filter chain" | `strategy-hybrid-v7-core` |
| V8 MR logic, backtest results | "mean reversion choppy bracket" | `strategy-hybrid-v8-architecture` |
| State machine, on_bar pipeline | "on_bar gate kill switch" | `strategy-state-machine` |
| Entry/exit order, warmup | "entry exit flow warmup" | `strategy-entry-exit-flow` |
| MR signal quality filters | "bollinger obi taker ratio" | `strategy-hybrid-v8-mean-reversion` |
| HMM implementation, params | "hmm expanding window" | `regime-hmm-detection` |
| HMM lessons, what failed | "hmm multi-state rejected" | `research-hmm-regime-lessons` |
| Risk layers, circuit breaker | "circuit breaker daily loss" | `risk-5-layer-system` |
| NautilusTrader, Holy Trinity | "nautilus event-driven timescale" | `infra-nautilus-architecture` |

---

## Jina Reader (khi cần web)

```
# Free tier (không cần key):
WebFetch: https://r.jina.ai/<url>

# Có key (rate limit cao hơn):
WebFetch: https://r.jina.ai/<url>  +  Authorization: Bearer <settings.jina_api_key>
```

**KHÔNG** dùng WebFetch trực tiếp vào HTML page.
**SAU** khi research → dùng `/platform-wiki-ingest` để persist vào wiki.

---

## Token Savings

| Cũ | Mới | Tiết kiệm |
|----|-----|-----------|
| Read 5 files ~5k tokens | `qmd search` → 1 wiki page ~500t | ~90% |
| Grep codebase | QMD BM25 search | ~80% |
| WebFetch HTML page | Jina Reader → clean MD | ~70% |

---

## Section: Source `platform-wiki-ingest`

# Wiki Ingest Skill

Ingest tài liệu mới vào Nautilus V2 LLM-Wiki (Obsidian + QMD).

**Trigger khi:**
- User paste URL và muốn lưu vào wiki
- User nói "lưu vào wiki", "ingest", "đọc bài này vào wiki"
- Sau khi research xong, muốn persist knowledge

---

## Bước 0: Lấy nội dung

**URL web** → Jina Reader (KHÔNG WebFetch trực tiếp vào HTML):

```
# Không có API key (free, ~10 req/min):
WebFetch: https://r.jina.ai/<url>

# Có API key (rate limit cao hơn):
The above content does NOT show the entire file contents. If you need to view any lines of the file which were not shown to complete your task, call this tool again to view those lines.

---

## Section: Source `platform-xia`

# Xia

Xia is the anti-reinvention scout. Use it before unfamiliar, ambiguous, version-sensitive, or high-risk implementation work when a research brief should come before planning or code.

## Hard Gate

Do not write code or edit files until the research brief is complete, unless the user explicitly waives research or directly asks for immediate implementation.

If two viable paths differ materially in behavior, risk, or migration cost, finish the brief and ask one targeted question instead of guessing.

## Depth

- `Quick`: low-risk questions with an obvious local seam.
- `Standard`: default; map repo, search local reuse, check upstream patterns, check current official docs.
- `Deep`: cross-cutting, version-sensitive, or architecture-heavy work.

If unsure, use `Standard`.

## Required Flow

1. Confirm whether research was waived.
2. Read repo contracts and map the stack from real artifacts.
3. Search locally for existing functionality and extension points.
4. Check upstream patterns only after local evidence is clear.
5. Check current official docs with version awareness.
6. Return a concise research brief using `references/research-brief-template.md`.

Load `references/xia-protocol.md` for stack-ledger guidance, local reuse targets, DeepWiki/Exa roles, recommendation rules, follow-up question criteria, and red flags.

## Evidence Labels

Every non-trivial claim in the brief must be labeled:

- `Local` for findings from this repository
- `Upstream` for public GitHub repository patterns
- `Docs` for official documentation
- `Inference` for conclusions drawn from evidence

Do not blur these categories.

## Recommendation Rule

Choose the lightest credible path:

1. Reuse existing local functionality.
2. Use built-in framework or library capabilities that fit the repo version.
3. Adapt an upstream pattern that fits the repo.
4. Build from scratch only when the other options are insufficient.

Explain why the chosen path beats the next-best alternative.

## Reference Files

| File | When to Load |
|---|---|
| `references/xia-protocol.md` | Detailed research flow, tool roles, guardrails |
| `references/research-brief-template.md` | Required brief structure |
| `references/pressure-scenarios.md` | RED/GREEN validation scenarios |

---
