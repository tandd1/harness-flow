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

### 1. Query CodeGraph & Graphify Knowledge Graph (Primary SSOT)

```powershell
codegraph explore "<symbol or architecture question>"
graphify query "<concept or dependency path>"
```

### 2. Inspect Local Docs & Architecture Atlas (Fallback)

```powershell
Select-String -Path "docs\architecture\*.md" -Pattern "<keyword>"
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
| Read 5 files ~5k tokens | `codegraph explore` / `graphify query` -> 1 focused summary ~500t | ~90% |
| Blind grep codebase | Indexed AST & Graphify traversal | ~80% |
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