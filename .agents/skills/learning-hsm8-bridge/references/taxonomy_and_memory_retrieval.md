## Section: Source `khuym-hsm8-lesson-taxonomy-linker`

# khuym-hsm8-lesson-taxonomy-linker

This skill enforces the taxonomy classification rules and relationship linking constraints for HSM8 lessons. It is executed during issue completion and dynamic seeding to structure flat lessons into a semantic knowledge graph.

## Taxonomy Categories

Every lesson must be classified into a **primary_category** and zero or more **secondary_categories** from the following 12 valid options (categorized into 7 logical clusters):

1.  **Infrastructure**: Docker, Redis, Postgres permission boundaries, Cloudflare tunnels, collector crashes, network timeouts, scheduler failures.
2.  **Data**: Bar data quality, missing candles, duplicate bars, timestamp mismatch, price healing fallback, feature store drift.
3.  **Code**: Repository query errors, swallow exceptions, adapter mapping mismatches, state persistence bugs, regression test issues, REST/WebSocket API endpoints.
4.  **Database / Schema**: DDL/DML boundaries, view definition errors, migration scripts, join duplicates.
5.  **Strategy / Trading**: Algorithmic entry/exit signals, trailing stop behaviors, regime classifiers, allocation sizes.
6.  **Risk / Safety**: Drawdown thresholds, exposure limits, live-mutation gates, candidate review restrictions, token & secret boundary leaks (Telegram/DB).
7.  **Product / Governance & Observability**: Dashboard API alignment, ADR tracking, UI/UX contracts, localization, Centralized Telegram Reporter, real-time telemetry, session PnL rolling sync, alert notifications.

---

## Relationship Link Types

Lessons are connected to each other using directed relationships defined in `harness.lesson_relationships`:

-   **`DUPLICATES`**: Two lessons describe the exact same root cause and fix.
-   **`RELATED_TO`**: Standard non-directional relationship link.
-   **`CAUSES`** / **`CAUSED_BY`**: A causal chain link.
-   **`MITIGATES`** / **`MITIGATED_BY`**: A fix or view that mitigates a failure pattern.
-   **`CONTRADICTS`**: Lessons with opposing or conflicting guidelines.
-   **`SUPERSEDES`** / **`SUPERSEDED_BY`**: Redirects old/expired lessons to a new version.
-   **`SUPPORTS`**: Confirms or strengthens the validity of another lesson.
-   **`REGRESSION_OF`**: Regression warnings.
-   **`DEPENDS_ON`** / **`DEPENDED_ON_by`**: Pre-requisite warnings.

---

## Decision Tree Classification Rules

Use the following keyword matching rules to auto-classify new lessons:

-   `infrastructure`: redis, docker, port, container, network, scheduler, queue, cron, daemon, server.
-   `data`: bar, candle, ohlcv, tick, stale, bar_source, stream, data_quality, feature, feature_store, timestamp.
-   `code`: vitest, mock, jest, state, zustand, component, frontend, prop, api, worker, code_bug, typo, logic, endpoint, rest_api, websocket, webhook.
-   `database`: schema, database, migration, view, grant, permission, readonly, table, sql, db_permission.
-   `strategy`: trailing_stop, atr, signal, regime, backtest, regime_detection, price_last_balance, trading_pattern.
-   `risk`: circuit_breaker, drawdown, kill_switch, risk_control, fail_closed, observe_only, no_live_mutation, boundary, bot_token, telegram_token_leak, secret_exposure, credential_boundary.
-   `product`: dashboard_contract, localization, product_ui, dashboard_i18n, adr, documentation, walkthrough, telegram, tele_reporter, telegram_bot, notification, alert, reporting, pnl_sync, session_stats, dashboard_api, sse, ws_feed, realtime_sync.

---

## Execution Command

Live Pure-Rust ledger export and Living Doct synchronization (`learning_loop_engine.rs`):
`D:\harness-flow\harness-rust.cmd --export-ledger` and `D:\harness-flow\harness-rust.cmd --sync --verify`
*(Stage 2b automated lesson pruning / trade recommendation flags `--prune-stale-lessons` and `--validate-trade-rec` are `Planned (WT-60A2)`.)*

---

## Section: Source `khuym-hsm8-contextual-memory-retriever`

# khuym-hsm8-contextual-memory-retriever

This skill defines the governance and contextual retrieval policies for the Harness H8 Engineering Memory (HSM8). It is automatically triggered during planning, code design, and issue completion reviews to ensure that the agent "remembers only what is still valid and applicable".

## Workflow & Suggestions

1. **Trigger Condition**: Automatically execute this skill when starting a new story design spec, analyzing file changes, or reviewing code implementation to fetch historical contexts.
2. **Parameters Extraction**: Identify affected components, files, and database tables from the current task description and git diff status.
3. **Execution Command**: JIT active lessons are automatically retrieved and injected from PostgreSQL `:5442` (`harness.lessons_learned`) during `D:\harness-flow\harness-rust.cmd --prepare-wt <WT-ID>`, and full read-only Markdown ledgers are exported via `D:\harness-flow\harness-rust.cmd --export-ledger`. *(Extended Stage 2b pruning/ranking CLI flags are `Planned (WT-60A2)`.)*
4. **Actionable Outputs Analysis**: Classify results into buckets and enforce constraints based on the risk lane of the current task.

## Retrieval Context Contract

Every query sent to the retriever must supply a validation payload matching the following JSON schema:

```json
{
  "query_mode": "current_decision",
  "calling_agent": "antigravity",
  "task_type": "implementation_plan_review",
  "current_phase": "C12C",
  "affected_components": ["dashboard_api", "db_permission_boundary"],
  "applies_to_files": ["crates/nautilus-rust-harness/src/learning_loop_engine.rs"],
  "applies_to_tables": ["harness.lessons_learned"],
  "max_depth": 2,
  "limit": 10
}
```

### Supported Query Modes

1.  **`current_decision`** (Default): Returns only lessons directly applicable to the current task. Active redirect constraints are enforced (superseded lessons are auto-redirected).
2.  **`reference_only`**: Returns all lessons (including deprecated, expired, or false lessons) for historical context and auditing.
3.  **`historical_warning`**: Prioritizes lessons classified as `Failure` or `watching`/`needs_review` states that affect the current components.
4.  **`regression_detection`**: Searches for lessons matching components that caused previous regressions or test failures.

---

## Validity Lifecycle Policy

The retriever dynamically filters and adjusts weights of retrieved lessons based on their `validity_status`:

| Validity Status | Retrieval Policy | Retrieval Weight Multiplier | Notes |
| :--- | :--- | :--- | :--- |
| **`active`** | Normal retrieval. | `1.0` | High-confidence guidance. |
| **`watching`** | Returned with warning badge. | `0.8` | New, unproven lesson (under verification). |
| **`needs_review`**| Returned with warning badge. | `0.5` | Target of drift warning or pending validation. |
| **`superseded`** | **Auto-redirects** to target ID. | — | Redirects to `superseded_by_lesson_id`. |
| **`deprecated`** | Filtered out by default. | `0.0` | Kept for audit logs only. |
| **`false_lesson`**| Filtered out by default. | `0.0` | Flagged as wrong or invalid. |
| **`expired`** | Filtered out by default. | `0.0` | validity timeframe passed. |

---

## Graph Traversal Rules

When exploring relationships from `harness.lesson_relationships` and `harness.concept_relationships`:
1.  **Directed traversal**: Edges are stored as directed pointers. The retriever must traverse both incoming (`←`) and outgoing (`→`) directions.
2.  **Inverse mapping**: Inverse relationship types must be derived at query time in code:
    - `supersedes` ↔ `superseded_by`
    - `parent_of` ↔ `child_of`
    - `causes` ↔ `caused_by`
    - `mitigates` ↔ `mitigated_by`
    - `depends_on` ↔ `depended_on_by`
3.  **Depth clamp**: Limit traversal depth to a maximum of `3` steps (default: `1`) to avoid infinite loops and context pollution.

---

## Conflict Resolution Policy

If two retrieved lessons conflict (e.g. `LSN-A` contradicts `LSN-B` or they target the same components with opposing guidance):
1.  **Supersession**: If `B` supersedes `A`, discard `A` and retrieve `B`.
2.  **Evidence score**: Prioritize the lesson with the higher `evidence_count` in the database.
3.  **Timestamp**: Prioritize the lesson with the most recent `last_validated_at` or `valid_from` timestamp.
4.  **Confidence level**: Prioritize lessons with higher `confidence_score` values.

---

## Audit & Snapshots Logging

Every retrieval operation must perform:
1.  **Snapshotting**: Save the calling agent's current state and parameter inputs to `harness.context_snapshots`.
2.  **Audit Logs**: Write to `harness.retrieval_audit_log` with the latency in milliseconds, list of returned lesson IDs, and the parameter JSON payload.

---

## Section: Source `ops-incident-postmortem`

# Incident Postmortem

Use this after the incident is fixed and verified.

## Template

```text
Incident:
Impact:
Root Cause:
Detection:
Resolution:
Verification:
Missed Signals:
Preventive Actions:
New Skill Needed:
New Hook Needed:
Follow-up Issue:
```

## Rules

- Keep the postmortem blameless and specific.
- Link to the trace under `docs/Traces/`.
- Promote repeated patterns into a guard, skill, or playbook.
- Record frictions with the allowed Harness taxonomy only.

## Completion

If a preventive action is code or process work, create a GitHub issue and story instead of editing AGENTS.md directly.

---
