---
name: quant-strategy-engine
version: "1.0.0"
description: >-
  USE WHEN: Implementing or modifying strategy actors, bar aggregation, indicator math, trailing stops, or order execution in module-b-strategy-core or v7/v11 engines.
  SKIP WHEN: Non-strategy infrastructure, telemetry UI, or database migration tasks.
---

# Quant Strategy Engine & Nautilus API (`quant-strategy-engine`)

## Overview
NautilusTrader and R7 platform development: bar aggregation, custom indicators, trailing stops, order execution, actor lifecycle, and logger API compliance.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `platform-nautilus-api`
- `platform-using-nautilus-platform`
- `platform-nautilus-logger-guard`

---

## Section: Source `platform-nautilus-api`

# Nautilus API

Use this as a compact routing layer. Prefer existing project examples and targeted source reads for exact local patterns.

## Workflow

1. Identify the API surface: bars, indicators, event handlers, orders, stops, logging, or lifecycle hooks.
2. Check readiness and lifecycle assumptions before recommending indicator or order logic.
3. Match existing strategy/actor patterns in the repo before introducing a new pattern.
4. When editing `self.log.*` calls, also use `platform-nautilus-logger-guard`.
5. For runtime-affecting strategy changes, follow Harness and ops-targeted-test-selector guidance.

## References

Read `references/full-guide.md` only when the task needs concrete NautilusTrader code examples, detailed API compatibility notes, or longer pattern comparisons.

The above content shows the entire, complete file contents of the requested file.

---

## Section: Source `platform-using-nautilus-platform`

# Nautilus Platform Developer Skill

This skill guides AI Agents developing quant strategies, policy rules, and capability plugins on the Nautilus V2 platform. It ensures all implementations adhere to core platform invariants and leverage the frozen R7 Kernel and Nautilus SDK v1.0.

---

## 1. Quick-Start Workflow

When developing or modifying code on the platform:
1. **Import SDK Tools**: Always import decorators from `src.nautilus_sdk.strategy.decorators` rather than building raw DB writes.
2. **Access Context**: Retrieve the platform context via `self.context` inside actors. If `self.context = None`, execute safely in dry-run mode.
3. **Register Telemetry**: Record events (`record_signal_decision`, `record_trade_event`, `record_exit_decision`) dynamically. 
4. **Enforce Policy**: Enforce guards on actions via `strategy_policy_guard` (using `observe_only=True` for strategies to prevent live-trading blockage).

---

## 2. Core Constraints (DO NOT VIOLATE)

* **Constraint #1**: Strategies must NEVER access PostgreSQL or Redis directly. Use the Strategy SDK.
* **Constraint #2**: Telemetry logs are asynchronous by default (`NORMAL` priority). Never block the hot execution thread.
* **Constraint #3**: Always query or modify the database using `run_id` tags during integration verification.

---

## 3. Platform References

For deep architectural design and playbooks, read:
- **[PLATFORM_INVARIANTS.md](file:///d:/nautilus-v2/.agents/skills/platform-using-nautilus-platform/references/PLATFORM_INVARIANTS.md)**: The 10 core immutable platform rules.
- **[ARCHITECTURE.md](file:///d:/nautilus-v2/.agents/skills/platform-using-nautilus-platform/references/ARCHITECTURE.md)**: Kernel, OS Services, and SDK layers.
- **[SDK_PLAYBOOK.md](file:///d:/nautilus-v2/.agents/skills/platform-using-nautilus-platform/references/SDK_PLAYBOOK.md)**: Practical code decorator examples.
- **[STRATEGY_GUIDE.md](file:///d:/nautilus-v2/.agents/skills/platform-using-nautilus-platform/references/STRATEGY_GUIDE.md)**: Sizing, approvals, and exits rules.
- **[CAPABILITY_GUIDE.md](file:///d:/nautilus-v2/.agents/skills/platform-using-nautilus-platform/references/CAPABILITY_GUIDE.md)**: Creating plugins and OS capabilities.
- **[POLICY_GUIDE.md](file:///d:/nautilus-v2/.agents/skills/platform-using-nautilus-platform/references/POLICY_GUIDE.md)**: Sandbox vs Observe-only policy validations.
- **[OBSERVABILITY_GUIDE.md](file:///d:/nautilus-v2/.agents/skills/platform-using-nautilus-platform/references/OBSERVABILITY_GUIDE.md)**: Metric tracking and async workers.
- **[TESTING_GUIDE.md](file:///d:/nautilus-v2/.agents/skills/platform-using-nautilus-platform/references/TESTING_GUIDE.md)**: Mock setups and Fake context.

The above content shows the entire, complete file contents of the requested file.

---

## Section: Source `platform-nautilus-logger-guard`

# Nautilus Logger Guard

Nautilus `self.log` is not Python's standard logging logger. Do not pass interpolation arguments.

## Bad

```python
self.log.info("Order %s", order_id)
self.log.warning("Failed %s: %s", symbol, exc)
```

## Good

```python
self.log.info(f"Order {order_id}")
self.log.warning(f"Failed {symbol}: {exc}")
```

## Guard Command

```powershell
python tools/guards/check_nautilus_logger.py src/v11_portfolio/nautilus_adapter.py
```

Run this after editing Nautilus Actor/Strategy files with `self.log`.

---
