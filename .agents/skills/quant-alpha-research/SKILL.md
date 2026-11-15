---
name: quant-alpha-research
version: "1.0.0"
description: >-
  USE WHEN: Formulating quantitative alpha hypotheses, authoring research specifications, or analyzing on-chain market flows.
  SKIP WHEN: Infrastructure plumbing or governance tooling without quantitative alpha modeling.
---

# Quant Alpha Research & Market Intelligence (`quant-alpha-research`)

## Overview
Systematic transformation of trading concepts, alpha hypotheses, on-chain flows, and whale behaviors into rigorous research specifications and risk models.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `quant-brainstorm-to-spec`
- `quant-trading-expert`
- `quant-onchain-analyst`

---

## Section: Source `quant-brainstorm-to-spec`

# Quant Brainstorm To Spec

Use this to convert ideas into testable research, not implementation.

## Output Format

```text
Hypothesis:
Expected Edge:
Required Data:
Data Contract Impact:
Feature Definition:
Leakage Risk:
Backtest Method:
OOS Method:
Acceptance Criteria:
Failure Criteria:
Kill Switch:
Rollback:
Next Experiment:
```

## Rules

- Do not write production code from a brainstorm.
- Treat the output as a pre-implementation artifact. Stop after the brainstorm/spec unless the user explicitly approves implementation.
- Approval must be explicit (`approved`, `chốt`, `triển khai`, `implement theo spec này`, or equivalent). Silence or inferred intent is not approval.
- If the user asks for both spec and implementation in one request for normal/high-risk work, produce the spec first and ask for approval before coding.
- First define what evidence would falsify the idea.
- Separate alpha signal, execution filter, risk overlay, and observability.
- Call out data availability and timestamp alignment explicitly.
- For new tables, columns, datasets, or features, require a Data Catalog contract path, tier, owner, source, consumers, safe-to-drop status, rollback expectation, and Source -> Table.Column -> Feature -> Consumer -> Strategy -> Trade -> PnL lineage.
- Prefer small experiments with clear OOS checks.

---

## Section: Source `quant-trading-expert`

# Quant Trading Expert

Use this as a compact routing layer. Keep the first pass concise and task-specific.

## Workflow

1. Classify the request: idea critique, research design, backtest review, risk review, portfolio construction, or implementation guidance.
2. Identify the market, horizon, data assumptions, and success metric before recommending action.
3. Call out leakage, overfitting, costs/slippage, regime dependence, capacity, and kill-switch requirements when relevant.
4. If the user wants a testable research plan, prefer the `quant-brainstorm-to-spec` skill.
5. If code or runtime changes are requested, follow repo workflow gates before editing.

## References

Read `references/full-guide.md` only when a deep quant checklist, detailed validation framework, risk model guidance, or concrete backtest/optimization example is needed. For narrow questions, answer from this router plus local project context.

---

## Section: Source `quant-onchain-analyst`

# Onchain Analyst

Use this as a compact routing layer. Keep outputs focused on decision usefulness and data reliability.

## Workflow

1. Identify chain, asset, timeframe, entities, and required data source.
2. Separate raw activity from entity-adjusted signals where possible.
3. Check for exchange wallets, contract migrations, bridge flows, airdrops, wash activity, and survivorship/entity-label bias.
4. Translate signals into trading relevance only when there is a plausible timing, liquidity, and risk-control path.
5. For implementation or pipeline changes, follow the repo workflow and data-governance gates.

## References

Read `references/full-guide.md` only when the task needs detailed metric taxonomies, whale-tracking heuristics, DeFi-specific interpretation, or longer analytical examples.

---
