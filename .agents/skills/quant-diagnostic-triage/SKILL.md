---
name: quant-diagnostic-triage
version: "2.0.0"
description: >-
  USE WHEN: Debugging zero-trade anomalies, regime filter drift, flaky tests, or systematic execution blockers in trading engines.
  SKIP WHEN: Routine green-field feature coding with passing tests and no live/backtest anomalies.
---

# Quant Diagnostic Triage & Test Debugging (`quant-diagnostic-triage`)

## 1. Systematic 5-Step Triage Loop (Never Guess)
1. **Classify**: `[BUILD | TEST | RUNTIME | INTEGRATION | BLOCKER] in <component>: <symptom>`.
2. **Reproduce**: Rerun the smallest failing selector (`cargo test -p <crate> -- <test_name> -- --nocapture`) twice to distinguish deterministic vs flaky failures.
3. **Diagnose**:
   - Inspect minimal failing slice + recent changes (`git log --oneline -15`, `git diff HEAD~2 -- <file>`).
   - Check CodeGraph/Graphify callers/callees and locked `SPEC_*.md` decisions.
   - Write an explicit root-cause sentence before editing: `Root cause: <file>:<line> — <what is wrong and why>`.
4. **Fix & Verify**:
   - Apply smallest canonical-owner fix (never mutate pre-existing test assertions to mask a bug; obey the 1-Fail Rule).
   - Rerun failing test + adjacent regression suite (`-- --test-threads=1` for timing/RwLock SLA tests under CPU contention).
5. **Report & Learn**: Record root cause, fix summary, verification command output, and any `L-XXX` lesson candidate in `TRACE_WT<X>.md`.

## 2. Flaky Test Failure Classes
| Class | Signal | Canonical Fix |
| :--- | :--- | :--- |
| `async_timing` / CPU jitter | Intermittent SLA/timeout failures under parallel compile | Bounded wait helpers; run latency SLA tests with `--test-threads=1` on idle CPU |
| `redis_state_leak` | Cross-test key contamination | Namespace keys with unique `test_run_id` + cleanup |
| `db_state_leak` | PK conflict / stale test rows | Transaction rollback or unique `test_run_id` isolation |
| `contract_mismatch` | JSON/API field drift | Consumer-driven contract tests against real producer DTOs |
| `deterministic_bug` | Fails every run | Root-cause fix at canonical owner |

## 3. Deep Reference
- Zero-trade diagnostic funnel (`signal_gen -> regime -> filters`) and diagnosis output template: [`references/flaky-and-zero-trade-playbooks.md`](references/flaky-and-zero-trade-playbooks.md).
