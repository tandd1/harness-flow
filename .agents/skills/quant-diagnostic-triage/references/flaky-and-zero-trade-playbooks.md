# Zero-Trade Funnel & Flaky Test Diagnosis Playbook

## Zero-Trade Diagnostic Funnel (Check Upstream to Downstream)
1. **Indicator Warmup**: Verify indicator initialization / warmup bar count (`RollingWelfordState`, EMA/ATR windows) completes before blocking signals.
2. **Regime Classification**: Compare `is_trending` / HMM regime state counts against total bars; verify regime label normalization (`TRENDING_BULL` / `TRENDING_BEAR` vs legacy names).
3. **7-Step Filter / Gate Funnel (`module-b-strategy-core`)**: Inspect rejection counters per step (`step00..step06`: VWAP, Volume Delta, CVD, MTF alignment, Kill Switch, Confidence floor) via observability digest/logs rather than blindly disabling gates in production.
4. **Risk Gates (`module-e-risk-recon`)**: Inspect `risk_gate01..04` rejections (margin, drawdown, correlation, stale feed).

## Flaky Test Diagnosis Block (For `TRACE_WT<X>.md`)
```markdown
## Diagnosis Output
- Failing selector: <crate>::<test_function>
- Reproduction result: <e.g., failed 1 of 3 under parallel cargo clippy, passed 3/3 isolated>
- Failure class: <async_timing | redis_state_leak | db_state_leak | contract_mismatch | deterministic_bug>
- Root cause: <file>:<line> — <concise explanation>
- Fix applied: <bounded wait / isolation / logic fix>
- Verification commands: <exact command + exit code>
- Remaining risk: <any environmental caveat>
```
