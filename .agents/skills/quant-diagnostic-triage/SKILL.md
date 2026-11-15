---
name: quant-diagnostic-triage
version: "1.0.0"
description: >-
  USE WHEN: Debugging zero-trade anomalies, regime filter drift, flaky tests, or systematic execution blockers in V7/V11 trading engines.
  SKIP WHEN: Routine green-field feature coding with passing tests and no live/backtest anomalies.
---

# Quant Diagnostic Triage & Test Debugging (`quant-diagnostic-triage`)

## Overview
Systematic root-cause debugging for live execution blockers, zero-trade anomalies in HybridV7/V11, regime filter misalignments, build breaks, and flaky test stabilization.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `quant-debug-zero-trades`
- `ops-debugging`
- `ops-flaky-test-analyzer`

---

## Section: Source `quant-debug-zero-trades`

# Debug: 0 Trades in Live Mode

Khi chiến lược chạy backtest_mode=False nhưng không tạo ra giao dịch nào.

---

## Quick Diagnosis (3 bước)

### Bước 1 — Đếm signal_generator calls

```python
bar_count = [0]
orig = strategy.signal_generator.generate_signal
def spy(bar, regime):
    bar_count[0] += 1
    return orig(bar, regime)
strategy.signal_generator.generate_signal = spy
# Sau engine.run():
print(f"signal_gen calls: {bar_count[0]} / {len(bars)} bars")
```

**Kết quả:**
- `calls ≈ len(bars)` → signal generator chạy đủ → vấn đề ở regime/filter
- `calls << len(bars)` → `indicators_initialized()` blocking → **Adaptive EMA bug** (xem Bug #1)

---

### Bước 2 — Đếm regime.is_trending bars

```python
trending_seen = [0]
orig = strategy.signal_generator.generate_signal
def spy(bar, regime):
    if regime and regime.is_tr
<truncated 3278 bytes>
:   │     ├── use_oi_filter (disabled by default)
  │     ├── use_volume_delta: rolling_delta < 0 → block LONG
  │     └── use_vwap_filter: price <= vwap → block LONG
  ├── CVD filter (use_cvd_filter)
  └── MTF alignment (use_mtf_alignment, weight=0 → skip nếu no Redis)
```

**Disable filters để test**:
```python
config = HybridV7RefactoredConfig(
    ...
    use_vwap_filter=False,
    use_volume_delta=False,
    use_cvd_filter=False,
    use_mtf_alignment=False,
    use_kill_switch=False,
)
```

---

## backtest_mode=True vs False

| Mode | Signal path | Regime check |
|------|-------------|--------------|
| `backtest_mode=True` | Simplified: ADX + EMA only | ❌ Không check `is_trending` |
| `backtest_mode=False` | Full: regime engine required | ✅ `is_trending=True` required |

Nếu `backtest_mode=True` cho trades nhưng `False` không → vấn đề ở regime detection (Bug #2).

---

## Validation Script

Chạy nhanh để test một window:

```bash
python scripts/validate_holy_trinity.py --windows 10 --adx-threshold 25
```

Kết quả bình thường (sau khi fix adaptive EMA):
- W10: ~30 trades (no filters) | ~15 trades (VWAP+VolDelta) | ~8 trades (+CVD)

---

## Related Files

- `src/strategies/hybrid_v7_refactored.py` — `_init_signal_generator()`, `_on_analysis_bar()`
- `src/strategies/components/signal/signal_generator.py` — `update_adaptive_parameters()`, `indicators_initialized()`
- `src/core/regime/engine.py` — `_aggregate_regimes()`, `_apply_transition()`
- `src/core/regime/detectors/lr_channel.py` — naming: "UPTREND"/"DOWNTREND"
- `src/core/regime/base.py` — `is_trending = "TRENDING" in self.name`

The above content shows the entire, complete file contents of the requested file.

---

## Section: Source `ops-debugging`

# Debugging

If `.khuym/onboarding.json` is missing or stale for the current repo, stop and invoke `khuym:khuym-using` before continuing.

Resolve blockers and failures systematically. Do not guess. Triage first, reproduce second, diagnose third, fix fourth.

## When To Use This Skill

- a build fails
- a test fails
- a runtime crash or exception occurs
- an integration breaks
- a worker is blocked by dependencies or reservations
- reviewing or executing hands off with a failure that needs root-cause analysis

---

## Step 1: Triage

Classify the issue before you investigate it.

| Type | Signals |
|---|---|
| Build failure | compiler error, type error, missing module, bundler failure |
| Test failure | assertion mismatch, timeout, snapshot diff, flake |
| Runtime error | crash, uncaught exception, undefined behavior |
| Integration failure | HTTP 4xx/5xx, auth failure, env mismatch, schema mismatch |
| Worker blocker | circular bead dependency, conflicting reservations, no safe execution path |

Output a one-line classification:

`[TYPE] in [component]: [symptom]`

---

## Step 2: Reproduce

Check `history/learnings/critical-patterns.md` first. If a matching pattern already exists, start from that fix path.

If not, rerun the exact failing command and capture the exact output.

Examples:

```bash
npm run build 2>&1 | tee /tmp/debug-output.txt
pytest tests/specific_test.py -v 2>&1 | tee /tmp/debug-output.txt
```

Run it twice. If it is intermittent, treat it as a flaky failure rather than a deterministic one.

---

## Step 3: Diagnose

Work through these checks in order.

### 3a. Read the relevant files

Use the failing output to identify the smallest relevant slice. Do not read the entire repo.

### 3b. Check recent changes

```bash
git log --oneline -20
git blame <file> -L <line>,<line>
git diff HEAD~3 -- <file>
```

### 3c. Check bead intent

```bash
br show <bead-id>
```

Ask whether the code drifted from the bead, or the bead itself is wrong.

### 3d. Check locked decisions

Read the relevant `CONTEXT.md` entries and confirm the implementation did not violate a locked decision.

### 3e. Check local reservation state

```bash
node .codex/khuym_reservations.mjs list --active-only --json
```

Look for:

- overlapping reservations
- leaked reservations from a finished worker
- a worker that still holds files after a blocker or timeout

Also inspect `.khuym/state.json` for the active worker list.

### 3f. Check recent worker results in the parent thread

If this debugging pass was spawned from swarming, use the parent-thread context and the saved worker status in `.khuym/state.json` as the coordination surface. Do not assume an external inbox exists.

### 3g. Write the root cause sentence

Do not proceed until you can write:

> Root cause: `<file>:<line>` — `<what is wrong and why>`

If you cannot write that sentence, you do not have the root cause yet.

---

## Step 4: Fix And Verify

### Small fix

If the fix is obvious and low risk:

- implement directly
- run the exact failing command again
- run the next-wider verification that protects against regressions

### Larger fix

If the fix is cross-cutting or changes the intended behavior:

```bash
br create "Fix: <root cause summary>" -t task --blocks <original-bead-id>
```

Then implement against that new bead.

### Decision violation

If a locked decision was violated:

- do not silently "fix" it by changing behavior on your own
- return or report a blocker summary to the parent thread or user
- propose the conservative fix that honors `CONTEXT.md`

### Reservation-related fixes

If the failure is caused by leaked or stale reservations:

1. inspect the holder
2. release the reservation only if the holder is clearly done or abandoned
3. note the release explicitly in your final report

Use:

```bash
node .codex/khuym_reservations.mjs release --agent "<codex-name>" --bead "<bead-id>" --json
node .codex/khuym_reservations.mjs sweep --json
```

### Verify

The original failing command must pass cleanly. If it still fails, return to diagnosis.

---

## Step 5: Report

If you are inside a swarm, return the debugging result to the parent thread using a clear status heading:

- `[DONE]` if the fix is complete and verified
- `[BLOCKED]` if the problem needs a decision, another worker release, or a broader redesign

At minimum include:

- root cause sentence
- fix summary
- verification result
- reservation impact, if any
- next action needed

If you are working directly for the user, give the same information in the final response.

---

## Step 6: Learn

If this exposed a new reusable failure pattern, write a debug note for compounding so the lesson can be promoted later.

If the failure matched an existing pattern from `critical-patterns.md`, verify whether that guidance still works. If not, flag it for compounding.

---

## Blocker-Specific Protocol

When a worker is stuck rather than code-broken:

1. inspect cycles and dependencies:
   ```bash
   bv --robot-insights 2>/dev/null | jq '.Cycles'
   ```
2. inspect local reservations:
   ```bash
   node .codex/khuym_reservations.mjs list --active-only --json
   ```
3. determine whether the worker is:
   - waiting on another bead
   - blocked by an overlapping reservation
   - blocked by a real product decision

If it is only waiting, return `[BLOCKED]` with the dependency or reservation holder and stop.

If it is a real dead-end, return `[BLOCKED]` with concrete options for the parent or user.

Do not spin.

---

## Red Flags

- fixing symptoms instead of root cause
- skipping reproduction
- ignoring `critical-patterns.md`
- patching around a locked decision violation
- reporting success without rerunning the original failing command
- forgetting to account for local reservations during swarm debugging

---

## Quick Reference

| Situation | First action |
|---|---|
| Build fails | rerun the exact build command |
| Test fails | rerun the exact test and capture assertion output |
| Runtime crash | read the stack trace and find the first line in your code |
| Integration error | check env/config, then the real response body |
| Worker stuck | inspect `bv` plus local reservations |
| Recurring issue | check `history/learnings/critical-patterns.md` first |

---

## Section: Source `ops-flaky-test-analyzer`

# Flaky Test Analyzer

## Trigger
Use this skill when:
- pytest fails intermittently
- async/event-driven tests fail
- Redis/PostgreSQL state appears stale
- dashboard/API tests fail due to timing or contract mismatch

## 5 Core Failure Classes in Nautilus-V2

| Failure Class | Symptoms & Signs | Recommended Action |
| :--- | :--- | :--- |
| **async_timing** | Test passes/fails randomly; events or quotes do not arrive in time | Use dynamic bounded wait (`wait_until` or `async_wait_until` helper) / event callbacks. Never use raw `time.sleep()`. |
| **redis_state_leak** | Subsequent tests are affected by data written in previous tests | Namespace Redis keys using `test_run_id` or unique prefix, implement strict cleanup fixture. |
| **db_state_leak** | Duplicate keys, primary key conflicts, stale simulated trades | Clean up records by `test_run_id` or symbol, truncate test tables, or wrap test class inside transaction rollbacks. |
| **docker_env_delay** | Postgres/TimescaleDB/Redis services are not ready during startup | Implement healthchecks / wait-for-service polling instead of hardcoded startup sleeps. |
| **dashboard_contract_mismatch** | API responses return different fields than UI expects | Implement contract/schema validation tests, keep response models strict. |
| **deterministic_code_failure** | Absolute logic failure in production or test code | Standard debugging: fix the logical bug. |

## Required Steps

### 1. Reproduce
- Run the smallest failing test selector first.
- If needed, rerun the targeted selector up to 3 times with verbose output to isolate flaky patterns.
- Do not use reruns to cover up or hide unstable tests.

### 2. Classify
Classify the failure as one of the Failure Classes in the table above based on error logs, execution traces, or database/Redis states.

### 3. Fix
- Implement robust wait callbacks, bounded polling helpers, and proper data isolation.
- Ensure all database mock inserts specify a traceable `test_run_id` or `TEST_` prefix.
- Never fix flaky tests by inserting raw `time.sleep()` into test bodies.

### 4. Verify
After patching:
- Rerun the targeted test to verify it passes consistently.
- Rerun adjacent tests in the same test module to ensure no regressions.
- Verify that only intended files are modified using `git diff`.
- Check raw sleep usage: run a search to ensure no raw `time.sleep` remains in test bodies (only allowed in helpers).

### 5. Document & Learn (Harness H8 Integration)
Every flaky test fix MUST output a diagnosis block at the end of the run to help Harness H8 ingest and save the experience to memory.

```markdown
## Diagnosis Output
- Failing selector: <test_file_path>::<test_function>
- Reproduction result: <e.g., failed 2 out of 3 runs>
- Failure class: <one of the classes above>
- Root cause: <detailed explanation of why the test was flaky>
- Fix applied: <how wait_until, partitioning, or cleanup was used to stabilize it>
- Verification commands: <commands executed to verify the fix>
- Remaining risk: <any leftover side effects or environmental requirements>
```

---
