## Section: Source `ops-harness-runtime-fix`

# Harness Runtime Fix

Use this skill to make runtime fixes hard to complete incorrectly.

## Mandatory Flow

1. Create or confirm a GitHub issue.
2. Start or verify the Story/Task Contract via `.\harness.cmd start` / `analyze` / `specify`.
3. Verify GitNexus index freshness (`.gitnexus/meta.json` `lastCommit == HEAD`) and run bidirectional GitNexus impact (`upstream` `d=1/d=2` and `downstream`) for every indexed symbol that will be edited.
4. Run `ops-container-log-triage` for the current incident.
5. Make the smallest scoped code change strictly within `task_contract.json.allowed_paths` (zero hardcoded task/phase/release IDs in control flow or path construction — `GAP-08`).
6. Run targeted tests and compile checks.
7. Recreate only affected containers (never use `docker restart`).
8. Verify fresh logs after container recreate.
9. Write a structured trace under `docs/Traces/` with `## Decisions`, `## Friction tags`, and `## Lesson candidates`.
10. Execute `.\harness.cmd doctor --task <TASK_ID>`, `prepare`, and `cycle --until READY_FOR_OWNER_REVIEW`.
11. Run `.\harness.cmd close --task <TASK_ID> --action prepare` and **STOP at `[AWAITING_OWNER_APPROVAL]` (Exit Code 2)** for Owner 2PC signature and commit.
12. After Owner approval is committed, run `close --action seal`, `complete`, `.\harness.cmd score-trace`, and `python tools/harness/import_trace.py docs/Traces/<TRACE>.md`.
13. Close the GitHub issue only after verification, 2PC seal, and trace scoring pass.

## Required Commands

```powershell
.\harness.cmd start --issue "<issue>" --title "<title>" --risk-lane "<tiny|normal|high_risk>" --objective "<objective>"
.\harness.cmd analyze --issue "<issue>"
.\harness.cmd specify --issue "<issue>"
```

Before editing (after verifying `.gitnexus/meta.json` `lastCommit == HEAD`):

```powershell
npx gitnexus status
npx gitnexus impact -t <symbol> -d upstream
npx gitnexus impact -t <symbol> -d downstream
```

After editing:

```powershell
python -m py_compile <changed-python-files>
python -m pytest <targeted-tests> -q
docker compose -f docker-compose-postgres.yml up -d --no-deps <affected-service>
docker logs --since 1m <container> 2>&1 | Select-String -Pattern "<fixed-error-pattern>"
```

Closure & Completion (with Maker–Checker 2PC Boundary):

```powershell
.\harness.cmd doctor --task <task_id>
.\harness.cmd prepare --task <task_id>
.\harness.cmd --non-interactive cycle --task <task_id> --until READY_FOR_OWNER_REVIEW
.\harness.cmd --non-interactive close --task <task_id> --action prepare
# MAKER STOP HERE ([AWAITING_OWNER_APPROVAL], Exit Code 2) — Wait for Owner to sign & commit docs/governance/approvals/<task_id>_APPROVAL.json
.\harness.cmd --non-interactive close --task <task_id> --action seal --approval docs/governance/approvals/<task_id>_APPROVAL.json
.\harness.cmd --non-interactive complete --task <task_id> --run-id <run_id> --outcome completed
.\harness.cmd score-trace --task <task_id>
python tools/harness/import_trace.py docs/Traces/<trace_file>.md
```

## Stop Conditions

Stop before closing the issue if:

- GitNexus index is stale (`lastCommit != HEAD`) and no authorized equivalent evidence was verified.
- No trace exists or `score-trace` does not reach `detailed (3/3)`.
- Owner 2PC approval artifact (`<task_id>_APPROVAL.json`) is still `PENDING_SIGNATURE`.
- Fresh container logs still show the fixed error.
- A secret appears in logs, trace, or touched files.
- Import/test/tool warnings appeared and were not fixed or recorded with root cause, candidate fix, and backlog link.

---