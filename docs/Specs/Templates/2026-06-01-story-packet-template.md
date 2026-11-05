# 2026-06-01 — Story Packet Template

Status: active
Scope: normal and high_risk tasks

## Purpose

Provide one durable packet of execution context so agents can complete tasks without hidden chat context.

## Template

```markdown
# YYYY-MM-DD — <specific-task-name> Story Packet

Status: active | completed | superseded
Risk lane: tiny | normal | high_risk
Project:
Issue / Task Source:
Canonical workflow rule:
Related spec:
Related implementation plan:

## Objective

<What outcome must exist after this task?>

## User Story

As <role>, I want <capability/change>, so that <benefit/safety outcome>.

## Affected Files / Modules

- <file/module/path>

## Risk Classification

Lane: <tiny|normal|high_risk>
Reason:
Escalation triggers:

## Acceptance Criteria

- [ ] <observable result>

## Required Proof

- [ ] GitHub issue/project task checked or explicit user-approved task.
- [ ] GitNexus impact for indexed repo files/symbols.
- [ ] Tests/logs/backtest/replay/sandbox/config validation as applicable.
- [ ] File existence/content verification for docs/templates.
- [ ] GitNexus detect-changes for repo modifications before completion.

## Rollback Path

- <How to undo safely?>

## Required Skills / Capabilities

- <skill/capability>

## Architecture Fitness Checks

- [ ] Import boundaries
- [ ] Determinism
- [ ] Trace IDs
- [ ] Idempotency keys
- [ ] Replay side-effect boundaries
- [ ] Secret/config rules
- [ ] Not applicable because: <reason>

## Friction Capture

Tags:
Notes:
Candidate improvement:

## Trace Fields to Complete

Project:
Issue:
Objective:
Risk:
Files touched:
Commands/tools run:
Proof:
Errors:
Decisions:
Friction:
Outcome:
Rollback:
Reusable lesson candidate:
```

## Usage Rules

- Required for `normal` and `high_risk` tasks.
- Optional for `tiny` tasks unless the task touches governance/rules.
- Keep packets concise; link to canonical sources rather than copying large docs.
- Mark completed/superseded packets and move/link to archive when no longer active.
