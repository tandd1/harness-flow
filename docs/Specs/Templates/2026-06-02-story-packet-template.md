# 2026-06-02 — Story Packet Template

Status: active
Phase: 1.2

```yaml
story_id: string
project: string
github_issue: string | null
input_type: new_spec | spec_slice | change_request | new_initiative | maintenance_request | harness_improvement
risk_lane: tiny | normal | high_risk
risk_flags: []
objective: string
context_links: []
affected_files_or_modules: []
acceptance_criteria: []
required_proof: []
spec_approval_required: boolean
spec_approved_by: string | null
spec_approved_at: datetime | null
spec_approval_evidence: string | null
verify_commands:
  - command: string
    purpose: string
    required: boolean
last_verified_at: datetime | null
last_verified_result: pass | fail | skipped | not_run
proof_artifacts: []
skipped_proof_rationale: string | null
rollback_plan: string | null
required_skills: []
trace_tier: minimal | standard | detailed
friction: []
known_errors:
  - command: string
    error_summary: string
    affected_artifacts: []
    blocks_current_task: boolean
    root_cause: string
    candidate_fix: string
    backlog_link: string
    lesson_candidate: boolean
```

## Rule

Normal and high-risk tasks require a Story Packet before implementation. Tiny tasks may patch directly but still need trace if they affect Harness standards.

Normal and high-risk tasks also require an explicit brainstorm/spec/plan approval before implementation. Agents may prepare the issue, story, impact analysis, brainstorm, spec, and plan, but must stop before code/schema/runtime/rule edits until the user clearly approves with language such as `approved`, `chốt`, `triển khai`, or equivalent.

All command/import/parser warnings encountered during a task must be either fixed in scope or captured in `known_errors` / trace frictions with a root cause, candidate fix, and backlog link.
