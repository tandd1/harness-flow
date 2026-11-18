---
name: learning-hsm8-bridge
description: HSM8 cognitive memory: lesson taxonomy linking, contextual memory retrieval, trace reconciliation, and postmortem analysis.
---

# HSM8 Cognitive Memory & Trace Learning Loop (`learning-hsm8-bridge`)

## Overview
Closed-loop cognitive memory system: automatic lesson taxonomy classification, contextual memory retrieval, postmortem extraction, trace evidence scoring, and PostgreSQL HSM8 sync.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `khuym-hsm8-lesson-taxonomy-linker`
- `khuym-hsm8-contextual-memory-retriever`
- `ops-incident-postmortem`
- `khuym-compounding`
- `khuym-evidence-closure`
- `khuym-reviewing`

---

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

Invoke the auto-classification and linking tool via:
`harness-cli concepts classify-lesson --lesson-id <lesson_id> [--dry-run]`

---

## Section: Source `khuym-hsm8-contextual-memory-retriever`

# khuym-hsm8-contextual-memory-retriever

This skill defines the governance and contextual retrieval policies for the Harness H8 Engineering Memory (HSM8). It is automatically triggered during planning, code design, and issue completion reviews to ensure that the agent "remembers only what is still valid and applicable".

## Workflow & Suggestions

1. **Trigger Condition**: Automatically execute this skill when starting a new story design spec, analyzing file changes, or reviewing code implementation to fetch historical contexts.
2. **Parameters Extraction**: Identify affected components, files, and database tables from the current task description and git diff status.
3. **Execution Command**: Invoke the retriever via:
   `harness-cli concepts retrieve --query-mode current_decision --calling-agent <agent_name> --task-type <task_type> --affected-components <components> --applies-to-files <files>`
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
  "applies_to_files": ["tools/harness/harness_flow.py"],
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

## Section: Source `khuym-compounding`

# Compounding

If `.khuym/onboarding.json` is missing or stale for the current repo, stop and invoke `khuym:khuym-using` before continuing.

Compounding captures reusable lessons from completed work and feeds them back into future Khuym planning and exploring. Run it after `khuym:khuym-reviewing` completes and the feature is merged or intentionally abandoned with lessons.

## Required Inputs

- `history/<feature>/CONTEXT.md`
- `history/<feature>/discovery.md`
- `history/<feature>/approach.md`
- `.khuym/state.json` or retained handoff artifacts
- `.beads/` or `br show` output
- review findings and debugging notes, if they exist
- feature commit history

If history files are incomplete, use the session summary and recent git diff as fallback evidence. Do not fabricate learnings.

## Operating Contract

1. Gather the feature context and reconstruct what actually ran.
2. Launch three analysis subagents in parallel: patterns, decisions, failures.
3. Synthesize findings into one dated `history/learnings/YYYYMMDD-<slug>.md` file.
4. Promote only genuinely critical, reusable lessons to `history/learnings/critical-patterns.md`.
5. Optionally integrate with CASS/CM when repo config enables it.
6. Update `.khuym/state.json` with the completed compounding run.

Load `references/compounding-reference.md` for analysis prompts, promotion criteria, state update, and the learnings template.

## Hard Gates

- Do not skip compounding for meaningful feature work just because the session feels done.
- Do not promote everything as critical; keep `critical-patterns.md` high signal.
- Do not write generic lessons. Each entry needs a concrete situation, root cause, and future rule.
- Do not let subagents write final learnings files; the orchestrator synthesizes.

## Handoff

```text
Compounding complete.
- Learnings: history/learnings/YYYYMMDD-<slug>.md
- Critical promotions: <N> findings added to critical-patterns.md
- The ecosystem now has <N total> accumulated learnings.
```

## Reference Files

| File | When to Load |
|---|---|
| `references/compounding-reference.md` | Protocol and learnings template |

The above content shows the entire, complete file contents of the requested file.

---

## Section: Source `khuym-evidence-closure`

# Agent Evidence-Driven Self-Closure Policy

## 1. Purpose

Mọi Agent thực hiện task trong project Nautilus phải tự kiểm tra tính đúng kỹ thuật, tính đầy đủ của bằng chứng và tính hợp lệ của execution lineage trước khi tuyên bố hoàn thành.

Agent không được đóng task dựa trên walkthrough, mô tả bằng ngôn ngữ tự nhiên hoặc kết luận do chính Agent tạo ra.

## 2. Canonical Sources

Nguồn chân lý theo thứ tự:
1. Task contract đã commit.
2. Owner approval artifact đã commit.
3. Frozen execution commit và artifact hashes.
4. Source code, manifest và database contract.
5. Execution journal và machine-generated evidence.
6. Walkthrough chỉ là tài liệu diễn giải, không phải primary evidence.

Chat context hoặc trí nhớ của Agent không phải nguồn chân lý.

## 3. Mandatory Workflow

Mỗi task phải đi qua:
`PREPARE → EXECUTE → VERIFY → SELF_AUDIT → CHALLENGE → COMPLETE`

Không được bỏ qua bước.

## 4. Prepare Gate

Trước execution, Agent phải chứng minh:
- Task contract tồn tại.
- Objective và non-goals rõ ràng.
- Allowed và forbidden scope rõ ràng.
- Git HEAD được ghi nhận.
- Worktree state được ghi nhận.
- Approval tồn tại nếu task cần mutation.
- Frozen commit và hashes khớp.
- Target allowlist và source denylist đã khóa.
- Context checkpoint đã được tạo.

Nếu thiếu một điều kiện:
`PREPARE_STATUS = FAIL`
Agent không được execution.

## 5. Execution Rules

Mọi command và mutation phải được ghi vào execution journal.

Mỗi step phải có:
- step ID;
- command hoặc action;
- input hash;
- start/end timestamp;
- exit code;
- output hash;
- result;
- error details.

Trong authoring mode, Agent được sửa lỗi trong approved scope và chạy lại.

Trong frozen execution mode, Agent không được sửa code, SQL, manifest, test hoặc approval sau khi execution bắt đầu.
Nếu frozen execution fail:
- dừng ngay;
- không patch-and-continue;
- không amend approval;
- preserve failed state;
- tạo repair commit mới;
- verify trên disposable environment;
- freeze lại;
- yêu cầu approval mới.

## 6. Verification Matrix

Mỗi requirement phải ánh xạ tới ít nhất một machine-verifiable evidence item.

Mỗi row phải có:
- requirement ID;
- expected result;
- actual measured result;
- PASS/FAIL;
- evidence path;
- evidence hash;
- evidence strength.

Requirement không có evidence phải là FAIL.

## 7. Self-Audit Loop

Sau execution, Agent phải đọc lại task contract từ disk và so sánh từng yêu cầu với kết quả thực tế.
Agent phải kiểm tra:
- có yêu cầu nào chưa thực hiện;
- có requirement nào không có evidence;
- có test nào chỉ kiểm tra approximate behavior;
- có output nào được hardcode;
- có execution ngoài approval scope;
- có commit/hash drift;
- có mutation ngoài allowlist;
- có unresolved item;
- có worktree chưa sạch;
- có artifact nào bị sửa sau execution;
- có status PASS nào chỉ dựa trên Agent statement.

Nếu phát hiện lỗi trong approved authoring scope:
`REPAIR_REQUIRED = true`
Agent phải tự sửa, chạy lại affected tests, chạy full regression và tạo lại evidence.

Nếu cần thay đổi scope, frozen input hoặc approval:
`NEW_APPROVAL_REQUIRED = true`
Agent phải dừng và không tự phê duyệt.

## 8. Adversarial Challenge

Trước close, Agent phải thực hiện một lượt audit độc lập với vai trò Closure Auditor.
Closure Auditor không được sử dụng walkthrough làm primary evidence.
Closure Auditor phải cố tìm lý do task chưa đủ điều kiện đóng.

Challenge chỉ PASS khi:
- không có evidence gap;
- không có false-positive test;
- không có synthetic contract thay cho runtime contract thật;
- không có approval lineage drift;
- không có unapproved mutation;
- không có unresolved requirement;
- không có unsupported completion claim.

## 9. Completion Formula

Task chỉ được đóng khi tất cả điều kiện sau đúng:
`ALL_ACCEPTANCE_GATES_PASS = true`
`ALL_REQUIRED_EVIDENCE_PRESENT = true`
`EVIDENCE_HASH_VALIDATION = PASS`
`UNRESOLVED_REQUIREMENTS = 0`
`FAILED_TESTS = 0`
`UNEXECUTED_REQUIRED_TESTS = 0`
`UNAUTHORIZED_SCOPE_CHANGES = 0`
`APPROVAL_LINEAGE = PASS`
`MUTATION_PROOF = PASS`
`FINAL_WORKTREE_DIRTY_COUNT = 0`
`CHALLENGE_STATUS = PASS`

Nếu bất kỳ điều kiện nào fail, Agent phải đặt một trong:
- `REPAIR_REQUIRED`
- `APPROVAL_REQUIRED`
- `IMPLEMENTED_NOT_CLOSED`
- `BLOCKED_WITH_EVIDENCE`

Agent không được đặt `CLOSED_WITH_EVIDENCE`.

## 10. Resume After Restart

Sau mỗi lần restart, context loss hoặc session interruption, Agent phải chạy resume preflight.
Resume preflight phải đối chiếu:
- task contract;
- checkpoint;
- current HEAD;
- frozen commit;
- approval;
- artifact hashes;
- worktree;
- last completed step;
- pending step.

Nếu có mismatch:
`RESUME_ALLOWED = false`
`CONTEXT_RECONCILIATION_REQUIRED = true`
Agent không được tiếp tục bằng trí nhớ.

## 11. Repair Loop

Agent phải tiếp tục vòng:
`VERIFY → IDENTIFY FAILURE → REPAIR → REGRESSION → VERIFY`
cho đến khi:
- toàn bộ technical gates PASS và evidence đầy đủ; hoặc
- gặp scope/approval change cần Owner quyết định; hoặc
- gặp external blocker không thể tự giải quyết.

Không được dùng owner waiver để biến technical FAIL thành PASS.

## 12. Final Verdict

Final walkthrough phải được sinh từ verification matrix và execution evidence.
Mọi số liệu trong walkthrough phải có evidence pointer.

Không được sử dụng các câu:
- “hoàn tất xuất sắc”;
- “100% thành công”;
- “perfectly clean”;
- “fully verified”;
nếu không có machine-generated metrics chứng minh trực tiếp.

Task chỉ được tuyên bố hoàn thành khi command `complete` trả về:
`CLOSED_WITH_EVIDENCE`

---

## Section: Source `khuym-reviewing`

# Reviewing

If `.khuym/onboarding.json` is missing or stale for the current repo, stop and invoke `khuym:khuym-using` before continuing.

Reviewing is the final automated quality gate after execution. It verifies that the completed feature is correct, safe, wired, and acceptable to the user before compounding begins.

## Required Inputs

- `history/<feature>/CONTEXT.md`
- `history/<feature>/approach.md`
- `.khuym/state.json`
- current git diff or merged branch range
- live bead graph for the feature epic

## Operating Contract

1. Dispatch specialist review agents with isolated context.
2. Convert each real review issue into a review bead.
3. Stop on P1 findings until the user acknowledges the gate.
4. Verify every promised artifact at the EXISTS, SUBSTANTIVE, and WIRED levels.
5. Walk the user through UAT items from locked decisions.
6. Finish by checking all beads, running project quality gates, closing the epic, and preparing compounding.

Load `references/reviewing-reference.md` for the agent roster, severity rules, artifact verification, UAT flow, review bead schema, and finishing checklist.

## Hard Gates

- P1 review beads block merge. Never continue past P1 without user acknowledgment.
- Artifact verification is mandatory; task closure is not proof that the feature works.
- UAT failures are never logged as passes. Skips need a reason in `.khuym/state.json`.
- P2/P3 review beads must use non-blocking traceability, not current-epic child links.
- Agent 5, `learnings-synthesizer`, always runs after agents 1-4.

## Handoff

After finishing:

```json
{
  "active_skill": "reviewing",
  "phase": "reviewing-complete",
  "epic_id": "<id>",
  "summary": "Review complete. Ready to run compounding.",
  "next_action": "Invoke khuym:khuym-compounding.",
  "focus": "compounding",
  "blockers": []
}
```

Tell the user: `Feature complete. Epic <id> closed. Invoke khuym:khuym-compounding skill.`

## Reference Files

| File | When to Load |
|---|---|
| `references/reviewing-reference.md` | Review flow, specialist roster, review bead schema |

---

## Section: Anti-Patchwork Diff Scanner & Cognitive Lesson Feedback

Trước khi niêm phong và đóng phase (`prepare` -> `close`), vòng lặp học máy HSM8 thực thi kiểm toán tự động phát hiện mã tạm bợ, chắp vá, hoặc sao chép phân mảnh:

```powershell
python scripts/guards/anti_patchwork_diff_scanner.py --audit-diff
```

**Mục tiêu bảo vệ nhận thức:**
1. Ngăn chặn triệt để các khối `except ...: pass` nuốt lỗi.
2. Ngăn chặn việc hardcode Task ID / Release ID vào mã nguồn nghiệp vụ `src/` (GAP-08).
3. Đảm bảo tính đối xứng 2 chiều giữa LONG/BUY và SHORT/SELL.
4. Tự động chuyển đổi các phát hiện vi phạm thành bài học nhận thức và lưu trữ vào sổ cái `hsm8_lessons`.
