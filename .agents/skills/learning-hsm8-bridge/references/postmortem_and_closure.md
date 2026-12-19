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

Trước khi niêm phong và đóng phase (`--close-prepare` -> `--complete-seal`), Harness OS thực thi kiểm toán tự động phát hiện mã tạm bợ, chắp vá, hoặc sao chép phân mảnh (`semantic_gates.rs` + `quality_audit.rs`):

```powershell
D:\harness-flow\harness-rust.cmd --audit-quality <WT-ID>
```

**Mục tiêu bảo vệ nhận thức (`L5_FAIL_CLOSED`):**
1. Ngăn chặn triệt để các khối nuốt lỗi (`let _ =`, fail-open `.unwrap_or(...)`).
2. Ngăn chặn việc hardcode WT/Task/Release ID vào mã nguồn nghiệp vụ `crates/` (`GAP-08`).
3. Đảm bảo tính đối xứng 2 chiều giữa LONG/BUY và SHORT/SELL.
4. Tự động chuyển đổi các phát hiện vi phạm thành bài học nhận thức và lưu trữ vào PostgreSQL `:5442` (`harness.lessons_learned`).