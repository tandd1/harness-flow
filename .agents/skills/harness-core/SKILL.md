---
name: harness-core
version: "1.0.0"
description: >-
  USE WHEN: Executing Harness OS lifecycle commands, completion gate verification, NRH release packaging, or resume card maintenance.
  SKIP WHEN: Normal read-only exploration without running Harness CLI or packaging release binaries.
---

# Harness Core Lifecycle Engine (`harness-core`)

## Overview
Canonical Nautilus Harness OS command execution, completion gate verification, NHR release packaging, and resume card maintenance.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `ops-harness-runner`
- `ops-harness-complete-check`
- `ops-harness-release-package`
- `ops-resume-continuity`

---

## Section: Source `ops-harness-runner`

# Ops Harness Runner (`harness.cmd`)

Canonical command execution skill for Nautilus Harness OS in 100% Online Mode.

## Core Contract & Single Chain of Custody (`GAP-06` & `GAP-12`)

- **Unified Surface Entrypoint**: Always execute via `harness.cmd` (or `.\harness.cmd`) from the repository root `d:\nautilus-v2`, which loads `.env` (guaranteeing 100% Online Mode with PostgreSQL `nautilus_trading_v2_clean`) and routes through `harness.ps1` to the canonical `harness-cli` contract.
- **Registry-Driven Binary Resolution (Zero Split-Brain)**: The active runtime binary MUST be resolved from `harness/config/runtime_registry.yaml` (`active_runtime`) $\to$ `bin/releases/<active_runtime>/runtime_manifest.json` (`binary_sha256`). Both `harness.ps1` and `scripts/harness_pipeline.ps1` must execute the exact same `active_runtime` binary and never diverge between `scripts/bin/nautilus-harness-runtime.exe` and `scripts/bin/harness-cli.exe`.
- **Registry SSOT**: `harness/config/runtime_registry.yaml` and `harness/config/work_registry.yaml` are the sole canonical SSOT registries (`docs/governance/*.yaml` are read-only mirrors).
- Never invoke retired wrappers (`tools/harness/harness_flow.py`, `agent_assistant.py`, `import_story.py`) or direct versioned runtime binaries (`nautilus-harness-runtime.exe`, `scripts/bin/harness-cli.exe`).

## Available Command Workflows

### 1. Health & Preflight Diagnostics
```cmd
harness.cmd doctor --task <TASK_ID>
```
*Run before any lifecycle mutation (`cycle`, `resume`, `close`) to verify active runtime and fresh projection. Also verify `.gitnexus/meta.json` (`lastCommit == HEAD`) before running impact analysis.*

### 2. Lifecycle Phase Execution
```cmd
:: Start a new story
harness.cmd start --issue <ISSUE_ID> --title "<TITLE>" --risk-lane <tiny|normal|high_risk> --objective "<OBJECTIVE>"

:: Analyze and specify (Sub-Gate 1A: Discovery & Bidirectional Impact d=1/d=2 via CodeGraph/GitNexus, lock allowed_paths)
harness.cmd analyze --issue <ISSUE_ID>
harness.cmd specify --issue <ISSUE_ID>

:: Sub-Gate 1B: Implement code strictly within allowed_paths (zero secrets, async/Rust invariants, zero hardcoded phase/task/release IDs in control flow or paths)

:: Sub-Gate 1C: Zero-Deception Terminal Evidence (Mandatory terminal test execution, no textual fake pass)
pytest <target_test_file>
git diff --stat

:: Sub-Gate 1D: Deep Multi-Dimensional Audit (docs/governance/CODE_AUDIT_POLICY.md)
:: Must achieve 0 Critical, 0 High before commit.

:: Sub-Gate 1E: Clean Candidate Commit Binding (Commit Git clean BEFORE prepare/pipeline when authorized)
git add <allowed_files>
git commit -m "feat/fix: <objective>"

:: Prepare task run (binds HEAD to candidate commit)
harness.cmd prepare --task <TASK_ID>

:: Check status
harness.cmd status --task <TASK_ID>

:: Cycle execution until review gate
harness.cmd --non-interactive cycle --task <TASK_ID> --until READY_FOR_OWNER_REVIEW

:: Resume execution after repair
harness.cmd --non-interactive resume --task <TASK_ID> --until READY_FOR_OWNER_REVIEW

:: 2-Step Phase Close (Strict Maker–Checker Separation):
:: Invariant 1: Every `score-trace` command MUST run BEFORE `close --action prepare` or AFTER `close --action seal` (as in `scripts/harness_pipeline.ps1`). Never run any `harness.cmd` command between `close --action prepare` and `close --action seal` (to prevent `Invoke-HarnessProjectionBarrierSync` from mutating `harness/generated/projection_sync_receipt.json` and causing `CLOSE_PREPARED_TREE_MISMATCH`).
:: Invariant 2: Always pass `--non-interactive` at the start of `.\harness.cmd --non-interactive close ...` to avoid re-invoking `Invoke-HarnessProjectionBarrierSync` or hanging on the `[Observatory Auto-Sync]` hook.
:: Step A: Prepare seal hash (scaffolds PENDING_SIGNATURE approval template)
harness.cmd --non-interactive close --task <TASK_ID> --action prepare

:: Step B: MAKER STOP ([AWAITING_OWNER_APPROVAL], Exit Code 2)
:: Maker MUST NOT forge, sign, or commit docs/governance/approvals/<TASK_ID>_APPROVAL.json.
:: Wait for the designated Owner to review, sign (approval_status = "APPROVED"), and commit the approval artifact.

:: Step C: Seal close (executed only after Owner approval is signed & committed, with clean worktree)
harness.cmd --non-interactive close --task <TASK_ID> --action seal --approval docs/governance/approvals/<TASK_ID>_APPROVAL.json

:: Complete story (always provide explicit --run-id)
harness.cmd --non-interactive complete --task <TASK_ID> --run-id <RUN_ID> --outcome <completed|partial|blocked|rolled_back>
```

### 3. Verification & Governance Tooling
```cmd
:: Score trace quality
harness.cmd score-trace --trace <TRACE_FILE>

:: Preflight check
harness.cmd preflight --operation <prepare|execute|verify|status|close> --task <TASK_ID>
```

## 4. Token & Execution Efficiency Rules ([.agents/rules/token-efficiency.md](file:///d:/nautilus-v2/.agents/rules/token-efficiency.md))

- **Pipeline-First Execution**: Always prefer `.\harness.cmd pipeline -TaskId <TASK_ID>` over running `doctor`, `prepare`, `cycle`, `verify_phase_evidence.py`, and `close --action prepare` as separate LLM turns.
- **Command Batching**: Combine pre-commit verification commands (`pytest`, `orchestrator_guard.py`, `verify_candidate_diff.py`, `architecture_guard.py`) into a single `run_command` invocation.
- **Parallel & Full-Window Reads**: Call `read_file` in parallel across multiple target files (`SPEC.md`, `task_contract.json`, source files) within a single turn, reading up to 800 lines per call instead of slicing 50–100 lines per turn.
- **Subagent Model Pinning**: Always pass `Model: "flash"` explicitly when calling `invoke_subagent` for Discovery (`C1`) or Worker (`C2`) tasks. Never rely on `Model: "inherit"` when the parent session uses a heavy model.
- **Phase-Boundary Checkpoint**: After locking `SPEC.md` or completing a Work Package (`Pass 2 Complete`), remind the User to run `/compact` and switch the active model to `Flash` or `Argon (Medium)` before starting implementation.

---

## Section: Source `ops-harness-complete-check`

# Harness Complete Check

Run this before closing a GitHub issue or marking work complete.

## Checklist

1. Story exists in `docs/Stories/` and references the GitHub issue.
2. Story status is `completed` or intentionally still open with a documented reason.
3. Trace exists in `docs/Traces/`.
4. Story has a `Trace Link` pointing to the trace.
5. Obsidian Project junction sees the same trace and story.
6. Trace has decisions, outcomes, proof artifacts, and frictions when applicable.
7. Any non-zero command result, parser/import warning, skipped artifact, missing metadata, or repeated tool warning has a disposition: fixed now, linked backlog issue, or documented non-blocking rationale.
8. Trace import and brownfield import were run.
9. `score-trace` reaches `detailed` or better.
10. GitHub issue close comment includes proof summary.

## Command

```powershell
python tools/harness/check_completion_gate.py --issue <issue> --run-score
```

Use `--trace <path>` if the issue has multiple traces.

The above content shows the entire, complete file contents of the requested file.

---

## Section: Source `ops-harness-release-package`

# Quy Trình Phát Hành & Đóng Gói Harness Runtime (NHR)

Kỹ năng này định nghĩa quy trình chuẩn hóa từng bước để đóng gói và kích hoạt một phiên bản `nautilus-harness-runtime` mới, tránh các lỗi phổ biến về thứ tự Governance hoặc lỗi chữ ký số Authenticode.

## Cấu trúc Gói Phát hành Canonical

Một thư mục phát hành đầy đủ trong `bin/releases/NHR-X.Y.Z/` phải chứa chính xác các tệp tin sau:
1. `nautilus-harness-runtime.exe` (Tệp thực thi đã được ký số)
2. `nautilus-harness-runtime.cer` (Chứng chỉ công khai dùng để ký số)
3. `runtime_manifest.json` (Manifest chứa thông tin phiên bản, commit, kích thước, và hash SHA-256 của exe)
4. `runtime_manifest.sha256` (Checksum SHA-256 của tệp runtime_manifest.json)
5. `SBOM.json` (Bản kê khai phần mềm CycloneDX SBOM)
6. `adversarial_report.json` (Báo cáo kết quả kiểm thử an toàn Database Safety Guard)
7. `integration_report.json` (Báo cáo kết quả Import Smoke Gate)
8. `regression_report.json` (Báo cáo kết quả chạy bộ kiểm thử hồi quy pytest)
9. `release_test_report.json` (Báo cáo kết quả chạy bộ smoke test ở cả hai chế độ Source/Binary)

---

## Các Sự cố Thường gặp & Cách xử lý

1. **Lỗi `Authenticode signature verification failed`**:
   - *Nguyên nhân*: PyInstaller tạo ra một exe mới hoàn toàn chưa được ký. Khi wrapper chạy kiểm tra signature sẽ chặn đứng (Fail-closed).
   - *Giải pháp*: Lấy chứng chỉ ký số nội bộ từ kho chứng chỉ và thực hiện ký số Authenticode cho tệp thực thi trước khi thực hiện tính toán hàm băm:
     ```powershell
     $cert = Get-ChildItem Cert:\CurrentUser\My\5B7F6D6078A2F715A06294CF621EA370BF33F382
     Set-AuthenticodeSignature -FilePath bin/releases/NHR-X.Y.Z/nautilus-harness-runtime.exe -Certificate $cert
     ```
   - *Chú ý*: Phải ký số Authenticode trước, sau đó mới tính toán SHA-256 để ghi vào `runtime_manifest.json` ("Ký trước, Hash sau").

2. **Lỗi trôi lệch cấu hình Mirror (`HARNESS_REGISTRY_MIRROR_MISMATCH`)**:
   - *Nguyên nhân*: Cập nhật tệp cấu hình canonical `harness/config/runtime_registry.yaml` mà quên không đồng bộ sang tệp mirror `docs/governance/runtime_registry.yaml`.
   - *Giải pháp*: Chạy script tự động cập nhật mirror và kiểm tra:
     ```powershell
     python harness/scripts/generate_runtime_registry_mirror.py
     ```

3. **Lỗi thứ tự Governance (Kích hoạt trước khi có Owner Approval)**:
   - *Nguyên nhân*: Đặt trạng thái của phiên bản mới là `ACTIVE` trong registry trước khi chủ sở hữu duyệt mã băm `run_seal.json`.
   - *Giải pháp*: Giữ phiên bản mới ở trạng thái `CANDIDATE` và NHR cũ làm `ACTIVE`. Chỉ sau khi `run_seal.json` được tạo ra, tính toán chính xác mã băm SHA-256 của nó, ghi nhận vào `docs/governance/approvals/NHR-X.Y.Z_owner_approval.yaml` với quyết định `APPROVED` và `owner_approved: true`, lúc đó mới kích hoạt chính thức sang `ACTIVE` trong registry.

---

## Luồng Thực thi Từng Bước (Mandatory Execution Flow)

1. **Clean Code & Commit**: Commit toàn bộ mã nguồn sạch lên Git và ghi nhận Commit SHA.
2. **Build Candidate**:
   ```powershell
   pyinstaller --clean --name nautilus-harness-runtime --onefile harness/src/nautilus_harness_runtime/cli.py
   ```
3. **Copy & Ký số**: Copy exe vào thư mục release mới, sau đó ký số bằng chứng chỉ `5B7F6D6078A2F715A06294CF621EA370BF33F382`.
4. **Tính toán Hash & Tạo Manifest**: Ghi nhận mã băm của tệp exe đã ký vào `runtime_manifest.json` làm `CANDIDATE`.
5. **Chạy Thử nghiệm Khói (Candidate Smoke Tests)**: Chạy `smoke_test_binary.py` và lưu trữ bằng chứng vào `docs/governance/evidence/NHR-X.Y.Z/`.
6. **Niêm phong Bằng chứng (Seal & Approval Candidate)**:
   - Tạo tệp `run_seal.json` niêm phong bằng chứng.
   - Tính toán mã băm của `run_seal.json`.
   - Scaffold tệp duyệt `NHR-X.Y.Z_owner_approval.yaml` chứa mã băm vừa tính và đánh dấu `owner_approved: false` (PENDING).
7. **Owner phê duyệt**: Trình diện mã băm lên Owner. Owner phê duyệt -> Cập nhật tệp duyệt thành `owner_approved: true` (APPROVED).
8. **Kích hoạt chính thức (Cutover)**:
   - Đổi trạng thái phiên bản mới thành `ACTIVE`, phiên bản cũ thành `SUPERSEDED` hoặc `RETIRED`.
   - Đồng bộ hóa sang Registry Mirror.
9. **Chạy Script Đóng gói**:
   Chạy script để tự động thu thập báo cáo, xuất chứng chỉ `.cer` công khai, và tính toán checksum manifest:
   ```powershell
   python harness/scripts/generate_release_package_files.py
   ```
10. **Xác minh Hậu kích hoạt (Post-cutover check)**: Chạy qua wrapper để xác nhận NHR hoạt động chuẩn và không bị fallback.

---

## Section: Source `ops-resume-continuity`

# Ops: Resume Continuity

Use this skill when a user asks to avoid losing conversation context, resume a Nautilus task, hand work to another thread or agent, list resumable work, or establish a checkpoint for a phase/task/worktree.

## Core Rule

Conversation context is disposable. The durable resume card and index are the handoff source of truth for resumable work.

## Files

- Runbook: `docs/operations/RESUME_CONTINUITY_RUNBOOK.md`
- Card schema: `schemas/resume_card.schema.json`
- Index schema: `schemas/resume_index.schema.json`
- Template: `templates/resume_card.template.json`
- CLI helper: `tools/harness/resume_cards.py`
- Default state root: `.harness/resume/`

## Workflow

1. Before continuing a task, inspect `.harness/resume/index.json` or run:
   ```powershell
   python tools/harness/resume_cards.py list
   ```
2. After the user selects a task, read the matching card under `.harness/resume/cards/`.
3. Verify branch, HEAD, worktree, current phase, and `next_action` before mutating files or running lifecycle commands.
4. Before stopping, switching threads, handing off, or waiting for approval, update the card and index:
   ```powershell
   python tools/harness/resume_cards.py upsert --task-id <TASK_ID> --title "<TITLE>" --status ready_to_resume --phase <PHASE> --next-action "<NEXT>"
   ```

## Safety Boundary

This skill manages non-invasive operational checkpoints. Do not wire automatic updates into Harness gates, task contracts, command manifests, close/complete, or MCP runtime tools unless there is an approved high-risk Harness task contract.

Never store secrets in a resume card. Mask secret-like values as `***`.

---
