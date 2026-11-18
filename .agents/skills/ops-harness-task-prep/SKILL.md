---
name: ops-harness-task-prep
version: "1.0.0"
description: >-
  USE WHEN: Provisioning canonical task worktrees, syncing runtime binary SSOT, linking environment junctions, or sealing context manifests.
  SKIP WHEN: Local development inside existing worktrees or read-only queries without task provisioning.
metadata:
  author: "Harness OS Team"
  tags: ["harness", "task-prep", "worktree", "environment-junctions"]
---

# Ops Harness Task & Worktree Preparation (`ops-harness-task-prep`)

## Purpose
Provision canonical task worktrees, verify active runtime binaries, and seal context manifests.


Quy trình chuẩn hóa toàn diện khâu **Chuẩn Bị Môi Trường Thực Thi và Niêm Phong Bối Cảnh** trước khi bàn giao nhiệm vụ cho Tác nhân Thực thi (Fresh Implementing Agent).

---

## 1. Khi Nào Kích Hoạt (Activation Trigger)

Kích hoạt skill này **bắt buộc** mỗi khi:
- Một Issue mới vừa hoàn thành bước lập đặc tả (`specify` / `SPEC.md`) và chuẩn bị bước vào giai đoạn thực thi code.
- Cần tạo mới hoặc gắn lại (attach) Canonical Worktree cho một Task ID (`story-auto-*`).
- Cần chuẩn bị đầy đủ thông tin (Write-set, Test manifest, Active Binary, Context seal) để cấp cho Agent thực thi mà không làm ô nhiễm context chính.

---

## 2. Sáu Bất Biến Bắt Buộc (The 6 Non-Negotiable Invariants)

1. **Định Danh Nhánh Chuẩn (`current_branch == contract.branch_name`)**:
   - Nhánh Git thực thi vòng đời Harness phải khớp chính xác trường `branch_name` trong `task_contract.json` / `worktree_branch` trong manifest:
     - Với `D:\harness-flow` (task story): `harness/<TASK_ID>`.
     - Với `D:\nautilus-rust-v2` (Rust Worktree `WT-1..WT-N`): `feat/wt<N>-<slug>` hoặc `harness/<TASK_ID>` theo đúng khai báo trong `task_contract.json`.
   - Cấm tự ý đổi nhánh khác với `branch_name` đã niêm phong trong `task_contract.json` để tránh lỗi `BRANCH_BOUNDARY_VIOLATION`.
2. **Đồng Bộ Binary SSOT: Chỉ Sao Chép Duy Nhất Bản Active Mới Nhất**:
   - Tự động phân giải động bản Active từ `harness/config/runtime_registry.yaml` (trường `active_runtime`, hoặc tự động phát hiện bản semantic version cao nhất trong `bin/releases/`).
   - Chỉ copy duy nhất thư mục `bin/releases/$ActiveRuntime/` từ repo gốc sang worktree (bao gồm cả `nautilus-harness-runtime.exe` và `runtime_manifest.json`).
   - **Tuyệt đối CẤM copy toàn bộ thư mục `bin/` hoặc copy các bản phát hành cũ không active**.
3. **Hạ Tầng Liên Kết (Junctions & Environment)**:
   - Tạo junction Directory Junctions (`cmd /c mklink /J`) cho `.venv` và `graphify-out` để không duplicate dung lượng disk khổng lồ.
   - Sao chép `.env`, `harness.cmd`, `harness.ps1` và `harness.db` vào thư mục gốc của worktree.
4. **Tự Động Hóa Đồng Bộ Orca IDE & Gỡ ReadOnly**:
   - Gỡ bỏ thuộc tính `ReadOnly` trên `.git/worktrees` và thư mục `.worktrees/`.
   - Chạy `orca worktree set --worktree "$WorktreeDir" --parent-worktree "$RepoRoot"` để worktree hiển thị chuẩn xác trên thanh điều hướng bên trái của Orca IDE.
5. **Tự Động Niêm Phong Bối Cảnh (`context_manifest.yaml`)**:
   - Chạy `.\harness.cmd prepare --task <TASK_ID>` bên trong worktree để kích hoạt tạo và seal `context_manifest.yaml`, ngăn ngừa lỗi `UNGOVERNED_EXECUTION_BLOCKED` khi chạy `cycle`.
6. **Kỷ Luật Kiểm Thử Có Mục Tiêu (Anti-Sweep / Anti-Spam)**:
   - Trích xuất chính xác `task_contract.json["allowed_paths"]` và `task_contract.json["verification_command_ids"]`.
   - Agent thực thi chỉ được phép sửa trong `allowed_paths` và chỉ chạy các test trong `verification_command_ids` thông qua `command_manifest.yaml`. Cấm quét mù `pytest tests/`.
7. **Đăng Ký Card Worktree Tại G-1 PREPARE (`harness.worktree_cards`) & JIT Memory Scoped Injection**:
   - Khi khởi tạo bất kỳ Worktree mới nào (`WT-X`), Agent bắt buộc phải đăng ký Card của Worktree đó vào PostgreSQL :5442 `harness.worktree_cards` (đầy đủ 11 trường: `wt_id`, `worktree_dir_name`, `branch_name`, `allowed_crate_prefix`, `requires_db_test`, `lifecycle_state: "PREPARED_LESSONS_INJECTED"`, `dbtest_verified: false`, `cicd_verified: false`, `defects_logged: 0`, `owner_signature_hash: ""`, `merged_main_sha: ""`) và tạo `docs/traces/TRACE_WT<X>.md` (6 block DO-178C).
   - Từ phiên bản `NRH-1.2.13+`, lệnh `harness-cli --prepare-wt WT-X` tự động thực hiện Dynamic Onboarding cho Card vào DB và inject JIT Top-3..5 bài học scoped theo `project_id` từ `harness.v_active_lessons` trực tiếp vào Trace và console.

---

## 3. Lệnh Tự Động Hóa Thực Thi (1-Line Automation via `harness flow`)

Toàn bộ 6 bước trên đã được đóng gói hoàn chỉnh trong lệnh Unified Flow:

```powershell
# Cách 1: Bắt đầu từ Issue ID mới (tự clean pull -> start story -> specify contract -> 4-tier slicing worktree -> Task State Card)
.\harness.cmd flow --issue 159 --title "<TITLE>" --risk-lane high_risk [--objective "<OBJECTIVE>"]

# Cách 2: Nhiệm vụ nhỏ / Docs (Fast-Track Main, không cần tạo worktree)
.\harness.cmd flow --issue 160 --title "<TITLE>" --risk-lane tiny

# Cách 3: Hoàn tất và niêm phong sau khi sửa xong (Pipeline 2PC -> auto merge -> auto push -> auto close issue)
.\harness.cmd flow --finish --task <TASK_ID>
```

Script sẽ tự động:
1. Kiểm tra tính sạch sẽ của working tree gốc và pull rebase `origin main`.
2. Dọn dẹp worktree rác (`git worktree prune`).
3. Khởi tạo worktree và nhánh `harness/<TASK_ID>`.
4. Đăng ký phân cấp cha-con trên Orca IDE.
5. Copy duy nhất bản Active Binary `$ActiveRuntime` (kiểm tra SHA-256).
6. Tạo junction `.venv`, `graphify-out`, và `.codegraph`.
7. Chạy `prepare` và niêm phong `context_manifest.yaml`.
8. Trích xuất contract và xuất ra **Task State Card** tại `task-<TASK_ID>/TASK_STATE_CARD.txt`.

---

## 4. Khuôn Mẫu Bàn Giao Bối Cảnh (Task State Card Contract)

Khi bàn giao nhiệm vụ cho Agent thực thi, **tuyệt đối không copy toàn bộ transcript chat cũ** (nguyên nhân gây lãng phí 75%–88% token do re-reading). Chỉ gửi đúng bản thẻ trạng thái chuẩn hóa:

```text
================================================================================
                      NAUTILUS HARNESS OS — TASK STATE CARD
================================================================================
TASK_ID:               <TASK_ID>
BRANCH:                harness/<TASK_ID>
WORKTREE:              D:\harness-flow\.worktrees\task-<TASK_ID>
ACTIVE_RUNTIME:        <ACTIVE_RUNTIME> (SHA-256: <HASH>)
RISK_LANE:             high_risk
CURRENT_STATUS:        READY_FOR_AGENT_EXECUTION

[MUTATION BOUNDARY - ALLOWED PATHS]
  - <allowed_path_1>
  - <allowed_path_2>

[VERIFICATION COMMANDS - COMMAND MANIFEST SSOT]
  - <cmd_id_1>
  - <cmd_id_2>

[INSTRUCTIONS FOR FRESH AGENT]
  1. Chuyển context sang worktree độc lập: cd "D:\nautilus-v2\.worktrees\task-<TASK_ID>"
  2. Chỉ thực thi sửa mã nguồn STRICTLY bên trong danh sách allowed_paths.
  3. Chỉ chạy kiểm thử thông qua danh sách verification_command_ids đã khai báo.
  4. Tuyệt đối không thăm dò (poll) vòng lặp; báo cáo kết quả kèm bằng chứng máy (Machine Evidence).
================================================================================
```

---

## 5. Checklist Nghiệm Thu Pre-Dispatch (Bảo Đảm Đầy Đủ Trước Khi Báo Agent)

Trước khi gửi Task State Card cho Agent, kiểm tra nhanh 5 tiêu chí:
- [ ] Thư mục worktree tồn tại và chứa file liên kết `.git`.
- [ ] Nhánh Git bắt đầu bằng `harness/`.
- [ ] File `bin/releases/$ActiveRuntime/nautilus-harness-runtime.exe` và `runtime_manifest.json` tồn tại, SHA256 khớp manifest.
- [ ] Thư mục `.venv` và `graphify-out` là directory junctions hợp lệ.
- [ ] File `TASK_STATE_CARD.txt` đã được ghi vào thư mục worktree.
