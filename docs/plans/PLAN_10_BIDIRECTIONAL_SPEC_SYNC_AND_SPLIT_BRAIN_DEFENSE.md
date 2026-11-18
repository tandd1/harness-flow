---
id: PLAN_10_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE
module: harness_os_core
pillar: P3_STRATEGY_AND_GATE_LOGIC
milestone: ISSUE-170
status: READY_FOR_EXECUTION
superseded_by: null
target_files:
  - scripts/sync_spec_worktree.py
  - harness.ps1
  - scripts/harness_flow.ps1
  - AGENTS.md
  - .agents/rules/ssot-and-atlas-governance.md
  - tests/governance/test_bidirectional_spec_sync.py
created_at: 2026-11-12
commit_binding: null
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_10`): HIỆN THỰC HÓA ĐỘNG CƠ ĐỒNG BỘ ĐẶC TẢ HAI CHIỀU & CƯỠNG CHẾ BẤT BIẾN AGENT (ISSUE #170)

- **Tài liệu Đặc tả**: [`docs/specs/SPEC_08_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md`](file:///D:/harness-flow/docs/specs/SPEC_08_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md)
- **Kế hoạch Thực thi**: [`docs/plans/PLAN_10_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md`](file:///D:/harness-flow/docs/plans/PLAN_10_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md)
- **Kho thực thi**: `D:\harness-flow`
- **Mã Issue**: `#170`

---

## 1. Trình Tự Thực Thi Từng Bước (Step-by-Step Execution)

```mermaid
flowchart TD
    S1["Bước 1: Hiện thực hóa scripts/sync_spec_worktree.py\n(Tái sử dụng WorktreeAdapter, băm Markdown & hợp nhất 2 chiều)"] --> S2["Bước 2: Nâng cấp harness.ps1\n(Thêm subcommand sync-spec & pre-hook trước prepare/cycle/close)"]
    S2 --> S3["Bước 3: Nâng cấp scripts/harness_flow.ps1\n(Bảo vệ untracked specs & sync ngay khi tạo worktree)"]
    S3 --> S4["Bước 4: Cập nhật Hiến pháp AGENTS.md & ssot-and-atlas-governance.md\n(Red Line 5 & Bất biến Đồng bộ 2 Chiều)"]
    S4 --> S5["Bước 5: Xây dựng bộ test tests/governance/test_bidirectional_spec_sync.py\n(4 kịch bản xác thực)"]
    S5 --> S6["Bước 6: Chạy kiểm thử pytest & xác minh toàn diện"]
```

---

## 2. Danh Sách Kiểm Tra Nghiệm Thu (Acceptance Criteria)

- [ ] `AC-1`: Lệnh `.\harness.cmd sync-spec --help` hiển thị hướng dẫn đầy đủ, trả về exit code 0.
- [ ] `AC-2`: File spec mới tạo trên Main tự động được sao chép sang Worktree khi chạy `sync-spec`.
- [ ] `AC-3`: File spec mới sửa trong Worktree tự động được sao chép về Main khi chạy `sync-spec`.
- [ ] `AC-4`: Khi cả Main và Worktree cùng được sửa (Concurrent Thinking), thuật toán `SectionAwareMarkdown3WayMerger` hợp nhất đầy đủ toàn bộ nội dung của cả 2 bên (Additive Union), không làm mất bất kỳ dòng nào.
- [ ] `AC-5`: Khi tạo worktree mới qua `harness_flow.ps1`, các file spec nháp untracked (`??`) không bị chặn và tự động được nạp sang worktree mới.
- [ ] `AC-6`: Hiến pháp `AGENTS.md` có đầy đủ Red Line 5 và Bidirectional Spec Sync Invariant.
- [ ] `AC-7`: Toàn bộ 4 test trong `tests/governance/test_bidirectional_spec_sync.py` đạt 100% PASS.
