---
id: SPEC_08_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE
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

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_08`): ĐỘNG CƠ ĐỒNG BỘ ĐẶC TẢ HAI CHIỀU MAIN ⟷ WORKTREE & PHÒNG THỦ SPLIT-BRAIN (ISSUE #170)
## Chuẩn Thiết Kế Tích Hợp: CodeGraph, Graphify, 6 Trụ Cột Kiến Trúc, 5 Tầng ICD Hàng Không Vũ Trụ (DO-178C DAL-A) & 4 Quy Tắc Thực Chiến

- **Tài liệu Đặc tả**: [`docs/specs/SPEC_08_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md`](file:///D:/harness-flow/docs/specs/SPEC_08_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md)
- **Kế hoạch Thực thi**: [`docs/plans/PLAN_10_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md`](file:///D:/harness-flow/docs/plans/PLAN_10_BIDIRECTIONAL_SPEC_SYNC_AND_SPLIT_BRAIN_DEFENSE.md)
- **Kho thực thi**: `D:\harness-flow`
- **Mã Issue**: `#170`
- **Trạng thái**: `READY_FOR_EXECUTION`

---

## 1. Bối Cảnh Nghiệp Vụ & Bài Toán Cần Giải Quyết

Trong quy trình phát triển tác vụ định lượng và kỹ nghệ hệ thống với Git Worktree và Multi-Agent:
1. **Thói Quen Phân Tích Đồng Thời (Concurrent Thinking)**:
   - Chủ sở hữu (User) thường tiếp tục suy nghĩ và ghi chép thêm yêu cầu tại nhánh chính (`main`), đồng thời trong worktree nhánh con (`.worktrees/task-...`) User và Agent cũng phân tích tiếp các chi tiết kỹ thuật.
2. **Sự Cố Lệch Pha & Thất Lạc Thông Tin (Split-Brain & Information Loss)**:
   - Các file nháp tạo mới (`?? docs/specs/...`) ở Main chưa được commit, khi `harness_flow.ps1` tạo worktree từ commit HEAD thì file nháp bị bỏ rơi lại ở Main.
   - Khi Người dùng yêu cầu *"cập nhật và đồng bộ spec/plan"*, Agent chỉ đọc tài liệu trong thư mục hiện hành (Worktree) hoặc ghi đè mù quáng một chiều, làm mất toàn bộ nội dung vừa phân tích ở bên còn lại.
   - Khi vào worktree không thấy spec, Agent vi phạm quy tắc: tự nhìn tên nhánh/thư mục và suy diễn ra spec mới (Hallucinated Spec Reconstruction), dẫn đến bỏ sót hàng loạt yêu cầu thực tế.

---

## 2. Kiến Trúc Giải Pháp & 5 Tầng ICD Hàng Không Vũ Trụ (DO-178C §6.4.4.2)

Hệ thống thiết lập Động Cơ Đồng Bộ 2 Chiều (`WorktreeSpecSyncEngine` trong `scripts/sync_spec_worktree.py`) tuân thủ 5 tầng ICD:

1. **Tầng 1 (AST Call-Graph)**:
   - Điểm nhập lệnh: `harness.ps1` (subcommand `sync-spec`) và `scripts/harness_flow.ps1`.
   - Gọi động cơ `sync_spec_worktree.py` kế thừa `WorktreeAdapter._run_git()`.
2. **Tầng 2 (Container & Process Topology)**:
   - Phân giải tự động thư mục cha (`$CommonRepoRoot`) thông qua `git rev-parse --git-common-dir`.
   - Hoạt động liền mạch trên cả Host Windows NTFS và Docker Linux.
3. **Tầng 3 (DB & State Consistency)**:
   - Bảo toàn tính nhất quán giữa file trên đĩa và SQLite projection (`harness.db`).
4. **Tầng 4 (Payload Contract & AST Markdown Tree)**:
   - Tách tài liệu Markdown thành các Section theo Regex `r'^(#{1,4}\s+.+)$'`.
   - Thực hiện phép hợp **Additive-Only Union** theo nguyên tắc:
     - Giữ nguyên các phần tử không đổi.
     - Ghép các section mới từ Main và Worktree.
     - Đối với cùng một section: ghép hợp nhất các checklist items (`- [ ]`) và đoạn văn mới, tuyệt đối không xóa.
5. **Tầng 5 (Fail-Closed Boundary)**:
   - Nếu phát hiện xung đột không thể tự động hợp nhất một cách an toàn $\to$ DỪNG NGAY LẬP TỨC (`HALT`) và trả về mã lỗi `2`, yêu cầu Chủ sở hữu quyết định.

---

## 3. Các Thành Phần Triển Khai Trong Task #170

1. **`scripts/sync_spec_worktree.py`**:
   - `WorktreeSpecSyncEngine`: Nhận diện root và worktree, quét `docs/specs`, `docs/plans`, `task_contract.json`, `CHECKLIST.md`.
   - Thuật toán `merge_markdown_sections(text_main, text_wt)`.
   - Quét chống rò rỉ secret trước khi ghi.
   - Ghi đồng thời vào cả hai đường dẫn file trên đĩa.
2. **`harness.ps1`**:
   - Bổ sung lệnh CLI: `.\harness.cmd sync-spec [--task <ID>] [--direction both|to-worktree|to-root] [--dry-run]`.
   - Thêm Pre-hook tự động chạy ngầm trước `prepare`, `cycle`, `close`, `pipeline`.
3. **`scripts/harness_flow.ps1`**:
   - Bảo vệ file untracked `?? docs/specs/` và `?? docs/plans/`.
   - Kế thừa tự động specs từ Main sang Worktree ngay tại thời điểm tạo (`Step 3/4`).
4. **Hiến Pháp Agent (`AGENTS.md` & `.agents/rules/ssot-and-atlas-governance.md`)**:
   - **Red Line 5: Anti-Hallucinated Spec & Worktree Spec Invariant**.
   - **Bidirectional Spec Sync Invariant & Additive-Only Rule**.
5. **Bộ Kiểm Thử Tự Động (`tests/governance/test_bidirectional_spec_sync.py`)**:
   - 4 kịch bản test xác thực 100% độ tin cậy.
