---
id: HARNESS_OS_LESSONS_LEDGER
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
scope: CENTRAL_HARNESS_OS_ONLY
status: ACTIVE
created_at: 2026-11-08
---

# SỔ CÁI BÀI HỌC ĐÚC KẾT CỦA RIÊNG HỆ ĐIỀU HÀNH HARNESS (`D:\harness-flow`)

Tài liệu này là **Learning Loop độc lập của riêng `D:\harness-flow` (`Central Harness OS`)**, ghi nhận và chấm điểm (`0..100 điểm`) các bài học về Kiến trúc Gate/Hook, Đóng gói Binary Vault (`NRH-*`), Cách ly Đa Dự Án, và Quản trị Token/Context (`C_h`, `S_churn`). Các bài học nghiệp vụ của từng Project con được lưu riêng tại `<PROJECT>\docs\traces\ENGINEERING_LESSONS_LEDGER.md`.

| Mã Bài Học (`HL-XXX`) | Phạm Vi (`Scope`) | Nguyên Nhân Gốc & Hiện Tượng (`Root Cause & Symptom`) | Quy Tắc Cưỡng Chế / Chốt Chặn Đã Gắn Cứng (`Hardened Guard & Artifact Binding`) |
| :---: | :---: | :--- | :--- |
| **`HL-001`** | `[HARNESS_OS]` | Nguyên nhân: Đặt mã nguồn bộ máy `arch_doc_sync.rs` bên trong project con (`nautilus-rust-v2`) gây lẫn lộn `git diff` và phải mở ngoại lệ `Red Line 1`. | Chuyển toàn bộ mã nguồn về [`D:\harness-flow\crates\nautilus-rust-harness\src\main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs); chặn cứng `[BOUNDARY_VIOLATION]` nếu gọi `--build-release-binary` ngoài `D:\harness-flow`. |
| **`HL-002`** | `[HARNESS_OS]` | Nguyên nhân: Lưu file khóa phiên bản runtime vào `configs/runtime/` của project con làm vi phạm quy tắc 5 ngăn `configs/` nghiệp vụ. | Lưu khóa phiên bản tại `.agents/harness_runtime_lock.json` và thêm chốt chặn `[FORBIDDEN_CONFIGS_SUBFOLDER]` trong `verify_workspace_directory_and_file_placement`. |
| **`HL-003`** | `[HARNESS_OS]` | Nguyên nhân: Ghi đè `worktree_harness_state.json` và `NEXT_AGENT_HANDOVER_BRIEF.md` của project con vào `D:\harness-flow\docs\`, nhưng lại quên đồng bộ sang `.worktrees\wt2..wt6`. | Dùng hàm `collect_intra_project_targets` để đồng bộ nội bộ giữa `<PROJECT_ROOT>` và `<PROJECT_ROOT>\.worktrees\wt*`, cấm ghi state project vào `D:\harness-flow`. |
| **`HL-004`** | `[HARNESS_OS]` | Nguyên nhân: Ở Pass 2 (`OWNER_SIGNED`) của `execute_pipeline_ssot`, biến `states` nạp lại từ đĩa làm ghi đè mất cờ `cicd_verified = true` vừa lưu trong `execute_cicd_verification`. | Gán tường minh `states[card_idx].cicd_verified = cicd_receipt.status == "PASS"` trước khi gọi `save_worktree_states` trong `src/main.rs`. |
| **`HL-005`** | `[HARNESS_OS]` | Nguyên nhân: File quy tắc `maker_checker_policy.md` dài quá 200 dòng khi đồng bộ qua `--sync-governance` làm tổng token `Tier-0 Always-On` vượt trần `8,000 tokens`. | Nén `D:\harness-flow\.agents\rules\maker_checker_policy.md` xuống `<= 40 dòng` (`~7,166 / 8,000 tokens`) và kiểm toán tự động bằng `audit_context_and_skill_taxonomy`. |
| **`HL-006`** | `[HARNESS_OS]` | Nguyên nhân: Khi phát sinh yêu cầu nâng cấp Harness cuối một Milestone ở Project con, thiếu kênh nhận bàn giao chính thức về `D:\harness-flow`. | Thiết lập hộp thư `D:\harness-flow\docs\traces\HARNESS_INBOX_ESCALATIONS.md` (`--escalate-harness` & `## [HARNESS_ESCALATION]`) và tự động đóng phiếu khi build `NRH-*` mới. |
| **`HL-007`** | `[HARNESS_OS]` | Nguyên nhân: Ở Milestone cuối cùng (`WT-6`), nếu còn đề xuất cải tiến hậu triển khai thì không còn `WT-7` kế tiếp để nhận bàn giao. | Cấm đóng `WT-6` nếu còn bug (`Defects > 0`); tự động xuất `<PROJECT>\docs\plans\POST_RELEASE_MAINTENANCE_BACKLOG.md` bàn giao cho `OWNER_FINAL_ACCEPTANCE & PHASE_NEXT_AGENT`. |
