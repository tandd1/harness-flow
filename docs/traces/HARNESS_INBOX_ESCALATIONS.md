---
id: HARNESS_INBOX_ESCALATIONS
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
scope: CROSS_PLANE_ESCALATION_INBOX
status: ACTIVE
created_at: 2026-11-08
---

# HỘP THƯ NHẬN BÀN GIAO NÂNG CẤP & BUILD LẠI HARNESS (`HARNESS_INBOX_ESCALATIONS.md`)

Mọi yêu cầu sửa lỗi công cụ, bổ sung Gate/Hook, hoặc build lại Binary `NRH-*` phát sinh sau mỗi Task/Milestone từ các Project con (`D:\nautilus-rust-v2`, ...) được bàn giao tự động về bảng này (qua mục `## [HARNESS_ESCALATION]` trong `TRACE_WT<X>.md` hoặc lệnh `--escalate-harness`).
- Khi một phiếu đang ở trạng thái **`RESOLVED_BY_NRH-1.2.3`**, bộ máy sẽ nhắc/chặn ở đầu Milestone kế tiếp để Agent tại `D:\harness-flow` xử lý và chạy `--build-release-binary`.
- Ngay khi `--build-release-binary` đóng gói thành công phiên bản `NRH-*` mới vào Central Vault, mọi phiếu `RESOLVED_BY_NRH-1.2.3` sẽ tự động chuyển sang **`RESOLVED_BY_<NRH-VER>`**.

| Mã Phiếu (`ESC-ID`) | Nguồn Bàn Giao (`Project / Milestone`) | Nội Dung Lỗi Công Cụ / Đề Xuất Nâng Cấp Harness (`Issue & Action`) | Trạng Thái Xử Lý (`Status`) |
| :---: | :---: | :--- | :---: |
| **`ESC-001`** | `nautilus-rust-v2 / WT-1` | Sửa lỗi ghi đè `cicd_verified` ở Pass 2; bổ sung bắt buộc in Báo cáo 4 Mục ra chat (`L-017`) và nén `maker_checker_policy.md`. | `RESOLVED_BY_NRH-1.2.1` |
| **`ESC-002`** | `nautilus-rust-v2 / WT-1` | Tách bạch tuyệt đối mã nguồn `D:\harness-flow` vs Project con (`Thin Proxy arch_doc_sync.rs`), xóa `configs/runtime/` khỏi project con, và thêm `.codegraph` vào `ALLOWED_ROOT_DIRS`. | `RESOLVED_BY_NRH-1.2.2` |
| **`ESC-003`** | `nautilus-rust-v2 / WT-1` | Bổ sung hộp thư nhận bàn giao `HARNESS_INBOX_ESCALATIONS.md`, bàn giao cuối kỳ `WT-6` (`POST_RELEASE_MAINTENANCE_BACKLOG.md`), và chấm điểm `0..100` cho 2 vòng Learning Loop độc lập. | `RESOLVED_BY_NRH-1.2.3` |
| **`ESC-004`** | `nautilus-rust-v2 / WT-3` | Nâng cấp Harness OS lên `NRH-1.2.4`: Bắt buộc ký số Ed25519 qua ak vault (`D:\vault\vault.enc` / `D:\vault\owner_private_key.pem`) trong lệnh `--owner-sign` trước khi đóng dấu WT-3 (thay thế hoàn toàn FNV1a-64 dummy hash). | `RESOLVED_BY_NRH-1.2.4` |
