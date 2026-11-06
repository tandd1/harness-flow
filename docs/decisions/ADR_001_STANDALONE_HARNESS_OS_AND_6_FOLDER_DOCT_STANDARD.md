# ADR-001: Tách Biệt Kho `D:\harness-flow` Độc Lập, Chuẩn Hóa 6 Thư Mục `docs/` & Thực Thi Khung Sắt 5 Bước Qua Binary Biên Dịch

- **Tài liệu**: [`docs/decisions/ADR_001_STANDALONE_HARNESS_OS_AND_6_FOLDER_DOCT_STANDARD.md`](file:///D:/harness-flow/docs/decisions/ADR_001_STANDALONE_HARNESS_OS_AND_6_FOLDER_DOCT_STANDARD.md)
- **Trạng thái**: `ACCEPTED`
- **Ngày ban hành**: `2026-11-06`

---

## 1. Bối Cảnh (Context)
- Khi làm việc với Coding Agent trên các dự án phức tạp, nếu chỉ dùng hướng dẫn văn bản (`Prompt`), Agent thường xuyên quên quy tắc, sửa tràn lan ngoài phạm vi, quên kiểm tra hoặc bỏ qua bước đúc kết bài học.
- Tuy nhiên, nếu đặt toàn bộ mã nguồn Python/PowerShell của hệ thống Harness chung một thư mục với mã nguồn sản phẩm (`D:\nautilus-rust-v2`), Agent sẽ bị nhiễu ngữ cảnh và làm mất tính thuần khiết `100% Pure-Rust`.

## 2. Quyết Định Kiến Trúc (Decision)
1. **Tách `D:\harness-flow` thành Kho Quản Trị Độc Lập (`Standalone Harness OS`)** và chuẩn hóa thư mục `docs/` của `D:\harness-flow` theo đúng **6 ngăn chuẩn (`architecture`, `specs`, `plans`, `decisions`, `traces`, `reports`)** giống hệt `D:\nautilus-rust-v2`.
2. **Giữ nguyên 100% Khung Sắt Tuần Tự 5 Bước + Maker/Checker + Learning Loop**:
   - `1. Prepare & Inject Lessons` $\to$ `2. Bounded Code in Worktree` $\to$ `3. Verify TIER_3 + Score-Trace >= 3/3 + Close-Prepare [MAKER STOP]` $\to$ `4. Owner Sign Approval` $\to$ `5. Complete-Seal & Append New Lessons`.
3. **Biên dịch Khung Sắt 5 Bước vào Binary Thực Thi (`arch_doc_sync.rs`)**: Đảm bảo tốc độ kiểm tra dưới `300ms`, không cần copy file `.py` sang `D:\nautilus-rust-v2` nhưng vẫn cưỡng chế tuyệt đối từng bước và đồng bộ Sổ cái Bài học [`ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md) giữa hai kho.
