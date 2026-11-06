# PHIẾU BÀN GIAO TỐI ƯU HÓA LỖI, THAO TÁC & TOKEN CHO AGENT TIẾP THEO (`NEXT_AGENT_HANDOVER_BRIEF.md`)

- **Tài liệu**: [`docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md`](file:///D:/harness-flow/docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md)
- **Đặc tả tham chiếu**: [`docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md`](file:///D:/harness-flow/docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md)
- **Bộ quét Telemetry gốc**: [`scripts/guards/transcript_watchdog.py`](file:///D:/harness-flow/scripts/guards/transcript_watchdog.py)

---

## 1. Mục Đích Của Phiếu Bàn Giao Này
Mỗi khi một Agent kết thúc một gói công việc (`WT-X`) tại bước `--close-prepare` và `--complete-seal`, hệ thống tự động trích xuất từ `transcript.jsonl` và nhật ký thực thi **5 nhóm thông tin thực tế** để vừa **hiển thị trực tiếp cho Chủ sở hữu (User) xem**, vừa **bàn giao cứng cho Agent tiếp theo (`WT-(X+1)`)** sửa đổi ngay cách làm:

1. **Lỗi / Bug Sai Đã Gặp & Cách Xử Lý Dứt Điểm (`Defects & Silent Failures`)**
2. **Thao Tác Bị Lặp Lại Nhiều Lần (`Repetitive Actions & High File Edit Churn >= 3x`)**
3. **Thao Tác Chạy Lâu Gây Nghẽn (`Latency Bottlenecks >= 30s/60s`)**
4. **Thao Tác Gây Tốn Token (`Small-Slice Reads < 120 dòng, Single-Read Turns, Unbatched Commands`)**
5. **Chỉ Dẫn Tối Ưu Hóa Bắt Buộc Cho Agent Kế Tiếp (`Mandatory Next-Agent Directives`)**

---

## 2. Bản Ghi Bàn Giao Mới Nhất (`Latest Handover Snapshot -> Ready for WT-1 / WT-2`)

| Hạng Mục Giám Sát | Phát Hiện Thực Tế Từ Phiên Trước (`Observed Telemetry`) | Nguyên Nhân Gốc (`Root Cause`) | Chỉ Dẫn Bắt Buộc Cho Agent Tiếp Theo (`Actionable Directive`) |
| :--- | :--- | :--- | :--- |
| **1. Lỗi / Bug Sai Đã Gặp (`Defects / Bugs`)** | Lỗi biên dịch `invalid format string: expected '}', found '|'` khi đặt chuỗi `_{filter\|gate}` bên trong macro `format!(...)` của Rust (`arch_doc_sync.rs`). | Dấu `{` và `}` trong macro `format!` của Rust được hiểu là biến nội suy nếu không nhân đôi `{{` `}}` hoặc đổi sang ngoặc tròn `(...)`. | Khi viết thông báo lỗi hoặc chuỗi regex trong `format!` / `println!` của Rust, luôn dùng `_(filter\|gate)` hoặc escape `{{` `}}`. |
| **2. Thao Tác Lặp Lại (`Repetitive Actions`)** | Đổi tên thư mục hoa-thường (`docs/Specs` $\to$ `docs/specs`) trực tiếp trên Windows NTFS rồi chạy `Remove-Item` làm mất thư mục. | Hệ thống file Windows NTFS không phân biệt hoa-thường (`case-insensitive`), nên `docs/Specs` và `docs/specs` trỏ vào cùng 1 inode. | Trên Windows, khi đổi tên file/thư mục chỉ khác chữ hoa-thường, bắt buộc dùng `git mv <old> <tmp> && git mv <tmp> <new>` trong 1 lệnh duy nhất. |
| **3. Thao Tác Chạy Lâu (`Latency Bottlenecks`)** | Chạy `cargo test` hoặc `cargo clippy` riêng lẻ ở nhiều lượt (`turns`) khác nhau làm tăng thời gian chờ tổng cộng. | Không gộp (`batch`) các lệnh kiểm tra Rust trong cùng một lần gọi `run_command`. | Luôn gộp chung `cargo run --bin arch_doc_sync -- --sync --verify; cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings` trong **1 lệnh `run_command` duy nhất**. |
| **4. Thao Tác Tốn Token (`Token Waste`)** | Đọc file cắt lát nhỏ (`< 120` dòng) hoặc gọi `read_file` từng file một qua nhiều lượt liên tiếp. | Chưa tận dụng khả năng gọi song song (`parallel tool calls`) và cửa sổ đọc `800` dòng/lần. | • Gọi **song song tất cả các lệnh `read_file`** cần thiết trong **1 lượt duy nhất** (đọc tối đa `800` dòng/file).<br>• Soạn trọn vẹn nội dung file trong **1 lần `write_file`/`edit_file`** để giữ `File Churn = 1x`. |
