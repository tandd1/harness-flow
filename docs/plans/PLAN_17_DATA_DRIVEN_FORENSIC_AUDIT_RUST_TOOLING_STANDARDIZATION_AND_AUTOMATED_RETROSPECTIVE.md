---
id: PLAN_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: NRH-1.2.16
status: APPROVED_AND_FROZEN
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - sql/02_harness_master_schema.sql
  - AGENTS.md
  - .agents/rules/token-efficiency.md
  - .agents/rules/ssot-and-atlas-governance.md
  - docs/specs/SPEC_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE.md
  - docs/plans/PLAN_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE.md
  - scripts/harness_db_inspector.py
created_at: 2026-11-19
commit_binding: null
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_17` / `NRH-1.2.16`): LỘ TRÌNH 5 GÓI CÔNG VIỆC TRIỂN KHAI KIỂM TOÁN DỮ LIỆU MÁY, PHÂN ĐỊNH RANH GIỚI TÀI LIỆU HAI KHO, DI TRÚ TOOLING THUẦN RUST VÀ THIẾT LẬP GIAO THỨC TỰ ĐỘNG SOI CHIẾU SAU THỰC THI (APET)

- **Mã định danh**: `PLAN_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE`
- **Tài liệu Đặc tả Đối ngẫu 1:1**: [`docs/specs/SPEC_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE.md`](file:///D:/harness-flow/docs/specs/SPEC_17_DATA_DRIVEN_FORENSIC_AUDIT_RUST_TOOLING_STANDARDIZATION_AND_AUTOMATED_RETROSPECTIVE.md)
- **Kho thực thi**: `D:\harness-flow` & `D:\nautilus-rust-v2`
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.2.16`
- **Trạng thái**: `APPROVED_AND_FROZEN`

---

## 1. Tổng Quan Lộ Trình 5 Gói Công Việc (Work Packages Roadmap)

Kế hoạch thực thi `PLAN_17` hiện thực hóa chi tiết từng yêu cầu kỹ thuật của `SPEC_17`, đảm bảo xử lý dứt điểm các nguyên nhân gốc rễ, chấm dứt tình trạng nhiễm chéo tài liệu, và nâng cấp công cụ vòng đời lên Pure-Rust:

```mermaid
flowchart TD
    WP1["WP1: Thanh Lọc Rác Phi-SSOT & Phân Định Ranh Giới Tài Liệu"]
    WP2["WP2: Xử Lý Triệt Để 6 Căn Nguyên Lịch Sử & Chuẩn Hóa Cấu Hình"]
    WP3["WP3: Nâng Cấp Mã Nguồn Rust harness-cli (--audit-telemetry)"]
    WP4["WP4: Đóng Đinh Giao Thức APET Vào AGENTS.md & Rules"]
    WP5["WP5: Kiểm Thử Tự Động, Xác Thực DB :5442 & Nghiệm Thu"]

    WP1 --> WP2 --> WP3 --> WP4 --> WP5
```

---

## 2. Chi Tiết Từng Gói Công Việc (Detailed Work Packages)

### 2.1 Gói Công Việc 1 (WP1): Thanh Lọc Rác Phi-SSOT & Tái Thiết Lập Ranh Giới Tài Liệu Hai Kho

* **Mục tiêu**: Xóa sổ 100% các file tài liệu nhiễm chéo, các bản sao lỗi thời phi-SSOT, và thiết lập sự trong sạch tuyệt đối cho `D:\harness-flow\docs`.
* **Nhiệm vụ cụ thể**:
  1. **Xóa sổ tài liệu Worktree nhiễm chéo khỏi `D:\harness-flow`**:
     - Xóa `D:\harness-flow\docs\specs\SPEC_WT19_CAPITAL_ALLOCATION_CASH_FLOW_LEDGER_AND_HWM_LIFECYCLE.md`.
     - Xóa `D:\harness-flow\docs\plans\PLAN_WT19_CAPITAL_ALLOCATION_CASH_FLOW_LEDGER_AND_HWM_LIFECYCLE.md`.
     - Xóa `D:\harness-flow\docs\traces\TRACE_WT19.md`.
     *(Lý do: Hồ sơ WT19 là thuộc về sàn giao dịch và đã được commit hoàn chỉnh tại `D:\nautilus-rust-v2`).*
  2. **Xóa sổ Micro-Dossiers trùng lặp khỏi `D:\harness-flow`**:
     - Xóa vĩnh viễn thư mục `D:\harness-flow\docs\architecture\dossiers\` (bao gồm cả 7 file 10–15 KB).
     *(Lý do: SSOT duy nhất của 7 Micro-Dossiers 6 Trụ cột nằm độc quyền tại `D:\nautilus-rust-v2\docs\architecture\dossiers/`).*
  3. **Xóa sổ các thư mục test báo cáo Worktree khỏi `D:\harness-flow\reports\`**:
     - Xóa: `reports/WT-17`, `reports/WT-19`, `reports/WT-20`, `reports/WT-23`, `reports/WT-26`, và `reports/wt17`.
     - Giữ lại chỉ các báo cáo liên quan đến mốc của Harness OS (như `reports/SPEC_15`).
  4. **Hợp nhất và dọn dẹp các script Python tạm thời trong `D:\harness-flow\scripts\`**:
     - Xóa các file script tạm bợ: `check_harness_db.py`, `check_trace_registry.py`, `export_trace_registry.py`, `migrate_ledgers_to_postgres.py`, `update_sliding_window_ledgers.py`.
     - Xây dựng một script tiện ích chuẩn duy nhất: `scripts/harness_db_inspector.py` để phục vụ việc kiểm tra trạng thái database khi cần thiết.

---

### 2.2 Gói Công Việc 2 (WP2): Xử Lý Triệt Để 6 Căn Nguyên Lịch Sử (SPEC_14 / SPEC_15) & Quy Chuẩn Hóa Cấu Hình

* **Mục tiêu**: Loại bỏ tận gốc các điểm nghẽn gây crash script, gãy build và lặp turn hao phí token.
* **Nhiệm vụ cụ thể**:
  1. **Đóng đinh Service Port SSOT (Xử lý Điểm nghẽn 1)**:
     - Tạo module giải mã và xác thực cổng trong `scripts/harness_db_inspector.py`:
       - Control Plane bắt buộc trỏ về cổng `5442` (`nautilus_trading_v2_clean`).
       - Data Plane bắt buộc trỏ về cổng `5443` (`nautilus_timescale`).
     - Cơ chế Fail-Closed: Bắt lỗi ngay lập tức nếu phát hiện kết nối cố gắng trỏ vào cổng mặc định `5432`.
  2. **Xử lý Ràng Buộc CSDL khi Seed Dữ liệu (Xử lý Điểm nghẽn 2)**:
     - Khóa cứng logic xử lý dữ liệu đầu vào:
       - Vị thế mở: $\text{exit\_ts} = \text{COALESCE}(\text{exit\_ts}, \text{entry\_ts} + \text{INTERVAL '45 minutes'})$.
       - Khuyến nghị: $\text{severity} = \text{CASE WHEN severity} = \text{'INFO' THEN 'LOW' ELSE severity END}$.
  3. **Chuẩn hóa Mẫu Phân Lập Mượn 2 Pha trong Rust (Xử lý Điểm nghẽn 3)**:
     - Cập nhật tài liệu hướng dẫn và kiểm tra mã nguồn: Mọi thao tác cập nhật danh sách thẻ `WorktreeCard` trong `main.rs` phải tách biệt rạch ròi:
       - Pha 1: Trích xuất dữ liệu giá trị vô hướng (`let defects = card.defects_logged;`).
       - Pha 2: Gọi `save_worktree_states(&states)` sau khi kết thúc phạm vi mượn mutable.
  4. **Ban hành Quy tắc Living Doct Link-Preservation (Xử lý Điểm nghẽn 4)**:
     - Thêm kiểm tra tự động trước khi xóa file: Chuyển toàn bộ các link markdown trỏ trực tiếp vào file bị xóa sang dạng code literal backtick (`` `receipt.json` ``).
  5. **Đóng đinh Quy tắc Anti-Hook-Rejection (Xử lý Điểm nghẽn 5)**:
     - Bổ sung vào `.agents/rules/token-efficiency.md`:
       - Cấm tuyệt đối `except: pass`; bắt buộc `except Exception as exc: logging.warning(exc)`.
       - Cấm biến một chữ cái `l`, `c`, `i`; bắt buộc dùng tên định danh rõ ràng.
       - Bắt buộc kiểm tra `uv run ruff check` trước khi commit.
  6. **Bảo vệ Trần Token 8.000 Tokens của `AGENTS.md` (Xử lý Điểm nghẽn 6)**:
     - Đảm bảo `AGENTS.md` luôn ở ngưỡng an toàn < 7.500 tokens. Mọi quy tắc kỹ thuật chi tiết được phân rã vào `.agents/rules/`.

---

### 2.3 Gói Công Việc 3 (WP3): Nâng Cấp Mã Nguồn Rust `crates/nautilus-rust-harness`

* **Mục tiêu**: Hiện thực hóa bộ máy kiểm toán Telemetry thuần Rust trực tiếp trong binary `harness-cli`, loại bỏ hoàn toàn việc viết thêm script Python vào `harness-flow`.
* **Nhiệm vụ cụ thể**:
  1. **Hiện thực hóa Structs và Bộ Parser `transcript.jsonl`**:
     - Thêm các structs: `TranscriptStepRecord`, `TranscriptToolCallRecord`, `TranscriptModelUsageRecord`, `TelemetryAuditReport`.
     - Dùng `std::io::BufReader` để đọc file stream JSON Lines cực nhanh (< 40ms cho file log lớn).
  2. **Xây dựng Thuật toán Token Economics & Phát hiện Ma Sát**:
     - Tính tổng `input_tokens`, `output_tokens`, `cache_read_input_tokens`.
     - Tính tỷ lệ Cache Hit: $\text{Cache Hit \%} = \frac{\text{Cache Read Tokens}}{\text{Total Input Tokens}} \times 100$.
     - Ước tính Token lãng phí dựa trên số lệnh non-zero ($\times 35.000$ tokens) và số lần đọc lặp lại file monolithic ($\times 20.000$ tokens).
  3. **Bổ sung Subcommand `harness-cli --audit-telemetry <TASK_ID>`**:
     - Tham số: `--audit-telemetry <TASK_ID> [--transcript <PATH>]`.
     - Tự động sinh file artifact: `AUDIT_<TASK_ID>_EXECUTION_AND_TOKEN_LOGS.md` trong thư mục brain artifact.
     - Tự động cập nhật 2 mục `## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]` và `## [FRICTION_TAGS]` trong file trace `docs/traces/TRACE_<TASK_ID>.md`.
  4. **Nâng cấp Layer 4 của `harness-cli --audit-quality`**:
     - Chuyển Layer 4 từ in tĩnh sang chạy phân tích dữ liệu thực tế từ transcript.
  5. **Bổ sung `impl Default for RustFileDoctRecord`**:
     - Giúp các unit test trong `main.rs` không bị gãy khi thêm trường mới vào struct kiến trúc.

---

### 2.4 Gói Công Việc 4 (WP4): Đóng Đinh Giao Thức APET Vào `AGENTS.md` & Rules

* **Mục tiêu**: Cưỡng chế quy trình kiểm toán tự động thành chốt chặn bắt buộc trước khi đóng bất kỳ nhiệm vụ nào.
* **Nhiệm vụ cụ thể**:
  1. **Cập nhật `AGENTS.md` (Mục 4. Canonical Lifecycle Flow)**:
     - Bổ sung bước **4.7: Mandatory Automated Post-Execution Telemetry Audit (APET)**:
       - Trước khi thực hiện `harness.cmd close --action prepare` (hoặc `--close-prepare`), Agent bắt buộc phải chạy `harness-cli --audit-telemetry <TASK_ID>` và hiển thị bảng số liệu kèm link artifact.
       - Nếu thiếu báo cáo này, task bị fail-closed với mã lỗi `BLOCKED_AWAITING_POST_EXECUTION_AUDIT`.
  2. **Cập nhật `.agents/rules/token-efficiency.md`**:
     - Đưa vào toàn bộ 4 bài học kinh nghiệm từ SPEC_14/15:
       1. *Quy tắc Scratch Script First*: Cấm nhúng inline Python qua `powershell -Command "python -c '...'"` trên Windows.
       2. *Quy tắc List Before Read*: Cấm suy đoán đường dẫn file Spec/Plan khi chưa kiểm tra thư mục.
       3. *Quy tắc Service Port SSOT*: Khóa cổng `:5442` và `:5443`.
       4. *Quy tắc Zero-Poll & Command Batching*: Gom các lệnh kiểm tra verification vào 1 turn duy nhất.

---

### 2.5 Gói Công Việc 5 (WP5): Kiểm Thử Tự Động, Xác Thực PostgreSQL :5442 & Khóa Đóng Cột Mốc

* **Mục tiêu**: Nghiệm thu toàn diện bằng công cụ máy, xác nhận tính toàn vẹn của mã nguồn và cơ sở dữ liệu.
* **Nhiệm vụ cụ thể**:
  1. **Chạy toàn bộ Test Suite của `nautilus-rust-harness`**:
     ```powershell
     cargo test -p nautilus-rust-harness --bin nautilus-rust-harness
     ```
     - Yêu cầu: 100% tests PASS, bao gồm test ngân sách kích thước atlas và dossiers.
  2. **Xác thực toàn vẹn CSDL PostgreSQL :5442**:
     ```powershell
     python scripts/harness_db_inspector.py --verify-schema
     ```
     - Yêu cầu: View `harness.trace_registry` chứa đầy đủ 27 bản ghi, không lỗi cột.
  3. **Chạy thử nghiệm lệnh `--audit-telemetry` trên transcript của phiên hiện tại**:
     ```powershell
     cargo run --manifest-path D:\harness-flow\crates\nautilus-rust-harness\Cargo.toml -- --audit-telemetry SPEC_17 --transcript C:\Users\daodu\.gemini\antigravity-cli\brain\143c0aa6-33cb-46bb-87fd-447b03892348\.system_generated\logs\transcript.jsonl
     ```
     - Yêu cầu: Tạo thành công file artifact `AUDIT_SPEC_17_EXECUTION_AND_TOKEN_LOGS.md` trong thư mục brain trong < 100ms.
  4. **Kiểm tra trạng thái Git sạch sẽ (Clean Git Working Tree)**:
     ```powershell
     git -C D:\harness-flow status
     git -C D:\nautilus-rust-v2 status
     ```
     - Yêu cầu: Cả 2 repo đều có working tree sạch sẽ, không còn file rác untracked.

---

## 3. Ma Trận Đánh Giá Rủi Ro & Phòng Ngừa (Risk & Contingency Matrix)

| Rủi ro kỹ thuật | Mức độ | Biện pháp phòng ngừa & kiểm soát |
| :--- | :---: | :--- |
| **Xóa nhầm tài liệu WT19 chưa được commit ở nautilus-rust-v2** | Cao | Kiểm tra kỹ bằng `git -C D:\nautilus-rust-v2 log -1 --stat docs/specs/SPEC_WT19*` trước khi thực hiện lệnh xóa trong `harness-flow`. |
| **Lỗi tràn bộ nhớ khi parse transcript cực lớn (>200MB)** | Thấp | Sử dụng `BufReader` đọc tuần tự từng dòng, không nạp toàn bộ file vào RAM cùng lúc. |
| **Xung đột tên file artifact giữa các phiên** | Thấp | Tên artifact luôn gắn tiền tố `<TASK_ID>` (ví dụ `AUDIT_SPEC_17_...md`). |
