# KẾ HOẠCH THỰC THI (`PLAN_05`): THIẾT LẬP CỔNG DỪNG BẮT BUỘC 3 CẤP ĐỘ, KHÓA CHẶT 4 RANH GIỚI ĐỎ & RÀNG BUỘC MÁY MÓC TRONG HARNESS FLOW

- **Tài liệu**: [`docs/plans/PLAN_05_ENFORCE_INTERACTIVE_HALT_GATE_AND_GOVERNANCE_RULES.md`](file:///D:/harness-flow/docs/plans/PLAN_05_ENFORCE_INTERACTIVE_HALT_GATE_AND_GOVERNANCE_RULES.md)
- **Đặc tả kỹ thuật tham chiếu**: [`docs/specs/SPEC_04_INTERACTIVE_HALT_GATE_AND_ZERO_SILENT_ASSUMPTIONS.md`](file:///D:/harness-flow/docs/specs/SPEC_04_INTERACTIVE_HALT_GATE_AND_ZERO_SILENT_ASSUMPTIONS.md)
- **Kế hoạch tiền nhiệm**: [`docs/plans/PLAN_04_FIX_BUGS_DEDUPLICATE_AND_AUTHENTICATE_SSOT.md`](file:///D:/harness-flow/docs/plans/PLAN_04_FIX_BUGS_DEDUPLICATE_AND_AUTHENTICATE_SSOT.md)
- **Kho quản trị gốc (`Harness OS`)**: [`D:\harness-flow\AGENTS.md`](file:///D:/harness-flow/AGENTS.md)
- **Kho thực thi đích (`Execution Workspace`)**: `D:\nautilus-rust-v2`
- **Phiên bản**: `v1.0 — 3-Level Interactive Halt Gate Implementation Plan`

---

## 1. Tóm Tắt Mục Tiêu & 3 Cấp Độ Triển Khai

Kế hoạch này hiện thực hóa toàn bộ nội dung trong `SPEC_04` nhằm chấm dứt triệt để tình trạng Agent tự ý quyết định, âm thầm sửa sai (silent self-healing) và tự mở rộng phạm vi công việc.

```mermaid
graph TD
    subgraph Level 1: Hiến pháp Agent
        L1["AGENTS.md & maker_checker_policy.md<br/>Chuẩn hóa 4 Ranh giới đỏ + Friction Log"]
    end
    subgraph Level 2: Hợp đồng Nhiệm vụ
        L2["task_contract.json & schema<br/>Khóa cứng allowed_paths + halt_gate_policy"]
    end
    subgraph Level 3: Ràng buộc Máy móc
        L3["arch_doc_sync.rs & Harness Runner<br/>Chặn git diff + Exit Code 2 AWAITING_OWNER_INPUT"]
    end
    L1 --> L2 --> L3
```

---

## 2. Lộ Trình 5 Pha Triển Khai Tuần Tự

### Pha 1: Cập Nhật Hiến Pháp Agent & Chính Sách Phân Quyền Maker–Checker
- **Mục tiêu**: Bổ sung điều khoản "Zero Silent Assumptions & Interactive Halt Protocol" và định nghĩa chi tiết 4 Ranh Giới Đỏ.
- **Các bước thực hiện**:
  1. Cập nhật [`D:\harness-flow\AGENTS.md`](file:///D:/harness-flow/AGENTS.md):
     - Thêm Mục 7: *"Zero Silent Assumptions & Interactive Halt Protocol (The 4 Red Lines)"*.
     - Quy định rõ ràng: Scope Expansion, Test Mutation, Gate/Doct Violation, 1-Fail Rule.
  2. Cập nhật [`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md):
     - Đồng bộ quy định Mục 4 về 4 Ranh giới đỏ để Agent làm việc bên Rust Workspace cũng bị ràng buộc tương tự.
  3. Cập nhật [`D:\harness-flow\.agents\rules\maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md):
     - Thêm Mục 6: *"The 4 Red Lines & Interactive Halt Gate Protocol (Zero Silent Self-Healing)"*.
     - Quy định bắt buộc dùng `ask_question` hoặc dừng turn kèm mẫu Friction Log khi chạm bất kỳ ranh giới nào.
- **Tiêu chí nghiệm thu Pha 1**: Cả 3 file chính sách được cập nhật chuẩn xác, không có xung đột từ ngữ.

---

### Pha 2: Cập Nhật Schema & Bản Mẫu `task_contract.json`
- **Mục tiêu**: Chuẩn hóa cấu trúc ràng buộc máy móc trong hợp đồng nhiệm vụ.
- **Các bước thực hiện**:
  1. Cập nhật [`harness/schemas/task_contract.schema.json`](file:///D:/harness-flow/harness/schemas/task_contract.schema.json):
     - Khai báo schema cho thuộc tính `halt_gate_policy`:
       - `interactive_halt_enabled` (boolean, default: true)
       - `max_compile_syntax_retries` (integer, default: 1)
       - `disallow_test_mutation` (boolean, default: true)
       - `immutable_test_globs` (array of string)
       - `halt_on_living_doct_violation` (boolean, default: true)
       - `allow_system_release_build` (boolean, default: false)
  2. Cập nhật [`harness/templates/task_contract.json`](file:///D:/harness-flow/harness/templates/task_contract.json):
     - Thêm khối cấu hình mẫu `halt_gate_policy` chuẩn.
     - Cấu hình mặc định `forbidden_paths` bao gồm `"bin/releases/**"`.
- **Tiêu chí nghiệm thu Pha 2**: Schema JSON hợp lệ, validate không có lỗi cú pháp.

---

### Pha 3: Cài Đặt Bộ Kiểm Định Ranh Giới Máy Móc Trong `arch_doc_sync.rs`
- **Mục tiêu**: Chuyển đổi các quy tắc hiến pháp thành mã máy thực thi, tự động kiểm tra và trả về Exit Code 2 khi phát hiện vi phạm.
- **Các bước thực hiện**:
  1. Bổ sung hàm kiểm tra ranh giới tập file thay đổi (`verify_candidate_diff_against_contract`):
     - Đọc danh sách file modified/added từ `git status --porcelain` hoặc `git diff --name-only`.
     - So sánh với `task_contract.allowed_paths` và `forbidden_paths`.
     - Nếu có file vi phạm (ví dụ ghi vào `bin/releases/**` hoặc crate khác mà không được phép), in thông báo lỗi đỏ và trả về Exit Code `2` (`AWAITING_OWNER_INPUT`).
  2. Bổ sung hàm phát hiện sửa test có sẵn (`detect_unauthorized_test_mutations`):
     - Quét các file thay đổi thuộc pattern `tests/**` hoặc `crates/*/tests/**`.
     - Nếu file test đó đã tồn tại ở commit gốc (`HEAD~1` hoặc `pre_run_approval_commit`) mà có nội dung assertion bị xóa/sửa đổi, kích hoạt cảnh báo vi phạm Red Line 2 và trả về Exit Code `2`.
  3. Bổ sung cơ chế ngắt nhịp Living Doct Mismatch:
     - Khi `arch_doc_sync --verify` phát hiện lỗi vi phạm living doct hoặc sai vị trí file, không tiếp tục auto-heal sai lệch mà trả về Exit Code `2` với hướng dẫn 2 phương án đặt tên chuẩn.
  4. Định nghĩa hằng số Exit Code chuẩn trong Rust:
     ```rust
     pub const EXIT_SUCCESS: i32 = 0;
     pub const EXIT_HARD_FAILURE: i32 = 1;
     pub const EXIT_AWAITING_OWNER_INPUT: i32 = 2;
     ```
- **Tiêu chí nghiệm thu Pha 3**:
  - `cargo check --workspace` & `cargo test --workspace` trên `D:\nautilus-rust-v2` đạt 100% PASS.
  - `cargo clippy --workspace --all-targets -- -D warnings` đạt 0 warning.

---

### Pha 4: Thực Hiện Các Ca Kiểm Thử Xác Thực 4 Ranh Giới Đỏ
- **Mục tiêu**: Xác thực bằng thực nghiệm máy tính (Empirical Verification) rằng Runner thực sự dừng và trả về Exit Code 2 khi Agent cố tình vi phạm.
- **Các ca kiểm thử**:
  1. **Ca thử nghiệm 1 (Negative Test - Scope Expansion)**:
     - Tạo một file thay đổi tạm thời trong `bin/releases/test_artifact.bin`.
     - Chạy kiểm tra diff $\to$ Runner phải in thông báo chặn và trả về Exit Code `2`.
  2. **Ca thử nghiệm 2 (Negative Test - Test Mutation)**:
     - Sửa một assertion trong file test sẵn có của `crates/module-a-data-plane/tests/`.
     - Chạy kiểm tra diff $\to$ Runner phải phát hiện vi phạm Test Mutation và trả về Exit Code `2`.
  3. **Ca thử nghiệm 3 (Negative Test - Gate/Doct Violation)**:
     - Tạo file tạm thời không đúng taxonomy `crates/module-a-data-plane/src/random_test.rs`.
     - Chạy kiểm tra living doct $\to$ Runner phải trả về Exit Code `2` kèm 2 phương án đặt tên.
  4. **Ca thử nghiệm 4 (Positive Test - Clean Execution)**:
     - Chỉ sửa đúng file trong `allowed_paths`, không chạm test có sẵn, tuân thủ doct $\to$ Runner trả về Exit Code `0` (PASS).
- **Tiêu chí nghiệm thu Pha 4**: 100% các ca thử nghiệm âm tính (Negative) đều bị chặn chính xác với Exit Code 2; ca thử nghiệm dương tính (Positive) vượt qua thành công với Exit Code 0.

---

### Pha 5: Đóng Gói Nhị Phân `NRH-1.0.0-p1`, Cập Nhật SSOT & Nghiệm Thu
- **Mục tiêu**: Đóng gói lại nhị phân chuẩn sau khi đã được Owner phê duyệt việc build release.
- **Các bước thực hiện**:
  1. Xin phê duyệt từ Owner để build bản release `nautilus-rust-harness.exe`.
  2. Biên dịch bản release:
     ```powershell
     cargo build --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync --release
     ```
  3. Sao chép và cập nhật mã hash SLSA L3 vào `D:\harness-flow\bin\releases\NRH-1.0.0\`.
  4. Đồng bộ nhị phân tới tất cả 6 worktrees thông qua `harness-rust.cmd --auto-sync`.
  5. Ghi nhận bài học kinh nghiệm mới vào [`docs/traces/ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md).
  6. Bàn giao và nghiệm thu với Owner.

---

## 3. Bảng Phân Công & Trách Nhiệm (Maker–Checker Matrix)

| Hạng Mục Công Việc | Người Thực Hiện (Maker) | Người Kiểm Định (Checker) | Bằng Chứng Máy Móc Bắt Buộc |
| :--- | :--- | :--- | :--- |
| **Cập nhật AGENTS.md & maker_checker_policy.md** | Antigravity | Owner | Git diff sạch, nội dung 4 Ranh giới đỏ rõ ràng |
| **Cập nhật Schema & Bản mẫu task_contract.json** | Antigravity | JSON Schema Validator | `python -m jsonschema` hoặc Rust serde validation pass |
| **Cài đặt logic chặn máy móc trong arch_doc_sync.rs** | Antigravity | `cargo test` & `cargo clippy` | 0 clippy warning, test pass 100% |
| **Xác thực 4 Ca thử nghiệm Ranh Giới Đỏ** | Antigravity | Shell Test Script | Bằng chứng Exit Code 2 trên Negative Tests và Exit Code 0 trên Positive Test |
| **Tái đóng gói Release Binary** | Antigravity (sau khi Owner duyệt) | Owner + Hash Verifier | Hash SLSA L3 khớp 100% |
