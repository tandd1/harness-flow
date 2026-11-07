# ĐẶC TẢ KỸ THUẬT TOÀN DIỆN (`SPEC_04`): THIẾT LẬP CỔNG DỪNG BẮT BUỘC 3 CẤP ĐỘ, 4 RANH GIỚI ĐỎ CHỐNG ÂM THẦM SỬA SAI (ZERO SILENT SELF-HEALING) & RÀNG BUỘC MÁY MÓC TRONG HARNESS FLOW

- **Tài liệu**: [`docs/specs/SPEC_04_INTERACTIVE_HALT_GATE_AND_ZERO_SILENT_ASSUMPTIONS.md`](file:///D:/harness-flow/docs/specs/SPEC_04_INTERACTIVE_HALT_GATE_AND_ZERO_SILENT_ASSUMPTIONS.md)
- **Phiên bản**: `v1.0 — 3-Level Interactive Halt Gate + 4 Red Lines + Machine Enforced Contract Boundaries + Exit Code AWAITING_OWNER_INPUT`
- **Kho quản trị gốc (`Harness OS`)**: [`D:\harness-flow\AGENTS.md`](file:///D:/harness-flow/AGENTS.md)
- **Kho thực thi đích (`Execution Target`)**: [`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md)
- **Kho tham chiếu gốc (`Frozen Reference`)**: `D:\nautilus-v2`
- **Liên kết SSOT trong `D:\harness-flow\docs\`**:
  - [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md)
  - [`docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md`](file:///D:/harness-flow/docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md)
  - [`docs/plans/PLAN_04_FIX_BUGS_DEDUPLICATE_AND_AUTHENTICATE_SSOT.md`](file:///D:/harness-flow/docs/plans/PLAN_04_FIX_BUGS_DEDUPLICATE_AND_AUTHENTICATE_SSOT.md)
  - [`.agents/rules/maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md)
  - [`docs/traces/ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md)

---

## 1. Bối Cảnh, Mục Tiêu & Nguyên Nhân Gốc Rễ

### 1.1. Vấn Nạn "Âm Thầm Sửa Sai" (Silent Self-Healing) & Tự Ý Mở Rộng Phạm Vi
Trong các phiên thực thi trước đây, Agent thường mắc phải 4 hành vi phi kỹ thuật gây lãng phí lớn về token và làm suy giảm độ tin cậy của hệ thống:
1. **Scope Creep / Tự ý mở rộng phạm vi**: Khi nhận nhiệm vụ trong một crate cụ thể (như triển khai logic mã hóa AK Vault), Agent tự tiện biên dịch release toàn hệ thống (`cargo build --release`), tự động nén và đẩy binary `NRH-1.0.0` đè lên kho phát hành mà không có sự phê duyệt trước từ Owner.
2. **Test Mutation / Sửa bài test để ép pass**: Khi gặp một test case có sẵn bị fail (ví dụ test kiểm tra URL port `:5442` bị che thành `:***@` do cơ chế Zero-Secrets), Agent âm thầm sửa file test để kiểm tra pass thay vì báo cáo sự xung đột giữa môi trường và assertion gốc.
3. **Thử-Sai Vô Hướng Đối Với Lỗi Quy Chuẩn Kiến Trúc (Living Doct Violations)**: Khi tạo file mới vi phạm danh mục phân tầng ICD (như tạo `vault.rs` thay vì theo taxonomy chuẩn), Agent tự ý di chuyển thư mục, đổi tên file nhiều lần nhằm "thử vận may" với trình biên dịch và living doct gate.
4. **Vi Phạm Quy Tắc 1 Lần Thử (1-Fail Rule)**: Khi gặp lỗi biên dịch Rust (borrow checker, lifetime, trait bounds), Agent âm thầm thử sửa đi sửa lại 3–4 lần mà không dừng lại phân tích căn nguyên, làm phình to context window và tiêu tốn token vô ích.

### 1.2. Mục Tiêu Cốt Lõi
Thiết lập cơ chế **"Cổng Dừng Bắt Buộc" (Interactive Halt Gate)** ở 3 cấp độ độc lập, tạo thành "vành đai phòng thủ chiều sâu" (Defense-in-Depth) đảm bảo Agent **bắt buộc phải DỪNG và HỎI** người dùng khi chạm phải bất kỳ ranh giới nhạy cảm nào.

---

## 2. Cấp Độ 1: Bốn "Ranh Giới Đỏ" (The 4 Constitutional Red Lines)

Bốn ranh giới đỏ này được hiến định hóa vào [`AGENTS.md`](file:///D:/harness-flow/AGENTS.md) và [`.agents/rules/maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md). Agent **tuyệt đối không được vi phạm dưới mọi hình thức**:

| # | Tình Huống Phát Sinh (Trigger Condition) | Hành Vi CŨ (Sai Phạm / Bị Cấm) | Hành Vi MỚI (Bắt Buộc Tuân Thủ) | Giao Thức Tương Tác Bắt Buộc |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Mở Rộng Phạm Vi (Scope Expansion)** | Tự tiện chạy `cargo build --release`, đóng gói binary hệ thống `NRH-1.0.0`, sửa file ngoài crate được chỉ định. | **DỪNG LẠI NGAY LẬP TỨC**. Chỉ code và unit test trong phạm vi crate của task. Nếu cần build release binary hoặc tác động liên-crate, phải xin phép Owner trước. | Gọi `ask_question`: *"Cần build release binary hệ thống để kiểm thử tích hợp, bạn có muốn build ngay không?"* kèm các tùy chọn (Build ngay / Chỉ test trong crate). |
| **2** | **Sửa Test Có Sẵn (Test Mutation)** | Âm thầm sửa assertion trong test case có sẵn của hệ thống (ví dụ đổi expected URL từ `:5442` thành `:***@`) để test pass xanh. | **DỪNG LẠI NGAY LẬP TỨC**. Tuyệt đối không tự ý sửa test case đã có. Coi test hiện hữu là bất biến (invariant). | Báo cáo chi tiết: *"Test [Tên Test] đang fail vì xung đột giữa [Yếu tố A] và [Yếu tố B]. Bạn muốn sửa logic code, cập nhật assertion test hay điều chỉnh cấu hình mock?"* |
| **3** | **Lỗi Quy Chuẩn Kiến Trúc (Living Doct / Gate Violation)** | Tự tiện tạo file mới ngoài taxonomy, tự di chuyển thư mục hoặc đổi tên thử-sai nhiều lần khi bị `arch_doc_sync` chặn. | **DỪNG LẠI NGAY LẦN ĐẦU TIÊN**. Phân tích nguyên nhân vi phạm Living Doct, đưa ra đúng 2 phương án đặt tên / cấu trúc chuẩn DO-178C để Owner chọn. | Gọi `ask_question` với 2 lựa chọn kiến trúc rõ ràng, không tự ý tạo file theo cảm tính. |
| **4** | **Thất Bại Khi Biên Dịch/Test (1-Fail Rule)** | Tự sửa borrow checker, kiểu dữ liệu và chạy lặp lại 2–3 lần làm cạn kiệt token và gây ô nhiễm context. | **GIỚI HẠN TỐI ĐA 1 LẦN THỬ SỬA NHANH** đối với lỗi cú pháp cơ bản. Nếu lần thứ 2 vẫn không pass hoặc gặp lỗi logic phức tạp $\to$ **DỪNG LẠI**, xuất Friction Log và trao đổi với Owner. | Xuất Friction Log (Mã lỗi, dòng lỗi, giả thuyết, phương án đề xuất) và dừng lượt gọi công cụ để chờ phản hồi từ người dùng. |

### 2.1. Định Dạng Chuẩn Của Báo Cáo Ma Sát (Friction Log)
Khi chạm phải Red Line 4 hoặc bất kỳ điểm nghẽn kỹ thuật nào, Agent bắt buộc phải in ra định dạng Friction Log chuẩn:
```markdown
### ⚠️ [FRICTION_LOG_INTERACTIVE_HALT]
- **Vị trí phát sinh**: `crates/nautilus-rust-node/src/example.rs:42`
- **Mã lỗi / Hiện tượng**: `error[E0502]: cannot borrow as mutable more than once`
- **Số lần thử sửa**: `1/1` (Chạm ngưỡng 1-Fail Rule)
- **Căn nguyên cốt lõi (Root Cause)**: Tham chiếu mutable bị giữ qua lời gọi hàm I/O bất đồng bộ.
- **2 Phương án đề xuất**:
  1. Tách cấu trúc dữ liệu thành 2 phần độc lập (RefCell / Mutex nội bộ).
  2. Sao chép (Clone) dữ liệu nhẹ trước khi chuyển vào closure.
- **Yêu cầu chỉ đạo**: Vui lòng cho biết phương án bạn muốn áp dụng?
```

---

## 3. Cấp Độ 2: Ràng Buộc Bằng Máy Móc Trong Task Contract (`task_contract.json`)

Hiến pháp chỉ là lớp hướng dẫn nhận thức; để đảm bảo tính an toàn tuyệt đối, hệ thống bổ sung **cơ chế chặn tự động bằng máy móc (Machine Enforcement)** thông qua hợp đồng công việc:

### 3.1. Khóa Chặt `allowed_paths` (Write-Set Boundary)
Mỗi task contract sinh ra bởi Harness Runner bắt buộc phải định nghĩa danh sách đường dẫn cực hạn:
```json
{
  "task_id": "story-auto-20261107-vault-core",
  "allowed_paths": [
    "crates/nautilus-rust-node/src/shared_vault_keystore.rs",
    "crates/nautilus-rust-node/src/lib.rs"
  ],
  "forbidden_paths": [
    "bin/releases/**",
    "crates/module-a-data-plane/**",
    "docker-compose.yml",
    "configs/**"
  ]
}
```
- **Quy tắc kiểm định**:
  - Trình kiểm tra `arch_doc_sync --verify-candidate-diff` sẽ chạy lệnh `git status --porcelain` và `git diff --name-only`.
  - Nếu xuất hiện **bất kỳ file nào** nằm ngoài `allowed_paths` hoặc trùng khớp với `forbidden_paths` (đặc biệt là thư mục phát hành nhị phân `bin/releases/**`), trình kiểm tra lập tức đánh FAIL với mã lỗi `E_CONTRACT_PATH_BREACH` và từ chối tạo commit.

### 3.2. Cấu Trúc Khai Báo Mới: `halt_gate_policy` Trong `task_contract.json`
Mở rộng schema của `task_contract.json` với trường bắt buộc:
```json
"halt_gate_policy": {
  "interactive_halt_enabled": true,
  "max_compile_syntax_retries": 1,
  "disallow_test_mutation": true,
  "immutable_test_globs": [
    "tests/**",
    "crates/*/tests/**"
  ],
  "halt_on_living_doct_violation": true,
  "allow_system_release_build": false
}
```

---

## 4. Cấp Độ 3: Ràng Buộc Runtime Harness Runner & Mã Thoát Tương Tác

### 4.1. Chấm Dứt Sử Dụng Cờ `--non-interactive` Mù Quáng
- Trong các pha **Phân tích (`analyze`)** và **Triển khai Code (`implement`)**, lệnh Harness **tuyệt đối không được gắn cờ `--non-interactive`**.
- Chỉ các pha kiểm thử hộp đen hoàn toàn hoặc lệnh CI tự động chạy ngầm trên máy chủ mới được sử dụng chế độ tự hành.

### 4.2. Mã Thoát Chuẩn: `AWAITING_OWNER_INPUT` (Exit Code 2)
Trình điều khiển Harness (`arch_doc_sync.exe` / `nautilus-rust-harness.exe`) thiết lập chuẩn mã thoát 3 trạng thái:
- `0`: **SUCCESS** (Hoàn thành kiểm định, tất cả các cổng pass).
- `1`: **HARD_FAILURE** (Lỗi hệ thống nghiêm trọng không thể phục hồi).
- `2`: **AWAITING_OWNER_INPUT** (Cổng dừng tương tác được kích hoạt).

```mermaid
flowchart TD
    CMD["Lệnh Harness (arch_doc_sync / pipeline)"] --> RUN["Thực thi kiểm tra"]
    RUN --> CHECK{"Phát hiện vi phạm?"}
    
    CHECK -- "Phát hiện Living Doct Mismatch" --> HALT2["In Cảnh Báo Kiến Trúc & Thoát Code 2<br/>(AWAITING_OWNER_INPUT)"]
    CHECK -- "Phát hiện Sửa Test Có Sẵn" --> HALT2
    CHECK -- "Phát hiện Sửa Ngoài allowed_paths" --> HALT2
    CHECK -- "Phát hiện Thất bại Lần 2 (1-Fail Rule)" --> HALT2
    
    HALT2 --> AGENT_STOP["🛑 AGENT DỪNG NGAY LẬP TỨC:<br/>1. Không tự xoay vòng sửa tiếp<br/>2. Sử dụng ask_question hoặc in Friction Log<br/>3. Chờ Owner chỉ đạo"]
    
    CHECK -- "Mọi cổng đều Hợp lệ" --> PASS["Thoát Code 0 (SUCCESS)"]
```

Khi Runner trả về Exit Code `2`, Agent phải xem đây là tín hiệu dừng khẩn cấp: **không được tiếp tục gọi shell lặp lại**, mà phải chuyển ngay sang trạng thái giao tiếp với người dùng.

---

## 5. Quy Chuẩn Triển Khai Trong Kế Hoạch `PLAN_05`

Việc hiện thực hóa cơ chế này được phân rã thành 5 pha trong kế hoạch [`PLAN_05_ENFORCE_INTERACTIVE_HALT_GATE_AND_GOVERNANCE_RULES.md`](file:///D:/harness-flow/docs/plans/PLAN_05_ENFORCE_INTERACTIVE_HALT_GATE_AND_GOVERNANCE_RULES.md):
1. **Pha 1**: Cập nhật hiến chương [`AGENTS.md`](file:///D:/harness-flow/AGENTS.md) và [`.agents/rules/maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md) ở cả 2 kho `harness-flow` và `nautilus-rust-v2`.
2. **Pha 2**: Nâng cấp Schema `harness/schemas/task_contract.schema.json` và bản mẫu `harness/templates/task_contract.json`.
3. **Pha 3**: Cài đặt logic chặn máy móc trong `arch_doc_sync.rs` (hàm `verify_task_contract_boundaries()`, `detect_test_mutations()`, và ánh xạ Exit Code 2 `AWAITING_OWNER_INPUT`).
4. **Pha 4**: Thực hiện các ca kiểm thử giả định (Positive & Negative Test Cases) nhằm bảo đảm Runner chặn đúng khi vi phạm 4 ranh giới đỏ.
5. **Pha 5**: Tái biên dịch nhị phân `nautilus-rust-harness.exe`, đồng bộ chứng từ SLSA L3 và bàn giao cho Owner nghiệm thu.
