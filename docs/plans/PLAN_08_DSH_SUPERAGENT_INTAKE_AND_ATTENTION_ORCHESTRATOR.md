# KẾ HOẠCH TRIỂN KHAI (`PLAN_08`): HIỆN THỰC HÓA BỘ ĐIỀU PHỐI DSH ATTENTION & INBOUND GATEWAY TRONG HARNESS OS (`NRH-1.3.0`)

- **Tài liệu**: [`docs/plans/PLAN_08_DSH_SUPERAGENT_INTAKE_AND_ATTENTION_ORCHESTRATOR.md`](file:///D:/harness-flow/docs/plans/PLAN_08_DSH_SUPERAGENT_INTAKE_AND_ATTENTION_ORCHESTRATOR.md)
- **Đặc tả kỹ thuật SSOT**: [`docs/specs/SPEC_06_DSH_SUPERAGENT_INTAKE_AND_ATTENTION_ORCHESTRATOR.md`](file:///D:/harness-flow/docs/specs/SPEC_06_DSH_SUPERAGENT_INTAKE_AND_ATTENTION_ORCHESTRATOR.md)
- **Kho thực thi**: `D:\harness-flow`
- **Phiên bản mục tiêu**: `NRH-1.2.4` $\longrightarrow$ **`NRH-1.3.0`**
- **Trạng thái**: `READY_FOR_EXECUTION`

---

## 1. Mục Tiêu & Tiêu Chí Nghiệm Thu (Acceptance Criteria)

- [ ] **AC-01 (Attention Command)**: Triển khai lệnh `harness-cli attention` quét nhanh SQLite `harness.db` và các worktree active, hiển thị các đầu việc cần Owner can thiệp dưới 100ms.
- [ ] **AC-02 (Schema Extension)**: Bổ sung 3 bảng (`inbound_events`, `tickets`, `human_attention_items`) vào `harness.db` với migration an toàn, bảo toàn dữ liệu hiện có.
- [ ] **AC-03 (Untrusted Data Sanitizer)**: Hiện thực hóa lớp cô lập đầu vào GitHub/Chat, ngăn chặn Prompt Injection và đánh giá phân quyền Whitelist.
- [ ] **AC-04 (Ticket Minting)**: Tự động chuyển đổi các yêu cầu hợp lệ thành `Ticket` kèm `task_contract.json` khóa cứng `allowed_paths`.
- [ ] **AC-05 (Silent Worker Subagent Template)**: Xây dựng template hướng dẫn Subagent tuân thủ kỷ luật im lặng, chỉ trả về JSON Machine Evidence.
- [ ] **AC-06 (Standardized `human_action` Integration)**: Nối kết các điểm vi phạm 4 Red Lines với payload `human_action` để phát sinh tương tác có cấu trúc.
- [ ] **AC-07 (Full Test Matrix & Regression)**: Bổ sung bộ kiểm thử 6 ca cho Router & Inbound Gateway, đảm bảo toàn bộ test của Harness OS chạy xanh 100%.
- [ ] **AC-08 (Release Packaging & Sync)**: Biên dịch nhị phân `NRH-1.3.0`, cập nhật registry và đồng bộ sang [`D:\nautilus-rust-v2`](file:///D:/nautilus-rust-v2).

---

## 2. Lộ Trình 5 Pha Triển Khai Chi Tiết

```mermaid
flowchart LR
    P1["Pha 1: Schema Migration (harness.db)"] --> P2["Pha 2: harness-cli attention"]
    P2 --> P3["Pha 3: Inbound Gateway & Sanitizer"]
    P3 --> P4["Pha 4: Silent Worker & human_action"]
    P4 --> P5["Pha 5: Verification & NRH-1.3.0 Release"]

    style P1 fill:#1e293b,stroke:#3b82f6,color:#fff
    style P2 fill:#1e293b,stroke:#8b5cf6,color:#fff
    style P3 fill:#1e293b,stroke:#06b6d4,color:#fff
    style P4 fill:#1e293b,stroke:#f59e0b,color:#fff
    style P5 fill:#1e293b,stroke:#10b981,color:#fff
```

---

### Pha 1: Mở Rộng Cơ Sở Dữ Liệu SSOT (`harness.db`)

- [ ] **Bước 1.1**: Tạo migration script `sql/harness/005_dsh_superagent_schema.sql` định nghĩa 3 bảng:
  - `inbound_events`
  - `tickets`
  - `human_attention_items`
- [ ] **Bước 1.2**: Cập nhật module quản lý DB trong `crates/nautilus-rust-harness` (hoặc Python schema helper) để tự động khởi tạo các bảng mới khi khởi động mà không làm ảnh hưởng các bảng `runs`, `cards`, `worktrees` hiện hành.
- [ ] **Bước 1.3**: Viết unit test kiểm tra tạo và đọc ghi dữ liệu trên 3 bảng mới.

---

### Pha 2: Hiện Thực Hóa Bộ Lọc Chú Ý (`harness-cli attention`)

- [ ] **Bước 2.1 — Viết Hàm Quét Trạng Thái Triage (`triage_attention_items`)**:
  - Truy vấn các Worktree có trạng thái `READY_FOR_OWNER_REVIEW` hoặc `AWAITING_OWNER_SIGNATURE`.
  - Truy vấn bảng `human_attention_items` tìm các bản ghi có trạng thái `OPEN`.
  - Phân loại theo 3 mức ưu tiên:
    1. `CRITICAL`: Bị dừng bởi 4 Red Lines (cần quyết định kiến trúc / sửa test).
    2. `APPROVAL`: Đã hoàn thành kiểm thử, chờ chữ ký Ed25519 từ Owner.
    3. `READY_TO_SEAL`: Đã ký xong, sẵn sàng đóng dấu pha.
- [ ] **Bước 2.2 — Định Dạng Giao Diện Console Thân Thiện**:
  - In bảng tóm tắt với màu sắc trực quan (ANSI):
    ```text
    ================================================================================
    🎯 HARNESS ATTENTION RADAR (What needs Owner attention right now?)
    ================================================================================
    [CRITICAL - RED LINE 3] Task: TASK-081 (WT-4)
      File    : crates/module-b-strategy-core/src/step02_momentum.rs
      Reason  : Gate violation (File naming taxonomy)
      Options : (A) Rename to shared_step02_* | (B) Amend Master Atlas
    --------------------------------------------------------------------------------
    [APPROVAL - ED25519 SIGN] Task: TASK-079 (WT-2)
      Commit  : 3f8a91b (All tests passed, 0 clippy warnings)
      Action  : Run 'harness-rust.cmd --owner-sign WT-2'
    ================================================================================
    Status: 2 items require your attention. 4 background workers running clean.
    ```
- [ ] **Bước 2.3 — Tích hợp Tham số `--json`**:
  - Cho phép máy và công cụ tự động phân tích kết quả nhanh chóng.

---

### Pha 3: Xây Dựng Cổng Tiếp Nhận Vào & Bộ Lọc Dữ Liệu Không Tin Cậy (Inbound Gateway)

- [ ] **Bước 3.1 — Module Sanitizer (`untrusted_input_sanitizer.rs`)**:
  - Nhận nội dung đầu vào thô (GitHub issue title, body, PR diff).
  - Tách bạch cấu trúc:
    ```rust
    pub struct SanitizedTicketRequest {
        pub source: String,
        pub sender: String,
        pub sanitized_title: String,
        pub untrusted_body: String,
        pub proposed_paths: Vec<String>,
        pub is_whitelisted_author: bool,
    }
    ```
  - Loại bỏ các chuỗi nguy hiểm cố gắng giả lập prompt chỉ thị (Prompt Injection Guards).
- [ ] **Bước 3.2 — Bộ Đúc Hợp Đồng Nhiệm Vụ (`ticket_minting_engine.rs`)**:
  - Đọc `configs/core_component_map.yaml` để xác định module đích từ các từ khóa trong tiêu đề.
  - Tự động sinh `task_contract.json` khóa cứng danh sách `allowed_paths`.
  - Nếu tác giả không nằm trong whitelist hoặc yêu cầu có rủi ro cao $\to$ chuyển cờ sang `SHADOW_DRY_RUN` và tạo mục chú ý trong bảng `human_attention_items`.

---

### Pha 4: Giao Thức Worker Câm (Silent Worker Protocol) & Payload `human_action`

- [ ] **Bước 4.1 — Soạn Thảo Prompt Chuẩn Cho Worker Subagents**:
  - Tạo cấu hình tại [`.agents/skills/silent-worker-protocol/SKILL.md`](file:///D:/harness-flow/.agents/skills/silent-worker-protocol/SKILL.md).
  - Cấm hoàn toàn việc Subagent gửi tin nhắn tự do về parent agent.
  - Quy định bắt buộc: Khi kết thúc, Subagent chỉ phát ra JSON `SILENT_WORKER_RECEIPT_V1`.
- [ ] **Bước 4.2 — Tích Hợp Payload `human_action` Vào Cơ Chế Dừng 4 Red Lines**:
  - Sửa đổi hook chặn của `arch_doc_sync` và test runner để khi phát hiện vi phạm:
    1. Không lặp lại vòng thử sai quá 1 lần (tuân thủ 1-Fail Rule).
    2. Tự động sinh payload `HUMAN_ACTION_REQUIRED_V1` chứa 2 phương án giải quyết đề xuất (A và B).
    3. Ghi trực tiếp vào bảng `human_attention_items` trong `harness.db`.

---

### Pha 5: Kiểm Thử Tích Hợp, Đóng Gói Nhị Phân `NRH-1.3.0` & Bàn Giao

- [ ] **Bước 5.1 — Viết Bộ Kiểm Thử Tự Động Toàn Diện (6 Test Cases)**:
  - `test_attention_radar_empty_when_all_workers_green`: Xác nhận không làm phiền khi mọi thứ chạy trơn tru.
  - `test_attention_radar_flags_pending_ed25519_sign`: Bắt đúng task chờ ký duyệt.
  - `test_attention_radar_flags_red_line_breach`: Bắt đúng task bị dừng bởi Red Lines.
  - `test_inbound_sanitizer_quarantines_prompt_injection`: Thử nghiệm payload độc hại và đảm bảo bị cách ly.
  - `test_silent_worker_receipt_validation`: Kiểm tra định dạng JSON biên lai máy.
  - `test_ticket_minting_respects_allowed_paths`: Đảm bảo không cho phép scope creep.
- [ ] **Bước 5.2 — Đóng Gói Binary `NRH-1.3.0`**:
  ```powershell
  cargo run --manifest-path D:\harness-flow\Cargo.toml --bin nautilus-rust-harness -- --repo-root D:\harness-flow --build-release-binary
  ```
  - Đảm bảo sinh binary: `D:\harness-flow\bin\releases\NRH-1.3.0\nautilus-rust-harness.exe`.
  - Cập nhật SSOT: `D:\harness-flow\harness\config\rust_runtime_registry.json`.
- [ ] **Bước 5.3 — Đồng Bộ và Nghiệm Thu Sang `D:\nautilus-rust-v2`**:
  - Chạy `harness-cli attention` trên cả hai repo để kiểm tra tính tương thích chéo.
  - Ghi nhận bài học kinh nghiệm vào [`docs/traces/HARNESS_OS_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/HARNESS_OS_LESSONS_LEDGER.md).
