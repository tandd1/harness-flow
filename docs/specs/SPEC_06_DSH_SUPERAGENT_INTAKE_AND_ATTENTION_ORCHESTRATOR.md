# ĐẶC TẢ KỸ THUẬT TOÀN DIỆN (`SPEC_06`): HỆ THỐNG ĐÓN TIẾP SỰ KIỆN TỰ ĐỘNG, ĐIỀU PHỐI ROUTER-WORKER & BẢO VỆ SỰ CHÚ Ý (ATTENTION-DRIVEN ORCHESTRATOR) LẤY CẢM HỨNG TỪ DEEPSEEK HARNESS (DSH)

- **Tài liệu**: [`docs/specs/SPEC_06_DSH_SUPERAGENT_INTAKE_AND_ATTENTION_ORCHESTRATOR.md`](file:///D:/harness-flow/docs/specs/SPEC_06_DSH_SUPERAGENT_INTAKE_AND_ATTENTION_ORCHESTRATOR.md)
- **Kế hoạch triển khai đồng bộ**: [`docs/plans/PLAN_08_DSH_SUPERAGENT_INTAKE_AND_ATTENTION_ORCHESTRATOR.md`](file:///D:/harness-flow/docs/plans/PLAN_08_DSH_SUPERAGENT_INTAKE_AND_ATTENTION_ORCHESTRATOR.md)
- **Phiên bản mục tiêu**: `v1.0 — Harness OS NRH-1.3.0 (Inbound Event Gateway + Silent Worker Protocol + Attention Triage)`
- **Kho quản trị gốc (`Harness OS`)**: [`D:\harness-flow\AGENTS.md`](file:///D:/harness-flow/AGENTS.md)
- **Kho thực thi đích (`Execution Target`)**: [`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md)
- **Tham chiếu kiến trúc gốc**:
  - DeepSeek Harness Superagent Prototype: `https://github.com/deepseek-ai/dsh-superagent-prototype`
  - [`docs/specs/SPEC_04_INTERACTIVE_HALT_GATE_AND_ZERO_SILENT_ASSUMPTIONS.md`](file:///D:/harness-flow/docs/specs/SPEC_04_INTERACTIVE_HALT_GATE_AND_ZERO_SILENT_ASSUMPTIONS.md)
  - [`docs/specs/SPEC_05_NRH_1_2_4_ED25519_AK_VAULT_OWNER_SIGN_ENFORCEMENT.md`](file:///D:/harness-flow/docs/specs/SPEC_05_NRH_1_2_4_ED25519_AK_VAULT_OWNER_SIGN_ENFORCEMENT.md)
  - [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md)

---

## 1. Bối Cảnh, Mục Tiêu & Triết Lý Thiết Kế

### 1.1. Vấn Nạn "Human Attention Bottleneck" (Nút Thắt Cổ Chai Về Sự Chú Ý)
Trong môi trường phát triển phần mềm đa đại lý (Multi-Agent Engineering), khi quy mô hệ thống tăng lên:
1. **Quá tải nhận thức (Cognitive Fatigue)**: Một kỹ sư hoặc kiến trúc sư chỉ có thể giám sát hiệu quả 3–5 phiên làm việc AI đồng thời nếu các agent liên tục chat, báo cáo tiến độ từng bước hoặc hỏi những câu vụn vặt.
2. **Kích hoạt thủ công (Manual Friction)**: Quy trình `harness-flow` hiện nay đòi hỏi lập trình viên phải chủ động mở terminal, gõ lệnh `harness.cmd flow --issue ...` để khởi động nhiệm vụ, thiếu cơ chế tự động đón nhận sự kiện từ kho mã (GitHub Webhooks, PR Reviews, Issue comments, Telegram alerts).
3. **Ô nhiễm ngữ cảnh hội thoại (Context Pollution)**: Subagent khi thực thi thường trao đổi quá nhiều văn bản tự do (free-form dialogue) với Main Agent thay vì chỉ trả về bằng chứng máy móc (Machine Evidence), làm nhanh chóng cạn kiệt Context Ceiling (150k token safe ceiling).

### 1.2. Triết Lý Tiếp Thu Từ DeepSeek Harness (DSH Superagent)
> *"Take as little human attention as possible, and give as much value as possible."*
> — *Nhóm nghiên cứu DeepSeek Harness (DSH), 10/2026*

Hệ thống được thiết kế theo 3 định đề then chốt:
- **Nguyên tắc im lặng (Silence by Default)**: Agent chỉ phát ra thông điệp khi con người *bắt buộc phải hành động* (ký duyệt Ed25519, chỉ đạo xử lý Red Line) hoặc khi có *sản phẩm hoàn thiện có thể dùng ngay* (Patch sạch, PR đã pass test).
- **Phân tách thẩm quyền Router – Worker**: Router chịu trách nhiệm tiếp nhận, phân loại và bảo vệ biên; Worker chạy ngầm tuyệt đối im lặng trong Worktree độc lập.
- **Dữ liệu bên ngoài là không tin cậy (Untrusted Input Boundary)**: Mọi yêu cầu từ GitHub/Chat được cách ly tuyệt đối, không được phép can thiệp vào System Prompt hay làm suy yếu Hiến pháp quản trị.

---

## 2. Kiến Trúc 4 Trụ Cột (The 4 Pillars of DSH Adaptation)

```mermaid
flowchart TD
    subgraph Inbound_Gateway ["Trụ Cột 1: Cổng Tiếp Nhận & Đánh Giá (Admission Gateway)"]
        A["External Event (GitHub / Chat / Webhook)"] --> B["Untrusted Input Sanitizer"]
        B --> C{"Eval & Whitelist Policy"}
        C -- "Rejected / Spam" --> D["Quarantine / Audit Log"]
        C -- "Authorized" --> E["Ticket & Mandate Minting"]
    end

    subgraph Router_Orchestrator ["Trụ Cột 2 & 4: Router Plane & Attention Dashboard"]
        E --> F["Harness Task Scheduler (NRH-1.3.0)"]
        F --> G["Provision Worktree (.worktrees/wt-*)"]
        H["harness-cli attention"] --> I{"Pending Actions?"}
        I -- "Ed25519 Signatures Needed" --> J["Owner Signature Prompt"]
        I -- "4 Red Lines Blockers" --> K["Structured Friction Prompt"]
        I -- "Running Clean" --> L["Show Concise Health Summary"]
    end

    subgraph Silent_Worker_Plane ["Trụ Cột 3: Giao Thức Worker Câm (Silent Worker)"]
        G --> M["Worker Session (Model: 'flash')"]
        M --> N["Bounded Execution in allowed_paths"]
        N --> O["Run arch_doc_sync & cargo test"]
        O --> P{"Hits 4 Red Lines?"}
        P -- "Yes" --> Q["Emit Structured human_action JSON"]
        P -- "No" --> R["Emit Machine Evidence Receipts"]
    end

    Q --> K
    R --> F
    J --> S["Owner Signs & Seals Phase"]

    style Inbound_Gateway fill:#1e293b,stroke:#3b82f6,stroke-width:2px,color:#fff
    style Router_Orchestrator fill:#0f172a,stroke:#8b5cf6,stroke-width:2px,color:#fff
    style Silent_Worker_Plane fill:#111827,stroke:#10b981,stroke-width:2px,color:#fff
```

---

### Trụ Cột 1: Cổng Tiếp Nhận & Đánh Giá Vào (`Trigger -> Eval -> Mandate`)

1. **Bộ chuyển đổi sự kiện (Inbound Adapters)**:
   - Hỗ trợ lắng nghe các sự kiện:
     * GitHub Webhooks: `issues.opened`, `issue_comment.created`, `pull_request.opened`, `pull_request_review_comment.created`.
     * Cờ kích hoạt thông minh: `@harness-bot [cmd]` hoặc label `harness:ready`.
     * Tệp kích hoạt ngoại tuyến cục bộ: `data/inbox/*.json`.
2. **Vành đai phòng vệ chống Prompt Injection**:
   - Toàn bộ nội dung tiêu đề, mô tả issue, comment của người dùng được bọc trong cấu trúc dữ liệu `untrusted_context`.
   - Cấm parser coi text của người dùng như chỉ thị hệ thống (system instructions).
3. **Cơ chế Thử nghiệm Bóng (Shadow / Dry-Run Mode)**:
   - Đối với các yêu cầu từ cộng tác viên chưa nằm trong danh sách tín nhiệm cao (`tier_1_collaborators`), hệ thống chạy ở chế độ **Dry-Run**: sinh bản phân tích `Story` và `task_contract.json` dự thảo nhưng **không cấp quyền ghi mã nguồn** cho đến khi Owner gõ lệnh xác nhận.
4. **Đúc Thẻ Nhiệm Vụ Tự Động (Ticket & Mandate Minting)**:
   - Trích xuất tự động mục tiêu kỹ thuật, ánh xạ vào module theo `core_component_map.yaml`.
   - Sinh hợp đồng `task_contract.json` khóa chặt `allowed_paths` theo đúng quy tắc DO-178C.

---

### Trụ Cột 2: Phân Tầng Thẩm Quyền Router – Worker & Vùng Cách Ly Worktree

1. **Router (Harness Master)**:
   - Thường trực tại kho gốc `D:\harness-flow` hoặc điều phối viên `Antigravity`.
   - Nắm giữ SSOT (`harness.db`), phân bổ tài nguyên, cấp phát ID (`WT-x`), giám sát Context Meter.
2. **Worker (Disposable Worker Sessions)**:
   - Khởi tạo độc lập trong thư mục con riêng biệt (`.worktrees/wt-*`).
   - Mặc định chỉ định mô hình tiết kiệm: **`Model: "flash"`** (tuân thủ quy định Global Token Rules).
   - Được trang bị đầy đủ công cụ kiểm tra nội bộ (`cargo`, `arch_doc_sync`, `pytest`).
3. **Tính Dùng Một Lần (Disposable Lifecycle)**:
   - Khi hoàn thành hoặc khi xảy ra ô nhiễm ngữ cảnh (Context Contamination), Worker session lập tức bị hủy bỏ (killed). Mã nguồn và dữ liệu kiểm thử được ghi nhận vào Git branch; trạng thái chuyển về Router tiếp nhận.

---

### Trụ Cột 3: Giao Thức "Worker Câm" (Silent Worker Protocol) & `human_action` Chuẩn Hóa

Worker tuyệt đối **không trò chuyện lan man** với Main Agent hay Người dùng. Mọi giao tiếp giữa Worker $\to$ Router được chuẩn hóa thành 2 dạng máy móc:

#### Dạng 1: Biên Lai Bằng Chứng Máy Móc (Machine Evidence Receipts — Khi Thành Công)
```json
{
  "protocol": "SILENT_WORKER_RECEIPT_V1",
  "task_id": "TASK-20261109-001",
  "worktree_id": "WT-4",
  "status": "PASS",
  "modified_files": [
    "crates/module-e-risk-recon/src/shared_risk_gate02_equity_guard.rs"
  ],
  "verification_receipts": {
    "arch_doc_sync": "PASS (0 violations, overall gate OK)",
    "cargo_test": "PASS (5 tests, 0 failures)",
    "cargo_clippy": "PASS (0 warnings)"
  },
  "candidate_commit_sha": "a1b2c3d4e5f6...",
  "ready_for_owner_review": true
}
```

#### Dạng 2: Yêu Cầu Hành Động Từ Con Người (`human_action` Payload — Khi Chạm 4 Red Lines)
Nếu chạm phải bất kỳ điều kiện nào trong **4 Ranh Giới Đỏ** ([`SPEC_04`](file:///D:/harness-flow/docs/specs/SPEC_04_INTERACTIVE_HALT_GATE_AND_ZERO_SILENT_ASSUMPTIONS.md)), Worker lập tức dừng thực thi và phát payload:
```json
{
  "protocol": "HUMAN_ACTION_REQUIRED_V1",
  "task_id": "TASK-20261109-001",
  "worktree_id": "WT-4",
  "red_line_breach": "GATE_DOCT_VIOLATION",
  "location": "crates/module-b-strategy-core/src/step02_momentum.rs:1",
  "failure_signature_hash": "fnv1a64_c49e1a8b",
  "friction_details": "Tên file không tuân thủ quy tắc tiền tố 'shared_step00_..shared_step06_*' của Living Architecture Doct Atlas.",
  "options_for_owner": [
    {
      "option_id": "A",
      "summary": "Đổi tên file thành shared_step02_momentum_filter.rs theo chuẩn DO-178C Category 1",
      "recommended": true
    },
    {
      "option_id": "B",
      "summary": "Bổ sung ngoại lệ phân loại kiến trúc vào docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md"
    }
  ]
}
```
Router sẽ biến payload này thành câu hỏi tương tác trực tiếp (`ask_question`) để Owner chỉ định phương án mà không mất thời gian đọc lại hàng chục dòng log gãy biên dịch.

---

### Trụ Cột 4: Bảng Điều Phối Sự Chú Ý (`harness-cli attention`)

Bổ sung lệnh chỉ huy mới cho Harness CLI:
```powershell
harness-cli attention [--repo <path>] [--json]
```

#### Hành Vi & Tiêu Chí Hiển Thị:
Lệnh này áp dụng bộ lọc tuyệt đối, chỉ in ra màn hình các mục **thực sự cần sự can thiệp của Owner**:
1. **Mục Loại 1: Chờ Ký Duyệt Số Ed25519 (`[AWAITING_OWNER_SIGNATURE]`)**:
   - Hiển thị Task ID, Worktree ID, Commit Hash và lệnh ký sẵn:
     `python scripts/sign_approval.py --task <ID>`
2. **Mục Loại 2: Chặn Bởi Ranh Giới Đỏ (`[AWAITING_OWNER_DECISION]`)**:
   - Hiển thị ngắn gọn thông tin `human_action` đang bị tắc cùng 2 lựa chọn A/B.
3. **Mục Loại 3: Sẵn Sàng Đóng Pha / Phát Hành (`[READY_FOR_SEAL]`)**:
   - Khi toàn bộ test và chữ ký đã khớp, chỉ chờ lệnh đóng dấu niêm phong.

*(Toàn bộ các tác vụ đang biên dịch, đang chạy test ngầm có trạng thái `IN_PROGRESS_GREEN` sẽ bị **ẨN HOÀN TOÀN** để bảo vệ năng lượng tập trung của Owner).*

---

## 3. Lược Đồ Dữ Liệu Tương Thích (Schema Extensions trong `harness.db`)

Hệ thống bổ sung 3 bảng mới vào cơ sở dữ liệu SQLite cục bộ `harness.db`:

```sql
-- 1. Bảng lưu trữ sự kiện tiếp nhận từ bên ngoài
CREATE TABLE IF NOT EXISTS inbound_events (
    event_id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL,         -- 'github_issue', 'github_pr', 'chat_feishu', 'local_inbox'
    source_reference TEXT NOT NULL,    -- 'issue#42', 'pr#18'
    sender_id TEXT NOT NULL,
    raw_payload_json TEXT NOT NULL,
    admission_status TEXT NOT NULL,    -- 'PENDING', 'ACCEPTED', 'QUARANTINED', 'REJECTED'
    quarantine_reason TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 2. Bảng quản lý thẻ nhiệm vụ và ủy nhiệm
CREATE TABLE IF NOT EXISTS tickets (
    ticket_id TEXT PRIMARY KEY,
    inbound_event_id TEXT REFERENCES inbound_events(event_id),
    title TEXT NOT NULL,
    objective TEXT NOT NULL,
    mandate_paths_json TEXT NOT NULL,  -- allowed_paths
    assigned_worktree TEXT,
    ticket_status TEXT NOT NULL,       -- 'MINTED', 'ASSIGNED', 'EXECUTING', 'BLOCKED', 'DELIVERED', 'CLOSED'
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 3. Bảng theo dõi các sự kiện đòi hỏi con người ra tay (Human Attention Items)
CREATE TABLE IF NOT EXISTS human_attention_items (
    item_id TEXT PRIMARY KEY,
    ticket_id TEXT REFERENCES tickets(ticket_id),
    attention_type TEXT NOT NULL,      -- 'RED_LINE_BREACH', 'ED25519_SIGNATURE_REQUIRED', 'AMBIGUOUS_CONFLICT'
    payload_json TEXT NOT NULL,
    resolution_status TEXT NOT NULL,   -- 'OPEN', 'RESOLVED', 'DISMISSED'
    resolved_option TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP
);
```

---

## 4. Bảo Lưu 100% Các Tiêu Chuẩn Hàng Không Vũ Trụ Đang Hiện Hữu

Việc bổ sung cơ chế tự động từ DSH **tuyệt đối không làm suy yếu** các tiêu chuẩn an toàn cấp cao của hệ thống:
1. **DO-178C DAL-A & Bất Biến Maker-Checker**:
   - AI chỉ là Maker. Router tự động cũng chỉ là Maker.
   - Thẩm quyền đóng pha (Phase Seal) và thăng cấp mã vào nhánh chính (`main`) bắt buộc phải có chữ ký mật mã Ed25519 của Owner thông qua Master Vault (`D:\vault\owner_private_key.pem`).
2. **Quy Tắc Chống Stub & Bất Biến 12 Loại File**:
   - Worker tự động sinh code vẫn chịu sự kiểm soát cứng 100% của `arch_doc_sync.exe`. Mọi vi phạm Living Doct đều kích hoạt dừng khẩn cấp.
3. **NASA JPL Power of Ten**:
   - Worker chỉ được thực thi các thuật toán có cấu trúc tĩnh, tài nguyên giới hạn và xử lý `Result<T, E>` tường minh, không chấp nhận giải pháp chắp vá (Anti-Patchwork).

---

## 5. Tiêu Chuẩn Nghiệm Thu Kỹ Thuật (Acceptance SSOT)
- [ ] Mở rộng CLI hỗ trợ `harness-cli attention` trả về định dạng bảng tóm tắt đúng 3 trạng thái cần chú ý.
- [ ] Tích hợp trình đón nhận sự kiện Inbound Gateway với bộ lọc Untrusted Data Sanitizer.
- [ ] Cấu hình Subagent Prompt chuẩn hóa: cấm văn bản tự do, áp dụng giao thức Silent Worker Receipts.
- [ ] Tạo schema `human_action` và tích hợp vào quy trình chặn của 4 Red Lines.
- [ ] Chạy kiểm thử tự động đạt tỷ lệ phủ và thông qua 100% trong bộ test của Harness OS.
