---
id: PLAN_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM
module: enterprise_agent_harness
pillar: P1_THROUGH_P6_FULL_ENTERPRISE_STACK
milestone: NRH-1.3.0
status: APPROVED_AND_FROZEN
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - sql/02_harness_master_schema.sql
  - AGENTS.md
  - .agents/rules/token-efficiency.md
  - .agents/rules/ssot-and-atlas-governance.md
  - docs/specs/SPEC_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM.md
  - docs/plans/PLAN_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM.md
created_at: 2026-11-20
commit_binding: null
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_18` / `NRH-1.3.0`): LỘ TRÌNH 5 GÓI CÔNG VIỆC TRIỂN KHAI ENTERPRISE AI AGENT PLATFORM — TÍCH HỢP CONTEXT RAG HYBRID, GOOGLE DRIVE MCP SAAS, ĐIỀU PHỐI ĐA TÁC NHÂN, TƯỜNG LỬA BẢO MẬT VÀ OPENTELEMETRY AGENTOPS

- **Mã định danh**: `PLAN_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM`
- **Tài liệu Đặc tả Đối ngẫu 1:1**: [`docs/specs/SPEC_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM.md`](file:///D:/harness-flow/docs/specs/SPEC_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM.md)
- **Kho thực thi**: `D:\harness-flow` (Harness OS Platform & Orchestration) & `D:\nautilus-rust-v2` (Pure-Rust Engine)
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.3.0`
- **Trạng thái**: `APPROVED_AND_FROZEN`

---

## 1. Phân Rã Các Gói Công Việc (`Work Packages Breakdown`)

Lộ trình thực hiện `SPEC_18` được phân rã thành 5 gói công việc tuần tự, khép kín, đảm bảo nguyên tắc **Fail-Closed**, **Zero Patchwork**, và bảo toàn tính toàn vẹn của hệ thống:

```mermaid
flowchart TD
    WP1["WP-01: Kích Hoạt pgvector & Khởi Tạo Schema Hybrid RAG Trên Postgres :5442"]
    WP2["WP-02: Tích Hợp Google Drive MCP Server & Xây Dựng SaaS Format Adapters"]
    WP3["WP-03: Xây Dựng Semantic Security Firewall (Input/Retrieval/Output Rails & PII Masking)"]
    WP4["WP-04: Triển Khai OpenTelemetry GenAI Conventions & Tích Hợp Langfuse OTLP"]
    WP5["WP-05: Đóng Gói Binary NRH-1.3.0, Kiểm Thử Ragas Triad & Thẩm Định DO-178C"]

    WP1 --> WP2
    WP2 --> WP3
    WP3 --> WP4
    WP4 --> WP5
```

---

### WP-01: Kích Hoạt `pgvector` & Khởi Tạo Schema Hybrid RAG Trên PostgreSQL :5442

> [!IMPORTANT]
> **Bất Biến Bảo Toàn Dữ Liệu Tuyệt Đối (Zero-Data-Loss Invariant)**:
> Container `nautilus-rust-v2-postgres` gắn volume vật lý `postgres_v2_data:/var/lib/postgresql/data`. Dữ liệu các bảng (`harness.*`, `public.*`, `mdg.*`,...) nằm hoàn toàn trên Docker host volume này. Việc nâng cấp image từ `postgres:16-alpine` sang `pgvector/pgvector:pg16-alpine` (cùng nền tảng PostgreSQL 16 Alpine) giữ nguyên 100% volume và system catalogs, tuyệt đối không làm mất mát hay sai lệch dữ liệu hiện có.

1. **Quy trình Bảo hiểm 3 Bước Nâng cấp Image & Kích hoạt Extension**:
   - **Bước 1 (Pre-Flight Snapshot Backup)**: Chạy `pg_dump` snapshot xuất toàn bộ schema và data của `nautilus_trading_v2_clean` ra file backup độc lập `backups/pre_pgvector_snapshot.sql` trước khi chạm vào bất kỳ cấu hình nào.
   - **Bước 2 (Recreate Container Giữ Nguyên Volume)**: Cập nhật image sang `pgvector/pgvector:pg16-alpine` trong [`D:\nautilus-rust-v2\docker-compose.yml`](file:///D:/nautilus-rust-v2/docker-compose.yml#L6-L20) và chạy `docker compose up -d --no-deps --force-recreate nautilus-rust-v2-postgres`.
   - **Bước 3 (Kiểm chứng & Kích hoạt `vector`)**: Kiểm tra container đạt trạng thái healthy qua `pg_isready -p 5442`, chạy `CREATE EXTENSION IF NOT EXISTS vector;`, kiểm tra version `pgvector`, và đối soát số lượng bản ghi trên các bảng `harness.*` đảm bảo toàn vẹn 100%.
2. **Khởi tạo DDL bảng tài liệu và chunk vector**:
   - Bổ sung migration `04_enterprise_platform_rag_and_mcp.sql` vào `sql/`.
   - Tạo bảng `harness.vector_documents` và `harness.document_chunks` (vector 1536 dim, chỉ mục `ivfflat`, cột `tsv_content` FTS) có khóa ngoại `wt_id REFERENCES harness.worktree_cards(wt_id) ON DELETE CASCADE`.
3. **Triển khai Pipeline Chunking & Contextual Enrichment**:
   - Viết module Rust/Python nội bộ thực hiện cắt nhỏ văn bản (max 800 tokens, overlap 200 tokens).
   - Tích hợp kỹ thuật **Contextual Retrieval** của Anthropic: tự động tiền tố ngữ cảnh tóm tắt vào mỗi chunk.
4. **Kiểm chứng truy vấn Hybrid Search (Dense + Sparse RRF)**:
   - Viết câu lệnh truy vấn SQL mẫu kết hợp `vector_cosine_ops` và `ts_rank_cd` theo giải thuật Reciprocal Rank Fusion.
   - Đo lường thời gian truy vấn $< 50$ ms với 1,000 chunks mẫu.

---

### WP-02: Tích Hợp Google Drive MCP Server & Xây Dựng SaaS Format Adapters
1. **Cấu hình Google Cloud & OAuth 2.0 Credentials**:
   - Đăng ký Google Cloud Project, kích hoạt Google Drive API.
   - Cấp quyền OAuth 2.0 theo nguyên tắc **Least-Privilege Scoping** (`https://www.googleapis.com/auth/drive.readonly`).
   - Lưu trữ an toàn refresh token và client secret trong `AK Vault` (mã hóa ChaCha20-Poly1305).
2. **Triển khai Google Drive MCP Server (JSON-RPC 2.0)**:
   - Cấu hình server chạy dưới dạng tiến trình nền cục bộ qua giao tiếp STDIO an toàn.
   - Đăng ký công cụ vào bảng `harness.mcp_tool_registry` trên PostgreSQL `:5442`.
3. **Xây dựng Middleware Chuyển Đổi Định Dạng Tự Động (Format Adapters)**:
   - Google Docs $\longrightarrow$ Markdown chuẩn (bảo toàn cấu trúc heading và code blocks).
   - Google Sheets $\longrightarrow$ CSV phân tách bằng dấu phẩy.
   - Tự động nạp tài liệu sau khi đọc vào khối RAG (`gdrive_sync_to_rag`).
4. **Kiểm chứng công cụ**:
   - Chạy lệnh `gdrive_search` và `gdrive_read_file` thành công, xác minh nội dung trả về chuẩn xác và không vượt trần token.

---

### WP-03: Xây Dựng Semantic Security Firewall (NeMo Guardrails & Presidio PII Masking)
1. **Thiết lập 3 Vành đai Bảo vệ (3-Tier Semantic Defense)**:
   - **Input Rails**:
     - Tích hợp bộ lọc PII (dựa trên mẫu Microsoft Presidio/Regex): quét và che email, số điện thoại, số thẻ tín dụng, API token bằng token giả lập (`<EMAIL_1>`, `<PHONE_1>`).
     - Tích hợp bộ phân loại an toàn (Safety Classifier): phát hiện và chặn các mẫu câu Jailbreak, tấn công đối kháng (Adversarial Prompts).
   - **Retrieval Rails**:
     - Quét nội dung tài liệu trả về từ RAG hoặc Google Drive trước khi đưa vào prompt của Agent.
     - Phát hiện và vô hiệu hóa các chỉ dẫn ngầm (Indirect Prompt Injection).
   - **Output Rails**:
     - Quét câu trả lời của Agent trước khi gửi cho người dùng: phát hiện rò rỉ secret, private key Ed25519, DSN kết nối database.
2. **Giao thức Fail-Closed & Ghi Nhận Sự Cố**:
   - Nếu phát hiện vi phạm bảo mật nghiêm trọng: CLI lập tức dừng (`FAIL-CLOSED`), không thực thi tool nguy hiểm.
   - Ghi nhận sự kiện vào bảng `harness.security_audit_events` (chỉ lưu hash fingerprint, không lưu raw payload vi phạm).
3. **Kiểm chứng an toàn**:
   - Bắn 5 kịch bản tấn công thử nghiệm (Prompt Injection trực tiếp, Indirect Injection qua file Drive, rò rỉ secret). Xác nhận 100% bị chặn đứng tại vành đai.

---

### WP-04: Triển Khai OpenTelemetry GenAI Conventions & Tích Hợp Langfuse OTLP
1. **Chuẩn hóa Instrumentation theo OpenTelemetry GenAI**:
   - Nâng cấp Rust CLI `nautilus-rust-harness` để phát các span OTLP theo quy ước ngữ nghĩa của CNCF:
     - `gen_ai.operation.name`: `"chat"` / `"tool_call"` / `"retrieval"`
     - `gen_ai.request.model`: Tên mô hình
     - `gen_ai.usage.input_tokens` & `gen_ai.usage.output_tokens`
2. **Khởi chạy & Cấu hình Langfuse Backend**:
   - Cấu hình endpoint `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` trỏ về Langfuse OTLP Ingestion API.
   - Xác minh các spans và traces hiển thị trực quan trên Langfuse UI.
3. **Tích hợp Khung Đánh Giá Ragas RAG Triad**:
   - Viết module đánh giá 3 chỉ số: **Faithfulness**, **Answer Relevance**, **Context Precision**.
   - Lưu trữ tóm tắt trace và điểm đánh giá vào bảng `harness.otel_trace_summaries`.
4. **Kiểm chứng Telemetry**:
   - Thực thi một workflow hoàn chỉnh từ tìm kiếm tài liệu trên Google Drive đến trả lời.
   - Xác nhận trace xuất hiện trên Langfuse đầy đủ latency, số token, chi phí ($) và điểm Ragas.

---

### WP-05: Đóng Gói Nhị Phân `NRH-1.3.0`, Kiểm Thử DO-178C & Thẩm Định Toàn Diện
1. **Kiểm thử Đơn vị & Tích hợp (Exhaustive & Anti-Vacuous)**:
   - `test_pgvector_hybrid_search_rrf`: Kiểm tra tính toàn vẹn của thuật toán hybrid RRF.
   - `test_mcp_gdrive_tool_format_conversion`: Kiểm tra chuyển đổi định dạng Docs/Sheets.
   - `test_security_firewall_prompt_injection_block`: Kiểm tra chặn Prompt Injection.
   - `test_security_firewall_pii_masking_roundtrip`: Kiểm tra làm mờ và giải mã PII.
   - `test_opentelemetry_genai_span_attributes`: Kiểm tra tính tương thích thuộc tính OTel.
2. **Kích hoạt Cổng Rà Soát Cuối 5 Lớp (Post-Execution Quality Gate)**:
   - `cargo test --workspace` (100% pass).
   - `cargo clippy --all-targets -- -D warnings` (0 warnings).
   - Kiểm tra ranh giới tài liệu 2 kho (Zero cross-contamination).
3. **Biên Dịch & Đóng Gói Phát Hành `NRH-1.3.0`**:
   - Cập nhật phiên bản `Cargo.toml` lên `1.3.0`.
   - Biên dịch `cargo build --release`.
   - Đóng gói vào `bin/releases/NRH-1.3.0/`, sinh mã băm FNV1a-64 và `runtime_manifest.json`.
   - Cập nhật `rust_runtime_registry.json` và đồng bộ `harness_runtime_lock.json` sang toàn bộ các dự án và worktrees.
4. **Nghiệm thu Thực địa (Field Attestation)**:
   - Khởi chạy một tác vụ thử nghiệm sử dụng đầy đủ 11 trụ cột: Agent đọc tài liệu từ Google Drive, tra cứu Hybrid RAG, qua tường lửa bảo mật, điều phối subagent, và ghi vết qua Langfuse.

---

## 2. Ma Trận Kiểm Chứng Cổng Chặn Toàn Diện (`Gate Verification Matrix`)

| Trạm Kiểm Soát | Điều Kiện Vượt Qua | Công Cụ & Tín Hiệu Xác Minh |
| :---: | :--- | :--- |
| **G-1 (DB & RAG Gate)** | Extension `vector` hoạt động; 2 bảng `vector_documents` và `document_chunks` tạo thành công; truy vấn Hybrid RRF $< 50$ ms. | `psql` query trên cổng 5442, latency timer |
| **G-2 (MCP Tool Gate)** | Google Drive MCP Server kết nối thành công; công cụ `gdrive_search` và `gdrive_read_file` chuyển đổi chuẩn xác Docs sang Markdown. | MCP Client handshake, schema verification |
| **G-3 (Security Firewall Gate)** | 100% các mẫu Prompt Injection và thông tin PII giả định bị chặn/làm mờ tại Input Rails; không có secret rò rỉ ở Output Rails. | Security test suite, `harness.security_audit_events` |
| **G-4 (Orchestration Gate)** | Luồng Orchestrator-Workers và Handoffs phân rã task và bàn giao ngữ cảnh trơn tru không thất thoát dữ liệu. | FSM state transition test, session handovers log |
| **G-5 (AgentOps & Eval Gate)** | Span OTLP xuất thành công sang Langfuse; điểm Ragas Triad đạt Faithfulness $\ge 0.85$, Relevance $\ge 0.85$, Precision $\ge 0.80$. | Langfuse API response, Ragas evaluation report |
| **G-6 (NRH-1.3.0 Release Gate)** | Bản phát hành `NRH-1.3.0` biên dịch sạch, 0 clippy warnings, vượt qua 5/5 lớp Cổng Rà Soát Cuối; lockfile đồng bộ 100% các worktrees. | `cargo test`, `harness-cli --version`, vault registry audit |

---

## 3. Ma Trận 6 Thành Phần Kiểm Soát Kiến Trúc SSOT (`Architecture Control Components`)

| STT | Thành Phần | Hiện Thực Trong Kế Hoạch PLAN_18 | Biện Pháp Bảo Toàn SSOT & Chống Trùng Lặp |
| :---: | :--- | :--- | :--- |
| **1** | **Database Schema & Migrations** | `sql/04_enterprise_platform_rag_and_mcp.sql` trên Postgres :5442. | Tận dụng cụm Postgres :5442 duy nhất, không tạo database phụ. |
| **2** | **Domain Models & State Machines** | Struct `VectorDocument`, `McpToolDefinition`, `SecurityAuditEvent`, `OtelTraceSummary`. | Mô hình hóa kiểu dữ liệu chặt chẽ trong Rust, không dùng kiểu dynamic thiếu kiểm soát. |
| **3** | **Business Service & Gate Logic** | Đóng gói trong nhị phân Rust `nautilus-rust-harness` (`NRH-1.3.0`). | Tập trung toàn bộ logic điều phối trong binary canonical. |
| **4** | **API Contracts & Micro-Dossiers** | Hợp đồng MCP JSON-RPC 2.0; cập nhật tài liệu kiến trúc tương ứng. | Hợp đồng công cụ được định nghĩa bằng JSON Schema chuẩn. |
| **5** | **Security, Auth & Boundary Isolation** | NeMo Guardrails + Presidio PII Masking + AK Vault Ed25519. | Tách biệt ranh giới bảo mật mạng, bảo mật mật mã và bảo mật ngữ nghĩa. |
| **6** | **Runtime Containers & Topology** | Container Postgres (:5442), Redis (:6380), Langfuse Container. | Chạy chung mạng nội bộ Docker, giao tiếp qua loopback. |

---

## 4. Ma Trận 5 Tầng ICD Hàng Không Vũ Trụ (`NASA SP-2016-6105`)

| Tầng ICD | Thành Phần Phân Định | Hợp Đồng Kỹ Thuật | Cơ Chế Kiểm Chứng & Chế Tài |
| :---: | :--- | :--- | :--- |
| **L1: AST Call-Graph** | CLI Binary $\leftrightarrow$ MCP Gateway & RAG Engine | Giao tiếp qua giao thức định kiểu mạnh, không dùng panic/unwrap trong production. | `cargo clippy` 0 warnings, AST audit. |
| **L2: Process & Storage** | Host Process $\leftrightarrow$ Container :5442 & Langfuse | Giao tiếp TCP loopback nội bộ; tệp tạm atomic write rồi rename. | Socket health check; atomic rename guard. |
| **L3: Live DB Schema** | Postgres :5442 (`harness`) | Schema `vector_documents`, `document_chunks`, `mcp_tool_registry`, `security_audit_events`. | Migration script đối chiếu schema trước khi thực thi. |
| **L4: Serialization** | JSON-RPC & OpenTelemetry OTLP | Chuẩn JSON-RPC 2.0, RFC 8785 deterministic JSONB, OTLP Protobuf/JSON. | Schema validator trên từng gói tin. |
| **L5: Fail-Closed Boundary** | An Toàn Vết Thẩm Định & PII | Phát hiện Prompt Injection hoặc PII rò rỉ $\longrightarrow$ Ngắt luồng ngay lập tức (`FAIL-CLOSED`). | Security Audit Gate (Trạm 5) fail-closed. |

---

## 5. Bộ 4 Câu Hỏi Tự Vấn Đối Soát Chéo (DO-178C §6.4.4.2 Cross-Check)

1. **Q1: Tính Đối Xứng (Symmetry)**:
   - Mọi tài liệu (dù từ Google Drive hay nội bộ) đều được chuyển hóa về cùng một định dạng chuẩn (Markdown/CSV) và tra cứu qua cùng một giao diện Hybrid Search.
   - Mọi lượt gọi tool đều được ghi vết đối xứng trên cả PostgreSQL local và Langfuse OTLP.
2. **Q2: Tính Chắp Vá & Chống Luồng Song Song (Anti-Patchwork & Zero Redundant Streams)**:
   - Không sinh thêm framework điều phối ngoài luồng. Tích hợp trực tiếp vào 8 trạm FSM của Harness OS.
   - Không tạo backdoor vượt qua bộ lọc quyền tối thiểu OAuth2 của Google Drive.
3. **Q3: Bảo Toàn Luồng (Control Flow Integrity & Canonical Layer Purity)**:
   - Mọi quyết định thay đổi trạng thái đều nằm trong binary canonical `nautilus-rust-harness`.
   - Cơ sở dữ liệu PostgreSQL :5442 là nơi lưu trữ chân lý duy nhất.
4. **Q4: Nợ Kỹ Thuật (Future Technical Debt)**:
   - Xây dựng trên các chuẩn công nghiệp mở (OpenTelemetry, MCP, pgvector), sẵn sàng nâng cấp hoặc hoán đổi mô hình LLM mà không phải đập đi xây lại hệ thống.
