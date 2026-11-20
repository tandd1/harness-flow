---
id: SPEC_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM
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

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_18`): NỀN TẢNG ENTERPRISE AI AGENT PLATFORM TOÀN DIỆN — TÍCH HỢP CONTEXT RAG HYBRID, GOOGLE DRIVE MCP SAAS, ĐIỀU PHỐI ĐA TÁC NHÂN, TƯỜNG LỬA BẢO MẬT VÀ OPENTELEMETRY AGENTOPS

- **Mã định danh**: `SPEC_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM`
- **Kế hoạch Thực thi Đối ngẫu 1:1**: [`docs/plans/PLAN_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM.md`](file:///D:/harness-flow/docs/plans/PLAN_18_ENTERPRISE_AI_AGENT_PLATFORM_CORE_HARNESS_AND_SAAS_ECOSYSTEM.md)
- **Kho thực thi**: `D:\harness-flow` (Harness OS Platform & Orchestration) & `D:\nautilus-rust-v2` (Pure-Rust Engine)
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.3.0` (Kế thừa và nâng cấp từ `NRH-1.2.15` / `NRH-1.2.16`)
- **Trạng thái**: `APPROVED_AND_FROZEN`

---

## 1. Bối Cảnh, Căn Nguyên Kỹ Thuật (Root Cause) & Nhu Cầu Nâng Cấp Enterprise

### 1.1 Hiện Trạng Kỹ Thuật Của Harness OS Hiện Tại
Hệ thống Harness OS (`D:\harness-flow`) được thiết kế theo tiêu chuẩn an toàn hàng không vũ trụ (**DO-178C**) và giao dịch tần suất cao (**Pure-Rust Engine**). Hệ thống hiện sở hữu các năng lực cốt lõi vượt trội:
1. **Quản trị Bất biến (Governance & Invariants)**: Hiến pháp [`AGENTS.md`](file:///D:/harness-flow/AGENTS.md), 4 Red Lines, giao thức dừng tương tác `Interactive Halt Gate`.
2. **Bảo mật Ký số & Khóa Khôi phục (AK Vault & Cryptography)**: Khóa Ed25519 của Owner, mã hóa ChaCha20-Poly1305, cơ chế Fail-Closed và Zero-Secrets.
3. **Máy Trạng Thái Vòng Đời Bền Vững (Lifecycle FSM)**: 8 trạm kiểm soát Worktree nghiêm ngặt từ `PREPARE` đến `COMPLETE_SEAL`.
4. **Bộ Nhớ Nhận Thức Chuyên Biệt (Structured Memory & AST)**: PostgreSQL JIT Memory (`harness.lessons_learned`, `harness.v_active_lessons`), đồ thị tri thức Graphify và CodeGraph AST.

### 1.2 Khoảng Trống Chiến Lược Khi Đối Chiếu Khung 11 Trụ Cột Enterprise AI Agent Platform
Mặc dù rất mạnh ở tầng engine và cơ chế kiểm soát cục bộ, hệ thống đối mặt với **4 khoảng trống lớn** khi mở rộng thành một nền tảng Agent doanh nghiệp hoàn chỉnh:
1. **Thiếu Khối RAG Dữ Liệu Phi Cấu Trúc (Unstructured Vector RAG)**: Bộ nhớ hiện tại thuần về bảng SQL và AST code; thiếu khả năng nạp, phân đoạn (chunking), embedding ngữ nghĩa cho tài liệu PDF, DOCX, Web, và tìm kiếm lai (Hybrid Search).
2. **Thiếu Kết Nối SaaS & Công Cụ Văn Phòng (Google Drive / Workspace)**: Agent chỉ hoạt động trên hệ thống file cục bộ; chưa có kênh tích hợp an toàn với đám mây bên thứ ba (Google Drive API) thông qua chuẩn giao thức công nghiệp.
3. **Thiếu Lớp Bảo Mật Ngữ Nghĩa (Semantic Firewall & Guardrails)**: Hệ thống mới bảo vệ ở tầng shell/command; thiếu bộ lọc chống Prompt Injection, Jailbreak, và lọc PII (thông tin cá nhân nhạy cảm) trước khi prompt đến LLM.
4. **Thiếu Khung Đo Lường Chuẩn Hóa & Giám Sát Phân Tán (AgentOps & Evals)**: Theo dõi chủ yếu qua báo cáo JSON/Markdown tĩnh; thiếu chuẩn OpenTelemetry GenAI, bảng điều khiển trực quan (Langfuse) để theo dõi token burn, chi phí ($), độ trễ, và khung đánh giá chất lượng câu trả lời (Ragas RAG Triad).

---

## 2. Kiến Trúc 11 Trụ Cột Nền Tảng Enterprise AI Agent Platform

Đặc tả này tích hợp toàn diện 11 trụ cột vào hệ thống Harness OS, ánh xạ chặt chẽ vào mô hình 6 Trụ cột Canonical (`P1..P6`):

```mermaid
flowchart TD
    subgraph P_FOUNDATION["TẦNG 1: NỀN TẢNG & HẠ TẦNG (P1, P6)"]
        C1["1. Agentic AI & Harness Core Engine\n(Rust CLI NRH-1.3.0 + 8-Stage Worktree FSM)"]
        C3["3. Docker & Cloud Topology\n(Docker Compose :5442, :5443, :6380 + Cloud Gateways)"]
    end

    subgraph P_CONTEXT["TẦNG 2: NGỮ CẢNH & CÔNG CỤ (P2, P4)"]
        C2["2. Hybrid RAG & Vector Memory\n(PostgreSQL pgvector + Anthropic Contextual Retrieval + BM25)"]
        C4["4. Context Manifest & Token Guard\n(task_contract.json + 150k Safe Token Ceiling)"]
        C5["5. Tool Harness & Dynamic MCP Gateway\n(Anthropic Model Context Protocol - JSON-RPC)"]
        C6["6. Drive Agent & SaaS Connectors\n(Google Drive MCP Server + OAuth2 Least-Privilege)"]
    end

    subgraph P_ORCHESTRATION["TẦNG 3: ĐIỀU PHỐI & AN TOÀN (P3, P5)"]
        C7["7. Orchestration & Multi-Agent Swarm\n(Anthropic Orchestrator-Workers & OpenAI Handoffs)"]
        C8["8. Semantic Security & Prompt Firewall\n(NVIDIA NeMo Guardrails + Presidio PII Masking)"]
        C10["10. Governance & Living Doct\n(AGENTS.md Hiến pháp + DO-178C Trace Registry)"]
    end

    subgraph P_OPS["TẦNG 4: VẬN HÀNH & ĐÁNH GIÁ (P3, P6)"]
        C9["9. Evaluation Harness & RAG Triad Evals\n(Ragas: Faithfulness, Relevance, Context Precision)"]
        C11["11. AgentOps & Distributed Tracing\n(OpenTelemetry GenAI Semantic Conventions + Langfuse)"]
    end

    P_FOUNDATION --> P_CONTEXT
    P_CONTEXT --> P_ORCHESTRATION
    P_ORCHESTRATION --> P_OPS
```

---

## 3. Thiết Kế Kỹ Thuật Chi Tiết 5 Khối Nâng Cấp Trọng Yếu

### 3.1 Khối Context & Hybrid Vector RAG (Dựa trên Anthropic Contextual Retrieval & pgvector)

#### 0. Bất Biến Nâng Cấp Không Làm Mất Dữ Liệu (Zero-Data-Loss Container Upgrade Invariant)
* **Bảo toàn Volume Dữ liệu**: Dữ liệu toàn bộ các schema (`harness`, `public`, `mdg`, `dashboard`) nằm trên Docker volume vật lý độc lập `postgres_v2_data` gắn vào `/var/lib/postgresql/data`.
* **Tính tương thích Binary**: Nâng cấp drop-in từ `postgres:16-alpine` sang `pgvector/pgvector:pg16-alpine` (cùng PostgreSQL 16 trên Alpine) giữ nguyên 100% cấu trúc disk và System Catalog.
* **Giao thức Bảo hiểm 3 Bước**: Bắt buộc snapshot `pg_dump` trước khi recreate container $\longrightarrow$ Recreate với `--no-deps --force-recreate` bảo toàn volume $\longrightarrow$ Kiểm tra health và kích hoạt `CREATE EXTENSION IF NOT EXISTS vector;`.

#### 1. Nguyên lý Kỹ thuật
* Sử dụng extension `pgvector` ngay trên container PostgreSQL `:5442` (`nautilus_trading_v2_clean`, schema `harness`), triệt tiêu việc phải vận hành thêm một cụm Vector DB độc lập.
* **Quy trình Contextual Ingestion (Chuẩn Anthropic)**:
  1. Tài liệu nguồn được chia thành các chunk với kích thước tối đa 800 tokens, overlap 200 tokens.
  2. Trước khi tính vector, LLM tạo một ngữ cảnh tóm tắt (50–100 tokens) gắn vào đầu mỗi chunk:
     `[Ngữ cảnh tài liệu: <Context>] \n\n <Nội dung chunk>`
  3. Chunk được embedding đồng thời sang vector (Dense) và lập chỉ mục `tsvector` trong PostgreSQL (Sparse/BM25).
* **Truy xuất Lai (Hybrid Retrieval) & Reranking**:
  - Thực thi truy vấn đồng thời qua vector cosine distance (`<=>`) và từ khóa (`websearch_to_tsquery`).
  - Hợp nhất kết quả bằng giải thuật **Reciprocal Rank Fusion (RRF)**:
    $$RRF\_Score(d) = \sum_{m \in \{vector, bm25\}} \frac{w_m}{60 + rank_m(d)}$$
  - Reranking ứng viên top 20 qua cross-encoder trước khi nạp vào cửa sổ ngữ cảnh của Agent.

#### 2. DDL Bảng Tài Liệu Vector (`harness.vector_documents` & `harness.document_chunks`)
```sql
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS harness.vector_documents (
    doc_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_uri          TEXT NOT NULL UNIQUE,       -- 'gdrive://file_id', 'file:///docs/spec.md'
    source_type         VARCHAR(32) NOT NULL,       -- 'GDRIVE_DOC', 'PDF', 'MARKDOWN', 'WEB'
    title               VARCHAR(255) NOT NULL,
    total_chunks        INTEGER NOT NULL DEFAULT 0,
    metadata_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS harness.document_chunks (
    chunk_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    doc_id              UUID NOT NULL REFERENCES harness.vector_documents(doc_id) ON DELETE CASCADE,
    chunk_index         INTEGER NOT NULL,
    raw_content         TEXT NOT NULL,
    contextualized_text TEXT NOT NULL,              -- Nội dung đã tiêm ngữ cảnh Anthropic
    embedding           vector(1536),               -- 1536 dimensions (OpenAI text-embedding-3 / Voyage)
    tsv_content         tsvector GENERATED ALWAYS AS (to_tsvector('english', contextualized_text)) STORED,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_doc_chunks_vector ON harness.document_chunks USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);
CREATE INDEX IF NOT EXISTS idx_doc_chunks_tsv ON harness.document_chunks USING gin (tsv_content);
```

---

### 3.2 Khối Tool Harness & SaaS Connectors (Google Drive MCP Agent)

#### 1. Nguyên lý Giao thức Anthropic Model Context Protocol (MCP)
* Tuân thủ chuẩn mở **Model Context Protocol (JSON-RPC 2.0)** qua luồng STDIO an toàn hoặc HTTPS endpoint.
* Cung cấp **Google Drive MCP Gateway**:
  - Đóng gói trong container hoặc tiến trình nền nội bộ, kết nối với Google Cloud Project đã cấp phép Google Drive API.
  - Áp dụng phạm vi quyền tối thiểu (**Least-Privilege Scoping**): mặc định chỉ cấp quyền đọc `https://www.googleapis.com/auth/drive.readonly`.
* **Tầng Trung Gian Tự Động Chuyển Đổi Định Dạng (Automatic Format Adapter)**:
  - Google Docs $\longrightarrow$ chuyển đổi sang **Markdown** gọn nhẹ, bảo toàn tiêu đề.
  - Google Sheets $\longrightarrow$ chuyển đổi sang bảng **CSV** có cấu trúc.
  - Tệp nhị phân/PDF $\longrightarrow$ trích xuất text có phân trang.
* **Danh mục Công cụ Chuẩn Hóa**:
  - `gdrive_search(query: str, page_size: int)`: Tìm kiếm tệp theo metadata và nội dung.
  - `gdrive_read_file(file_id: str)`: Đọc nội dung tệp đã được chuyển đổi định dạng.
  - `gdrive_sync_to_rag(file_id: str)`: Tự động nạp tệp từ Google Drive vào bảng `harness.vector_documents`.

---

### 3.3 Khối Orchestration & Luồng Đa Tác Nhân (Anthropic Patterns & OpenAI Handoffs)

#### 1. Chuẩn Hóa 5 Mẫu Thiết Kế Workflow Của Anthropic
1. **Prompt Chaining**: Thực thi các bước biến đổi dữ liệu tuần tự có kiểm tra điều kiện cổng.
2. **Routing**: Bộ phân loại intent điều hướng câu hỏi đến chuyên gia phân tích (Quant Analyst, Security Auditor, Code Generator).
3. **Parallelization**: Chạy đồng thời các tác nhân độc lập trên nhiều khía cạnh (ví dụ: Audit Code đồng thời với Audit Security).
4. **Orchestrator-Workers**: Tác nhân điều phối trung tâm nhận bài toán lớn, động học phân rã thành các subtasks, ủy nhiệm cho các subagent worker, và tổng hợp kết quả (Synthesis).
5. **Evaluator-Optimizer (Maker-Checker 2PC)**: Tác nhân tạo code (Maker) và bộ kiểm chứng máy (Checker) lặp phản biện có rubric đánh giá (0–100 điểm) cho tới khi bài test đạt 100% hoặc vượt trần thử nghiệm.

#### 2. Cơ Chế Bàn Giao Handoffs (Chuẩn OpenAI Swarm)
* Thao tác bàn giao giữa các tác nhân được hiện thực dưới dạng **lượt gọi Function Call tường minh**:
  - Agent A gọi tool `transfer_to_agent_b(context_payload)` $\longrightarrow$ Engine tiếp nhận, cập nhật `harness.session_handovers` trên PostgreSQL, chuyển giao ngữ cảnh sang Agent B mà không gây rò rỉ bộ nhớ.

---

### 3.4 Khối Semantic Security & Tường Lửa Ngữ Nghĩa (NVIDIA NeMo & Presidio PII Masking)

#### 1. Kiến Trúc 3 Vành Đai Phòng Thủ (Defense-in-Depth Semantic Firewall)
```
[ User Input / Tool Payload ]
              │
              ▼
    ┌─────────────────────────────────────────────────────────────┐
    │ 1. INPUT RAILS: PII Masking & Prompt Injection Firewall     │
    │ • Presidio NER / Regex: Mask số thẻ, email, token API        │
    │ • Llama Guard / Safety Classifier: Chặn Jailbreak           │
    └─────────────────────────────┬───────────────────────────────┘
                                  │ (Sanitized Prompt)
                                  ▼
    ┌─────────────────────────────────────────────────────────────┐
    │ 2. RETRIEVAL RAILS: Indirect Prompt Injection Defense       │
    │ • Quét nội dung tài liệu tải từ RAG / Web / Google Drive    │
    │ • Vô hiệu hóa lệnh độc hại gài bẫy trong văn bản            │
    └─────────────────────────────┬───────────────────────────────┘
                                  │
                                  ▼
                          [ Core Agent LLM ]
                                  │
                                  ▼
    ┌─────────────────────────────────────────────────────────────┐
    │ 3. OUTPUT RAILS: Secret Leak & Schema Conformance           │
    │ • Quét rò rỉ khóa Ed25519, DSN PostgreSQL, JWT tokens       │
    │ • Kiểm tra cấu trúc JSON schema đầu ra                      │
    └─────────────────────────────┬───────────────────────────────┘
                                  │
                                  ▼
                    [ Safe Sanitized Response ]
```

#### 2. Quy Tắc Bảo Mật PII & Bí Mật Tuyệt Đối (Zero-Secrets & DLP)
* Mọi dữ liệu người dùng chứa thông tin nhạy cảm trước khi gửi tới API bên ngoài (OpenAI/Anthropic/Gemini) phải được che bằng token giả định:
  - `alice@example.com` $\longrightarrow$ `<EMAIL_1>`
  - `0912345678` $\longrightarrow$ `<PHONE_1>`
  - Khóa bí mật `sk-...` $\longrightarrow$ `***` (Tuân thủ Invariant Zero-Secrets).
* Bảng ánh xạ gỡ che (De-masking table) chỉ được lưu tạm thời trong RAM của Host, tuyệt đối không ghi ra log hoặc đẩy lên cloud.

---

### 3.5 Khối Evaluation & Vận Hành Chuẩn OpenTelemetry (Langfuse & Ragas Evals)

#### 1. Chuẩn Hóa Đo Lường OpenTelemetry Semantic Conventions for GenAI
* Rust CLI (`nautilus-rust-harness`) và các bộ điều phối xuất các span OTLP tuân thủ quy ước chuẩn của CNCF OpenTelemetry:
  - `gen_ai.operation.name`: `"chat"` / `"embeddings"` / `"tool_call"`
  - `gen_ai.request.model`: Tên mô hình chính xác
  - `gen_ai.usage.input_tokens`: Số lượng token đầu vào
  - `gen_ai.usage.output_tokens`: Số lượng token sinh ra
  - `gen_ai.usage.cost_usd`: Chi phí ước tính tính theo giá niêm yết API
* **Tích Hợp Langfuse OTLP Backend**:
  - Cấu hình biến môi trường `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` trỏ về endpoint của Langfuse (chạy Docker local hoặc Cloud).
  - Cung cấp bảng điều khiển tập trung theo dõi: Latency P95/P99, Token Burn Rate theo từng Worktree, chi phí cộng dồn theo ngày/tháng.

#### 2. Khung Kiểm Thử Chất Lượng RAG Triad (Chuẩn Ragas)
* Đưa 3 chỉ số toán học vào Trạm 5 (`--audit-quality`):
  1. **Faithfulness**: Tỷ lệ phần trăm các câu khẳng định trong câu trả lời có bằng chứng rõ ràng từ ngữ cảnh trích xuất ($Score \ge 0.85$).
  2. **Answer Relevance**: Mức độ liên quan của câu trả lời so với câu hỏi gốc ($Score \ge 0.85$).
  3. **Context Precision**: Tỷ lệ các chunk hữu ích nằm ở thứ hạng đầu trong danh sách kết quả RAG ($Score \ge 0.80$).

---

## 4. Thiết Kế Lược Đồ Dữ Liệu SSOT Bổ Sung (PostgreSQL :5442 `harness` Schema)

Để hỗ trợ đầy đủ 11 trụ cột mà không phá vỡ tính tương thích ngược của cơ sở dữ liệu SSOT, bổ sung các bảng sau vào `sql/02_harness_master_schema.sql`:

```sql
-- 1. Bảng Quản Lý Công Cụ MCP Được Phê Duyệt
CREATE TABLE IF NOT EXISTS harness.mcp_tool_registry (
    tool_name           VARCHAR(64) PRIMARY KEY,    -- 'gdrive_search', 'gdrive_read_file'
    server_name         VARCHAR(64) NOT NULL,       -- 'google-drive-mcp', 'cloud-harness'
    description         TEXT NOT NULL,
    input_schema        JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_sandboxed        BOOLEAN NOT NULL DEFAULT TRUE,
    requires_approval   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Bảng Nhật Ký Cảnh Báo An Toàn Ngữ Nghĩa (Security Semantic Firewall Events)
CREATE TABLE IF NOT EXISTS harness.security_audit_events (
    event_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    wt_id               VARCHAR(32) REFERENCES harness.worktree_cards(wt_id) ON DELETE CASCADE,
    event_type          VARCHAR(32) NOT NULL,       -- 'PROMPT_INJECTION', 'PII_DETECTED', 'SECRET_LEAK'
    source_component    VARCHAR(64) NOT NULL,
    blocked             BOOLEAN NOT NULL DEFAULT TRUE,
    payload_fingerprint VARCHAR(64) NOT NULL,       -- SHA-256 của nội dung bị chặn (không lưu raw payload vi phạm PII)
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Bảng Tổng Hợp Telemetry & Chi Phí AgentOps (Tích Hợp OTel)
CREATE TABLE IF NOT EXISTS harness.otel_trace_summaries (
    trace_id            VARCHAR(64) PRIMARY KEY,
    wt_id               VARCHAR(32) REFERENCES harness.worktree_cards(wt_id) ON DELETE CASCADE,
    agent_role          VARCHAR(64) NOT NULL,
    model_name          VARCHAR(64) NOT NULL,
    input_tokens        INTEGER NOT NULL DEFAULT 0,
    output_tokens       INTEGER NOT NULL DEFAULT 0,
    cost_usd            NUMERIC(10, 6) NOT NULL DEFAULT 0.0,
    latency_ms          INTEGER NOT NULL DEFAULT 0,
    faithfulness_score  NUMERIC(4, 3) DEFAULT NULL,
    relevance_score     NUMERIC(4, 3) DEFAULT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

---

## 5. Ranh Giới 5 Tầng ICD Hàng Không Vũ Trụ (`NASA SP-2016-6105 5-Layer ICD`)

| Tầng ICD | Thành Phần Phân Định | Hợp Đồng Kỹ Thuật Bắt Buộc | Cơ Chế Kiểm Chứng & Chế Tài |
| :---: | :--- | :--- | :--- |
| **L1: AST Call-Graph** | CLI Binary $\leftrightarrow$ MCP Gateway & RAG Engine | • Giao tiếp MCP qua chuẩn JSON-RPC 2.0 có kiểu dữ liệu mạnh.<br>• Hàm I/O trả về `Result<T, HarnessError>`, cấm gọi `unwrap()` hoặc `panic!`. | `cargo clippy` 0 warnings, CodeGraph AST audit. |
| **L2: Process & Storage** | Rust CLI Host $\leftrightarrow$ Docker Containers & File System | • Kết nối Postgres :5442, Timescale :5443, Redis :6380, Langfuse.<br>• Tệp tạm RAG/MCP tạo trong `.tmp` atomic write rồi rename. | Socket health check trước khi gọi tool; directory traversal guard. |
| **L3: Live DB Schema** | PostgreSQL :5442 (`harness` schema) | • Extension `vector` (dim 1536).<br>• Bảng `vector_documents`, `document_chunks`, `mcp_tool_registry`, `security_audit_events`, `otel_trace_summaries`. | Migration script đối chiếu `information_schema.columns` trước khi migrate. |
| **L4: Serialization** | JSON-RPC, JSONB & RFC 8785 | • Tuân thủ RFC 8785 cho serialization deterministic JSONB.<br>• Schema validation cho input/output MCP tools. | JSON Schema validator trên từng lượt gọi tool. |
| **L5: Fail-Closed Boundary** | An Toàn Dữ Liệu Doanh Nghiệp & Bảo Mật PII | • **`FAIL-CLOSED ON INJECTION`**: Phát hiện Prompt Injection $\longrightarrow$ Hủy tác vụ ngay lập tức, báo động Owner.<br>• **`ZERO-SECRETS INVARIANT`**: Phát hiện secret/token chưa mask $\longrightarrow$ Chặn ghi log và từ chối gửi request ra ngoài. | Security Audit Gate (Trạm 5) fail-closed. |

---

## 6. Đối Chiếu 6 Thành Phần Kiểm Soát Kiến Trúc SSOT (`Architecture Control Components`)

| STT | Thành Phần | Hiện Thực Trong SPEC_18 | Biện Pháp Bảo Toàn SSOT & Chống Trùng Lặp |
| :---: | :--- | :--- | :--- |
| **1** | **Database Schema & Migrations** | `sql/02_harness_master_schema.sql` (bổ sung migration `04_enterprise_platform_rag_and_mcp.sql`). | Tận dụng Postgres :5442 duy nhất, không cài đặt thêm cụm CSDL thứ 4. |
| **2** | **Domain Models & State Machines** | Mở rộng `WorktreeHarnessCardState` để lưu `otel_trace_id`, `rag_indexed_chunks`, `security_events_count`. | Trạng thái đo lường gắn chặt vào Worktree Card SSOT, không tách luồng riêng. |
| **3** | **Business Service & Gate Logic** | Tích hợp vào CLI binary canonical `nautilus-rust-harness` (`NRH-1.3.0`): `--gdrive-sync`, `--rag-query`, `--audit-security`. | Toàn bộ điều phối đóng gói trong nhị phân Rust, cấm dùng script trôi nổi. |
| **4** | **API Contracts & Micro-Dossiers** | 7 Micro-Dossiers được bổ sung chỉ mục vector; hợp đồng MCP tuân thủ schema JSON-RPC. | Mọi công cụ bên ngoài đều phải qua cổng kiểm soát của MCP Gateway. |
| **5** | **Security, Auth & Boundary Isolation** | NeMo Guardrails + Presidio PII Masking + AK Vault Ed25519. | Kết hợp bảo vệ mật mã (cryptography) với bảo vệ ngữ nghĩa (semantic security). |
| **6** | **Runtime Containers & Topology** | PostgreSQL (:5442), Redis (:6380), Langfuse Container. | Các container chạy dưới cùng một Docker network `nautilus_trading_v2_network`. |

---

## 7. Bốn Câu Hỏi Tác Giả & Tự Vấn Đối Soát Chéo (DO-178C §6.4.4.2 Cross-Check)

1. **Q1: Tính Đối Xứng (Symmetry) & Hành Vi Quan Sát Được**:
   - Mọi tệp tài liệu dù lưu trên Google Drive hay trên đĩa cục bộ đều được chuyển đổi về Markdown/CSV chuẩn và truy xuất qua cùng một giao diện Hybrid Search (Vector + BM25).
   - Lịch sử trace trên Langfuse phản chiếu 100% khớp với bảng `harness.otel_trace_summaries` trên PostgreSQL.
2. **Q2: Tính Chắp Vá & Chống Luồng Song Song (Anti-Patchwork & Zero Redundant Streams)**:
   - Không tạo thêm một hệ thống quản lý Agent tách rời. Toàn bộ 11 trụ cột được tích hợp trực tiếp vào 8 trạm kiểm soát của Harness OS.
   - Không bypass các ranh giới an toàn: Mọi lượt gọi tool Google Drive đều qua bộ lọc quyền tối thiểu OAuth2.
3. **Q3: Bảo Toàn Luồng (Control Flow Integrity & Canonical Layer Purity)**:
   - Toàn quyền sinh và quản lý vector embeddings do Rust Harness Engine và Postgres `:5442` kiểm soát.
   - Không cho phép Agent trực tiếp gọi REST API tùy tiện nếu chưa được đăng ký trong `harness.mcp_tool_registry`.
4. **Q4: Nợ Kỹ Thuật (Future Technical Debt) & Kiểm Tra Mối Nối**:
   - Sử dụng các chuẩn mở quốc tế (OpenTelemetry, Model Context Protocol, RFC 8785, DO-178C), loại bỏ nguy cơ bị khóa vào một nhà cung cấp độc quyền (Vendor Lock-in).

---

## 8. Cổng Rà Soát Cuối Hậu Thực Thi (Post-Execution Quality, Token & Anti-Slop Audit Gate)

Khi triển khai SPEC_18, hệ thống kích hoạt Cổng Rà Soát Cuối 5 lớp:
1. **Lớp 1 (Defect & Latent Bug Audit)**: Mã nguồn Rust của CLI biên dịch sạch, 0 cảnh báo `cargo clippy`, kiểm tra kết nối Postgres extension vector an toàn fail-closed.
2. **Lớp 2 (Anti-Slop & Redundancy Audit)**: Không lưu trùng lặp nội dung chunk giữa Postgres và file đĩa; dữ liệu tài liệu vector chỉ lưu duy nhất trên Postgres.
3. **Lớp 3 (SSOT Architecture Taxonomy Audit)**: Danh pháp các bảng `harness.vector_*`, `harness.mcp_*`, `harness.security_*` đồng nhất 100%.
4. **Lớp 4 (Token Waste Elimination)**: Chế độ Contextual Retrieval cắt giảm token rác nạp vào Agent; điểm Context Precision của Ragas đạt $\ge 0.80$.
5. **Lớp 5 (New File Audit & In-Codebase Reuse Gate)**: Quét `git status --porcelain`. Không tạo các file script mồ côi ngoài cấu trúc quy định.

---

## 9. Tiêu Chuẩn Nghiệm Thu Đo Lường Được (`Acceptance Criteria`)

1. **pgvector & Hybrid Search Operational**: Extension `vector` hoạt động trên PostgreSQL `:5442`. Thử nghiệm nạp 10 tài liệu mẫu và truy vấn bằng Hybrid Search (Vector + BM25 RRF) với thời gian phản hồi $< 50$ ms.
2. **Google Drive MCP Server Functional**: Khởi chạy thành công Google Drive MCP Server, thực thi được 2 lệnh `gdrive_search` và `gdrive_read_file`, tự động chuyển đổi Google Docs sang Markdown.
3. **Semantic Security Firewall Active**: Mô phỏng 3 đòn tấn công Prompt Injection và chèn PII giả lập (email, số thẻ). Tường lửa phát hiện và chặn đứng 100% các vi phạm tại Input Rails.
4. **OpenTelemetry & Langfuse Tracing**: Xuất thành công span OTLP từ Harness Engine về Langfuse; dashboard hiển thị đầy đủ thông số model, token, latency và chi phí USD.
5. **Ragas RAG Triad Evaluated**: Đạt điểm kiểm định tối thiểu: Faithfulness $\ge 0.85$, Relevance $\ge 0.85$, Precision $\ge 0.80$.
6. **Binary NRH-1.3.0 Packaged**: Biên dịch thành công bản phát hành `NRH-1.3.0`, vượt qua 100% bộ bài kiểm thử đơn vị (`cargo test --workspace`).
