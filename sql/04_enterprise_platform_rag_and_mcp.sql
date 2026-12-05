-- ============================================================================
-- HARNESS OS ENTERPRISE AI AGENT PLATFORM SCHEMA (SPEC_18 / PLAN_18 / NRH-1.3.0)
-- 11 Pillars: Context RAG, Google Drive MCP, Semantic Firewall, OTel AgentOps
-- Target Database: nautilus_trading_v2_clean (PostgreSQL 127.0.0.1:5442)
-- Schema: harness
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS vector;

-- 1. BẢNG QUẢN LÝ TÀI LIỆU VECTOR (Unstructured Documents Registry)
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

-- 2. BẢNG PHÂN ĐOẠN VÀ EMBEDDING NGỮ CẢNH (Contextual Chunks)
CREATE TABLE IF NOT EXISTS harness.document_chunks (
    chunk_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    doc_id              UUID NOT NULL REFERENCES harness.vector_documents(doc_id) ON DELETE CASCADE,
    chunk_index         INTEGER NOT NULL,
    raw_content         TEXT NOT NULL,
    contextualized_text TEXT NOT NULL,              -- Anthropic Contextual Retrieval enriched text
    embedding           vector(1536),               -- 1536 dim (text-embedding-3 / Voyage)
    tsv_content         tsvector GENERATED ALWAYS AS (to_tsvector('english', contextualized_text)) STORED,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_doc_chunks_vector ON harness.document_chunks USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);
CREATE INDEX IF NOT EXISTS idx_doc_chunks_tsv ON harness.document_chunks USING gin (tsv_content);
CREATE INDEX IF NOT EXISTS idx_doc_chunks_doc_id ON harness.document_chunks (doc_id, chunk_index);

-- 3. BẢNG QUẢN LÝ CÔNG CỤ MCP ĐƯỢC PHÊ DUYỆT (Model Context Protocol Registry)
CREATE TABLE IF NOT EXISTS harness.mcp_tool_registry (
    tool_name           VARCHAR(64) PRIMARY KEY,    -- 'gdrive_search', 'gdrive_read_file', 'gdrive_sync_to_rag'
    server_name         VARCHAR(64) NOT NULL,       -- 'google-drive-mcp', 'cloud-harness'
    description         TEXT NOT NULL,
    input_schema        JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_sandboxed        BOOLEAN NOT NULL DEFAULT TRUE,
    requires_approval   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed initial MCP tools for Google Drive & Cloud Harness
INSERT INTO harness.mcp_tool_registry (tool_name, server_name, description, input_schema, is_sandboxed, requires_approval)
VALUES 
    ('gdrive_search', 'google-drive-mcp', 'Tìm kiếm tệp trên Google Drive theo metadata và full-text', '{"type": "object", "properties": {"query": {"type": "string"}, "page_size": {"type": "integer", "default": 10}}}'::jsonb, true, false),
    ('gdrive_read_file', 'google-drive-mcp', 'Đọc nội dung tệp trên Google Drive đã chuyển đổi sang Markdown/CSV', '{"type": "object", "properties": {"file_id": {"type": "string"}}, "required": ["file_id"]}'::jsonb, true, false),
    ('gdrive_sync_to_rag', 'google-drive-mcp', 'Đồng bộ hóa tài liệu từ Google Drive vào kho Hybrid RAG vector_documents', '{"type": "object", "properties": {"file_id": {"type": "string"}}, "required": ["file_id"]}'::jsonb, true, false)
ON CONFLICT (tool_name) DO UPDATE SET 
    server_name = EXCLUDED.server_name,
    description = EXCLUDED.description,
    input_schema = EXCLUDED.input_schema;

-- 4. BẢNG NHẬT KÝ CẢNH BÁO AN TOÀN NGỮ NGHĨA (Security Semantic Firewall Events)
CREATE TABLE IF NOT EXISTS harness.security_audit_events (
    event_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id          VARCHAR(32) NOT NULL DEFAULT 'nautilus-rust-v2' CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared')),
    wt_id               VARCHAR(32),
    event_type          VARCHAR(32) NOT NULL,       -- 'PROMPT_INJECTION', 'PII_DETECTED', 'SECRET_LEAK'
    source_component    VARCHAR(64) NOT NULL,
    blocked             BOOLEAN NOT NULL DEFAULT TRUE,
    payload_fingerprint VARCHAR(64) NOT NULL,       -- SHA-256 fingerprint (Zero raw secret/PII payload)
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT security_audit_events_project_wt_fkey
        FOREIGN KEY (project_id, wt_id) REFERENCES harness.worktree_cards(project_id, wt_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_security_audit_wt ON harness.security_audit_events(project_id, wt_id);
CREATE INDEX IF NOT EXISTS idx_security_audit_type ON harness.security_audit_events(event_type, created_at DESC);

-- 5. BẢNG TỔNG HỢP TELEMETRY & CHI PHÍ AGENTOPS (OpenTelemetry GenAI Conventions)
CREATE TABLE IF NOT EXISTS harness.otel_trace_summaries (
    trace_id            VARCHAR(64) PRIMARY KEY,
    project_id          VARCHAR(32) NOT NULL DEFAULT 'nautilus-rust-v2' CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared')),
    wt_id               VARCHAR(32),
    agent_role          VARCHAR(64) NOT NULL,
    model_name          VARCHAR(64) NOT NULL,
    input_tokens        INTEGER NOT NULL DEFAULT 0,
    output_tokens       INTEGER NOT NULL DEFAULT 0,
    cost_usd            NUMERIC(10, 6) NOT NULL DEFAULT 0.0,
    latency_ms          INTEGER NOT NULL DEFAULT 0,
    faithfulness_score  NUMERIC(4, 3) DEFAULT NULL,
    relevance_score     NUMERIC(4, 3) DEFAULT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT otel_trace_summaries_project_wt_fkey
        FOREIGN KEY (project_id, wt_id) REFERENCES harness.worktree_cards(project_id, wt_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_otel_trace_wt ON harness.otel_trace_summaries(project_id, wt_id);
CREATE INDEX IF NOT EXISTS idx_otel_trace_created ON harness.otel_trace_summaries(created_at DESC);
