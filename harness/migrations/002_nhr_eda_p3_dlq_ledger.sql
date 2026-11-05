-- ──────────────────────────────────────────────────────────
-- Nautilus Harness Outbox DLQ & Quarantine Ledger Schema
-- Phase: NHR-EDA-P3
-- ──────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS harness.projection_dlq (
    dlq_id BIGSERIAL PRIMARY KEY,
    outbox_sequence BIGINT NOT NULL,
    event_identity VARCHAR(128) NOT NULL UNIQUE,
    event_type VARCHAR(64) NOT NULL,
    payload JSONB NOT NULL,
    retry_count INT NOT NULL DEFAULT 0,
    max_retries INT NOT NULL DEFAULT 3,
    quarantine_reason TEXT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'QUARANTINED',
    quarantined_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_projection_dlq_status ON harness.projection_dlq (status);
CREATE INDEX IF NOT EXISTS idx_projection_dlq_sequence ON harness.projection_dlq (outbox_sequence);
