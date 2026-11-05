-- NHR-EDA-P1 Transactional Outbox Ledger Migration Script
-- Creates harness.projection_outbox table in PostgreSQL with monotonic identity sequence and constraints.

CREATE TABLE IF NOT EXISTS harness.projection_outbox (
    event_id           UUID PRIMARY KEY,
    outbox_sequence    BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE NOT NULL,
    aggregate_type     TEXT NOT NULL,
    aggregate_id       TEXT NOT NULL,
    aggregate_version  BIGINT NOT NULL,
    event_kind         TEXT NOT NULL,
    payload            JSONB NOT NULL,
    idempotency_key    TEXT NOT NULL UNIQUE,
    created_at         TIMESTAMPTZ NOT NULL,
    available_at       TIMESTAMPTZ NOT NULL,
    attempt_count      INTEGER NOT NULL DEFAULT 0,
    lease_owner        TEXT NULL,
    lease_expires_at   TIMESTAMPTZ NULL,
    published_at       TIMESTAMPTZ NULL,
    quarantined_at     TIMESTAMPTZ NULL,
    last_error_code    TEXT NULL,
    last_error_message TEXT NULL,
    CONSTRAINT check_event_kind CHECK (event_kind IN ('SNAPSHOT', 'PARTIAL_UPDATE')),
    CONSTRAINT check_aggregate_version CHECK (aggregate_version > 0),
    CONSTRAINT unique_aggregate_version UNIQUE (aggregate_id, aggregate_version)
);

CREATE INDEX IF NOT EXISTS idx_outbox_publish_queue 
ON harness.projection_outbox (published_at, quarantined_at, available_at, created_at, outbox_sequence);
