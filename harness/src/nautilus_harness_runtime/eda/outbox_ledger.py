import json
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, asdict

@dataclass
class OutboxEnvelope:
    schema_version: int
    event_id: str
    outbox_sequence: int | None
    aggregate_type: str
    aggregate_id: str
    aggregate_version: int
    event_kind: str
    occurred_at: str
    idempotency_key: str
    payload: dict

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

class OutboxLedgerService:
    """Outbox Ledger Service for writing ACID outbox events into PostgreSQL."""

    DDL = """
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
    """

    @classmethod
    def ensure_schema(cls, conn):
        """Creates outbox ledger schema if not exists within active connection."""
        with conn.cursor() as cur:
            cur.execute(cls.DDL)

    @classmethod
    def insert_outbox_event_in_tx(
        cls,
        conn,
        aggregate_type: str,
        aggregate_id: str,
        aggregate_version: int,
        event_kind: str,
        idempotency_key: str,
        payload: dict
    ) -> OutboxEnvelope:
        """Inserts outbox event atomically within an existing PostgreSQL transaction."""
        event_id = str(uuid.uuid4())
        now_utc = datetime.now(timezone.utc)
        occurred_at_str = now_utc.isoformat()

        if event_kind not in ("SNAPSHOT", "PARTIAL_UPDATE"):
            raise ValueError(f"Invalid event_kind: {event_kind}. Must be 'SNAPSHOT' or 'PARTIAL_UPDATE'.")
        if aggregate_version <= 0:
            raise ValueError(f"Invalid aggregate_version: {aggregate_version}. Must be > 0.")

        envelope = OutboxEnvelope(
            schema_version=1,
            event_id=event_id,
            outbox_sequence=None,
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            aggregate_version=aggregate_version,
            event_kind=event_kind,
            occurred_at=occurred_at_str,
            idempotency_key=idempotency_key,
            payload=payload
        )

        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO harness.projection_outbox (
                    aggregate_type, aggregate_id, event_type, aggregate_version,
                    event_kind, payload, idempotency_key, created_at, available_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING event_id;
                """,
                (
                    aggregate_type,
                    aggregate_id,
                    f"{aggregate_type}_{event_kind}",
                    aggregate_version,
                    event_kind,
                    json.dumps(envelope.payload),
                    idempotency_key,
                    now_utc,
                    now_utc
                )
            )
            row = cur.fetchone()
            if row:
                envelope.outbox_sequence = row[0]

        return envelope
