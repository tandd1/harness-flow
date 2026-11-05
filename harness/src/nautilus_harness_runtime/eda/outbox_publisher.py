import json
import logging
from datetime import datetime, timezone, timedelta

logger = logging.getLogger(__name__)

class OutboxPublisherDaemon:
    """
    Outbox Publisher Daemon using FOR UPDATE SKIP LOCKED.
    Claims pending outbox events, dispatches them to consumer, and marks published_at upon receipt.
    """

    CLAIM_QUERY = """
    SELECT event_id, outbox_sequence, aggregate_type, aggregate_id, aggregate_version, 
           event_kind, payload, idempotency_key, attempt_count
    FROM harness.projection_outbox
    WHERE published_at IS NULL
      AND quarantined_at IS NULL
      AND available_at <= now()
      AND (lease_owner IS NULL OR lease_expires_at <= now())
    ORDER BY created_at, outbox_sequence
    LIMIT %s
    FOR UPDATE SKIP LOCKED;
    """

    CLAIM_UPDATE_QUERY = """
    UPDATE harness.projection_outbox
    SET lease_owner = %s,
        lease_expires_at = %s,
        attempt_count = attempt_count + 1
    WHERE event_id = %s;
    """

    MARK_PUBLISHED_QUERY = """
    UPDATE harness.projection_outbox
    SET published_at = %s,
        lease_owner = NULL,
        lease_expires_at = NULL
    WHERE event_id = %s;
    """

    QUARANTINE_QUERY = """
    UPDATE harness.projection_outbox
    SET quarantined_at = %s,
        last_error_code = %s,
        last_error_message = %s,
        lease_owner = NULL,
        lease_expires_at = NULL
    WHERE event_id = %s;
    """

    BACKOFF_QUERY = """
    UPDATE harness.projection_outbox
    SET available_at = %s,
        last_error_code = %s,
        last_error_message = %s,
        lease_owner = NULL,
        lease_expires_at = NULL
    WHERE event_id = %s;
    """

    def __init__(self, pg_conn, consumer, publisher_id="publisher-daemon-1", lease_seconds=30, max_attempts=5):
        self.pg_conn = pg_conn
        self.consumer = consumer
        self.publisher_id = publisher_id
        self.lease_seconds = lease_seconds
        self.max_attempts = max_attempts

    def process_batch(self, batch_size=100) -> int:
        """Claims and dispatches up to batch_size outbox events in an atomic claim transaction."""
        now_utc = datetime.now(timezone.utc)
        lease_expires_at = now_utc + timedelta(seconds=self.lease_seconds)

        claimed_events = []
        with self.pg_conn:
            with self.pg_conn.cursor() as cur:
                cur.execute(self.CLAIM_QUERY, (batch_size,))
                rows = cur.fetchall()
                for row in rows:
                    event_id, outbox_seq, agg_type, agg_id, agg_ver, kind, payload, key, attempts = row
                    cur.execute(self.CLAIM_UPDATE_QUERY, (self.publisher_id, lease_expires_at, event_id))
                    claimed_events.append({
                        "event_id": event_id,
                        "outbox_sequence": outbox_seq,
                        "aggregate_type": agg_type,
                        "aggregate_id": agg_id,
                        "aggregate_version": agg_ver,
                        "event_kind": kind,
                        "payload": payload if isinstance(payload, dict) else json.loads(payload),
                        "idempotency_key": key,
                        "attempt_count": attempts + 1
                    })

        processed_count = 0
        for ev in claimed_events:
            event_id = ev["event_id"]
            attempts = ev["attempt_count"]

            try:
                # Dispatch to consumer
                success, result_code, error_msg = self.consumer.apply_event(ev)
                if success:
                    with self.pg_conn:
                        with self.pg_conn.cursor() as cur:
                            cur.execute(self.MARK_PUBLISHED_QUERY, (datetime.now(timezone.utc), event_id))
                    processed_count += 1
                else:
                    self._handle_failure(event_id, attempts, result_code, error_msg)

            except Exception as exc:
                self._handle_failure(event_id, attempts, "UNHANDLED_EXCEPTION", str(exc))

        return processed_count

    def _handle_failure(self, event_id: str, attempts: int, code: str, msg: str):
        now_utc = datetime.now(timezone.utc)
        if attempts >= self.max_attempts or code in ("INVALID_SCHEMA", "PERMANENT_ERROR"):
            with self.pg_conn:
                with self.pg_conn.cursor() as cur:
                    cur.execute(self.QUARANTINE_QUERY, (now_utc, code, msg, event_id))
            logger.warning(f"Quarantined outbox event {event_id}: {code} - {msg}")
        else:
            backoff_seconds = 2 ** attempts
            available_at = now_utc + timedelta(seconds=backoff_seconds)
            with self.pg_conn:
                with self.pg_conn.cursor() as cur:
                    cur.execute(self.BACKOFF_QUERY, (available_at, code, msg, event_id))
            logger.info(f"Scheduled backoff for outbox event {event_id} in {backoff_seconds}s")
