from typing import Tuple

class ProjectionConsumerEngine:
    """
    Projection Consumer Engine for applying outbox events to SQLite read-model projection.
    Enforces per-aggregate version ordering and atomic idempotency receipts.
    """

    DDL = """
    CREATE TABLE IF NOT EXISTS idempotency_ledger (
        idempotency_key TEXT PRIMARY KEY,
        applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS projection_watermarks (
        projection_name TEXT PRIMARY KEY,
        last_applied_outbox_sequence BIGINT NOT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS story_lifecycle_projection (
        story_id TEXT PRIMARY KEY,
        state TEXT NOT NULL,
        aggregate_version BIGINT NOT NULL DEFAULT 1,
        current_run_id TEXT NULL,
        risk_lane TEXT NULL,
        priority TEXT NULL,
        title TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """

    def __init__(self, sqlite_conn_factory):
        self.conn_factory = sqlite_conn_factory
        self.ensure_schema()

    def ensure_schema(self):
        conn = self.conn_factory()
        with conn:
            cur = conn.cursor()
            cur.executescript(self.DDL)
        conn.close()

    def apply_event(self, event: dict) -> Tuple[bool, str, str]:
        """
        Atomically applies outbox event to SQLite projection.
        Enforces idempotency, version ordering (incoming == current + 1), and watermark commit.
        """
        key = event.get("idempotency_key")
        seq = event.get("outbox_sequence", 0)
        agg_id = event.get("aggregate_id")
        incoming_ver = event.get("aggregate_version", 1)
        payload = event.get("payload", {})
        task_id = payload.get("task_id") or agg_id
        state = payload.get("state", "UNKNOWN")

        if not key or not agg_id:
            return False, "INVALID_SCHEMA", "Missing idempotency_key or aggregate_id"

        conn = self.conn_factory()
        try:
            with conn:
                cur = conn.cursor()

                # 1. Idempotency Check
                cur.execute("SELECT 1 FROM idempotency_ledger WHERE idempotency_key = ?;", (key,))
                if cur.fetchone():
                    return True, "DUPLICATE_SUPPRESSED", "Event already applied"

                # 2. Per-Aggregate Version Check
                cur.execute("SELECT aggregate_version FROM story_lifecycle_projection WHERE story_id = ?;", (task_id,))
                row = cur.fetchone()
                current_ver = row[0] if row else 0

                if incoming_ver <= current_ver:
                    # Duplicate or stale version
                    cur.execute("INSERT OR IGNORE INTO idempotency_ledger (idempotency_key) VALUES (?);", (key,))
                    return True, "STALE_VERSION_SUPPRESSED", f"Incoming version {incoming_ver} <= current {current_ver}"

                if incoming_ver > current_ver + 1:
                    # Version gap detected
                    return False, "VERSION_GAP_DETECTED", f"Version gap: incoming {incoming_ver} > current {current_ver} + 1"

                # 3. Apply Projection Mutation
                cur.execute(
                    """
                    INSERT INTO story_lifecycle_projection (story_id, state, aggregate_version, updated_at)
                    VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(story_id) DO UPDATE SET
                        state=excluded.state,
                        aggregate_version=excluded.aggregate_version,
                        updated_at=excluded.updated_at;
                    """,
                    (task_id, state, incoming_ver)
                )

                # 4. Insert Idempotency Receipt
                cur.execute("INSERT INTO idempotency_ledger (idempotency_key) VALUES (?);", (key,))

                # 5. Commit Watermark
                cur.execute(
                    """
                    INSERT INTO projection_watermarks (projection_name, last_applied_outbox_sequence)
                    VALUES ('story_lifecycle_projection', ?)
                    ON CONFLICT(projection_name) DO UPDATE SET
                        last_applied_outbox_sequence=excluded.last_applied_outbox_sequence,
                        updated_at=CURRENT_TIMESTAMP;
                    """,
                    (seq,)
                )

            return True, "APPLIED", "Event successfully applied to SQLite projection"

        except Exception as exc:
            return False, "SQLITE_ERROR", str(exc)
        finally:
            conn.close()
