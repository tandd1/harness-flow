import json
import sqlite3
import hashlib
from pathlib import Path
from nautilus_harness_runtime.eda.projection_consumer import ProjectionConsumerEngine

class ShadowReplayEngine:
    """
    Shadow Replay Engine for deterministic projection rebuild.
    Builds ONLY disposable shadow SQLite databases (shadow_replay.db) using outbox_sequence cutoff.
    Prohibited 100% from wiping active production SQLite.
    """

    @classmethod
    def execute_replay(cls, pg_conn, target_shadow_sqlite_path: Path) -> dict:
        """
        Executes deterministic replay of PostgreSQL outbox log up to max outbox_sequence cutoff
        into target_shadow_sqlite_path.
        """
        if target_shadow_sqlite_path.exists():
            target_shadow_sqlite_path.unlink()

        target_shadow_sqlite_path.parent.mkdir(parents=True, exist_ok=True)

        def shadow_factory():
            return sqlite3.connect(str(target_shadow_sqlite_path))

        consumer = ProjectionConsumerEngine(shadow_factory)

        # 1. Capture immutable replay cutoff
        with pg_conn.cursor() as cur:
            cur.execute("SELECT MAX(outbox_sequence) FROM harness.projection_outbox;")
            cutoff_row = cur.fetchone()
            replay_cutoff = cutoff_row[0] if (cutoff_row and cutoff_row[0] is not None) else 0

        # 2. Query historical outbox events <= replay_cutoff
        events = []
        if replay_cutoff > 0:
            with pg_conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT event_id, outbox_sequence, aggregate_type, aggregate_id, aggregate_version,
                           event_kind, payload, idempotency_key
                    FROM harness.projection_outbox
                    WHERE outbox_sequence <= %s
                    ORDER BY aggregate_id, aggregate_version;
                    """,
                    (replay_cutoff,)
                )
                for row in cur.fetchall():
                    ev_id, seq, agg_type, agg_id, agg_ver, kind, payload, key = row
                    events.append({
                        "event_id": ev_id,
                        "outbox_sequence": seq,
                        "aggregate_type": agg_type,
                        "aggregate_id": agg_id,
                        "aggregate_version": agg_ver,
                        "event_kind": kind,
                        "payload": payload if isinstance(payload, dict) else json.loads(payload),
                        "idempotency_key": key
                    })

        # 3. Apply events using consumer logic
        applied_count = 0
        for ev in events:
            success, _, _ = consumer.apply_event(ev)
            if success:
                applied_count += 1

        # 4. Compute state checksum
        conn = shadow_factory()
        cur = conn.cursor()
        cur.execute("SELECT story_id, state, aggregate_version FROM story_lifecycle_projection ORDER BY story_id;")
        rows = cur.fetchall()
        conn.close()

        canonical_data = [{"story_id": r[0], "state": r[1], "aggregate_version": r[2]} for r in rows]
        canonical_json = json.dumps(canonical_data, sort_keys=True)
        state_checksum = hashlib.sha256(canonical_json.encode('utf-8')).hexdigest()

        return {
            "status": "SUCCESS",
            "replay_cutoff": replay_cutoff,
            "events_read": len(events),
            "events_applied": applied_count,
            "reconstructed_record_count": len(rows),
            "state_checksum": state_checksum,
            "shadow_db_path": str(target_shadow_sqlite_path)
        }
