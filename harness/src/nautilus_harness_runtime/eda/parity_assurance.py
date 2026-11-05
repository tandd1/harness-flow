import json
import hashlib
from typing import Dict, Any

class ParityAssuranceEngine:
    """
    Read-only Parity Assurance Engine comparing PostgreSQL System-of-Record
    vs SQLite read-model projection.
    Strictly 100% read-only (NEVER auto-repairs data).
    """

    @classmethod
    def verify_parity(cls, pg_conn, sqlite_conn_factory) -> Dict[str, Any]:
        """
        Computes watermark, count, tuple, and state checksum parity.
        Taxonomizes status into IN_SYNC, LAGGING, DIVERGED, MISSING_IN_SQLITE, EXTRA_IN_SQLITE.
        """
        # 1. PostgreSQL state & outbox HWM
        with pg_conn.cursor() as cur:
            cur.execute("SELECT MAX(outbox_sequence) FROM harness.projection_outbox;")
            pg_row = cur.fetchone()
            pg_outbox_seq = pg_row[0] if (pg_row and pg_row[0] is not None) else 0

            cur.execute("SELECT story_id, state FROM harness.story_lifecycle ORDER BY story_id;")
            pg_tasks = {r[0]: r[1] for r in cur.fetchall()}

        # 2. SQLite projection state & watermark
        sq_conn = sqlite_conn_factory()
        try:
            sq_cur = sq_conn.cursor()
            sq_cur.execute("SELECT last_applied_outbox_sequence FROM projection_watermarks WHERE projection_name = 'story_lifecycle_projection';")
            sq_row = sq_cur.fetchone()
            sq_outbox_seq = sq_row[0] if sq_row else 0

            sq_cur.execute("SELECT story_id, state FROM story_lifecycle_projection ORDER BY story_id;")
            sq_tasks = {r[0]: r[1] for r in sq_cur.fetchall()}
        finally:
            sq_conn.close()

        # 3. Taxonomize differences
        pg_ids = set(pg_tasks.keys())
        sq_ids = set(sq_tasks.keys())

        missing_in_sqlite = sorted(list(pg_ids - sq_ids))
        extra_in_sqlite = sorted(list(sq_ids - pg_ids))

        diverged_states = []
        for common_id in sorted(list(pg_ids & sq_ids)):
            if pg_tasks[common_id] != sq_tasks[common_id]:
                diverged_states.append({
                    "story_id": common_id,
                    "pg_state": pg_tasks[common_id],
                    "sqlite_state": sq_tasks[common_id]
                })

        # 4. Compute SHA-256 Checksums
        pg_canonical = [{"story_id": k, "state": v} for k, v in sorted(pg_tasks.items())]
        sq_canonical = [{"story_id": k, "state": v} for k, v in sorted(sq_tasks.items())]

        pg_checksum = hashlib.sha256(json.dumps(pg_canonical, sort_keys=True).encode('utf-8')).hexdigest()
        sq_checksum = hashlib.sha256(json.dumps(sq_canonical, sort_keys=True).encode('utf-8')).hexdigest()

        # Determine overall taxonomy status
        if pg_checksum == sq_checksum and pg_outbox_seq == sq_outbox_seq and not missing_in_sqlite and not extra_in_sqlite:
            status = "IN_SYNC"
        elif missing_in_sqlite:
            status = "MISSING_IN_SQLITE"
        elif extra_in_sqlite:
            status = "EXTRA_IN_SQLITE"
        elif diverged_states:
            status = "DIVERGED"
        elif sq_outbox_seq < pg_outbox_seq:
            status = "LAGGING"
        else:
            status = "DIVERGED"

        return {
            "status": status,
            "pg_outbox_sequence": pg_outbox_seq,
            "sqlite_outbox_sequence": sq_outbox_seq,
            "pg_record_count": len(pg_tasks),
            "sqlite_record_count": len(sq_tasks),
            "missing_in_sqlite_count": len(missing_in_sqlite),
            "extra_in_sqlite_count": len(extra_in_sqlite),
            "diverged_state_count": len(diverged_states),
            "pg_checksum": pg_checksum,
            "sqlite_checksum": sq_checksum,
            "details": {
                "missing_in_sqlite_samples": missing_in_sqlite[:5],
                "extra_in_sqlite_samples": extra_in_sqlite[:5],
                "diverged_state_samples": diverged_states[:5]
            }
        }
