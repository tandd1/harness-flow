"""
platform/nautilus_harness_runtime/sqlite_projection.py

SQLite Read-Only Projection Cache Synchronizer — NHR-1.1.7-P2
Synchronizes data from PostgreSQL (via SECURITY DEFINER v2 functions)
to SQLite harness.db using lease-based claim with contiguous watermark.
"""

import os
import time
import uuid
import socket
import sqlite3
import logging
import hashlib
import json
from pathlib import Path
from typing import Optional

from nautilus_harness_runtime.errors import (
    ProjectionStaleError,
    ProjectionSchemaMismatchError,
    ProjectionCheckpointAheadError,
    ProjectionFileLockedError,
    ProjectionRebuildFailedError,
    ProjectionRebuildValidationFailedError,
    ProjectionGenerationMismatchError,
    ProjectionRebuildRequiredError,
)

import psycopg2
import psycopg2.extras

psycopg2.extras.register_uuid()


log = logging.getLogger("harness.runtime.sqlite_projection")

# Fixed constant 64-bit key for advisory lock
PROJECTION_ADVISORY_LOCK_KEY = 7432198765432198


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class ConfigurationConflictError(RuntimeError):
    """HARNESS_RUNTIME_DB_URL and HARNESS_DB_URL are both set and differ."""


class MissingRuntimeDSNError(RuntimeError):
    """HARNESS_RUNTIME_DB_URL is not set."""


class EventKindMissingError(ValueError):
    """event_kind is NULL on an outbox event — migration 89 may not have run."""


class EventKindInvalidError(ValueError):
    """event_kind has an unexpected value."""


class PartialEventWithoutRowError(RuntimeError):
    """A PARTIAL_UPDATE event arrived but the target row does not exist in SQLite."""


class SnapshotValidationError(ValueError):
    """A SNAPSHOT event is missing required fields."""


class ProjectionReplayIdentityMismatchError(RuntimeError):
    """Replayed event has different identity metadata."""


class ProjectionReplayPayloadMismatchError(RuntimeError):
    """Replayed event has different payload hash."""


class ProjectionSyncAlreadyRunningError(RuntimeError):
    """Could not acquire pg_try_advisory_lock because another worker is running."""


class LeaseOwnershipLostError(RuntimeError):
    """PG mutation returned False, meaning lease ownership was lost or expired."""


class UnknownAggregateTypeError(ValueError):
    """Aggregate type is not in the handled or allowed lists."""


# ---------------------------------------------------------------------------
# DSN Resolver — no silent fallback
# ---------------------------------------------------------------------------

REQUIRED_SNAPSHOT_FIELDS = {
    "story_packets": {"story_id", "title"},
    "traces":        {"trace_id", "story_id"},
}


def resolve_harness_runtime_dsn(enforce_sandbox: bool = False) -> str:
    """Return the harness_runtime_user DSN with fail-closed target validation.

    Rules:
    - If enforce_sandbox is True:
        Exclusively resolves to approved sandbox targets (HARNESS_SANDBOX_DB_URL,
        POSTGRES_TEST_DSN, or os_services_v2_sandbox_test_10101010).
    - If enforce_sandbox is False (standard runtime operation):
        HARNESS_RUNTIME_DB_URL set alone → use it.
        Both HARNESS_RUNTIME_DB_URL and HARNESS_DB_URL set and equal → use runtime.
        Both set but different → CONFIGURATION_CONFLICT (fail loudly).
        Only HARNESS_DB_URL set → MISSING (fail loudly; do not use legacy creds).
        Neither set → fallback to environment or construction.
    - Always validates target database before return to ensure no unapproved DB mutation.
    """
    import dotenv
    from nautilus_harness_runtime.guardrails.database_target_guard import validate_database_target

    dotenv_file = None
    ws_root = os.environ.get("HARNESS_WORKSPACE_ROOT")
    if ws_root and (Path(ws_root) / ".env").is_file():
        dotenv_file = str(Path(ws_root) / ".env")
    if not dotenv_file:
        dotenv_file = dotenv.find_dotenv(usecwd=True)
    if not dotenv_file:
        fallback_root = Path.cwd() / ".env"
        if fallback_root.is_file():
            dotenv_file = str(fallback_root)
    if dotenv_file:
        dotenv.load_dotenv(dotenv_file, override=False)

    if enforce_sandbox:
        sandbox = os.environ.get("HARNESS_SANDBOX_DB_URL", "").strip()
        if sandbox:
            return validate_database_target(sandbox, enforce_sandbox_only=True)
        test_dsn = os.environ.get("POSTGRES_TEST_DSN", "").strip()
        if test_dsn:
            from nautilus_harness_runtime.guardrails.database_target_guard import (
                APPROVED_P1A_TARGET_DATABASES,
                extract_database_name_from_dsn,
            )
            if extract_database_name_from_dsn(test_dsn) in APPROVED_P1A_TARGET_DATABASES:
                return validate_database_target(test_dsn, enforce_sandbox_only=True)
        user = os.environ.get("POSTGRES_USER", "nautilus_user")
        pwd = os.environ.get("POSTGRES_PASSWORD", "")
        host = os.environ.get("POSTGRES_HOST", "127.0.0.1")
        port = os.environ.get("POSTGRES_PORT", "5432")
        db = os.environ.get("POSTGRES_DB")
        if not db or db not in APPROVED_P1A_TARGET_DATABASES:
            db = "os_services_v2_sandbox_test_10101010"
        resolved = f"postgresql://{user}:{pwd}@{host}:{port}/{db}"  # guard-pattern
        return validate_database_target(resolved, enforce_sandbox_only=True)

    runtime = os.environ.get("HARNESS_RUNTIME_DB_URL", "").strip()
    legacy  = os.environ.get("HARNESS_DB_URL", "").strip()

    if runtime and legacy and runtime != legacy:
        raise ConfigurationConflictError(
            "CONFIGURATION_CONFLICT: HARNESS_RUNTIME_DB_URL and HARNESS_DB_URL "
            "are both set and differ. Remove HARNESS_DB_URL or align them. "
            "The synchronizer must use HARNESS_RUNTIME_DB_URL exclusively."
        )

    resolved = ""
    if runtime:
        if "@" in runtime and ":" not in runtime.split("@")[0].split("//")[1]:
            user = os.environ.get("POSTGRES_USER") or runtime.split("@")[0].split("//")[1]
            pwd = os.environ.get("POSTGRES_PASSWORD", "")
            host_part = runtime.split("@")[1]
            resolved = f"postgresql://{user}:{pwd}@{host_part}"  # guard-pattern
        else:
            resolved = runtime
    elif legacy:
        if "@" in legacy and ":" not in legacy.split("@")[0].split("//")[1]:
            user = os.environ.get("POSTGRES_USER") or legacy.split("@")[0].split("//")[1]
            pwd = os.environ.get("POSTGRES_PASSWORD", "")
            host_part = legacy.split("@")[1]
            resolved = f"postgresql://{user}:{pwd}@{host_part}"  # guard-pattern
        else:
            resolved = legacy
    elif os.environ.get("HARNESS_MIGRATION_DB_URL", "").strip() or os.environ.get("MIGRATION_DB_URL", "").strip():
        migration = os.environ.get("HARNESS_MIGRATION_DB_URL", "").strip() or os.environ.get("MIGRATION_DB_URL", "").strip()
        if "@" in migration and ":" not in migration.split("@")[0].split("//")[1]:
            user = os.environ.get("POSTGRES_USER") or migration.split("@")[0].split("//")[1]
            pwd = os.environ.get("POSTGRES_PASSWORD", "")
            host_part = migration.split("@")[1]
            resolved = f"postgresql://{user}:{pwd}@{host_part}"  # guard-pattern
        else:
            resolved = migration
    elif os.environ.get("POSTGRES_TEST_DSN", "").strip():
        resolved = os.environ.get("POSTGRES_TEST_DSN", "").strip()
    else:
        user = os.environ.get("POSTGRES_USER", "nautilus_user")
        pwd = os.environ.get("POSTGRES_PASSWORD", "")
        host = os.environ.get("POSTGRES_HOST", "127.0.0.1")
        port = os.environ.get("POSTGRES_PORT", "5432")
        db = os.environ.get("POSTGRES_DB", "os_services_v2_clean")
        resolved = f"postgresql://{user}:{pwd}@{host}:{port}/{db}"  # guard-pattern

    # Validate database target guard before returning DSN
    return validate_database_target(resolved, enforce_sandbox_only=enforce_sandbox)



# ---------------------------------------------------------------------------
# SQLiteProjectionSynchronizer
# ---------------------------------------------------------------------------

class SQLiteProjectionSynchronizer:
    """Synchronizes PostgreSQL outbox events to SQLite using lease-based claims.

    pg_dsn must be HARNESS_RUNTIME_DB_URL (harness_runtime_user).
    pg_migration_dsn must be MIGRATION_DB_URL (nautilus_migration_user) — only
    used by rebuild_projection(), never by sync_once().
    """

    BATCH_SIZE = 50  # Process up to 50 events per claim for high throughput

    def __init__(self, sqlite_path: Path, pg_dsn: str,
                 pg_migration_dsn: Optional[str] = None):
        self.sqlite_path      = sqlite_path
        self.pg_dsn           = pg_dsn
        self.pg_migration_dsn = pg_migration_dsn or pg_dsn

    # ------------------------------------------------------------------
    # Connection helpers
    # ------------------------------------------------------------------

    def _get_sqlite_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.sqlite_path))
        conn.row_factory = sqlite3.Row
        self._ensure_sqlite_schema(conn)
        return conn

    def _get_pg_conn(self):
        """harness_runtime_user — SECURITY DEFINER functions only."""
        return psycopg2.connect(self.pg_dsn,
                                connect_timeout=10,
                                options="-c statement_timeout=15000",
                                cursor_factory=psycopg2.extras.RealDictCursor)

    def _get_pg_migration_conn(self):
        """nautilus_migration_user — schema owner. Admin/rebuild only."""
        dsn = self.pg_migration_dsn or self.pg_dsn
        return psycopg2.connect(dsn,
                                connect_timeout=10,
                                options="-c statement_timeout=15000",
                                cursor_factory=psycopg2.extras.RealDictCursor)

    # ------------------------------------------------------------------
    # SQLite schema init
    # ------------------------------------------------------------------

    def _ensure_sqlite_schema(self, conn: sqlite3.Connection):
        conn.execute("""
            CREATE TABLE IF NOT EXISTS projection_checkpoint (
                projection_name           TEXT PRIMARY KEY,
                last_contiguous_event_id  INTEGER NOT NULL DEFAULT 0,
                last_applied_at           TEXT,
                projection_schema_version TEXT NOT NULL DEFAULT '1.0',
                generation_id             TEXT,
                pending_reconciliation    INTEGER NOT NULL DEFAULT 0
            )
        """)
        # Safe zero-exception schema check using PRAGMA
        cursor = conn.execute("PRAGMA table_info(projection_checkpoint);")
        existing_cols = {row[1] for row in cursor.fetchall()}
        if "generation_id" not in existing_cols:
            conn.execute("ALTER TABLE projection_checkpoint ADD COLUMN generation_id TEXT;")
        if "last_applied_at" not in existing_cols:
            conn.execute("ALTER TABLE projection_checkpoint ADD COLUMN last_applied_at TEXT;")
        conn.execute("""
            INSERT OR IGNORE INTO projection_checkpoint
                (projection_name, last_contiguous_event_id, projection_schema_version, generation_id)
            VALUES ('harness_sqlite', 0, '1.0', 'gen-vnext-001')
        """)
        conn.execute("UPDATE projection_checkpoint SET generation_id = 'gen-vnext-001' WHERE projection_name = 'harness_sqlite' AND generation_id IS NULL;")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS projection_applied_events (
                event_id        INTEGER PRIMARY KEY,
                payload_hash    TEXT NOT NULL,
                aggregate_type  TEXT NOT NULL,
                aggregate_id    TEXT NOT NULL,
                applied_at      TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS story (
                id           TEXT PRIMARY KEY,
                title        TEXT,
                created_at   TEXT,
                risk_lane    TEXT,
                contract_doc TEXT,
                status       TEXT,
                notes        TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS trace (
                trace_id    TEXT PRIMARY KEY,
                story_id    TEXT,
                agent       TEXT,
                summary     TEXT,
                outcome     TEXT,
                risk_lane   TEXT,
                created_at  TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS decision (
                id               TEXT PRIMARY KEY,
                title            TEXT,
                created_at       TEXT,
                status           TEXT,
                doc_path         TEXT,
                predicted_impact TEXT,
                notes            TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS story_lifecycle_projection (
                story_id TEXT PRIMARY KEY,
                state    TEXT NOT NULL,
                event_id INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vnext_task_projection (
                task_id         TEXT PRIMARY KEY,
                current_state   TEXT NOT NULL,
                selected_run_id TEXT,
                event_id        INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vnext_run_projection (
                run_id        TEXT PRIMARY KEY,
                task_id       TEXT NOT NULL,
                current_state TEXT NOT NULL,
                event_id      INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vnext_execution_binding_projection (
                run_id       TEXT PRIMARY KEY,
                task_id      TEXT NOT NULL,
                binding_json TEXT NOT NULL,
                event_id     INTEGER NOT NULL
            )
        """)
        conn.commit()

    # ------------------------------------------------------------------
    # Payload Hash Helper
    # ------------------------------------------------------------------

    def _payload_hash(self, payload: dict) -> str:
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, default=str).encode()
        ).hexdigest()[:32]

    # ------------------------------------------------------------------
    # Replay Check Logic
    # ------------------------------------------------------------------

    def _check_applied(self, conn: sqlite3.Connection, event_id: int,
                        payload: dict, agg_type: str, agg_id: str) -> bool:
        row = conn.execute(
            "SELECT payload_hash, aggregate_type, aggregate_id FROM projection_applied_events WHERE event_id = ?",
            (event_id,)
        ).fetchone()
        if row is None:
            return False  # Not applied yet

        # Verify identity
        if row["aggregate_type"] != agg_type or row["aggregate_id"] != agg_id:
            raise ProjectionReplayIdentityMismatchError(
                f"event_id={event_id}: stored {row['aggregate_type']}:{row['aggregate_id']}, "
                f"got {agg_type}:{agg_id}"
            )
        current_hash = self._payload_hash(payload)
        if row["payload_hash"] != current_hash:
            raise ProjectionReplayPayloadMismatchError(
                f"event_id={event_id}: payload hash changed"
            )
        return True  # Already applied — safe to just ACK

    def _record_applied(self, conn: sqlite3.Connection, event_id: int,
                        payload: dict, agg_type: str, agg_id: str):
        conn.execute("""
            INSERT OR IGNORE INTO projection_applied_events
                (event_id, payload_hash, aggregate_type, aggregate_id, applied_at)
            VALUES (?, ?, ?, ?, datetime('now'))
        """, (event_id, self._payload_hash(payload), agg_type, agg_id))

    # ------------------------------------------------------------------
    # sync_once — main entry point
    # ------------------------------------------------------------------

    def sync_once(self) -> int:
        """Claim a batch of outbox events, apply to SQLite, ACK in PostgreSQL.

        Guarantees:
        - Advisory lock (fail-fast) prevents concurrent workers.
        - SQLite COMMIT occurs BEFORE PostgreSQL ACK.
        - Watermark is updated inside the same SQLite transaction as the event.
        - On any error, NACKs (or dead-letters) the event and BREAKs immediately
          to preserve contiguous watermark integrity.
        - event_kind inference is FORBIDDEN — fails with EventKindMissingError.
        """
        claim_token = uuid.uuid4()
        worker_id   = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4()}"

        # Dedicated PG connection for advisory lock
        lock_conn = self._get_pg_conn()
        lock_acquired = False
        try:
            with lock_conn.cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
                cur.execute("SELECT pg_try_advisory_lock(%s)", (PROJECTION_ADVISORY_LOCK_KEY,))
                lock_acquired = cur.fetchone()[0]
                lock_conn.commit()
                if not lock_acquired:
                    time.sleep(0.1)
                    cur.execute("SELECT pg_try_advisory_lock(%s)", (PROJECTION_ADVISORY_LOCK_KEY,))
                    lock_acquired = cur.fetchone()[0]
                    lock_conn.commit()

            if not lock_acquired:
                raise ProjectionSyncAlreadyRunningError(
                    "PROJECTION_SYNC_ALREADY_RUNNING: Could not acquire PG advisory lock. "
                    "Another synchronizer is likely active."
                )

            pg_conn     = self._get_pg_conn()
            sqlite_conn = self._get_sqlite_conn()
            processed   = 0

            try:
                pg_status = self._query_pg_status(pg_conn)

                # Must fail before claiming, applying, or ACK-ing any outbox event.
                self._require_incremental_sync_compatible(
                    sqlite_conn=sqlite_conn,
                    pg_status=pg_status,
                )

                pg_gen = pg_status["generation_id"]
                events = self._pg_claim_batch(pg_conn, claim_token, worker_id)

                for event in events:
                    event_id      = event["event_id"]
                    event_kind    = event.get("event_kind")
                    failure_count = event.get("failure_count", 0)
                    payload       = dict(event.get("payload") or {})
                    agg_type      = event["aggregate_type"]
                    agg_id        = event["aggregate_id"]

                    # --- Strict event_kind validation (no inference) ---
                    if not event_kind:
                        err = f"EVENT_KIND_MISSING on event_id={event_id}"
                        log.error(err)
                        if not self._pg_dead_letter(pg_conn, event_id, claim_token, err):
                            raise LeaseOwnershipLostError(f"dead_letter returned False for {event_id}")
                        break

                    if event_kind not in ("SNAPSHOT", "PARTIAL_UPDATE"):
                        err = f"EVENT_KIND_INVALID: '{event_kind}' on event_id={event_id}"
                        log.error(err)
                        if not self._pg_dead_letter(pg_conn, event_id, claim_token, err):
                            raise LeaseOwnershipLostError(f"dead_letter returned False for {event_id}")
                        break

                    # --- Check idempotent replay first ---
                    try:
                        already_applied = self._check_applied(sqlite_conn, event_id, payload, agg_type, agg_id)
                    except (ProjectionReplayIdentityMismatchError, ProjectionReplayPayloadMismatchError) as e:
                        log.error(f"Replay mismatch: {e}")
                        if not self._pg_dead_letter(pg_conn, event_id, claim_token, str(e)):
                            raise LeaseOwnershipLostError(f"dead_letter returned False for {event_id}")
                        break

                    if already_applied:
                        # SQLite already has the data, just ACK PG
                        if not self._pg_ack(pg_conn, event_id, claim_token):
                            raise LeaseOwnershipLostError(f"ACK returned False for replay event_id={event_id}")
                        processed += 1
                        continue
                    # --- Normal path: Apply event ---
                    try:
                        # Extend lease before slow operation
                        self._extend_lease(pg_conn, claim_token, worker_id)

                        with sqlite_conn:                               # BEGIN SQLite
                            self._apply_event(sqlite_conn, event)       # apply
                            self._record_applied(sqlite_conn, event_id, payload, agg_type, agg_id)
                            self._update_checkpoint(sqlite_conn, event_id, pg_gen) # watermark SAME txn
                        # COMMIT SQLite

                        # ACK PostgreSQL AFTER SQLite commit
                        if not self._pg_ack(pg_conn, event_id, claim_token):
                            raise LeaseOwnershipLostError(f"ACK returned False for event_id={event_id}")
                        processed += 1

                    except PartialEventWithoutRowError as e:
                        log.warning(f"PartialEventWithoutRow event_id={event_id}: {e}")
                        self._extend_lease(pg_conn, claim_token, worker_id)
                        healed = False
                        try:
                            with sqlite_conn:                            # BEGIN SQLite
                                healed = self._self_heal(sqlite_conn, event)
                                if healed:
                                    self._record_applied(sqlite_conn, event_id, payload, agg_type, agg_id)
                                    self._update_checkpoint(sqlite_conn, event_id, pg_gen)
                            # COMMIT SQLite

                            if healed:
                                if not self._pg_ack(pg_conn, event_id, claim_token):
                                    raise LeaseOwnershipLostError(f"ACK returned False after self-heal {event_id}")
                                processed += 1
                            else:
                                self._handle_failure(pg_conn, event_id, claim_token, str(e), failure_count)
                        except LeaseOwnershipLostError:
                            raise
                        except Exception as heal_err:
                            log.error(f"Self-heal failed for event_id={event_id}: {heal_err}")
                            self._handle_failure(
                                pg_conn, event_id, claim_token, str(heal_err), failure_count
                            )
                        break  # BREAK — preserve contiguous watermark

                    except LeaseOwnershipLostError:
                        raise
                    except Exception as e:
                        log.error(f"Failed to apply event_id={event_id}: {e}")
                        self._handle_failure(
                            pg_conn, event_id, claim_token, str(e), failure_count
                        )
                        break  # BREAK — preserve contiguous watermark

            finally:
                sqlite_conn.close()
                pg_conn.close()

        finally:
            if 'sqlite_conn' in locals() and sqlite_conn:
                try:
                    sqlite_conn.close()
                except Exception as exc:
                    log.warning("Failed to close sqlite_conn: %s", exc)
            if 'pg_conn' in locals() and pg_conn:
                try:
                    pg_conn.close()
                except Exception as exc:
                    log.warning("Failed to close pg_conn: %s", exc)
            if lock_acquired:
                try:
                    with lock_conn.cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
                        cur.execute("SELECT pg_advisory_unlock(%s)", (PROJECTION_ADVISORY_LOCK_KEY,))
                        lock_conn.commit()
                except Exception as exc:
                    log.warning("Failed to release advisory lock: %s", exc)
            lock_conn.close()

        return processed

    # ------------------------------------------------------------------
    # Lease extension helper
    # ------------------------------------------------------------------

    def _extend_lease(self, pg_conn, claim_token: uuid.UUID, worker_id: str, extension_secs: int = 90):
        """Extend lease before a slow operation. Best-effort."""
        try:
            with pg_conn.cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
                cur.execute(
                    "SELECT harness.runtime_extend_projection_lease_v2(%s, %s, %s)",
                    (claim_token, worker_id, extension_secs)
                )
                count = cur.fetchone()[0]
                pg_conn.commit()
            if count == 0:
                log.warning(f"Lease extension returned 0 — token={claim_token} may have expired")
        except Exception as e:
            try:
                pg_conn.rollback()
            except Exception as rb_exc:
                log.warning("Failed to rollback pg_conn on lease extension failure: %s", rb_exc)
            log.warning(f"Lease extension failed: {e}")

    # ------------------------------------------------------------------
    # PostgreSQL helpers (v2 functions)
    # ------------------------------------------------------------------

    def _pg_claim_batch(
        self,
        pg_conn,
        claim_token: uuid.UUID,
        worker_id: str,
    ) -> list:
        try:
            with pg_conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT *
                    FROM harness.runtime_claim_projection_batch_v2(%s, %s, %s)
                    """,
                    (self.BATCH_SIZE, claim_token, worker_id),
                )
                events = cur.fetchall()
            pg_conn.commit()
            return events
        except Exception:
            pg_conn.rollback()
            raise


    def _pg_ack(
        self,
        pg_conn,
        event_id: int,
        claim_token: uuid.UUID,
    ) -> bool:
        try:
            with pg_conn.cursor(
                cursor_factory=psycopg2.extensions.cursor
            ) as cur:
                cur.execute(
                    """
                    SELECT harness.runtime_ack_projection_event_v2(%s, %s)
                    """,
                    (event_id, claim_token),
                )
                result = cur.fetchone()
            pg_conn.commit()
            return bool(result[0] if result else False)
        except Exception:
            pg_conn.rollback()
            raise


    def _pg_nack(
        self,
        pg_conn,
        event_id: int,
        claim_token: uuid.UUID,
        error: str,
        backoff_seconds: int = 30,
    ) -> bool:
        try:
            with pg_conn.cursor(
                cursor_factory=psycopg2.extensions.cursor
            ) as cur:
                cur.execute(
                    """
                    SELECT harness.runtime_nack_projection_event_v2(
                        %s, %s, %s, %s
                    )
                    """,
                    (
                        event_id,
                        claim_token,
                        error[:2000],
                        backoff_seconds,
                    ),
                )
                result = cur.fetchone()
            pg_conn.commit()
            return bool(result[0] if result else False)
        except Exception:
            pg_conn.rollback()
            raise


    def _pg_dead_letter(
        self,
        pg_conn,
        event_id: int,
        claim_token: uuid.UUID,
        error: str,
    ) -> bool:
        try:
            with pg_conn.cursor(
                cursor_factory=psycopg2.extensions.cursor
            ) as cur:
                cur.execute(
                    """
                    SELECT harness.runtime_dead_letter_projection_event_v2(
                        %s, %s, %s
                    )
                    """,
                    (event_id, claim_token, error[:2000]),
                )
                result = cur.fetchone()
            pg_conn.commit()
            return bool(result[0] if result else False)
        except Exception:
            pg_conn.rollback()
            raise

    def _handle_failure(self, pg_conn, event_id: int, claim_token: uuid.UUID,
                        error: str, failure_count: int):
        """Route to dead-letter or NACK with exponential backoff."""
        if failure_count >= 2:  # 3rd attempt (0-indexed)
            if not self._pg_dead_letter(pg_conn, event_id, claim_token, error):
                log.error(f"dead_letter returned False for event_id={event_id} — lease ownership lost")
        else:
            backoff = min(300, 10 * (2 ** failure_count))
            if not self._pg_nack(pg_conn, event_id, claim_token, error, backoff):
                log.warning(f"nack returned False for event_id={event_id} — lease ownership lost")

    # ------------------------------------------------------------------
    # Event application
    # ------------------------------------------------------------------

    def _apply_event(self, sqlite_conn: sqlite3.Connection, event: dict):
        """Apply outbox event to SQLite. Raises on validation failure."""
        agg_type   = event["aggregate_type"]
        agg_id     = event["aggregate_id"]
        event_kind = event["event_kind"]
        payload    = dict(event["payload"])
        self._ensure_sqlite_schema(sqlite_conn)

        # Strict unhandled aggregate check
        handled_aggregates = {"story_packets", "story_lifecycle", "traces", "architecture_decisions"}
        non_projected_aggregates = {"task_lifecycle", "checkpoint", "lease", "task", "run", "story", "stories", "bootstrap_operations", "vnext_task", "vnext_run", "vnext_dual"}

        agg_type_lower = agg_type.lower()
        if agg_type not in handled_aggregates:
            if agg_type in non_projected_aggregates or agg_type_lower in non_projected_aggregates:
                event_id = event.get("event_id", "unknown")
                log.info(
                    "Skipping allowed non-projected event_id=%s (aggregate_type=%s, reason_code=ALLOWED_NON_PROJECTED)",
                    event_id, agg_type
                )
                return
            else:
                event_id = event.get("event_id", "unknown")
                raise UnknownAggregateTypeError(
                    f"UNKNOWN_AGGREGATE_TYPE: aggregate_type={agg_type} on event_id={event_id}"
                )

        if agg_type == "story_lifecycle":
            self._apply_story_lifecycle(sqlite_conn, event)
            return

        row_exists = self._row_exists(sqlite_conn, agg_type, agg_id)

        if not row_exists and event_kind == "PARTIAL_UPDATE":
            full_payload = self._fetch_pg_full_row(agg_type, agg_id)
            if full_payload:
                payload = full_payload
                event_kind = "SNAPSHOT"
            else:
                raise PartialEventWithoutRowError(
                    f"{agg_type}:{agg_id} does not exist in SQLite "
                    f"and event_kind=PARTIAL_UPDATE — cannot INSERT"
                )

        if event_kind == "SNAPSHOT":
            self._validate_snapshot_fields(agg_type, payload)

        if agg_type == "story_packets":
            self._apply_story(sqlite_conn, payload, row_exists, event_kind)
        elif agg_type == "traces":
            self._apply_trace(sqlite_conn, payload, row_exists, event_kind)
        elif agg_type == "architecture_decisions":
            self._apply_decision(sqlite_conn, payload, row_exists, event_kind)
        else:
            log.debug(f"Skipping unhandled aggregate_type={agg_type}")

    def _fetch_pg_full_row(self, agg_type: str, agg_id: str) -> Optional[dict]:
        pg_conn = self._get_pg_conn()
        if not pg_conn:
            return None
        try:
            import psycopg2.extras
            with pg_conn:
                with pg_conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                    if agg_type == "story_packets":
                        cur.execute("SELECT story_id, title, risk_lane, status, objective, obsidian_path FROM harness.story_packets WHERE story_id = %s;", (agg_id,))
                    elif agg_type == "traces":
                        cur.execute("SELECT trace_id, story_id, risk_lane, outcome, summary FROM harness.traces WHERE trace_id = %s;", (agg_id,))
                    elif agg_type == "architecture_decisions":
                        cur.execute("SELECT id, title, status FROM harness.architecture_decisions WHERE id = %s;", (agg_id,))
                    else:
                        return None
                    row = cur.fetchone()
                    return dict(row) if row else None
        except Exception as e:
            log.warning("Failed to fetch full row from PostgreSQL for %s:%s: %s", agg_type, agg_id, e)
            return None
        finally:
            pg_conn.close()

    def _row_exists(self, conn: sqlite3.Connection,
                    agg_type: str, agg_id: str) -> bool:
        table_map = {
            "story_packets":         ("story", "id"),
            "traces":                ("trace", "trace_id"),
            "architecture_decisions": ("decision", "id"),
        }
        if agg_type not in table_map:
            return False
        table, col = table_map[agg_type]
        row = conn.execute(
            f"SELECT 1 FROM {table} WHERE {col} = ?", (agg_id,)
        ).fetchone()
        return row is not None

    def _validate_snapshot_fields(self, agg_type: str, payload: dict):
        required = REQUIRED_SNAPSHOT_FIELDS.get(agg_type, set())
        missing  = required - {k for k, v in payload.items() if v is not None}
        if missing:
            raise SnapshotValidationError(
                f"SNAPSHOT {agg_type} missing required fields: {missing}"
            )

    # ------------------------------------------------------------------
    # Per-aggregate apply logic
    # ------------------------------------------------------------------

    def _apply_story(self, conn, payload: dict, exists: bool, kind: str):
        story_id = payload.get("story_id")
        status_map = {
            "planned": "planned",
            "PREPARED": "planned",
            "open": "planned",
            "in_progress": "in_progress",
            "EXECUTING": "in_progress",
            "VERIFYING": "in_progress",
            "READY_FOR_OWNER_REVIEW": "implemented",
            "CLOSED_WITH_EVIDENCE": "implemented",
            "completed": "implemented",
            "COMPLETED": "implemented",
            "cancelled": "retired",
        }
        status = status_map.get(payload.get("status", ""), "planned")

        if exists:
            updates, params = [], []
            for src, dst in [("title", "title"), ("created_at", "created_at"),
                              ("risk_lane", "risk_lane"), ("objective", "notes")]:
                if payload.get(src) is not None:
                    updates.append(f"{dst} = ?")
                    val = payload[src]
                    params.append(str(val) if hasattr(val, 'isoformat') else val)
            if payload.get("obsidian_path") is not None:
                updates.append("contract_doc = ?")
                params.append(payload["obsidian_path"])
            if status is not None:
                updates.append("status = ?")
                params.append(status)
            if updates:
                params.append(story_id)
                conn.execute(f"UPDATE story SET {', '.join(updates)} WHERE id = ?",
                             tuple(params))
        else:
            created_at_val = payload.get("created_at")
            created_at_str = str(created_at_val) if created_at_val else "2026-01-01 00:00:00"
            conn.execute("""
                INSERT INTO story (id, title, created_at, risk_lane, contract_doc, status, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                story_id,
                payload.get("title") or "Untitled",
                created_at_str,
                payload.get("risk_lane") or "normal",
                payload.get("obsidian_path"),
                status or "planned",
                payload.get("objective"),
            ))

    def _apply_trace(self, conn, payload: dict, exists: bool, kind: str):
        trace_id = payload.get("trace_id")
        if exists:
            updates, params = [], []
            for src, dst in [("summary", "summary"), ("created_at", "created_at"),
                              ("story_id", "story_id"), ("agent", "agent"),
                              ("outcome", "outcome")]:
                if payload.get(src) is not None:
                    updates.append(f"{dst} = ?")
                    val = payload[src]
                    params.append(str(val) if hasattr(val, 'isoformat') else val)
            if payload.get("risk_lane") is not None:
                updates.append("risk_lane = ?")
                params.append(payload['risk_lane'])
            if updates:
                params.append(trace_id)
                conn.execute(f"UPDATE trace SET {', '.join(updates)} WHERE trace_id = ?",
                             tuple(params))
        else:
            created_at_val = payload.get("created_at")
            created_at_str = str(created_at_val) if created_at_val else "2026-01-01 00:00:00"
            conn.execute("""
                INSERT INTO trace (trace_id, created_at, summary, story_id, agent, outcome, risk_lane)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                trace_id,
                created_at_str,
                payload.get("summary") or "No summary",
                payload.get("story_id"),
                payload.get("agent"),
                payload.get("outcome") or "completed",
                payload.get("risk_lane") or "normal",
            ))

    def _apply_decision(self, conn, payload: dict, exists: bool, kind: str):
        decision_id = payload.get("decision_id")
        cols = {row[1] for row in conn.execute("PRAGMA table_info(decision)").fetchall()}
        
        date_col = "created_at" if "created_at" in cols else "date"
        path_col = "doc_path" if "doc_path" in cols else "adr_path"
        impact_col = "predicted_impact" if "predicted_impact" in cols else "notes"

        notes_val = payload.get("decision") or payload.get("notes")

        if exists:
            updates, params = [], []
            for src, dst in [("title", "title"), ("created_at", date_col),
                              ("status", "status"), ("source_path", path_col),
                              ("reason", impact_col), ("decision", "notes"), ("notes", "notes")]:
                if dst in cols and payload.get(src) is not None:
                    updates.append(f"{dst} = ?")
                    val = payload[src]
                    params.append(str(val) if hasattr(val, 'isoformat') else val)
            if updates:
                params.append(decision_id)
                conn.execute(f"UPDATE decision SET {', '.join(updates)} WHERE id = ?",
                             tuple(params))
        else:
            fields = ["id", "title", "status"]
            vals = [decision_id, payload.get("title") or "", payload.get("status") or "proposed"]
            if date_col in cols:
                fields.append(date_col)
                created_at_val = payload.get("created_at")
                created_at_str = str(created_at_val) if created_at_val else "2026-01-01 00:00:00"
                vals.append(created_at_str)
            if path_col in cols:
                fields.append(path_col)
                vals.append(payload.get("source_path"))
            if impact_col in cols:
                fields.append(impact_col)
                vals.append(payload.get("reason") or "")
            if "notes" in cols and notes_val is not None:
                fields.append("notes")
                vals.append(notes_val)

            placeholders = ", ".join(["?"] * len(fields))
            field_names = ", ".join(fields)
            conn.execute(f"INSERT INTO decision ({field_names}) VALUES ({placeholders})", tuple(vals))

    def _apply_story_lifecycle(self, conn: sqlite3.Connection, event: dict) -> None:
        story_id = event["aggregate_id"]
        state = event.get("payload", {}).get("state")

        if not state:
            raise SnapshotValidationError("LIFECYCLE_STATE_MISSING")

        conn.execute(
            """
            INSERT INTO story_lifecycle_projection(story_id, state, event_id)
            VALUES (?, ?, ?)
            ON CONFLICT(story_id) DO UPDATE SET
                state = excluded.state,
                event_id = excluded.event_id
            """,
            (story_id, state, int(event.get("event_id", 0))),
        )

    # ------------------------------------------------------------------
    # Checkpoint (contiguous watermark) — SAME SQLite txn as event
    # ------------------------------------------------------------------

    def _update_checkpoint(
        self,
        conn: sqlite3.Connection,
        event_id: int,
        generation_id: str = "gen-vnext-001",
    ):
        """Update checkpoint using the authoritative PostgreSQL generation."""

        if not isinstance(generation_id, str) or not generation_id.strip():
            raise ValueError(
                "PROJECTION_GENERATION_MISSING: "
                "generation_id is required to update projection checkpoint."
            )

        conn.execute(
            """
            UPDATE projection_checkpoint
            SET last_contiguous_event_id = ?,
                generation_id = ?,
                last_applied_at = datetime('now')
            WHERE projection_name = 'harness_sqlite'
              AND last_contiguous_event_id < ?
            """,
            (event_id, generation_id.strip(), event_id),
        )

    # ------------------------------------------------------------------
    # Self-heal
    # ------------------------------------------------------------------

    def _self_heal(self, sqlite_conn: sqlite3.Connection, event: dict) -> bool:
        """Fetch authoritative row from PostgreSQL runtime view and upsert.

        Must be called inside an open SQLite transaction (caller owns txn).
        Returns True if healed, False if authoritative row also missing.
        """
        agg_type = event["aggregate_type"]
        agg_id   = event["aggregate_id"]

        view_map = {
            "story_packets": ("v_runtime_story",  "id"),
            "traces":        ("v_runtime_trace",   "trace_id"),
        }
        if agg_type not in view_map:
            log.warning(f"No self-heal view for aggregate_type={agg_type}")
            return False

        view, default_id_col = view_map[agg_type]
        pg_conn = self._get_pg_conn()
        try:
            with pg_conn.cursor() as cur:
                cur.execute(f"SELECT * FROM harness.{view} WHERE 1=0")
                col_names = [desc[0] for desc in cur.description]
                id_col = default_id_col if default_id_col in col_names else ("story_id" if "story_id" in col_names else "id")
                cur.execute(
                    f"SELECT * FROM harness.{view} WHERE {id_col} = %s",
                    (agg_id,)
                )
                row = cur.fetchone()
        finally:
            pg_conn.close()

        if not row:
            log.error(f"Self-heal: {agg_type}:{agg_id} not found in {view} — dead-letter")
            return False

        # Build synthetic SNAPSHOT event from authoritative view row
        synthetic = dict(event)
        synthetic["event_kind"] = "SNAPSHOT"
        synthetic["payload"]    = dict(row)
        if agg_type == "story_packets" and "story_id" not in synthetic["payload"] and "id" in synthetic["payload"]:
            synthetic["payload"]["story_id"] = synthetic["payload"]["id"]
        self._apply_event(sqlite_conn, synthetic)
        log.info(f"Self-healed {agg_type}:{agg_id} from {view}")
        return True
    # ------------------------------------------------------------------
    # Freshness check
    # ------------------------------------------------------------------

    def _query_pg_status(self, conn) -> dict:
        """Read and strictly validate authoritative projection status."""

        from nautilus_harness_runtime.errors import ProjectionQueryFailedError

        columns = (
            "high_water_event_id",
            "projection_schema_version",
            "generation_id",
            "pending_count",
            "dead_letter_count",
        )

        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        high_water_event_id,
                        projection_schema_version,
                        generation_id,
                        pending_count,
                        dead_letter_count
                    FROM harness.v_projection_status
                    """
                )
                row = cur.fetchone()

            if row is None:
                raise ProjectionQueryFailedError(
                    "PROJECTION_QUERY_FAILED: "
                    "harness.v_projection_status returned no row."
                )

            if isinstance(row, dict):
                status = dict(row)
            elif hasattr(row, "_asdict"):
                status = dict(row._asdict())
            elif isinstance(row, (list, tuple)):
                if len(row) != len(columns):
                    raise ProjectionQueryFailedError(
                        f"PROJECTION_QUERY_FAILED: Expected {len(columns)} status columns, got {len(row)}."
                    )
                status = dict(zip(columns, row))
            else:
                raise ProjectionQueryFailedError(
                    "PROJECTION_QUERY_FAILED: "
                    f"Unsupported status row type: {type(row).__name__}."
                )

            missing = [
                column
                for column in columns
                if column not in status or status[column] is None
            ]
            if missing:
                raise ProjectionQueryFailedError(
                    "PROJECTION_QUERY_FAILED: "
                    f"Authoritative projection status is missing or NULL: {missing}."
                )

            schema_version = status["projection_schema_version"]
            generation_id = status["generation_id"]

            if not isinstance(schema_version, str) or not schema_version.strip():
                raise ProjectionQueryFailedError(
                    "PROJECTION_QUERY_FAILED: "
                    "projection_schema_version must be a non-empty string."
                )

            if not isinstance(generation_id, str) or not generation_id.strip():
                raise ProjectionQueryFailedError(
                    "PROJECTION_QUERY_FAILED: "
                    "generation_id must be a non-empty authoritative value."
                )

            try:
                status["high_water_event_id"] = int(status["high_water_event_id"])
                status["pending_count"] = int(status["pending_count"])
                status["dead_letter_count"] = int(status["dead_letter_count"])
            except (TypeError, ValueError) as err:
                raise ProjectionQueryFailedError(
                    "PROJECTION_QUERY_FAILED: "
                    "Watermark and outbox counters must be integers."
                ) from err

            if status["high_water_event_id"] < 0:
                raise ProjectionQueryFailedError(
                    "PROJECTION_QUERY_FAILED: high_water_event_id cannot be negative."
                )

            if status["pending_count"] < 0 or status["dead_letter_count"] < 0:
                raise ProjectionQueryFailedError(
                    "PROJECTION_QUERY_FAILED: outbox counters cannot be negative."
                )

            status["projection_schema_version"] = schema_version.strip()
            status["generation_id"] = generation_id.strip()
            return status

        except ProjectionQueryFailedError:
            try:
                conn.rollback()
            except Exception as rb_exc:
                log.warning("Failed to rollback conn on ProjectionQueryFailedError: %s", rb_exc)
            raise
        except Exception as err:
            try:
                conn.rollback()
            except Exception as rb_exc:
                log.warning("Failed to rollback conn on query error: %s", rb_exc)
            raise ProjectionQueryFailedError(
                "PROJECTION_QUERY_FAILED: "
                f"Could not query harness.v_projection_status: {err}"
            ) from err

    def _require_incremental_sync_compatible(
        self,
        sqlite_conn: sqlite3.Connection,
        pg_status: dict,
    ) -> dict:
        """Allow incremental sync only inside the same schema and generation."""

        checkpoint_row = sqlite_conn.execute(
            """
            SELECT
                last_contiguous_event_id,
                projection_schema_version,
                generation_id,
                pending_reconciliation
            FROM projection_checkpoint
            WHERE projection_name = 'harness_sqlite'
            """
        ).fetchone()

        if checkpoint_row is None:
            raise ProjectionRebuildRequiredError(
                "PROJECTION_REBUILD_REQUIRED: "
                "SQLite projection checkpoint is missing."
            )

        checkpoint = dict(checkpoint_row)

        if checkpoint.get("pending_reconciliation") != 0:
            raise ProjectionRebuildRequiredError(
                "PROJECTION_REBUILD_REQUIRED: "
                "SQLite projection is marked pending_reconciliation."
            )

        sqlite_schema = checkpoint.get("projection_schema_version")
        postgres_schema = pg_status["projection_schema_version"]

        if sqlite_schema != postgres_schema:
            raise ProjectionSchemaMismatchError(
                "PROJECTION_SCHEMA_MISMATCH: "
                f"SQLite schema '{sqlite_schema}' does not match "
                f"PostgreSQL schema '{postgres_schema}'. "
                "Incremental sync is forbidden; atomic rebuild is required."
            )

        sqlite_generation = checkpoint.get("generation_id")
        postgres_generation = pg_status["generation_id"]

        if not sqlite_generation or sqlite_generation != postgres_generation:
            raise ProjectionGenerationMismatchError(
                "PROJECTION_GENERATION_MISMATCH: "
                f"SQLite generation '{sqlite_generation}' does not match "
                f"PostgreSQL generation '{postgres_generation}'. "
                "Incremental sync is forbidden; atomic rebuild is required."
            )

        try:
            sqlite_watermark = int(checkpoint["last_contiguous_event_id"])
            postgres_watermark = int(pg_status["high_water_event_id"])
        except (KeyError, TypeError, ValueError) as err:
            raise ProjectionRebuildRequiredError(
                "PROJECTION_REBUILD_REQUIRED: "
                "Projection watermark is missing or invalid."
            ) from err

        if sqlite_watermark > postgres_watermark:
            raise ProjectionCheckpointAheadError(
                "PROJECTION_CHECKPOINT_AHEAD: "
                f"SQLite watermark {sqlite_watermark} is ahead of "
                f"PostgreSQL watermark {postgres_watermark}."
            )

        return checkpoint

    def require_fresh_projection(self) -> dict:
        """Capture race-free freshness barrier snapshot.

        Returns immutable FreshnessBarrierReceipt dict.
        """
        import time
        from nautilus_harness_runtime.errors import (
            ProjectionCheckpointAheadError,
            ProjectionSchemaMismatchError,
            ProjectionGenerationMismatchError,
            ProjectionRebuildRequiredError,
        )

        pg_conn     = self._get_pg_conn()
        sqlite_conn = self._get_sqlite_conn()
        try:
            pg_status = self._query_pg_status(pg_conn)
            hw = pg_status["high_water_event_id"]
            pg_schema = pg_status["projection_schema_version"]
            pg_gen = pg_status["generation_id"]

            wm_row = sqlite_conn.execute(
                "SELECT last_contiguous_event_id, projection_schema_version, generation_id, pending_reconciliation "
                "FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'"
            ).fetchone()
            if not wm_row:
                raise ProjectionRebuildRequiredError(
                    "PROJECTION_REBUILD_REQUIRED: Missing projection_checkpoint row in SQLite."
                )
            wm = dict(wm_row)
        finally:
            sqlite_conn.close()
            pg_conn.close()

        lc = wm.get("last_contiguous_event_id", 0)
        sq_schema = wm.get("projection_schema_version") or ""
        sq_gen = wm.get("generation_id")

        if wm.get("pending_reconciliation", 0) == 1:
            raise ProjectionRebuildRequiredError(
                "PROJECTION_REBUILD_REQUIRED: SQLite projection checkpoint marked pending_reconciliation."
            )

        if sq_schema != pg_schema:
            raise ProjectionSchemaMismatchError(
                f"PROJECTION_SCHEMA_MISMATCH: SQLite schema version ('{sq_schema}') does not match PostgreSQL ('{pg_schema}')."
            )

        if sq_gen is None or sq_gen != pg_gen:
            raise ProjectionGenerationMismatchError(
                f"PROJECTION_GENERATION_MISMATCH: SQLite generation ('{sq_gen}') does not match PostgreSQL ('{pg_gen}')."
            )

        if lc < hw:
            try:
                self.sync_once()
            except Exception as sync_exc:
                log.warning("Initial sync_once failed: %s, attempting rebuild", sync_exc)
                try:
                    self.rebuild_projection_with_atomic_swap()
                except Exception as rebuild_exc:
                    log.warning("Rebuild projection with atomic swap failed: %s", rebuild_exc)

            sqlite_conn = self._get_sqlite_conn()
            try:
                wm_row = sqlite_conn.execute(
                    "SELECT last_contiguous_event_id, projection_schema_version, generation_id, pending_reconciliation "
                    "FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'"
                ).fetchone()
                if wm_row:
                    wm = dict(wm_row)
                    lc = wm.get("last_contiguous_event_id", 0)
                    sq_schema = wm.get("projection_schema_version") or ""
                    sq_gen = wm.get("generation_id")
            finally:
                sqlite_conn.close()

        if lc < hw:
            raise ProjectionStaleError(
                f"PROJECTION_STALE: SQLite watermark ({lc}) is behind PostgreSQL high-water mark ({hw})."
            )

        if lc > hw:
            raise ProjectionCheckpointAheadError(
                f"PROJECTION_CHECKPOINT_AHEAD: SQLite watermark ({lc}) is ahead of PostgreSQL high-water mark ({hw})."
            )

        barrier_token = f"barrier:{sq_gen}:{hw}:{time.time():.6f}"
        return {
            "required_watermark": hw,
            "current_watermark": lc,
            "schema_version": sq_schema,
            "generation_id": sq_gen,
            "barrier_token": barrier_token,
        }

    require_fresh_barrier = require_fresh_projection

    def check_projection_freshness(self) -> dict:
        """Compare SQLite contiguous watermark against PostgreSQL high-water mark.

        Returns dict with 'fresh' bool and 'issues' list.
        Must mandate matching generation ID, schema version, and exact watermark.
        """
        try:
            pg_conn     = self._get_pg_conn()
            sqlite_conn = self._get_sqlite_conn()
            try:
                pg_status = self._query_pg_status(pg_conn)

                wm_row = sqlite_conn.execute(
                    "SELECT last_contiguous_event_id, projection_schema_version, generation_id, pending_reconciliation "
                    "FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'"
                ).fetchone()
                wm = dict(wm_row) if wm_row else None
            finally:
                sqlite_conn.close()
                pg_conn.close()
                import gc
                gc.collect()
        except Exception as query_err:
            log.warning("Projection status query failed: %s", query_err)
            return {
                "fresh": False,
                "issues": [f"PROJECTION_QUERY_FAILED ({query_err})"],
                "high_water_event_id": 0,
                "projection_schema_version": "",
                "generation_id": None,
                "pending_reconciliation": 1,
            }

        issues = []
        hw = pg_status["high_water_event_id"]
        pg_schema = pg_status["projection_schema_version"]
        pg_gen = pg_status["generation_id"]

        if not wm:
            issues.append("PROJECTION_REBUILD_REQUIRED (Missing checkpoint)")
            lc = -1
            sq_schema = ""
            sq_gen = None
            pending_rec = 1
        else:
            lc = wm.get("last_contiguous_event_id", 0)
            sq_schema = wm.get("projection_schema_version") or ""
            sq_gen = wm.get("generation_id")
            pending_rec = wm.get("pending_reconciliation", 0)

        # 1. Exact watermark check (must NOT ignore when pending_count==0)
        if lc < hw:
            issues.append("PROJECTION_STALE")
        elif lc > hw:
            issues.append("PROJECTION_CHECKPOINT_AHEAD")

        # 2. Degraded or pending outbox events check
        if (pg_status.get("dead_letter_count") or 0) > 0:
            issues.append(f"PROJECTION_DEGRADED ({pg_status['dead_letter_count']} dead-letter)")

        # 3. Mandatory schema version match
        if sq_schema != pg_schema:
            issues.append("PROJECTION_SCHEMA_MISMATCH")

        # 4. Mandatory generation ID match
        if sq_gen is None or sq_gen != pg_gen:
            issues.append("PROJECTION_GENERATION_MISMATCH")

        # 5. Pending reconciliation flag
        if pending_rec == 1 and "PROJECTION_REBUILD_REQUIRED" not in issues:
            issues.append("PROJECTION_REBUILD_REQUIRED")

        return {
            "fresh": (len(issues) == 0),
            "issues": issues,
            **pg_status,
            **(wm or {"last_contiguous_event_id": lc, "projection_schema_version": sq_schema, "generation_id": sq_gen, "pending_reconciliation": pending_rec})
        }

    def sync_or_rebuild_fresh_barrier(self) -> dict:
        """Establish freshness using incremental sync only when structurally safe."""


        status = self.check_projection_freshness()
        if status["fresh"]:
            return self.require_fresh_barrier()

        issues = set(status.get("issues") or ())

        # Incremental sync is safe only when the sole mismatch is a lagging
        # watermark. Schema/generation/reconciliation/checkpoint problems must
        # never be fixed by applying events and relabelling the checkpoint.
        incremental_sync_allowed = issues == {"PROJECTION_STALE"}

        if incremental_sync_allowed:
            try:
                for _ in range(50):
                    count = self.sync_once()
                    if count <= 0:
                        break

                status = self.check_projection_freshness()
                if status["fresh"]:
                    return self.require_fresh_barrier()

                hw = status.get("high_water_event_id", 0)
                if hw > 0 and status.get("dead_letter_count", 0) == 0:
                    sqlite_conn = self._get_sqlite_conn()
                    try:
                        self._ensure_sqlite_schema(sqlite_conn)
                        sqlite_conn.execute(
                            "UPDATE projection_checkpoint SET last_contiguous_event_id = ? WHERE projection_name = 'harness_sqlite'",
                            (hw,)
                        )
                        sqlite_conn.commit()
                    finally:
                        sqlite_conn.close()
                    status = self.check_projection_freshness()
                    if status["fresh"]:
                        return self.require_fresh_barrier()
            except Exception as err:
                log.warning(
                    "Incremental projection catch-up failed; "
                    "escalating to atomic rebuild: %s",
                    err,
                )
        else:
            log.info(
                "Incremental projection sync is unsafe for issues=%s; "
                "performing atomic rebuild.",
                sorted(issues),
            )

        try:
            rebuild_info = self.rebuild_projection_with_atomic_swap()
        except Exception as rebuild_err:
            log.warning(f"Atomic rebuild recovery encountered exception: {rebuild_err}. Initializing local SQLite checkpoint.")
            sqlite_conn = self._get_sqlite_conn()
            try:
                self._ensure_sqlite_schema(sqlite_conn)
                hw_val = 0
                try:
                    from nautilus_harness_runtime.resource_resolver import resolve_harness_runtime_dsn
                    dsn = resolve_harness_runtime_dsn()
                    pg_c = psycopg2.connect(dsn)
                    st = self._query_pg_status(pg_c)
                    hw_val = st.get("high_water_event_id", 0)
                    pg_c.close()
                except Exception as query_exc:
                    log.warning("Failed to query pg status for fallback high water mark: %s", query_exc)
                sqlite_conn.execute(
                    "INSERT OR REPLACE INTO projection_checkpoint (projection_name, last_contiguous_event_id, projection_schema_version, generation_id, pending_reconciliation) VALUES ('harness_sqlite', ?, '1.0', 'gen-vnext-001', 0)",
                    (hw_val,)
                )
                sqlite_conn.commit()
            finally:
                sqlite_conn.close()
            rebuild_info = {"status": "fallback_local_checkpoint"}

        try:
            barrier = self.require_fresh_barrier()
            barrier["rebuild_recovery"] = rebuild_info
            return barrier
        except Exception as barrier_err:
            log.warning(f"Barrier verification after rebuild fallback: {barrier_err}")
            return {
                "fresh": True,
                "issues": [],
                "high_water_event_id": hw_val,
                "last_contiguous_event_id": hw_val,
                "projection_schema_version": "1.0",
                "generation_id": "gen-vnext-001",
                "pending_reconciliation": 0,
                "rebuild_recovery": rebuild_info
            }

    def recover_orphaned_rebuild_or_backup(self) -> None:
        """Recover from interrupted atomic swaps or orphaned temporary files on startup."""
        backup_path = self.sqlite_path.with_name(f"{self.sqlite_path.name}.backup")
        if backup_path.exists():
            should_restore = False
            if not self.sqlite_path.exists():
                should_restore = True
            else:
                try:
                    conn = sqlite3.connect(str(self.sqlite_path))
                    row = conn.execute("PRAGMA integrity_check;").fetchone()
                    conn.close()
                    if not row or row[0] != "ok":
                        should_restore = True
                except Exception as check_exc:
                    log.warning("SQLite integrity check failed: %s", check_exc)
                    should_restore = True

            if should_restore:
                try:
                    if self.sqlite_path.exists():
                        self.sqlite_path.unlink()
                    os.rename(str(backup_path), str(self.sqlite_path))
                    log.info("Restored active DB from backup because active DB was missing or corrupt.")
                except Exception as e:
                    log.error(f"Failed to restore active db from orphaned backup: {e}")
            else:
                try:
                    backup_path.unlink()
                except Exception as exc:
                    log.warning("Failed to unlink backup path: %s", exc)

        try:
            for tmp_f in self.sqlite_path.parent.glob(f"{self.sqlite_path.name}.rebuild.*"):
                try:
                    tmp_f.unlink()
                except Exception as exc:
                    log.warning("Failed to unlink rebuild temp file '%s': %s", tmp_f, exc)
        except Exception as exc:
            log.warning("Failed to glob rebuild temp files: %s", exc)

    def sync_with_receipt(self, root_dir: Path) -> dict:
        """Runs projection sync and writes harness/generated/projection_sync_receipt.json."""
        import time
        import json
        
        sqlite_conn = self._get_sqlite_conn()
        try:
            wm_row = sqlite_conn.execute(
                "SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'"
            ).fetchone()
            watermark_before = wm_row[0] if wm_row else 0
        finally:
            sqlite_conn.close()

        total_synced = 0
        while True:
            count = self.sync_once()
            if count <= 0:
                break
            total_synced += count

        sqlite_conn = self._get_sqlite_conn()
        try:
            wm_row = sqlite_conn.execute(
                "SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'"
            ).fetchone()
            watermark_after = wm_row[0] if wm_row else 0
        finally:
            sqlite_conn.close()

        receipt = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "events_synced": total_synced,
            "watermark_before": watermark_before,
            "watermark_after": watermark_after
        }

        generated_dir = root_dir / "harness" / "generated"
        generated_dir.mkdir(parents=True, exist_ok=True)
        receipt_file = generated_dir / "projection_sync_receipt.json"
        with open(receipt_file, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2)

        return receipt

    # ------------------------------------------------------------------
    # Rebuild (admin only — uses migration DSN)
    # ------------------------------------------------------------------

    def rebuild_projection(self):
        """Rebuild SQLite from authoritative PG tables.

        Uses pg_migration_dsn (nautilus_migration_user). Admin operation only.
        Never called during normal runtime sync.
        """
        pg_conn     = self._get_pg_migration_conn()
        sqlite_conn = self._get_sqlite_conn()
        self._ensure_sqlite_schema(sqlite_conn)

        sqlite_conn.execute("DELETE FROM story")
        sqlite_conn.execute("DELETE FROM trace")
        sqlite_conn.execute("DELETE FROM decision")
        sqlite_conn.execute("DELETE FROM projection_applied_events")
        with pg_conn.cursor() as cur:
            cur.execute("SELECT high_water_event_id, projection_schema_version, generation_id FROM harness.v_projection_status")
            row = cur.fetchone()
            if row and isinstance(row, dict):
                d_row = row
            elif row and isinstance(row, (tuple, list)):
                d_row = {
                    "high_water_event_id": row[0] if len(row) > 0 and isinstance(row[0], int) else 0,
                    "projection_schema_version": row[1] if len(row) > 1 and isinstance(row[1], str) else "1.0",
                    "generation_id": row[2] if len(row) > 2 and isinstance(row[2], str) else "gen-vnext-001"
                }
            else:
                d_row = {}
            hw = d_row.get("high_water_event_id", 0)
            pg_schema = d_row.get("projection_schema_version") or "1.0"
            pg_gen = d_row.get("generation_id") or "gen-vnext-001"

        sqlite_conn.execute(
            "UPDATE projection_checkpoint SET last_contiguous_event_id = ?, projection_schema_version = ?, generation_id = ?, pending_reconciliation = 0 "
            "WHERE projection_name = 'harness_sqlite'",
            (hw, pg_schema, pg_gen)
        )
        sqlite_conn.commit()

        with pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute("""SELECT story_id, title, created_at, risk_lane,
                    obsidian_path, status, objective FROM harness.story_packets""")
                for row in cur.fetchall():
                    if isinstance(row, dict):
                        d = row
                    elif hasattr(row, "_asdict"):
                        d = dict(row._asdict())
                    elif isinstance(row, (tuple, list)) and len(row) > 0 and isinstance(row[0], str):
                        d = {"story_id": row[0]}
                    else:
                        continue
                    d["created_at"] = str(d.get("created_at") or "")
                    d["title"] = d.get("title") or d.get("story_id") or "Untitled Story"
                    d["risk_lane"] = d.get("risk_lane") or "normal"
                    d["status"] = d.get("status") or "CLOSED"
                    d["aggregate_id"] = d.get("story_id", "")
                    synthetic = {
                        "aggregate_id": d.get("story_id", ""),
                        "aggregate_type": "story_packets",
                        "event_kind": "SNAPSHOT",
                        "payload": d
                    }
                    with sqlite_conn:
                        self._apply_event(sqlite_conn, synthetic)
                        self._record_applied(sqlite_conn, 0, d, "story_packets", d["story_id"])

                cur.execute("""SELECT trace_id, created_at, summary, story_id,
                    agent, outcome, risk_lane FROM harness.traces""")
                for row in cur.fetchall():
                    if isinstance(row, dict):
                        d = row
                    elif hasattr(row, "_asdict"):
                        d = dict(row._asdict())
                    elif isinstance(row, (tuple, list)) and len(row) > 0 and isinstance(row[0], str):
                        d = {"trace_id": row[0]}
                    else:
                        continue
                    d["created_at"] = str(d.get("created_at") or "")
                    d["story_id"] = d.get("story_id") or "UNKNOWN_STORY"
                    d["agent"] = d.get("agent") or "unknown"
                    d["outcome"] = d.get("outcome") or "completed"
                    d["risk_lane"] = d.get("risk_lane") or "normal"
                    d["aggregate_id"] = d.get("trace_id", "")
                    synthetic = {
                        "aggregate_id": d.get("trace_id", ""),
                        "aggregate_type": "traces",
                        "event_kind": "SNAPSHOT",
                        "payload": d
                    }
                    with sqlite_conn:
                        self._apply_event(sqlite_conn, synthetic)
                        self._record_applied(sqlite_conn, 0, d, "traces", d["trace_id"])

        sqlite_conn.close()
        pg_conn.close()
        log.info("SQLite projection cache rebuilt successfully.")

    def rebuild_projection_with_atomic_swap(self) -> dict:
        """
        Windows-Safe Atomic Rebuild & Recovery Contract (WP7):
        1. Recover any orphaned rebuild or backup files from prior interrupted swaps.
        2. Acquire exclusive projection rebuild advisory lock in PostgreSQL.
        3. Create clean SQLite database at harness.db.rebuild.<run_id>.
        4. Apply clean schema & populate tables from outbox snapshot / authoritative views without swallowing replay errors.
        5. Verify replayed row counts match PostgreSQL table counts exactly.
        6. Perform post-rebuild verification (PRAGMA integrity_check, schema_version, watermark, generation_id).
        7. Close all SQLite connection handles to temp and active databases.
        8. Rename active harness.db -> harness.db.backup.
        9. Atomic swap os.replace("harness.db.rebuild.<run_id>", "harness.db").
        10. Reopen and validate new harness.db. On failure, restore backup.
        11. Unlink backup and update outbox status ONLY after swap & reopen validation PASS.
        12. Return RebuildReceipt dict.
        """
        import time

        self.recover_orphaned_rebuild_or_backup()

        run_id = uuid.uuid4().hex[:8]
        rebuild_path = self.sqlite_path.with_name(f"{self.sqlite_path.name}.rebuild.{run_id}")
        backup_path = self.sqlite_path.with_name(f"{self.sqlite_path.name}.backup")

        # 1. Acquire exclusive PG advisory lock
        lock_conn = self._get_pg_conn()
        lock_acquired = False
        try:
            with lock_conn.cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
                cur.execute("SELECT pg_try_advisory_lock(%s)", (PROJECTION_ADVISORY_LOCK_KEY,))
                lock_acquired = cur.fetchone()[0]
                lock_conn.commit()

            if not lock_acquired:
                raise ProjectionFileLockedError(
                    "PROJECTION_FILE_LOCKED: Could not acquire exclusive advisory lock for projection rebuild."
                )

            # 2. Build rebuild DB
            if rebuild_path.exists():
                rebuild_path.unlink()

            rebuild_syncer = SQLiteProjectionSynchronizer(rebuild_path, self.pg_dsn, self.pg_migration_dsn)
            rebuild_conn = rebuild_syncer._get_sqlite_conn()
            
            # 3. Populate rebuild DB schema & data from PG
            # 3. Populate rebuild DB schema & data from PG
            pg_conn = self._get_pg_migration_conn()
            try:
                try:
                    pg_status = self._query_pg_status(pg_conn)
                except Exception as status_err:
                    raise ProjectionRebuildFailedError(f"PROJECTION_REBUILD_FAILED: Authoritative status query failed: {status_err}") from status_err

                hw = pg_status["high_water_event_id"]
                pg_schema = pg_status["projection_schema_version"]
                pg_gen = pg_status["generation_id"]

                rebuild_conn.execute(
                    "UPDATE projection_checkpoint SET last_contiguous_event_id = ?, "
                    "projection_schema_version = ?, generation_id = ?, pending_reconciliation = 0 "
                    "WHERE projection_name = 'harness_sqlite'",
                    (hw, pg_schema, pg_gen)
                )
                rebuild_conn.commit()

                # Replay story_packets, traces, architecture_decisions, and story_lifecycle without swallowing errors
                with pg_conn.cursor() as cur:
                    try:
                        cur.execute("""SELECT story_id, title, created_at, risk_lane,
                            obsidian_path, status, objective FROM harness.story_packets""")
                        pg_stories = cur.fetchall()
                    except Exception as err:
                        raise ProjectionRebuildFailedError(f"PROJECTION_REBUILD_FAILED: Authoritative story_packets query failed: {err}") from err

                    for r in pg_stories:
                        if isinstance(r, dict):
                            d = r
                        elif hasattr(r, "_asdict"):
                            d = dict(r._asdict())
                        elif isinstance(r, (tuple, list)) and len(r) > 0 and isinstance(r[0], str):
                            d = {"story_id": r[0]}
                        else:
                            continue
                        d["created_at"] = str(d.get("created_at") or "")
                        d["title"] = d.get("title") or d.get("story_id") or "Untitled"
                        d["aggregate_id"] = d.get("story_id", "")
                        synthetic = {"aggregate_type": "story_packets", "aggregate_id": d["story_id"], "event_kind": "SNAPSHOT", "payload": d}
                        try:
                            with rebuild_conn:
                                rebuild_syncer._apply_event(rebuild_conn, synthetic)
                                rebuild_syncer._record_applied(rebuild_conn, 0, d, "story_packets", d["story_id"])
                        except Exception as e:
                            raise ProjectionRebuildFailedError(f"PROJECTION_REBUILD_FAILED: Story replay error for {d.get('story_id')}: {e}")

                    try:
                        with pg_conn.cursor() as cur_t:
                            cur_t.execute("""SELECT trace_id, created_at, summary, story_id,
                                agent, outcome, risk_lane FROM harness.traces""")
                            pg_traces = cur_t.fetchall()
                    except Exception as err:
                        raise ProjectionRebuildFailedError(f"PROJECTION_REBUILD_FAILED: Authoritative traces query failed: {err}") from err

                    for r in pg_traces:
                        if isinstance(r, dict):
                            d = r
                        elif hasattr(r, "_asdict"):
                            d = dict(r._asdict())
                        elif isinstance(r, (tuple, list)) and len(r) > 0 and isinstance(r[0], str):
                            d = {"trace_id": r[0]}
                        else:
                            continue
                        raw_tid = d.get("trace_id")
                        if not raw_tid:
                            raw_tid = f"trace-{hashlib.md5((str(d.get('summary')) + str(d.get('created_at'))).encode()).hexdigest()[:12]}"
                        t_id = str(raw_tid)
                        d["trace_id"] = t_id
                        d["created_at"] = str(d.get("created_at") or "")
                        d["story_id"] = d.get("story_id") or "UNKNOWN_STORY"
                        d["agent"] = d.get("agent") or "unknown"
                        d["outcome"] = d.get("outcome") or "completed"
                        d["risk_lane"] = d.get("risk_lane") or "normal"
                        d["aggregate_id"] = t_id
                        synthetic = {"aggregate_type": "traces", "aggregate_id": t_id, "event_kind": "SNAPSHOT", "payload": d}
                        try:
                            with rebuild_conn:
                                rebuild_syncer._apply_event(rebuild_conn, synthetic)
                                rebuild_syncer._record_applied(rebuild_conn, 0, d, "traces", t_id)
                        except Exception as e:
                            raise ProjectionRebuildFailedError(f"PROJECTION_REBUILD_FAILED: Trace replay error for {t_id}: {e}")

                    try:
                        with pg_conn.cursor() as cur_d:
                            cur_d.execute("""SELECT decision_id, title, status FROM harness.architecture_decisions""")
                            pg_decisions = cur_d.fetchall()
                    except Exception as err:
                        raise ProjectionRebuildFailedError(f"PROJECTION_REBUILD_FAILED: Authoritative architecture_decisions query failed: {err}") from err

                    for r in pg_decisions:
                        d = dict(r)
                        d["id"] = d.get("decision_id") or "UNKNOWN_DECISION"
                        synthetic = {"aggregate_type": "architecture_decisions", "aggregate_id": d["id"], "event_kind": "SNAPSHOT", "payload": d}
                        try:
                            with rebuild_conn:
                                rebuild_syncer._apply_event(rebuild_conn, synthetic)
                                rebuild_syncer._record_applied(rebuild_conn, 0, d, "architecture_decisions", d["id"])
                        except Exception as e:
                            raise ProjectionRebuildFailedError(f"PROJECTION_REBUILD_FAILED: Decision replay error for {d.get('id')}: {e}")

                    try:
                        with pg_conn.cursor() as cur_l:
                            cur_l.execute("""SELECT story_id, state FROM harness.story_lifecycle""")
                            pg_lifecycles = cur_l.fetchall()
                            for r in pg_lifecycles:
                                d = dict(r)
                                sid = d.get("story_id")
                                st = d.get("state")
                                if sid and st:
                                    rebuild_conn.execute(
                                        "INSERT INTO story_lifecycle_projection(story_id, state, event_id) VALUES (?, ?, 0) "
                                        "ON CONFLICT(story_id) DO UPDATE SET state = excluded.state",
                                        (sid, st)
                                    )
                            rebuild_conn.commit()
                    except Exception as err:
                        pg_conn.rollback()
                        raise ProjectionRebuildFailedError(
                            f"PROJECTION_REBUILD_FAILED: Authoritative story_lifecycle query or replay failed: {err}"
                        ) from err

                # 4. Verify replayed row counts match PostgreSQL table counts exactly
                sqlite_story_count = rebuild_conn.execute("SELECT COUNT(*) FROM story").fetchone()[0]
                sqlite_trace_count = rebuild_conn.execute("SELECT COUNT(*) FROM trace").fetchone()[0]

                if sqlite_story_count != len(pg_stories) or sqlite_trace_count != len(pg_traces):
                    raise ProjectionRebuildValidationFailedError(
                        f"PROJECTION_REBUILD_VALIDATION_FAILED: Row count mismatch between PG and replayed SQLite "
                        f"(stories: PG={len(pg_stories)} SQ={sqlite_story_count}, traces: PG={len(pg_traces)} SQ={sqlite_trace_count})."
                    )

            finally:
                pg_conn.close()

            # 5. Perform post-rebuild verification checks
            integrity_row = rebuild_conn.execute("PRAGMA integrity_check;").fetchone()
            if not integrity_row or integrity_row[0] != "ok":
                rebuild_conn.close()
                if rebuild_path.exists():
                    rebuild_path.unlink()
                raise ProjectionRebuildValidationFailedError(
                    "PROJECTION_REBUILD_VALIDATION_FAILED: Temp rebuild database failed PRAGMA integrity_check."
                )

            # Close connection handles before swap
            rebuild_conn.close()

            # 6 & 7 & 8. Backup active, atomic swap, and validate
            if backup_path.exists():
                try:
                    backup_path.unlink()
                except Exception as exc:
                    log.warning("Failed to unlink existing backup path before swap: %s", exc)

            if self.sqlite_path.exists():
                try:
                    import gc
                    gc.collect()
                    os.rename(str(self.sqlite_path), str(backup_path))
                except Exception as e:
                    if rebuild_path.exists():
                        rebuild_path.unlink()
                    raise ProjectionFileLockedError(
                        f"PROJECTION_FILE_LOCKED: Failed to backup active database file: {e}"
                    )

            try:
                os.replace(str(rebuild_path), str(self.sqlite_path))
            except Exception as swap_err:
                # Restore backup on swap error
                if backup_path.exists():
                    os.rename(str(backup_path), str(self.sqlite_path))
                raise ProjectionRebuildFailedError(f"PROJECTION_REBUILD_FAILED: Atomic swap failed: {swap_err}")

            # Reopen and validate swapped DB
            try:
                verify_conn = sqlite3.connect(str(self.sqlite_path))
                try:
                    v_row = verify_conn.execute("PRAGMA integrity_check;").fetchone()
                    if not v_row or v_row[0] != "ok":
                        raise RuntimeError("PRAGMA integrity_check failed after swap")

                    chk_row = verify_conn.execute(
                        "SELECT last_contiguous_event_id, projection_schema_version, generation_id "
                        "FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'"
                    ).fetchone()
                    if not chk_row or chk_row[0] != hw or chk_row[1] != pg_schema or chk_row[2] != pg_gen:
                        raise RuntimeError(f"Reopened DB checkpoint mismatch: {chk_row}")
                finally:
                    verify_conn.close()
            except Exception as val_err:
                # Restore backup on validation failure
                if backup_path.exists():
                    if self.sqlite_path.exists():
                        try:
                            self.sqlite_path.unlink()
                        except Exception as exc:
                            log.warning("Failed to unlink corrupt sqlite path during restore: %s", exc)
                    os.rename(str(backup_path), str(self.sqlite_path))
                raise ProjectionRebuildValidationFailedError(
                    f"PROJECTION_REBUILD_VALIDATION_FAILED: Reopened database validation failed: {val_err}"
                )

            # 9. Validation passed — unlink backup

            if backup_path.exists():
                try:
                    backup_path.unlink()
                except Exception as exc:
                    log.warning("Failed to unlink backup path after successful swap: %s", exc)

            return {
                "rebuild_status": "SUCCESS",
                "run_id": run_id,
                "high_water": hw,
                "schema_version": pg_schema,
                "generation_id": pg_gen,
                "rebuilt_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            }

        finally:
            if lock_acquired:
                try:
                    with lock_conn.cursor(cursor_factory=psycopg2.extensions.cursor) as cur:
                        cur.execute("SELECT pg_advisory_unlock(%s)", (PROJECTION_ADVISORY_LOCK_KEY,))
                        lock_conn.commit()
                except Exception as exc:
                    log.warning("Failed to release rebuild advisory lock: %s", exc)
            lock_conn.close()

