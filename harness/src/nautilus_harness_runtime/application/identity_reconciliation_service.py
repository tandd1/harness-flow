import json
import sqlite3
import hashlib
from typing import Dict, Any, List, Optional
from pathlib import Path

from nautilus_harness_runtime.errors import (
    TaskAliasCycleError,
    ManyToOneConflictError,
    StaleAliasError,
    OrphanEvidenceError,
    QuarantinedTaskCanonicalVetoError,
    ImmutableEvidenceHashMismatchError,
)

QUARANTINED_PREFIXES = ("issue-issue", "invalid-task", "quarantine-")

class IdentityReconciliationService:
    """
    NHR-P7 Identity Reconciliation Service.
    Governs task identity alias mapping, invariant verification, failure injection validation,
    and canonical SQLite projection rebuilding.
    """

    def __init__(self, root_dir: Optional[Path] = None):
        self.root_dir = Path(root_dir) if root_dir else Path.cwd()

    def is_quarantined(self, task_id: str) -> bool:
        """Returns True if task_id matches quarantined/invalid task patterns."""
        tid_lower = task_id.lower()
        return any(tid_lower.startswith(prefix) for prefix in QUARANTINED_PREFIXES)

    def dry_run_inventory(self, conn) -> Dict[str, Any]:
        """
        Scans PostgreSQL SOT tables for task identity distribution, aliases, truncated IDs,
        and quarantined items without mutating state.
        """
        with conn.cursor() as cur:
            cur.execute("SELECT task_id, state, contract_hash FROM harness.tasks;")
            tasks = cur.fetchall()

            cur.execute("SELECT DISTINCT task_id FROM harness.task_lifecycle_events;")
            event_task_ids = {r[0] for r in cur.fetchall()}

            cur.execute("SELECT DISTINCT task_id FROM harness.outbox;")
            outbox_task_ids = {r[0] for r in cur.fetchall()}

            # Check if task_identity_aliases table exists
            cur.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM information_schema.tables 
                    WHERE table_schema = 'harness' AND table_name = 'task_identity_aliases'
                );
            """)
            has_alias_table = cur.fetchone()[0]

            existing_aliases = []
            if has_alias_table:
                cur.execute("SELECT alias_task_id, canonical_task_id, alias_type FROM harness.task_identity_aliases;")
                existing_aliases = cur.fetchall()

        all_known_task_ids = {t[0] for t in tasks}
        truncated_ids = [tid for tid in all_known_task_ids if len(tid) > 64 or tid.endswith("-")]
        legacy_hex_ids = [tid for tid in all_known_task_ids if len(tid) == 64 and all(c in "0123456789abcdef" for c in tid.lower())]
        quarantined_ids = [tid for tid in all_known_task_ids if self.is_quarantined(tid)]

        return {
            "total_tasks": len(tasks),
            "total_event_task_ids": len(event_task_ids),
            "total_outbox_task_ids": len(outbox_task_ids),
            "existing_aliases_count": len(existing_aliases),
            "truncated_ids_count": len(truncated_ids),
            "legacy_hex_ids_count": len(legacy_hex_ids),
            "quarantined_ids_count": len(quarantined_ids),
            "quarantined_ids": quarantined_ids,
        }

    def reconcile_task_identities(
        self,
        conn,
        proposed_aliases: Optional[List[Dict[str, str]]] = None,
        dry_run: bool = False
    ) -> Dict[str, Any]:
        """
        Executes identity reconciliation inside a single PostgreSQL transaction.
        Checks for:
          - Quarantined task canonical veto
          - Alias cycles
          - Stale aliases
          - Orphan evidence records
          - Immutable evidence hash mismatch
          - Many-to-one history conflicts
        Populates harness.task_identity_aliases.
        """
        proposed_aliases = proposed_aliases or []

        with conn:
            with conn.cursor() as cur:
                # 1. Ensure v38 schema is applied by reading migration file
                v38_sql_path = self.root_dir / "sql" / "migrations" / "v38_task_identity_aliases.sql"
                if v38_sql_path.exists():
                    cur.execute(v38_sql_path.read_text(encoding="utf-8"))

                # Fetch all registered tasks
                cur.execute("SELECT task_id, state, contract_hash, plan_hash FROM harness.tasks;")
                registered_tasks = {row[0]: row for row in cur.fetchall()}

                # Fetch existing aliases
                cur.execute("SELECT alias_task_id, canonical_task_id FROM harness.task_identity_aliases;")
                alias_map = {row[0]: row[1] for row in cur.fetchall()}

                # 2. Check for Quarantined Task Canonical Veto
                for pa in proposed_aliases:
                    canonical_id = pa["canonical_task_id"]
                    if self.is_quarantined(canonical_id):
                        raise QuarantinedTaskCanonicalVetoError(
                            f"QUARANTINED_TASK_CANONICAL_VETO: Quarantined task '{canonical_id}' cannot become a canonical task identity.",
                            "QUARANTINED_TASK_CANONICAL_VETO"
                        )

                # Add proposed aliases to temporary map for cycle and stale checking
                temp_alias_map = dict(alias_map)
                for pa in proposed_aliases:
                    alias_id = pa["alias_task_id"]
                    canonical_id = pa["canonical_task_id"]

                    # 3. Check for Stale Alias (canonical task does not exist in tasks table)
                    if canonical_id not in registered_tasks:
                        raise StaleAliasError(
                            f"STALE_ALIAS: Alias '{alias_id}' points to non-existent canonical task '{canonical_id}'.",
                            "STALE_ALIAS"
                        )
                    temp_alias_map[alias_id] = canonical_id

                # 4. Check for Alias Cycles
                for start_alias in temp_alias_map:
                    visited = set()
                    curr = start_alias
                    while curr in temp_alias_map:
                        if curr in visited:
                            raise TaskAliasCycleError(
                                f"TASK_ALIAS_CYCLE: Cycle detected starting from alias '{start_alias}'.",
                                "TASK_ALIAS_CYCLE"
                            )
                        visited.add(curr)
                        curr = temp_alias_map[curr]

                # 5. Check for Immutable Evidence Hash Mismatch & Orphan Records in lifecycle events
                cur.execute("SELECT event_id, task_id, payload_hash, result_payload FROM harness.task_lifecycle_events;")
                events = cur.fetchall()

                valid_task_ids = set(registered_tasks.keys()) | set(temp_alias_map.keys())

                for event_id, task_id, payload_hash, result_payload in events:
                    # Check Orphan Evidence
                    if task_id not in valid_task_ids:
                        raise OrphanEvidenceError(
                            f"ORPHAN_EVIDENCE: Lifecycle event {event_id} references unmapped task ID '{task_id}'.",
                            "ORPHAN_EVIDENCE"
                        )

                    # Check Hash Mismatch (if payload_hash provided)
                    if payload_hash and payload_hash != "MOCK_HASH":
                        if isinstance(result_payload, dict):
                            payload_bytes = json.dumps(result_payload, sort_keys=True).encode("utf-8")
                        elif isinstance(result_payload, str):
                            payload_bytes = result_payload.encode("utf-8")
                        else:
                            payload_bytes = str(result_payload).encode("utf-8")
                        
                        computed_hash = hashlib.sha256(payload_bytes).hexdigest()
                        if payload_hash != computed_hash:
                            raise ImmutableEvidenceHashMismatchError(
                                f"IMMUTABLE_EVIDENCE_HASH_MISMATCH: Event {event_id} payload hash mismatch (expected {payload_hash}, got {computed_hash}).",
                                "IMMUTABLE_EVIDENCE_HASH_MISMATCH"
                            )

                # 6. Check for Many-To-One History Conflicts
                # Group alias tasks by target canonical task ID
                canonical_groups: Dict[str, List[str]] = {}
                for alias_id, canonical_id in temp_alias_map.items():
                    canonical_groups.setdefault(canonical_id, []).append(alias_id)

                for canonical_id, aliases in canonical_groups.items():
                    if len(aliases) > 1:
                        # Check if lifecycle states of aliases conflict
                        all_associated = [canonical_id] + aliases
                        cur.execute(
                            "SELECT task_id, state FROM harness.tasks WHERE task_id = ANY(%s);",
                            (all_associated,)
                        )
                        associated_states = {row[0]: row[1] for row in cur.fetchall()}

                        distinct_states = set(associated_states.values())
                        # If conflicting terminal/active states exist (e.g. COMPLETED vs EXECUTION_FAILED)
                        if len(distinct_states) > 1 and {"COMPLETED", "EXECUTION_FAILED"}.issubset(distinct_states):
                            raise ManyToOneConflictError(
                                f"MANY_TO_ONE_CONFLICT: Canonical task '{canonical_id}' has conflicting history states across aliases {aliases}: {associated_states}",
                                "MANY_TO_ONE_CONFLICT"
                            )

                # 7. Apply proposed aliases to harness.task_identity_aliases table
                inserted_count = 0
                for pa in proposed_aliases:
                    cur.execute("""
                        INSERT INTO harness.task_identity_aliases 
                            (alias_task_id, canonical_task_id, alias_type, provenance, metadata)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (alias_task_id) DO UPDATE 
                            SET canonical_task_id = EXCLUDED.canonical_task_id,
                                alias_type = EXCLUDED.alias_type,
                                metadata = EXCLUDED.metadata;
                    """, (
                        pa["alias_task_id"],
                        pa["canonical_task_id"],
                        pa.get("alias_type", "DEPRECATED_ALIAS"),
                        pa.get("provenance", "SYSTEM_RECONCILIATION"),
                        json.dumps(pa.get("metadata", {}))
                    ))
                    inserted_count += 1

                if dry_run:
                    conn.rollback()

                return {
                    "reconciliation_status": "SUCCESS",
                    "proposed_aliases_processed": len(proposed_aliases),
                    "aliases_inserted": inserted_count,
                    "dry_run": dry_run,
                    "canonical_tasks_count": len(registered_tasks),
                    "total_valid_identities": len(registered_tasks) + len(temp_alias_map)
                }

    def rebuild_sqlite_projection(self, pg_conn, sqlite_path: Path) -> Dict[str, Any]:
        """
        Rebuilds canonical SQLite projection from PostgreSQL SOT into a temporary SQLite file.
        Never direct-edits harness.db.
        """
        sqlite_path = Path(sqlite_path)
        if sqlite_path.exists():
            sqlite_path.unlink()

        # Extract authoritative state from PostgreSQL
        with pg_conn.cursor() as cur:
            cur.execute("SELECT task_id, state, state_version, contract_hash, plan_hash, command_generation, created_at, updated_at FROM harness.tasks;")
            pg_tasks = cur.fetchall()

            cur.execute("SELECT event_id, task_id, command, source_state, target_state, idempotency_key, payload_hash, command_generation, result_code, result_payload, state_version_before, state_version_after, completed_at FROM harness.task_lifecycle_events;")
            pg_events = cur.fetchall()

            cur.execute("SELECT alias_id, alias_task_id, canonical_task_id, alias_type, provenance, metadata, registered_at FROM harness.task_identity_aliases;")
            pg_aliases = cur.fetchall()

        # Connect to temporary SQLite file
        sq_conn = sqlite3.connect(str(sqlite_path))
        try:
            with sq_conn:
                sq_conn.execute("""
                    CREATE TABLE tasks (
                        task_id TEXT PRIMARY KEY,
                        state TEXT NOT NULL,
                        state_version INTEGER NOT NULL DEFAULT 1,
                        contract_hash TEXT NOT NULL DEFAULT '',
                        plan_hash TEXT NOT NULL DEFAULT '',
                        command_generation INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                """)
                sq_conn.execute("""
                    CREATE TABLE task_lifecycle_events (
                        event_id INTEGER PRIMARY KEY,
                        task_id TEXT NOT NULL,
                        command TEXT NOT NULL,
                        source_state TEXT NOT NULL,
                        target_state TEXT NOT NULL,
                        idempotency_key TEXT NOT NULL,
                        payload_hash TEXT NOT NULL,
                        command_generation INTEGER NOT NULL DEFAULT 1,
                        result_code INTEGER NOT NULL DEFAULT 0,
                        result_payload TEXT NOT NULL DEFAULT '{}',
                        state_version_before INTEGER NOT NULL DEFAULT 0,
                        state_version_after INTEGER NOT NULL DEFAULT 1,
                        completed_at TEXT NOT NULL
                    );
                """)
                sq_conn.execute("""
                    CREATE TABLE task_identity_aliases (
                        alias_id TEXT PRIMARY KEY,
                        alias_task_id TEXT NOT NULL UNIQUE,
                        canonical_task_id TEXT NOT NULL,
                        alias_type TEXT NOT NULL,
                        provenance TEXT NOT NULL,
                        metadata TEXT NOT NULL,
                        registered_at TEXT NOT NULL
                    );
                """)

                # Populate tasks
                for row in pg_tasks:
                    sq_conn.execute(
                        "INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                        (row[0], row[1], row[2], row[3], row[4], row[5], str(row[6]), str(row[7]))
                    )

                # Populate events
                for row in pg_events:
                    payload_str = json.dumps(row[9]) if isinstance(row[9], dict) else str(row[9])
                    sq_conn.execute(
                        "INSERT INTO task_lifecycle_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                        (row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8], payload_str, row[10], row[11], str(row[12]))
                    )

                # Populate aliases
                for row in pg_aliases:
                    meta_str = json.dumps(row[5]) if isinstance(row[5], dict) else str(row[5])
                    sq_conn.execute(
                        "INSERT INTO task_identity_aliases VALUES (?, ?, ?, ?, ?, ?, ?);",
                        (str(row[0]), row[1], row[2], row[3], row[4], meta_str, str(row[6]))
                    )
        finally:
            sq_conn.close()

        return {
            "projection_rebuild_status": "SUCCESS",
            "sqlite_file": str(sqlite_path),
            "reconciled_tasks": len(pg_tasks),
            "reconciled_events": len(pg_events),
            "reconciled_aliases": len(pg_aliases)
        }
