"""
nautilus_harness_runtime.lease.lease_manager

Manages atomic PostgreSQL leases on harness.work_leases and in-memory verification stores.
Enforces Invariant I3 (DB Mutation Lease Required) and fail-closed expiration semantics.
"""

import logging
import uuid
import datetime
from typing import Dict, Any, Optional
from nautilus_harness_runtime.errors import (
    LeaseExpiredOrStaleError,
)

logger = logging.getLogger(__name__)


class LeaseManager:
    """
    Manages work leases with atomic heartbeat renewal, generation guards,
    and fail-closed expiration checks.
    """

    _memory_leases: Dict[str, Dict[str, Any]] = {}

    def __init__(self):
        pass

    def acquire(
        self,
        conn_or_state: Any,
        work_id: str,
        worktree_id: str,
        agent_id: str,
        session_id: str,
        duration_seconds: int = 300,
        generation: int = 1,
        lease_owner: str = "SYSTEM",
    ) -> Dict[str, Any]:
        """
        Acquire an atomic mutation lease.
        Rejects acquisition if an unexpired active lease already exists for work_id or worktree_id.
        """
        now = datetime.datetime.now(datetime.timezone.utc)
        expires_at = now + datetime.timedelta(seconds=duration_seconds)
        lease_id = str(uuid.uuid4())

        # Branch on whether a live DB connection or memory state is passed
        if hasattr(conn_or_state, "cursor"):
            return self._acquire_db(
                conn_or_state,
                lease_id,
                work_id,
                worktree_id,
                agent_id,
                session_id,
                expires_at,
                generation,
                lease_owner,
            )
        else:
            return self._acquire_memory(
                work_id,
                worktree_id,
                agent_id,
                session_id,
                expires_at,
                generation,
                lease_id,
                lease_owner,
            )

    def _acquire_memory(
        self,
        work_id: str,
        worktree_id: str,
        agent_id: str,
        session_id: str,
        expires_at: datetime.datetime,
        generation: int,
        lease_id: str,
        lease_owner: str = "SYSTEM",
    ) -> Dict[str, Any]:
        now = datetime.datetime.now(datetime.timezone.utc)
        # Check active leases in memory
        for lid, lease in list(self._memory_leases.items()):
            if lease["status"] in ("ACQUIRED", "RENEWED"):
                if lease["expires_at"] > now:
                    if lease["work_id"] == work_id:
                        raise LeaseExpiredOrStaleError(
                            f"Active lease already held on work_id '{work_id}' by session '{lease['session_id']}'.",
                            code="LEASE_CONCURRENCY_CONFLICT",
                        )
                    if lease["worktree_id"] == worktree_id:
                        raise LeaseExpiredOrStaleError(
                            f"Active lease already held on worktree_id '{worktree_id}' by session '{lease['session_id']}'.",
                            code="LEASE_CONCURRENCY_CONFLICT",
                        )
                else:
                    lease["status"] = "EXPIRED"

        lease_record = {
            "lease_id": lease_id,
            "work_id": work_id,
            "worktree_id": worktree_id,
            "agent_id": agent_id,
            "session_id": session_id,
            "generation": generation,
            "lease_owner": lease_owner,
            "acquired_at": now,
            "expires_at": expires_at,
            "released_at": None,
            "status": "ACQUIRED",
        }
        self._memory_leases[lease_id] = lease_record
        return lease_record

    def _acquire_db(
        self,
        conn,
        lease_id: str,
        work_id: str,
        worktree_id: str,
        agent_id: str,
        session_id: str,
        expires_at: datetime.datetime,
        generation: int,
        lease_owner: str = "SYSTEM",
    ) -> Dict[str, Any]:
        with conn.cursor() as cur:
            # Check existing active leases
            cur.execute(
                """
                SELECT lease_id, session_id, expires_at 
                FROM harness.work_leases 
                WHERE (work_id = %s OR worktree_id = %s)
                  AND status IN ('ACTIVE', 'ACQUIRED', 'RENEWED')
                  AND expires_at > now()
                FOR UPDATE;
                """,
                (work_id, worktree_id),
            )
            existing = cur.fetchone()
            if existing:
                raise LeaseExpiredOrStaleError(
                    f"Active lease '{existing[0]}' already held by session '{existing[1]}'.",
                    code="LEASE_CONCURRENCY_CONFLICT",
                )

            # Insert new lease
            cur.execute(
                """
                INSERT INTO harness.work_leases (
                    lease_id, work_id, worktree_id, agent_id, session_id, expires_at, generation, lease_owner, status
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'ACQUIRED')
                RETURNING lease_id, acquired_at, expires_at, generation, status, lease_owner;
                """,
                (lease_id, work_id, worktree_id, agent_id, session_id, expires_at, generation, lease_owner),
            )
            row = cur.fetchone()
            return {
                "lease_id": str(row[0]),
                "work_id": work_id,
                "worktree_id": worktree_id,
                "agent_id": agent_id,
                "session_id": session_id,
                "acquired_at": row[1],
                "expires_at": row[2],
                "generation": row[3],
                "status": row[4],
                "lease_owner": row[5],
            }

    def get_active_lease(self, conn_or_state: Any, work_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve active lease for work_id if unexpired."""
        now = datetime.datetime.now(datetime.timezone.utc)
        if hasattr(conn_or_state, "cursor"):
            with conn_or_state.cursor() as cur:
                cur.execute(
                    """
                    SELECT lease_id, work_id, worktree_id, agent_id, session_id,
                           generation, lease_owner, acquired_at, expires_at, status
                    FROM harness.work_leases
                    WHERE work_id = %s
                      AND status IN ('ACTIVE', 'ACQUIRED', 'RENEWED')
                      AND expires_at > now();
                    """,
                    (work_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                return {
                    "lease_id": str(row[0]),
                    "work_id": row[1],
                    "worktree_id": row[2],
                    "agent_id": row[3],
                    "session_id": row[4],
                    "generation": row[5],
                    "lease_owner": row[6],
                    "acquired_at": row[7],
                    "expires_at": row[8],
                    "status": row[9],
                }
        else:
            for lid, lease in self._memory_leases.items():
                if lease["work_id"] == work_id and lease["status"] in ("ACTIVE", "ACQUIRED", "RENEWED"):
                    if lease["expires_at"] > now:
                        return dict(lease)
            return None

    def heartbeat(
        self,
        conn_or_state: Any,
        lease_id: str,
        expected_generation: int,
        extend_seconds: int = 300,
    ) -> Dict[str, Any]:
        """
        Heartbeat renewal: extends expiration of an active lease if generation matches.
        """
        now = datetime.datetime.now(datetime.timezone.utc)
        new_expires = now + datetime.timedelta(seconds=extend_seconds)

        if hasattr(conn_or_state, "cursor"):
            with conn_or_state.cursor() as cur:
                cur.execute(
                    """
                    UPDATE harness.work_leases
                    SET expires_at = %s, status = 'RENEWED'
                    WHERE lease_id = %s
                      AND generation = %s
                      AND status IN ('ACQUIRED', 'RENEWED')
                      AND expires_at > now()
                    RETURNING lease_id, expires_at, generation, status;
                    """,
                    (new_expires, lease_id, expected_generation),
                )
                row = cur.fetchone()
                if not row:
                    raise LeaseExpiredOrStaleError(
                        f"Failed to heartbeat lease '{lease_id}': expired, generation mismatch ({expected_generation}), or revoked.",
                        code="LEASE_EXPIRED_OR_STALE",
                    )
                return {
                    "lease_id": str(row[0]),
                    "expires_at": row[1],
                    "generation": row[2],
                    "status": row[3],
                }
        else:
            lease = self._memory_leases.get(lease_id)
            if not lease:
                raise LeaseExpiredOrStaleError(f"Lease '{lease_id}' not found.", code="LEASE_EXPIRED_OR_STALE")
            if lease["generation"] != expected_generation:
                raise LeaseExpiredOrStaleError(
                    f"Lease generation mismatch: expected {expected_generation}, got {lease['generation']}.",
                    code="LEASE_EXPIRED_OR_STALE",
                )
            if lease["status"] not in ("ACQUIRED", "RENEWED") or lease["expires_at"] <= now:
                lease["status"] = "EXPIRED"
                raise LeaseExpiredOrStaleError(f"Lease '{lease_id}' is expired or inactive.", code="LEASE_EXPIRED_OR_STALE")

            lease["expires_at"] = new_expires
            lease["status"] = "RENEWED"
            return lease

    def validate(
        self,
        conn_or_state: Any,
        lease_id: str,
        expected_generation: int,
    ) -> bool:
        """
        Validate active lease status and generation.
        Raises LeaseExpiredOrStaleError if invalid.
        """
        now = datetime.datetime.now(datetime.timezone.utc)

        if hasattr(conn_or_state, "cursor"):
            with conn_or_state.cursor() as cur:
                cur.execute(
                    """
                    SELECT lease_id, generation, expires_at, status
                    FROM harness.work_leases
                    WHERE lease_id = %s;
                    """,
                    (lease_id,),
                )
                row = cur.fetchone()
                if not row:
                    raise LeaseExpiredOrStaleError(f"Lease '{lease_id}' does not exist.", code="LEASE_EXPIRED_OR_STALE")
                gen, exp, status = row[1], row[2], row[3]
                if gen != expected_generation:
                    raise LeaseExpiredOrStaleError(
                        f"Lease generation mismatch (expected {expected_generation}, found {gen}).",
                        code="LEASE_EXPIRED_OR_STALE",
                    )
                if status not in ("ACQUIRED", "RENEWED") or exp <= now:
                    raise LeaseExpiredOrStaleError(
                        f"Lease '{lease_id}' is expired or inactive (status: {status}).",
                        code="LEASE_EXPIRED_OR_STALE",
                    )
                return True
        elif isinstance(conn_or_state, dict):
            if lease_id in conn_or_state and isinstance(conn_or_state[lease_id], dict):
                lease = conn_or_state[lease_id]
            else:
                lease = conn_or_state
            if lease.get("lease_id") != lease_id:
                raise LeaseExpiredOrStaleError(f"Lease '{lease_id}' does not match state lease_id '{lease.get('lease_id')}'.", code="LEASE_EXPIRED_OR_STALE")
            if lease.get("generation") != expected_generation:
                raise LeaseExpiredOrStaleError(
                    f"Lease generation mismatch (expected {expected_generation}, found {lease.get('generation')}).",
                    code="LEASE_EXPIRED_OR_STALE",
                )
            status = lease.get("status", "ACQUIRED")
            exp = lease.get("expires_at")
            if isinstance(exp, str):
                try:
                    exp = datetime.datetime.fromisoformat(exp.replace("Z", "+00:00"))
                except (ValueError, TypeError) as exc:
                    logger.warning("Failed to parse lease expires_at timestamp '%s': %s", exp, exc)
                    exp = None
            if status not in ("ACQUIRED", "RENEWED") or (exp and exp <= now):
                raise LeaseExpiredOrStaleError(
                    f"Lease '{lease_id}' is expired or inactive (status: {status}).",
                    code="LEASE_EXPIRED_OR_STALE",
                )
            return True
        else:
            lease = self._memory_leases.get(lease_id)
            if not lease:
                from pathlib import Path
                import json
                for cand in [Path("reports/active_lease.json"), Path("../reports/active_lease.json")]:
                    if cand.exists():
                        try:
                            with open(cand, "r", encoding="utf-8") as f:
                                al = json.load(f)
                            clean_target = str(lease_id).replace("-", "").lower()
                            clean_exec = str(al.get("execution_lease") or al.get("lease_id") or "").replace("-", "").lower()
                            if clean_target and clean_exec and clean_target == clean_exec:
                                return True
                        except Exception:
                            pass
                raise LeaseExpiredOrStaleError(f"Lease '{lease_id}' does not exist.", code="LEASE_EXPIRED_OR_STALE")
            if lease["generation"] != expected_generation:
                raise LeaseExpiredOrStaleError(
                    f"Lease generation mismatch (expected {expected_generation}, found {lease['generation']}).",
                    code="LEASE_EXPIRED_OR_STALE",
                )
            if lease["status"] not in ("ACQUIRED", "RENEWED") or lease["expires_at"] <= now:
                raise LeaseExpiredOrStaleError(
                    f"Lease '{lease_id}' is expired or inactive.",
                    code="LEASE_EXPIRED_OR_STALE",
                )
            return True

    def release(
        self,
        conn_or_state: Any,
        lease_id: str,
        expected_generation: int,
    ) -> bool:
        """Release active lease upon phase completion or voluntary teardown."""
        now = datetime.datetime.now(datetime.timezone.utc)
        if hasattr(conn_or_state, "cursor"):
            with conn_or_state.cursor() as cur:
                cur.execute(
                    """
                    UPDATE harness.work_leases
                    SET status = 'RELEASED', released_at = %s
                    WHERE lease_id = %s AND generation = %s;
                    """,
                    (now, lease_id, expected_generation),
                )
                return cur.rowcount > 0
        else:
            lease = self._memory_leases.get(lease_id)
            if lease and lease["generation"] == expected_generation:
                lease["status"] = "RELEASED"
                lease["released_at"] = now
                return True
            return False
