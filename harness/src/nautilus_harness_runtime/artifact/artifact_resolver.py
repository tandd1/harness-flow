"""
nautilus_harness_runtime.artifact.artifact_resolver

Implements Two-Tier Artifact Registry lookup semantics per CONTEXT_MANIFEST_CONTRACT_V1.md.
Distinguishes unregistered files (ARTIFACT_NOT_FOUND) from cross-worktree or cross-task
queries (ARTIFACT_CONTEXT_MISMATCH) to eliminate false 'File not found' diagnoses.
"""

import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Any, Optional, List

from nautilus_harness_runtime.errors import (
    ArtifactNotFoundError,
    ArtifactContextMismatchError,
    HarnessRuntimeError,
    PolicyViolationError,
)
from nautilus_harness_runtime.git_service import matches_path_pattern

logger = logging.getLogger("harness.runtime.artifact_resolver")
EXEMPT_EMPTY_DELIVERABLES = {"__init__.py", ".gitkeep", "py.typed"}


@dataclass(frozen=True)
class ArtifactRecord:
    artifact_id: str
    work_id: str
    worktree_id: str
    relative_path: str
    sha256: str
    kind: str
    lifecycle_state: str
    physical_path: Path


class ArtifactResolver:
    """
    Resolves artifact requests against the authoritative Artifact Registry.
    Supports PostgreSQL connection or in-memory registry for isolated testing.
    """

    def __init__(self, root_dir: Optional[Path] = None):
        self.root_dir = Path(root_dir) if root_dir else None
        self._memory_registry: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def _normalize_relative_path(target_path: Path, worktree_path: Optional[Path] = None) -> str:
        """Normalize target path to posix relative path."""
        p = Path(target_path)
        if worktree_path and p.is_absolute():
            try:
                rel = p.resolve().relative_to(Path(worktree_path).resolve()).as_posix()
            except ValueError as err:
                logger.warning("Target path %s not relative to worktree %s: %s", p, worktree_path, err)
                rel = p.as_posix()
        else:
            rel = p.as_posix()
        if rel.startswith("./"):
            rel = rel[2:]
        return rel

    def register_artifact(
        self,
        conn_or_state: Any = None,
        work_id: Optional[str] = None,
        worktree_id: str = "UNKNOWN_WT",
        relative_path: Optional[str] = None,
        sha256: Optional[str] = None,
        kind: str = "SOURCE_FILE",
        lifecycle_state: str = "PRODUCED",
        *,
        artifact_id: Optional[str] = None,
        task_id: Optional[str] = None,
        run_id: Optional[str] = None,
        artifact_type: Optional[str] = None,
        producer_stage: Optional[str] = None,
        path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Register a created or modified artifact into the registry.
        Rejects missing or all-zeros sha256 digests (GAP-06).
        """
        eff_work_id = work_id or task_id or "UNKNOWN_WORK"
        eff_rel_path = relative_path or path or ""
        eff_kind = artifact_type or kind
        eff_state = producer_stage or lifecycle_state

        clean_sha = str(sha256 or "").strip().lower()
        if not clean_sha or clean_sha == ("0" * 64):
            raise ValueError("Artifact sha256 is required and cannot be all-zeros")

        rel_norm = self._normalize_relative_path(Path(eff_rel_path))
        eff_artifact_id = artifact_id or (
            f"art_{hashlib.sha256((eff_work_id + ':' + rel_norm).encode('utf-8')).hexdigest()[:16]}"
        )
        record = {
            "artifact_id": eff_artifact_id,
            "work_id": eff_work_id,
            "worktree_id": worktree_id,
            "relative_path": rel_norm,
            "sha256": clean_sha,
            "kind": eff_kind,
            "lifecycle_state": eff_state,
        }

        if conn_or_state is not None and hasattr(conn_or_state, "cursor"):
            with conn_or_state.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO harness.work_artifacts (
                        artifact_id, work_id, worktree_id, relative_path, sha256, kind, lifecycle_state
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (work_id, relative_path) DO UPDATE SET
                        sha256 = EXCLUDED.sha256,
                        lifecycle_state = EXCLUDED.lifecycle_state,
                        updated_at = now()
                    RETURNING artifact_id, work_id, worktree_id, relative_path, sha256, kind, lifecycle_state;
                    """,
                    (eff_artifact_id, eff_work_id, worktree_id, rel_norm, record["sha256"], eff_kind, eff_state),
                )
                row = cur.fetchone()
                return {
                    "artifact_id": row[0],
                    "work_id": row[1],
                    "worktree_id": row[2],
                    "relative_path": row[3],
                    "sha256": row[4],
                    "kind": row[5],
                    "lifecycle_state": row[6],
                }
        else:
            self._memory_registry[rel_norm] = record
            return record

    @staticmethod
    def classify_artifact_kind(rel_path: str) -> str:
        norm = rel_path.replace("\\", "/")
        if norm.startswith("src/"):
            return "SOURCE_CODE"
        elif norm.startswith("tests/"):
            return "TEST_CODE"
        elif norm.startswith("sql/migrations/"):
            return "DB_MIGRATION"
        elif norm.startswith("harness/config/") or norm.startswith("config/"):
            return "CONFIGURATION"
        elif norm.startswith("docs/"):
            return "DOCUMENTATION"
        return "DELIVERABLE"

    @staticmethod
    def is_ignorable_path(rel_path: str) -> bool:
        """Determines if a changed path is transient/telemetry and should be ignored."""
        norm = rel_path.replace("\\", "/")
        if any(norm.endswith(ext) for ext in [".pyc", ".pyo", ".pyd", ".tmp", ".log"]):
            return True
        for part in ["__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", "logs", "tmp", ".git"]:
            if f"/{part}/" in f"/{norm}/" or norm.startswith(f"{part}/"):
                return True
        if norm.startswith("reports/") or norm == "reports":
            return True
        return False

    def register_deliverables_from_worktree(
        self,
        conn_or_state: Any = None,
        context: Any = None,
        changed_files: Optional[List[str]] = None,
        *,
        task_id: Optional[str] = None,
        run_id: Optional[str] = None,
        contract: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Classify and register only declared deliverables from changed files into harness.work_artifacts.
        Fails closed with PolicyViolationError(code='EMPTY_DELIVERABLE_ARTIFACT') if a deliverable is
        0 bytes or whitespace-only (GAP-06).
        """
        registered = []
        wt_path = Path(
            getattr(context, "worktree_path", None)
            or self.root_dir
            or Path.cwd()
        )
        work_id = getattr(context, "work_id", None) or task_id or "UNKNOWN_WORK"
        worktree_id = getattr(context, "worktree_id", None) or run_id or "UNKNOWN_WT"
        allowed_paths = getattr(context, "allowed_paths", None) or (contract or {}).get("allowed_paths", [])

        candidate_files = list(changed_files or [])
        if contract:
            for doc in contract.get("required_docs", []) or []:
                if doc not in candidate_files:
                    candidate_files.append(doc)
            for deliv in contract.get("required_deliverables", []) or []:
                p_str = deliv.get("path", "") if isinstance(deliv, dict) else str(deliv)
                if p_str and p_str not in candidate_files:
                    candidate_files.append(p_str)

        for fpath in candidate_files:
            rel = self._normalize_relative_path(Path(fpath))
            if self.is_ignorable_path(rel):
                continue

            if allowed_paths:
                if not any(matches_path_pattern(rel, pat) for pat in allowed_paths):
                    continue

            full_path = wt_path / rel
            if not full_path.exists() or not full_path.is_file():
                continue

            try:
                raw_bytes = full_path.read_bytes()
            except OSError as err:
                logger.warning("Failed to read deliverable %s: %s", full_path, err)
                raise PolicyViolationError(
                    f"EMPTY_DELIVERABLE_ARTIFACT: Cannot read deliverable '{rel}': {err}",
                    "EMPTY_DELIVERABLE_ARTIFACT",
                )

            text_stripped = raw_bytes.decode("utf-8", errors="replace").strip()
            if len(raw_bytes) == 0 or (
                not text_stripped and full_path.name not in EXEMPT_EMPTY_DELIVERABLES
            ):
                raise PolicyViolationError(
                    f"EMPTY_DELIVERABLE_ARTIFACT: Deliverable '{rel}' is 0 bytes or whitespace-only",
                    "EMPTY_DELIVERABLE_ARTIFACT",
                )

            file_sha = hashlib.sha256(raw_bytes).hexdigest()
            kind = self.classify_artifact_kind(rel)
            rec = self.register_artifact(
                conn_or_state=conn_or_state,
                work_id=work_id,
                worktree_id=worktree_id,
                relative_path=rel,
                sha256=file_sha,
                kind=kind,
                lifecycle_state="PRODUCED",
            )
            registered.append(rec)

        return registered

    def resolve_artifact(
        self,
        conn_or_state: Any,
        current_work_id: str,
        current_worktree_id: str,
        current_worktree_path: Path,
        target_path: Path,
    ) -> ArtifactRecord:
        wt_path = Path(current_worktree_path).resolve()
        rel_norm = self._normalize_relative_path(target_path, wt_path)

        reg_entry = None
        if hasattr(conn_or_state, "cursor"):
            with conn_or_state.cursor() as cur:
                cur.execute(
                    """
                    SELECT artifact_id, work_id, worktree_id, relative_path, sha256, kind, lifecycle_state
                    FROM harness.work_artifacts
                    WHERE relative_path = %s
                    ORDER BY created_at DESC
                    LIMIT 1;
                    """,
                    (rel_norm,),
                )
                row = cur.fetchone()
                if row:
                    reg_entry = {
                        "artifact_id": row[0],
                        "work_id": row[1],
                        "worktree_id": row[2],
                        "relative_path": row[3],
                        "sha256": row[4],
                        "kind": row[5],
                        "lifecycle_state": row[6],
                    }
        else:
            reg_entry = self._memory_registry.get(rel_norm)

        if reg_entry is None:
            raise ArtifactNotFoundError(
                f"ARTIFACT_NOT_FOUND: Path '{rel_norm}' is not registered in the Artifact Registry.",
                code="ARTIFACT_NOT_FOUND",
            )

        if reg_entry["work_id"] != current_work_id or reg_entry["worktree_id"] != current_worktree_id:
            raise ArtifactContextMismatchError(
                f"ARTIFACT_CONTEXT_MISMATCH: Artifact '{rel_norm}' exists in registry but belongs to work_id '{reg_entry['work_id']}' (worktree: '{reg_entry['worktree_id']}'), whereas current execution is work_id '{current_work_id}' (worktree: '{current_worktree_id}').",
                code="ARTIFACT_CONTEXT_MISMATCH",
            )

        physical_file = wt_path / rel_norm
        if not physical_file.exists():
            raise HarnessRuntimeError(
                f"FILE_MISSING_FROM_OWNING_WORKTREE: Artifact '{rel_norm}' is registered to current work_id '{current_work_id}', but file does not physically exist at '{physical_file}'.",
                code="FILE_MISSING_FROM_OWNING_WORKTREE",
            )

        return ArtifactRecord(
            artifact_id=reg_entry["artifact_id"],
            work_id=reg_entry["work_id"],
            worktree_id=reg_entry["worktree_id"],
            relative_path=reg_entry["relative_path"],
            sha256=reg_entry["sha256"],
            kind=reg_entry["kind"],
            lifecycle_state=reg_entry["lifecycle_state"],
            physical_path=physical_file,
        )
