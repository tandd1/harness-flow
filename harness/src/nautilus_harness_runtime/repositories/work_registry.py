"""
harness/src/nautilus_harness_runtime/repositories/work_registry.py

Authoritative Work Registry Service for Harness OS.
Provides programmatic registration, query, and formal forensic adoption
for work nodes across SQLite local projection cache and YAML governance registries.
Enforces Invariant I1 (Work Identity & Lineage Immutability) and
pre-governance forensic provenance tracking.
"""

import json
import re
import sqlite3
import datetime
from pathlib import Path
from typing import Any, Dict, Optional
import yaml

from nautilus_harness_runtime.errors import PolicyViolationError

OPAQUE_WORK_ID_PATTERN = re.compile(r"^wrk_[A-Za-z0-9_-]{10,120}$")


class WorkRegistry:
    """
    Local and persistent Work Identity Registry supporting both standard
    lifecycle registration and forensic adoption of orphaned changes.
    """

    def __init__(self, root_dir: Optional[Path] = None):
        if root_dir:
            self.root_dir = Path(root_dir).resolve()
        else:
            self.root_dir = Path(__file__).resolve().parents[4]

        self.sqlite_path = self.root_dir / "harness.db"
        self.yaml_registry_path = self.root_dir / "docs" / "governance" / "work_registry.yaml"
        self.config_registry_path = self.root_dir / "harness" / "config" / "work_registry.yaml"

        self._ensure_sqlite_tables()

    def _ensure_sqlite_tables(self) -> None:
        """Initialize work_nodes and work_adoption_records tables in SQLite harness.db."""
        if not self.sqlite_path.exists():
            return

        with sqlite3.connect(str(self.sqlite_path)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS work_nodes (
                    work_id         TEXT PRIMARY KEY,
                    canonical_key   TEXT NOT NULL UNIQUE,
                    project_id      TEXT NOT NULL,
                    phase_id        TEXT,
                    task_id         TEXT,
                    work_kind       TEXT NOT NULL,
                    title           TEXT NOT NULL,
                    status          TEXT NOT NULL,
                    generation      INTEGER NOT NULL DEFAULT 1,
                    metadata        TEXT NOT NULL DEFAULT '{}',
                    created_at      TEXT NOT NULL,
                    updated_at      TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS work_adoption_records (
                    adoption_id          TEXT PRIMARY KEY,
                    work_id              TEXT NOT NULL,
                    adoption_type        TEXT NOT NULL,
                    parent_commit        TEXT NOT NULL,
                    execution_authority  TEXT NOT NULL,
                    technical_validation TEXT NOT NULL,
                    forensic_provenance  TEXT NOT NULL,
                    adopted_at           TEXT NOT NULL,
                    FOREIGN KEY (work_id) REFERENCES work_nodes(work_id)
                );
                """
            )
            conn.commit()

    def adopt_forensic_work(
        self,
        *,
        work_id: str,
        canonical_key: str,
        project_id: str,
        phase_id: str,
        task_id: str,
        work_kind: str,
        title: str,
        parent_commit: str,
        execution_authority: str,
        technical_validation: str,
        forensic_provenance: Dict[str, Any],
        status: str = "ACTIVE",
        generation: int = 1,
    ) -> Dict[str, Any]:
        """
        Formally adopt a pre-governance or orphaned working tree change into the Work Registry.
        Explicitly distinguishes between technical validation (PASS) and execution authority (NONE / PRE-GOVERNANCE).
        """
        if not OPAQUE_WORK_ID_PATTERN.match(work_id):
            raise PolicyViolationError(
                f"Work ID '{work_id}' does not match required opaque token format '^wrk_[A-Za-z0-9_-]{{10,120}}$'.",
                code="INVALID_OPAQUE_WORK_ID",
            )

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        adoption_id = f"adopt_{work_id}_{now_iso[:10]}"

        record = {
            "work_id": work_id,
            "canonical_key": canonical_key,
            "project_id": project_id,
            "phase_id": phase_id,
            "task_id": task_id,
            "work_kind": work_kind,
            "title": title,
            "status": status,
            "generation": generation,
            "adoption": {
                "adoption_id": adoption_id,
                "adoption_type": "FORENSIC_LINEAGE_RETROFIT",
                "parent_commit": parent_commit,
                "execution_authority": execution_authority,
                "technical_validation": technical_validation,
                "adopted_at": now_iso,
                "forensic_provenance": forensic_provenance,
            },
            "created_at": now_iso,
            "updated_at": now_iso,
        }

        # 1. Persist to SQLite harness.db
        with sqlite3.connect(str(self.sqlite_path)) as conn:
            conn.execute(
                """
                INSERT INTO work_nodes (
                    work_id, canonical_key, project_id, phase_id, task_id,
                    work_kind, title, status, generation, metadata, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(work_id) DO UPDATE SET
                    canonical_key = excluded.canonical_key,
                    status = excluded.status,
                    generation = excluded.generation,
                    metadata = excluded.metadata,
                    updated_at = excluded.updated_at;
                """,
                (
                    work_id,
                    canonical_key,
                    project_id,
                    phase_id,
                    task_id,
                    work_kind,
                    title,
                    status,
                    generation,
                    json.dumps(record["adoption"]),
                    now_iso,
                    now_iso,
                ),
            )
            conn.execute(
                """
                INSERT INTO work_adoption_records (
                    adoption_id, work_id, adoption_type, parent_commit,
                    execution_authority, technical_validation, forensic_provenance, adopted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(adoption_id) DO UPDATE SET
                    execution_authority = excluded.execution_authority,
                    technical_validation = excluded.technical_validation,
                    forensic_provenance = excluded.forensic_provenance,
                    adopted_at = excluded.adopted_at;
                """,
                (
                    adoption_id,
                    work_id,
                    "FORENSIC_LINEAGE_RETROFIT",
                    parent_commit,
                    execution_authority,
                    technical_validation,
                    json.dumps(forensic_provenance),
                    now_iso,
                ),
            )
            conn.commit()

        # 2. Persist to YAML governance registries
        registry_data = self._read_yaml_registry(self.yaml_registry_path)
        registry_data["work_nodes"] = registry_data.get("work_nodes", {})
        registry_data["work_nodes"][work_id] = record

        self._write_yaml_registry(self.yaml_registry_path, registry_data)
        self._write_yaml_registry(self.config_registry_path, registry_data)

        return record

    def get_work_node(self, work_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a work node from SQLite or YAML registry."""
        with sqlite3.connect(str(self.sqlite_path)) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM work_nodes WHERE work_id = ?", (work_id,)).fetchone()
            if row:
                return dict(row)

        data = self._read_yaml_registry(self.yaml_registry_path)
        return data.get("work_nodes", {}).get(work_id)

    def _read_yaml_registry(self, path: Path) -> Dict[str, Any]:
        if path.exists():
            with open(path, "r", encoding="utf-8") as f:
                content = yaml.safe_load(f)
                return content if isinstance(content, dict) else {}
        return {}

    def _write_yaml_registry(self, path: Path, data: Dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            yaml.dump(data, f, sort_keys=False, allow_unicode=True, indent=2)
