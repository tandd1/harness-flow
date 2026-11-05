"""
nautilus_harness_runtime.context.context_resolver

Loads, validates, and seals context_manifest.yaml files.
Enforces Invariant I7 (No Implicit Context), RFC 8785 canonical hash integrity,
and JSON Schema Draft 2020-12 compliance.
"""

import json
import hashlib
import re
from pathlib import Path
from dataclasses import dataclass
from typing import Dict, Any, Optional

import yaml
import jsonschema

from nautilus_harness_runtime.errors import (
    PolicyViolationError,
    ManifestIntegrityCompromisedError,
)
from nautilus_harness_runtime.serializers.jcs_rfc8785 import canonicalize_rfc8785


OPAQUE_WORK_ID_PATTERN = re.compile(r"^wrk_[A-Za-z0-9_-]{12,64}$")


@dataclass(frozen=True)
class ContextManifest:
    schema_version: str
    work_id: str
    project_id: str
    phase_id: str
    task_id: str
    execution_id: str
    generation: int
    worktree: Dict[str, Any]
    authority: Dict[str, Any]
    scope: Dict[str, Any]
    lease: Dict[str, Any]
    integrity: Dict[str, Any]
    raw_dict: Dict[str, Any]

    @property
    def worktree_path(self) -> str:
        return self.worktree["path"]

    @property
    def worktree_branch(self) -> str:
        return self.worktree["branch"]

    @property
    def base_sha(self) -> str:
        return self.worktree["base_sha"]

    @property
    def allowed_paths(self) -> list:
        return self.scope.get("allowed_paths", [])

    @property
    def forbidden_paths(self) -> list:
        return self.scope.get("forbidden_paths", [])

    @property
    def lease_id(self) -> str:
        return self.lease["lease_id"]


class ContextResolver:
    """
    Resolves context manifest from worktree or file path, verifying its schema
    and cryptographic RFC 8785 hash.
    """

    def __init__(self, schema_path: Optional[Path] = None):
        if not schema_path:
            # Locate schema in default docs/governance location
            cur = Path(__file__).resolve()
            # Repo root is 4 levels up from this file (context -> nautilus_harness_runtime -> src -> harness -> repo_root)
            repo_root = cur.parents[4]
            self.schema_path = repo_root / "docs" / "governance" / "schemas" / "context_manifest.schema.json"
        else:
            self.schema_path = Path(schema_path).resolve()

        self._schema = None

    def _load_schema(self) -> Dict[str, Any]:
        if self._schema is None:
            if not self.schema_path.exists():
                raise FileNotFoundError(f"Context manifest schema not found at {self.schema_path}")
            with open(self.schema_path, "r", encoding="utf-8") as f:
                self._schema = json.load(f)
        return self._schema

    @staticmethod
    def compute_manifest_sha256(manifest_data: Dict[str, Any]) -> str:
        """
        Compute RFC 8785 SHA-256 canonical hash of manifest dictionary,
        excluding the 'integrity' block.
        """
        clean_dict = {k: v for k, v in manifest_data.items() if k != "integrity"}
        canonical_bytes = canonicalize_rfc8785(clean_dict)
        return hashlib.sha256(canonical_bytes).hexdigest()

    @classmethod
    def seal_manifest(cls, manifest_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Seals a manifest dictionary by computing its RFC 8785 hash and embedding the integrity block.
        """
        sealed = dict(manifest_data)
        manifest_sha256 = cls.compute_manifest_sha256(sealed)
        sealed["integrity"] = {
            "algorithm": "SHA256-RFC8785",
            "manifest_sha256": manifest_sha256,
        }
        return sealed

    def resolve_manifest_file(self, worktree_or_file_path: Path) -> Path:
        """Resolve path to context_manifest.yaml file."""
        target = Path(worktree_or_file_path).resolve()
        if target.is_dir():
            manifest_file = target / "context_manifest.yaml"
        else:
            manifest_file = target

        if not manifest_file.exists():
            raise FileNotFoundError(f"Context manifest file not found: {manifest_file}")
        return manifest_file

    def load_and_validate(self, worktree_or_file_path: Path) -> ContextManifest:
        """
        Load context_manifest.yaml, validate against schema, and verify RFC 8785 cryptographic hash.
        """
        manifest_file = self.resolve_manifest_file(worktree_or_file_path)
        with open(manifest_file, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if not isinstance(data, dict):
            raise PolicyViolationError(f"Context manifest at {manifest_file} is not a valid YAML mapping.")

        # 1. JSON Schema Validation
        schema = self._load_schema()
        try:
            jsonschema.validate(instance=data, schema=schema)
        except jsonschema.ValidationError as e:
            raise PolicyViolationError(f"Context manifest schema validation failed: {e.message}") from e

        # 2. Opaque Work Identity Check (Invariant I7)
        work_id = data.get("work_id", "")
        if not OPAQUE_WORK_ID_PATTERN.match(work_id):
            raise PolicyViolationError(
                f"Work ID '{work_id}' does not match required opaque token format '^wrk_[A-Za-z0-9_-]{{12,64}}$'.",
                code="INVALID_OPAQUE_WORK_ID",
            )

        # 3. Cryptographic RFC 8785 Hash Verification
        integrity = data.get("integrity", {})
        recorded_hash = integrity.get("manifest_sha256")
        computed_hash = self.compute_manifest_sha256(data)

        if recorded_hash != computed_hash:
            raise ManifestIntegrityCompromisedError(
                f"MANIFEST_INTEGRITY_COMPROMISED: Recorded hash '{recorded_hash}' does not match computed RFC 8785 hash '{computed_hash}'.",
                code="MANIFEST_INTEGRITY_COMPROMISED",
            )

        return ContextManifest(
            schema_version=data["schema_version"],
            work_id=data["work_id"],
            project_id=data["project_id"],
            phase_id=data["phase_id"],
            task_id=data["task_id"],
            execution_id=data["execution_id"],
            generation=data.get("generation", 1),
            worktree=data["worktree"],
            authority=data["authority"],
            scope=data["scope"],
            lease=data["lease"],
            integrity=data["integrity"],
            raw_dict=data,
        )

    resolve = load_and_validate

    def persist_manifest(self, conn, manifest: Any) -> str:
        """Persist sealed context manifest to harness.work_context_manifests."""
        if isinstance(manifest, ContextManifest):
            work_id = manifest.work_id
            generation = manifest.generation
            raw_dict = manifest.raw_dict
            manifest_sha256 = manifest.integrity.get("manifest_sha256") or self.compute_manifest_sha256(raw_dict)
        elif isinstance(manifest, dict):
            work_id = manifest["work_id"]
            generation = manifest.get("generation", 1)
            raw_dict = manifest
            manifest_sha256 = manifest.get("integrity", {}).get("manifest_sha256") or self.compute_manifest_sha256(raw_dict)
        else:
            raise ValueError(f"Unsupported manifest type: {type(manifest)}")

        manifest_json = json.dumps(raw_dict)
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO harness.work_context_manifests (
                    work_id, manifest_sha256, manifest_content, generation
                ) VALUES (%s, %s, %s::jsonb, %s)
                ON CONFLICT (work_id, generation) DO UPDATE SET
                    manifest_sha256 = EXCLUDED.manifest_sha256,
                    manifest_content = EXCLUDED.manifest_content,
                    created_at = clock_timestamp()
                RETURNING manifest_id;
                """,
                (work_id, manifest_sha256, manifest_json, generation),
            )
            row = cur.fetchone()
            return str(row[0])

    def load_from_db(self, conn, work_id: str, generation: Optional[int] = None) -> ContextManifest:
        """Load context manifest from DB, validate schema and RFC 8785 hash."""
        with conn.cursor() as cur:
            if generation is not None:
                cur.execute(
                    """
                    SELECT manifest_content, manifest_sha256, generation
                    FROM harness.work_context_manifests
                    WHERE work_id = %s AND generation = %s;
                    """,
                    (work_id, generation),
                )
            else:
                cur.execute(
                    """
                    SELECT manifest_content, manifest_sha256, generation
                    FROM harness.work_context_manifests
                    WHERE work_id = %s
                    ORDER BY generation DESC
                    LIMIT 1;
                    """,
                    (work_id,),
                )
            row = cur.fetchone()
            if not row:
                raise FileNotFoundError(f"Context manifest not found in database for work_id='{work_id}'.")
            data = row[0]
            if isinstance(data, str):
                data = json.loads(data)

            # JSON Schema Validation
            schema = self._load_schema()
            try:
                jsonschema.validate(instance=data, schema=schema)
            except jsonschema.ValidationError as e:
                raise PolicyViolationError(f"Context manifest schema validation failed: {e.message}") from e

            # Opaque Work Identity Check
            work_id_val = data.get("work_id", "")
            if not OPAQUE_WORK_ID_PATTERN.match(work_id_val):
                raise PolicyViolationError(
                    f"Work ID '{work_id_val}' does not match required opaque token format.",
                    code="INVALID_OPAQUE_WORK_ID",
                )

            # RFC 8785 Hash Verification
            integrity = data.get("integrity", {})
            recorded_hash = integrity.get("manifest_sha256")
            computed_hash = self.compute_manifest_sha256(data)
            if recorded_hash != computed_hash:
                raise ManifestIntegrityCompromisedError(
                    f"MANIFEST_INTEGRITY_COMPROMISED: Database manifest hash '{recorded_hash}' does not match computed RFC 8785 hash '{computed_hash}'.",
                    code="MANIFEST_INTEGRITY_COMPROMISED",
                )

            return ContextManifest(
                schema_version=data["schema_version"],
                work_id=data["work_id"],
                project_id=data["project_id"],
                phase_id=data["phase_id"],
                task_id=data["task_id"],
                execution_id=data["execution_id"],
                generation=data.get("generation", 1),
                worktree=data["worktree"],
                authority=data["authority"],
                scope=data["scope"],
                lease=data["lease"],
                integrity=data["integrity"],
                raw_dict=data,
            )
