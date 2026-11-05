"""
nautilus_harness_runtime.application.preflight_service

Preflight specification verifier for task lifecycle eligibility.
Evaluates task contract integrity, command manifest validity, runtime release matching,
database connectivity, and SQLite projection freshness prior to mutations.
"""

from pathlib import Path
import hashlib
import json
import os
import re
from typing import Optional, Any, Tuple


def mask_dsn(dsn: str) -> str:
    """Mask credential literal in database DSN for secure logging and reports."""
    if not dsn:
        return "unconfigured"
    return re.sub(r"://([^:@\s]+):([^@\s]+)@", r"://\1:***@", dsn)


class PreflightService:
    def __init__(self, root_dir: Optional[Path] = None, repository: Optional[Any] = None):
        self.root_dir = (root_dir or Path.cwd()).resolve()
        if repository is not None:
            self.repo = repository
        else:
            from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
            self.repo = HarnessRepository(self.root_dir)

    def _resolve_contract_and_manifest(
        self, task_id: str, selected_run_id: Optional[str]
    ) -> Tuple[str, str, Optional[Path], Optional[Path]]:
        """Resolve task_contract.json and command_manifest.yaml paths and compute sha256 hashes."""
        contract_path: Optional[Path] = None
        manifest_path: Optional[Path] = None

        candidate_dirs = [
            self.root_dir / "phase_packages" / task_id / "v1.0.0",
            self.root_dir / "phase_packages" / task_id,
        ]
        if selected_run_id:
            candidate_dirs.append(self.root_dir / "reports" / task_id / selected_run_id)
        candidate_dirs.append(self.root_dir / "reports" / task_id)

        for cd in candidate_dirs:
            if not cd.exists():
                continue
            if not contract_path:
                try:
                    from nautilus_harness_runtime.application.prepare_service import resolve_task_contract_path
                    cp = resolve_task_contract_path(cd)
                    if cp and cp.is_file():
                        contract_path = cp
                except Exception:
                    pass

                if not contract_path:
                    for fname in ("task_contract.json", "task_contract.yaml", "task_contract.yml"):
                        cp = cd / fname
                        if cp.is_file():
                            contract_path = cp
                            break

            if not manifest_path:
                for fname in ("command_manifest.yaml", "command_manifest.yml", "command_manifest.json"):
                    mp = cd / fname
                    if mp.is_file():
                        manifest_path = mp
                        break

            if contract_path and manifest_path:
                break

        contract_sha = hashlib.sha256(contract_path.read_bytes()).hexdigest() if contract_path else ""
        manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest() if manifest_path else ""
        return contract_sha, manifest_sha, contract_path, manifest_path

    def _resolve_runtime_release(self) -> Tuple[str, str, str]:
        """Resolve active runtime release, binary sha256, and release manifest sha256."""
        release_id = "NHR-1.3.20"
        try:
            if hasattr(self.repo, "get_active_runtime_release_id"):
                resolved_id = self.repo.get_active_runtime_release_id()
                if resolved_id:
                    release_id = resolved_id
        except Exception:
            pass

        binary_sha256 = ""
        release_manifest_sha256 = ""
        manifest_rel_path: Optional[str] = None

        registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
        if registry_path.exists():
            try:
                import yaml
                with open(registry_path, "r", encoding="utf-8") as f:
                    reg = yaml.safe_load(f) or {}
                active_from_reg = reg.get("active_runtime")
                if active_from_reg:
                    release_id = str(active_from_reg)
                for rel in reg.get("runtime_releases", []):
                    if rel.get("release_id") == release_id:
                        manifest_rel_path = rel.get("manifest_path")
                        release_manifest_sha256 = rel.get("manifest_sha256", "")
                        break
            except Exception:
                pass

        if not manifest_rel_path:
            manifest_rel_path = f"bin/releases/{release_id}/runtime_manifest.json"

        manifest_file = self.root_dir / manifest_rel_path
        if manifest_file.exists():
            try:
                manifest_bytes = manifest_file.read_bytes()
                release_manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
                manifest_data = json.loads(manifest_bytes.decode("utf-8"))
                binary_sha256 = manifest_data.get("binary_sha256", "")
                bin_rel_path = manifest_data.get("binary_path")
                if bin_rel_path:
                    bin_file = self.root_dir / bin_rel_path
                    if bin_file.exists():
                        binary_sha256 = hashlib.sha256(bin_file.read_bytes()).hexdigest()
            except Exception:
                pass

        return release_id, binary_sha256, release_manifest_sha256

    def _resolve_database_profile(self) -> str:
        """Resolve masked database profile URI."""
        try:
            from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
            dsn = resolve_harness_runtime_dsn()
            return mask_dsn(dsn)
        except Exception:
            dsn = os.environ.get("HARNESS_RUNTIME_DB_URL") or os.environ.get("HARNESS_DB_URL") or ""
            return mask_dsn(dsn)

    def _check_db_connection(self) -> bool:
        """Check PostgreSQL database connectivity."""
        try:
            if hasattr(self.repo, "_get_pg_conn"):
                conn = self.repo._get_pg_conn()
                if conn is None:
                    return False
                try:
                    conn.close()
                except Exception:
                    pass
                return True
        except Exception:
            return False
        return False

    def _check_projection_freshness(self) -> Tuple[bool, list[str]]:
        """Check SQLite projection freshness against PostgreSQL event store."""
        try:
            from nautilus_harness_runtime.sqlite_projection import (
                SQLiteProjectionSynchronizer,
                resolve_harness_runtime_dsn,
            )
            sqlite_path = self.root_dir / "harness.db"
            runtime_dsn = resolve_harness_runtime_dsn()
            syncer = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn)
            freshness = syncer.check_projection_freshness()
            return freshness.get("fresh", False), freshness.get("issues", [])
        except Exception as e:
            return False, [str(e)]

    def check_preflight(self, task_id: str, operation: str) -> dict:
        """Execute preflight verifications and determine operation eligibility."""
        missing_prerequisites: list[str] = []

        # 1. Operational Prohibitions & Task ID validation
        if not task_id:
            missing_prerequisites.append("TASK_ID_REQUIRED")
        elif "INCIDENT" in task_id and task_id.startswith("TASK-WP"):
            missing_prerequisites.append("PROHIBITED_INCIDENT_IDENTIFIER")

        valid_operations = ("prepare", "execute", "verify", "status", "close")
        if operation not in valid_operations:
            missing_prerequisites.append(f"INVALID_OPERATION: {operation}")

        # 2. Selected Run ID resolution
        selected_run_id: Optional[str] = None
        if task_id:
            from nautilus_harness_runtime.application.active_run_resolver import resolve_active_run_id
            selected_run_id = resolve_active_run_id(self.root_dir, task_id)
            if not selected_run_id:
                reports_task_dir = self.root_dir / "reports" / task_id
                if reports_task_dir.exists():
                    runs = sorted(
                        [d.name for d in reports_task_dir.iterdir() if d.is_dir() and d.name.startswith("run_")],
                    )
                    if runs:
                        selected_run_id = runs[-1]

        # 3. Task Contract & Command Manifest verification
        contract_sha, manifest_sha, contract_path, manifest_path = self._resolve_contract_and_manifest(
            task_id, selected_run_id
        )
        if not contract_path:
            missing_prerequisites.append("MISSING_TASK_CONTRACT")
        if not manifest_path:
            missing_prerequisites.append("MISSING_COMMAND_MANIFEST")

        # 4. Runtime Release & Binary verification
        runtime_release_id, binary_sha256, release_manifest_sha256 = self._resolve_runtime_release()
        if not runtime_release_id:
            missing_prerequisites.append("MISSING_RUNTIME_RELEASE")
        if not release_manifest_sha256:
            missing_prerequisites.append("MISSING_RELEASE_MANIFEST")
        if not binary_sha256:
            missing_prerequisites.append("MISSING_RUNTIME_BINARY")

        # 5. Database connectivity & SQLite projection freshness
        database_profile = self._resolve_database_profile()
        if not self._check_db_connection():
            missing_prerequisites.append("POSTGRES_CONNECTION_FAILED")
        else:
            fresh, issues = self._check_projection_freshness()
            if not fresh:
                missing_prerequisites.append(
                    f"SQLITE_PROJECTION_STALE: {', '.join(issues) if issues else 'stale projection'}"
                )

        # 6. Operation-specific prerequisites
        if operation in ("execute", "verify", "close"):
            if not selected_run_id:
                missing_prerequisites.append("ACTIVE_RUN_REQUIRED")
            else:
                prep_receipt = self.root_dir / "reports" / task_id / selected_run_id / "prepare_receipt.json"
                if not prep_receipt.exists():
                    missing_prerequisites.append("MISSING_PREPARE_RECEIPT")

        # 7. Final eligibility evaluation
        operation_eligibility = "ELIGIBLE" if len(missing_prerequisites) == 0 else "BLOCKED"

        return {
            "task_id": task_id,
            "selected_run_id": selected_run_id,
            "task_contract_sha256": contract_sha,
            "command_manifest_sha256": manifest_sha,
            "runtime_release_id": runtime_release_id,
            "binary_sha256": binary_sha256,
            "release_manifest_sha256": release_manifest_sha256,
            "database_profile": database_profile,
            "operation_eligibility": operation_eligibility,
            "missing_prerequisites": missing_prerequisites,
        }
