import json
import logging
import re
from pathlib import Path
from typing import List, Optional
import yaml
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.git_service import GitService, is_runtime_transient

logger = logging.getLogger("harness.runtime.documentation_impact_service")

SQL_LINE_COMMENT_RE = re.compile(r"--[^\r\n]*")
SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
SQL_SCHEMA_DDL_RE = re.compile(
    r"\b(?:CREATE|ALTER|DROP)\s+(?:OR\s+REPLACE\s+)?(?:TEMP\s+|TEMPORARY\s+|UNLOGGED\s+|MATERIALIZED\s+)?"
    r"(?:TABLE|INDEX|VIEW|SCHEMA|TYPE|SEQUENCE|EXTENSION|FUNCTION|PROCEDURE|TRIGGER)\b",
    re.IGNORECASE,
)
SQL_PERM_DDL_RE = re.compile(
    r"\b(?:GRANT|REVOKE)\b|\b(?:CREATE|ALTER|DROP)\s+ROLE\b",
    re.IGNORECASE,
)


def _strip_sql_comments(sql_text: str) -> str:
    no_block = SQL_BLOCK_COMMENT_RE.sub(" ", sql_text)
    return SQL_LINE_COMMENT_RE.sub(" ", no_block)


class DocumentationImpactService:
    def __init__(self, root_dir: Path):
        self.root_dir = Path(root_dir)

    def detect_and_validate_impacts(
        self,
        task_id: str,
        run_dir: Path,
        changed_files: Optional[List[str]] = None,
    ) -> None:
        git_service = GitService(self.root_dir)

        if changed_files is None:
            base_commit = ""
            prep_path = Path(run_dir) / "prepare_receipt.json"
            if prep_path.exists():
                try:
                    prep_data = json.loads(prep_path.read_text(encoding="utf-8"))
                    base_commit = str(prep_data.get("git_commit") or "").strip()
                except (OSError, json.JSONDecodeError) as err:
                    logger.warning("Failed to parse prepare_receipt.json in DocumentationImpactService: %s", err)

            if base_commit:
                snap = git_service.collect_candidate_diff(base_commit)
                changed_files = snap.all_touched_paths
            else:
                code, out, err = git_service.run_git(["status", "--porcelain"])
                if code != 0:
                    raise PolicyViolationError(f"Failed to check git status: {err}")
                changed_files = []
                for line in out.splitlines():
                    if len(line) > 3 and not line.startswith("!!"):
                        filepath = line[3:].strip().replace("\\", "/")
                        if not is_runtime_transient(filepath):
                            changed_files.append(filepath)

        changed_files = [
            f.replace("\\", "/")
            for f in (changed_files or [])
            if not is_runtime_transient(f)
        ]

        observed = {
            "database_schema": False,
            "database_permissions": False,
            "runtime_architecture": False,
            "deployment": False,
            "operations": False,
            "api_contract": False,
        }

        sot_updates = {
            "database_schema": False,
            "database_permissions": False,
            "runtime_architecture": False,
            "deployment": False,
            "operations": False,
            "api_contract": False,
        }

        for f in changed_files:
            if f.startswith("sql/migrations/"):
                observed["database_schema"] = True
            if f.startswith("sql/permissions/"):
                observed["database_permissions"] = True

            # GAP-09: Inspect .sql file contents for DDL statements after stripping SQL comments
            if f.endswith(".sql"):
                sql_disk = self.root_dir / f
                if sql_disk.exists() and sql_disk.is_file():
                    try:
                        sql_raw = sql_disk.read_text(encoding="utf-8", errors="replace")
                        cleaned_sql = _strip_sql_comments(sql_raw)
                        if SQL_SCHEMA_DDL_RE.search(cleaned_sql):
                            observed["database_schema"] = True
                        if SQL_PERM_DDL_RE.search(cleaned_sql):
                            observed["database_permissions"] = True
                    except OSError as err:
                        logger.warning("Failed to read SQL file %s: %s", f, err)

            if f.startswith(("harness/src/", "src/")) and f.endswith(".py"):
                observed["runtime_architecture"] = True

            if f.startswith(("docker-compose", "scripts/deploy/")) or f.endswith((".service", ".env.example")):
                observed["deployment"] = True

            if f.startswith(("schemas/", "contracts/", "api/")) and f.endswith(".json"):
                observed["api_contract"] = True

            if f.startswith("docs/data-catalog/tables/"):
                sot_updates["database_schema"] = True
            if f.startswith("docs/data-catalog/access-control/"):
                sot_updates["database_permissions"] = True
            if f.startswith("docs/architecture/canonical/"):
                sot_updates["runtime_architecture"] = True
            if f.startswith("docs/deployment/"):
                sot_updates["deployment"] = True
            if f.startswith("docs/operations/"):
                sot_updates["operations"] = True
            if (f.startswith("docs/Specs/") or f.startswith("docs/specs/")) and "__SPEC.md" in f:
                sot_updates["api_contract"] = True

        doc_contract_path = self.root_dir / "phase_packages" / task_id / "v1.0.0" / "documentation_contract.yaml"
        if not doc_contract_path.exists():
            return

        with open(doc_contract_path, "r", encoding="utf-8") as f:
            doc_contract = yaml.safe_load(f) or {}

        declared = doc_contract.get("declared_impacts", {})

        errors = []
        if observed["database_schema"] and not sot_updates["database_schema"]:
            errors.append(
                "DATABASE_SOURCE_OF_TRUTH_UPDATE_REQUIRED: DB schema changes detected but docs/data-catalog/tables/ not updated."
            )

        if observed["database_permissions"] and not sot_updates["database_permissions"]:
            errors.append(
                "DATABASE_ACCESS_CONTROL_UPDATE_REQUIRED: DB permission changes detected but docs/data-catalog/access-control/ not updated."
            )

        if observed["runtime_architecture"] and not sot_updates["runtime_architecture"]:
            errors.append(
                "ARCHITECTURE_SOURCE_OF_TRUTH_UPDATE_REQUIRED: Runtime code changes detected but docs/architecture/canonical/ not updated."
            )

        if observed["deployment"] and not sot_updates["deployment"]:
            errors.append(
                "DEPLOYMENT_DOCUMENTATION_UPDATE_REQUIRED: Deployment changes detected but docs/deployment/ not updated."
            )

        for k, v in observed.items():
            if v and not declared.get(k):
                errors.append(
                    f"UNDECLARED_IMPACT_MUTATION: Impact '{k}' was observed but not declared in documentation_contract.yaml."
                )

        if errors:
            raise PolicyViolationError("\n".join(errors), "DOCUMENTATION_GATE_VIOLATION")

        report_path = Path(run_dir) / "observed_impact_report.json"
        report_data = {
            "task_id": task_id,
            "observed_impacts": observed,
            "sot_updates_detected": sot_updates,
            "files_analyzed": changed_files,
        }
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2)
