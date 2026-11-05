import hashlib
import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
from nautilus_harness_runtime.git_service import matches_path_pattern, normalize_repo_path
from nautilus_harness_runtime.models.change_assurance import GateFinding

logger = logging.getLogger("harness.runtime.conditional_db_preflight_verifier")

# Patterns indicating database impact
DB_IMPACT_PATH_PATTERNS = [
    "sql/migrations/**",
    "sql/clean_baseline/**",
    "sql/database_contract.yaml",
    "database/**",
    "harness/migrations/**",
]


class ConditionalDBPreflightVerifier:
    """Conditional Database Preflight Verifier (WP-CAH1 / CAH1-03 / GAP-10).

    Rules:
      1. If db_impact is 'NONE', verify no DB-impact paths were modified.
         If clean, allows offline execution without connecting to PostgreSQL.
         If DB paths are modified, fails closed with UNEXPECTED_DB_IMPACT_DETECTED.
      2. If db_impact is not 'NONE' (e.g. POSTGRES, TIMESCALE, SQLSERVER, BOTH, MIGRATION):
         Perform a read-only metadata probe and verify migration_attestation.json when
         run_dir or SQL migration files are present.
    """

    def __init__(self, root_dir: Path, db_probe_fn: Optional[Any] = None):
        self.root_dir = Path(root_dir)
        self.db_probe_fn = db_probe_fn

    def _matches_db_patterns(self, rel_path: str) -> bool:
        norm_path = rel_path.replace("\\", "/")
        if norm_path.endswith(".sql") and "migration" in norm_path.lower():
            return True
        for pat in DB_IMPACT_PATH_PATTERNS:
            if matches_path_pattern(norm_path, pat):
                return True
        return False

    def verify(
        self,
        db_impact: str = "NONE",
        changed_files: Optional[List[str]] = None,
        db_connection_params: Optional[Dict[str, Any]] = None,
        preflight_Ran: Optional[bool] = None,
        preflight_Passed: Optional[bool] = None,
        run_dir: Optional[Path] = None,
    ) -> GateFinding:
        normalized_impact = (db_impact or "NONE").upper()
        files = changed_files or []

        # Step 1: Detect if any changed file implies DB impact
        detected_db_files = [f for f in files if self._matches_db_patterns(f)]

        if normalized_impact == "NONE":
            if detected_db_files:
                return GateFinding(
                    gate_id="CONDITIONAL_DB_PREFLIGHT",
                    verdict="BLOCK",
                    reason="Task declared db_impact=NONE but changed files contain database schema/migration paths",
                    details={
                        "declared_db_impact": "NONE",
                        "conflicting_files": detected_db_files,
                        "remediation": "Update Task Contract to declare appropriate db_impact (POSTGRES, TIMESCALE, etc.)",
                    },
                )
            return GateFinding(
                gate_id="CONDITIONAL_DB_PREFLIGHT",
                verdict="PASS",
                reason="Task declared db_impact=NONE and zero database paths changed. Offline execution permitted.",
                details={"declared_db_impact": "NONE", "offline_permitted": True},
            )

        if preflight_Ran is False or preflight_Passed is False:
            return GateFinding(
                gate_id="CONDITIONAL_DB_PREFLIGHT",
                verdict="BLOCK",
                reason="Database preflight check did not run or failed",
                details={
                    "declared_db_impact": normalized_impact,
                    "preflight_Ran": preflight_Ran,
                    "preflight_Passed": preflight_Passed,
                },
            )

        # Step 2: If db_impact is active, run read-only preflight probe
        if self.db_probe_fn:
            try:
                probe_ok, probe_msg = self.db_probe_fn(db_connection_params)
                if not probe_ok:
                    return GateFinding(
                        gate_id="CONDITIONAL_DB_PREFLIGHT",
                        verdict="BLOCK",
                        reason=f"Database preflight check failed: {probe_msg}",
                        details={
                            "declared_db_impact": normalized_impact,
                            "probe_status": "FAILED",
                            "error": probe_msg,
                            "credential_mutation_prohibited": True,
                        },
                    )
            except (OSError, RuntimeError, ValueError) as ex:
                logger.warning("Database preflight probe raised exception: %s", ex)
                return GateFinding(
                    gate_id="CONDITIONAL_DB_PREFLIGHT",
                    verdict="BLOCK",
                    reason="Database preflight probe raised exception",
                    details={
                        "declared_db_impact": normalized_impact,
                        "probe_status": "ERROR",
                        "error": str(ex),
                        "credential_mutation_prohibited": True,
                    },
                )

        # Step 3: Verify migration_attestation.json when SQL migration files are modified or run_dir is provided
        if detected_db_files and run_dir is not None:
            attest_path = Path(run_dir) / "migration_attestation.json"
            if not attest_path.exists():
                return GateFinding(
                    gate_id="CONDITIONAL_DB_PREFLIGHT",
                    rule_id="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED",
                    verdict="BLOCK",
                    reason=f"MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED: Missing {attest_path.name} for database migration changes",
                    details={
                        "declared_db_impact": normalized_impact,
                        "detected_db_files": detected_db_files,
                    },
                )
            try:
                attest = json.loads(attest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as err:
                logger.warning("Failed to parse migration_attestation.json: %s", err)
                return GateFinding(
                    gate_id="CONDITIONAL_DB_PREFLIGHT",
                    rule_id="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED",
                    verdict="BLOCK",
                    reason=f"MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED: Corrupt migration_attestation.json: {err}",
                    details={"declared_db_impact": normalized_impact},
                )
            if (
                int(attest.get("ddl_statements_parsed", 0)) <= 0
                or attest.get("idempotency_verified") is not True
                or not attest.get("target_objects_verified")
            ):
                return GateFinding(
                    gate_id="CONDITIONAL_DB_PREFLIGHT",
                    rule_id="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED",
                    verdict="BLOCK",
                    reason="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED: Incomplete migration_attestation.json fields",
                    details={"attestation": attest},
                )
            sql_disk = self.root_dir / normalize_repo_path(detected_db_files[0])
            if sql_disk.exists():
                actual_sha = hashlib.sha256(sql_disk.read_bytes()).hexdigest().lower()
                if str(attest.get("migration_file_sha256", "")).strip().lower() != actual_sha:
                    return GateFinding(
                        gate_id="CONDITIONAL_DB_PREFLIGHT",
                        rule_id="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED",
                        verdict="BLOCK",
                        reason="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED: migration_file_sha256 mismatch",
                        details={"expected_sha256": actual_sha},
                    )

        return GateFinding(
            gate_id="CONDITIONAL_DB_PREFLIGHT",
            verdict="PASS",
            reason=f"Database preflight passed for db_impact={normalized_impact}",
            details={"declared_db_impact": normalized_impact, "db_files_count": len(detected_db_files)},
        )
