import hashlib
import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional, Set
import yaml
import jsonschema
from nautilus_harness_runtime.git_service import matches_path_pattern, normalize_repo_path
from nautilus_harness_runtime.models.change_assurance import GateFinding

logger = logging.getLogger("harness.runtime.architecture_domain_verifier")


class ArchitectureDomainVerifier:
    """Architecture Domain SSoT & Cross-Domain Escalation Verifier (WP-CAH1 / CAH1-04 / GAP-10).

    Responsibilities:
      1. Validate harness/config/architecture_domains.yaml against its JSON Schema.
      2. Ensure all changed files under protected_roots match at least one declared domain.
      3. Flag unowned or ambiguous paths with UNKNOWN_ARCHITECTURE_DOMAIN.
      4. Enforce cross-domain escalation (CROSS_DOMAIN_IMPACT_ESCALATION_REQUIRED) when
         changed files or d=1 callers cross outside authorized_domains without owner approval.
      5. Enforce migration attestation (MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED) when
         database/migration files or db_impact != 'NONE' are present.
    """

    def __init__(self, root_dir: Path, config_path: Optional[Path] = None):
        self.root_dir = Path(root_dir)
        if config_path:
            self.config_path = config_path
        else:
            from nautilus_harness_runtime.execution_service import resolve_architecture_domains_path
            try:
                self.config_path = resolve_architecture_domains_path(self.root_dir)
            except (OSError, RuntimeError, ValueError) as err:
                logger.warning("Fallback to default architecture_domains.yaml path: %s", err)
                self.config_path = self.root_dir / "harness" / "config" / "architecture_domains.yaml"
        self.schema_path = self.root_dir / "harness" / "schemas" / "architecture_domains.schema.json"

    def load_and_validate_config(self) -> Dict[str, Any]:
        if not self.config_path.exists():
            raise FileNotFoundError(f"Architecture domains config missing: {self.config_path}")

        with open(self.config_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if self.schema_path.exists():
            with open(self.schema_path, "r", encoding="utf-8") as f:
                schema = json.load(f)
            jsonschema.validate(instance=data, schema=schema)

        return data

    def _is_under_protected_root(self, rel_path: str, protected_roots: List[str]) -> bool:
        norm_path = rel_path.replace("\\", "/")
        for root in protected_roots:
            if matches_path_pattern(norm_path, root):
                return True
        return False

    def _match_domains(self, rel_path: str, domains: List[Dict[str, Any]]) -> List[str]:
        norm_path = rel_path.replace("\\", "/")
        matched = []
        for domain in domains:
            domain_id = domain.get("id", "")
            for pattern in domain.get("include", []):
                if matches_path_pattern(norm_path, pattern):
                    matched.append(domain_id)
                    break
        return matched

    def _verify_migration_attestation(
        self,
        sql_files: List[str],
        run_dir: Optional[Path],
    ) -> Optional[GateFinding]:
        if run_dir is None:
            return GateFinding(
                gate_id="ARCHITECTURE_DOMAIN_SSOT",
                rule_id="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED",
                verdict="BLOCK",
                reason="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED: Database/migration impact detected but run_dir / migration_attestation.json was not provided",
                details={"sql_files": sql_files},
            )
        attest_path = Path(run_dir) / "migration_attestation.json"
        if not attest_path.exists():
            return GateFinding(
                gate_id="ARCHITECTURE_DOMAIN_SSOT",
                rule_id="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED",
                verdict="BLOCK",
                reason=f"MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED: Missing {attest_path.name} for database migration changes",
                details={"sql_files": sql_files, "expected_receipt": str(attest_path)},
            )
        try:
            attest = json.loads(attest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as err:
            logger.warning("Failed to parse migration_attestation.json: %s", err)
            return GateFinding(
                gate_id="ARCHITECTURE_DOMAIN_SSOT",
                rule_id="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED",
                verdict="BLOCK",
                reason=f"MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED: Invalid JSON in migration_attestation.json: {err}",
                details={"sql_files": sql_files},
            )

        ddl_count = int(attest.get("ddl_statements_parsed", 0))
        idempotent = attest.get("idempotency_verified") is True
        target_objs = attest.get("target_objects_verified")
        has_verified_objs = (
            isinstance(target_objs, dict)
            and len(target_objs) > 0
            and all(v == "VERIFIED" for v in target_objs.values())
        ) or (isinstance(target_objs, list) and len(target_objs) > 0)

        if ddl_count <= 0 or not idempotent or not has_verified_objs:
            return GateFinding(
                gate_id="ARCHITECTURE_DOMAIN_SSOT",
                rule_id="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED",
                verdict="BLOCK",
                reason="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED: migration_attestation.json failed structural validation (ddl_statements_parsed, idempotency_verified, or target_objects_verified)",
                details={"attestation": attest},
            )

        recorded_sha = str(attest.get("migration_file_sha256", "")).strip().lower()
        if sql_files:
            first_sql = self.root_dir / normalize_repo_path(sql_files[0])
            if first_sql.exists():
                actual_sha = hashlib.sha256(first_sql.read_bytes()).hexdigest().lower()
                if not recorded_sha or recorded_sha != actual_sha:
                    return GateFinding(
                        gate_id="ARCHITECTURE_DOMAIN_SSOT",
                        rule_id="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED",
                        verdict="BLOCK",
                        reason="MIGRATION_CLAIMED_WITHOUT_EVIDENCE_BLOCKED: migration_file_sha256 mismatch against SQL file on disk",
                        details={"expected_sha256": actual_sha, "recorded_sha256": recorded_sha},
                    )
        return None

    def verify(
        self,
        changed_files: List[str],
        authorized_domains: Optional[List[str]] = None,
        d1_caller_files: Optional[List[str]] = None,
        cross_domain_owner_approved: bool = False,
        db_impact: str = "NONE",
        run_dir: Optional[Path] = None,
    ) -> GateFinding:
        try:
            config = self.load_and_validate_config()
        except (OSError, ValueError, yaml.YAMLError, jsonschema.ValidationError) as ex:
            logger.warning("Architecture domains config validation error: %s", ex)
            return GateFinding(
                gate_id="ARCHITECTURE_DOMAIN_SSOT",
                verdict="BLOCK",
                reason=f"Architecture domains configuration error: {ex}",
                details={"error": str(ex)},
            )

        protected_roots = config.get("protected_roots", [])
        domains = config.get("domains", [])

        unowned_files = []
        domain_mapping: Dict[str, List[str]] = {}
        touched_canonical_domains: Set[str] = set()

        for rel_path in changed_files:
            norm_path = rel_path.replace("\\", "/")
            matched = self._match_domains(norm_path, domains)
            if matched:
                domain_mapping[norm_path] = matched
                for d_id in matched:
                    if d_id.startswith("DOMAIN_"):
                        touched_canonical_domains.add(d_id)
            elif self._is_under_protected_root(norm_path, protected_roots):
                unowned_files.append(norm_path)

        if unowned_files:
            return GateFinding(
                gate_id="ARCHITECTURE_DOMAIN_SSOT",
                verdict="BLOCK",
                reason=f"Found {len(unowned_files)} file(s) under protected roots with UNKNOWN_ARCHITECTURE_DOMAIN",
                details={
                    "unowned_files": unowned_files,
                    "remediation": "Assign path patterns to an existing domain or register a new domain in architecture_domains.yaml",
                },
            )

        # Cross-domain escalation check (GAP-10)
        caller_domains: Set[str] = set()
        for caller_file in d1_caller_files or []:
            norm_caller = caller_file.replace("\\", "/")
            for d_id in self._match_domains(norm_caller, domains):
                if d_id.startswith("DOMAIN_"):
                    caller_domains.add(d_id)

        if authorized_domains is not None:
            auth_set = set(authorized_domains)
            unauthorized = (touched_canonical_domains | caller_domains) - auth_set
            if unauthorized and not cross_domain_owner_approved:
                return GateFinding(
                    gate_id="ARCHITECTURE_DOMAIN_SSOT",
                    rule_id="CROSS_DOMAIN_IMPACT_ESCALATION_REQUIRED",
                    verdict="BLOCK",
                    reason=f"CROSS_DOMAIN_IMPACT_ESCALATION_REQUIRED: Changes or d=1 callers impact unauthorized architecture domains: {sorted(unauthorized)}",
                    details={
                        "authorized_domains": sorted(auth_set),
                        "touched_domains": sorted(touched_canonical_domains),
                        "caller_domains": sorted(caller_domains),
                        "unauthorized_domains": sorted(unauthorized),
                    },
                )

        # Migration attestation check (GAP-10)
        sql_migration_files = [
            f
            for f in changed_files
            if f.replace("\\", "/").endswith(".sql")
            or matches_path_pattern(f, "sql/**")
            or matches_path_pattern(f, "database/**")
        ]
        if (
            "DOMAIN_DATABASE_AND_MIGRATIONS" in touched_canonical_domains
            or sql_migration_files
            or (db_impact or "NONE").upper() != "NONE"
        ):
            if run_dir is not None or sql_migration_files:
                mig_finding = self._verify_migration_attestation(sql_migration_files, run_dir)
                if mig_finding is not None:
                    return mig_finding

        return GateFinding(
            gate_id="ARCHITECTURE_DOMAIN_SSOT",
            verdict="PASS",
            reason="All changed files under protected roots mapped to valid architecture domains",
            details={"domain_mapping": domain_mapping},
        )
