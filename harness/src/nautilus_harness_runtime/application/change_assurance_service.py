import hashlib
import json
import logging
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import jsonschema
import yaml

from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.git_service import GitService, is_runtime_transient
from nautilus_harness_runtime.models.change_assurance import (
    AssuranceManifest,
    GateFinding,
    SourceContextReceipt,
    TargetLockReceipt,
)

logger = logging.getLogger("harness.runtime.change_assurance_service")

GATE_ID_ALIASES: Dict[str, Set[str]] = {
    "INTRA_FILE_DUPLICATION": {"INTRA_FILE_DUPLICATION", "SEMANTIC_DUPLICATION", "DUPLICATE_DEFINITION"},
    "CROSS_FILE_DUPLICATION": {"CROSS_FILE_DUPLICATION", "SEMANTIC_DUPLICATION", "DUPLICATE_DEFINITION"},
    "CANONICAL_OWNER": {"CANONICAL_OWNER", "ARCHITECTURE_DOMAIN_SSOT", "CHANGE_TARGET_SCOPE"},
    "RUNTIME_PATH": {"RUNTIME_PATH", "RUNTIME_PATH_ISOLATION"},
    "SIDE_EFFECT_ORDER": {"SIDE_EFFECT_ORDER", "SIDE_EFFECT_ORDERING"},
    "FAILURE_INJECTION": {"FAILURE_INJECTION", "FAILURE_INJECTION_TEST_REQUIRED"},
    "MUTATION_ADEQUACY": {"MUTATION_ADEQUACY", "TEST_CHANGE_INTEGRITY"},
    "INDEPENDENT_VERIFIER": {"INDEPENDENT_VERIFIER", "DELIVERABLE_CONTENT_ATTESTATION"},
}


class ChangeAssuranceService:
    """Canonical Service orchestrating Code Change Assurance gates (WP9A.1 / GAP-01..GAP-04)."""

    def __init__(
        self,
        root_dir: Path,
        task_id: str = "UNKNOWN_TASK",
        run_id: str = "run_default",
        run_dir: Optional[Path] = None,
    ):
        self.root_dir = Path(root_dir)
        self.task_id = task_id
        self.run_id = run_id
        self.run_dir = Path(run_dir) if run_dir is not None else (self.root_dir / "reports" / task_id / run_id)

    def load_policy(self) -> Dict[str, Any]:
        policy_path = self.root_dir / "harness" / "config" / "change_assurance_policy.yaml"
        schema_path = self.root_dir / "harness" / "schemas" / "change_assurance_policy.schema.json"

        if not policy_path.exists():
            from nautilus_harness_runtime.resource_resolver import resolve_runtime_resource_path
            try:
                policy_path = resolve_runtime_resource_path("change_assurance_policy.yaml", self.root_dir)
            except (OSError, RuntimeError, ValueError) as err:
                logger.warning("Fallback to default policy structure: %s", err)

        if not policy_path.exists():
            return {
                "schema_version": "1",
                "risk_lanes": {
                    "tiny": {
                        "required_gates": [
                            "INDEX_FRESHNESS",
                            "DUPLICATE_DEFINITION",
                            "CHANGE_TARGET_SCOPE",
                            "INTRA_FILE_DUPLICATION",
                        ]
                    },
                    "normal": {
                        "inherits": "tiny",
                        "required_gates": [
                            "CANONICAL_OWNER",
                            "CROSS_FILE_DUPLICATION",
                            "TEST_CHANGE_INTEGRITY",
                            "RUNTIME_PATH",
                        ],
                    },
                    "high_risk": {
                        "inherits": "normal",
                        "required_gates": [
                            "SIDE_EFFECT_ORDER",
                            "FAILURE_INJECTION",
                            "MUTATION_ADEQUACY",
                            "INDEPENDENT_VERIFIER",
                        ],
                    },
                },
            }

        with open(policy_path, "r", encoding="utf-8") as f:
            policy_data = yaml.safe_load(f)

        if schema_path.exists():
            with open(schema_path, "r", encoding="utf-8") as f:
                schema_data = json.load(f)
            jsonschema.validate(instance=policy_data, schema=schema_data)

        return policy_data

    @staticmethod
    def _resolve_required_gates(policy_data: Dict[str, Any], risk_lane: str) -> List[str]:
        """Resolve inherited required_gates chain across risk lanes (GAP-03)."""
        lanes = (policy_data or {}).get("risk_lanes", {}) or {}
        visited: Set[str] = set()
        chain: List[str] = []
        curr = str(risk_lane or "normal")
        while curr and curr in lanes and curr not in visited:
            visited.add(curr)
            chain.append(curr)
            parent = lanes[curr].get("inherits")
            curr = str(parent) if parent else ""
        chain.reverse()
        resolved: List[str] = []
        for lane_name in chain:
            for g in lanes.get(lane_name, {}).get("required_gates", []) or []:
                if g not in resolved:
                    resolved.append(g)
        return resolved

    def load_contract(self, contract_path: Path) -> Dict[str, Any]:
        if not contract_path.exists():
            raise FileNotFoundError(f"Contract file missing: {contract_path}")

        with open(contract_path, "r", encoding="utf-8") as f:
            contract_data = json.load(f)

        schema_path = self.root_dir / "harness" / "schemas" / "change_assurance_contract.schema.json"
        if not schema_path.exists():
            try:
                from nautilus_harness_runtime.resource_resolver import resolve_runtime_resource_path
                schema_path = resolve_runtime_resource_path("change_assurance_contract.schema.json", self.root_dir)
            except (OSError, RuntimeError, ValueError) as err:
                logger.warning("Contract schema path not resolved: %s", err)
        if schema_path.exists():
            with open(schema_path, "r", encoding="utf-8") as f:
                schema_data = json.load(f)
            jsonschema.validate(instance=contract_data, schema=schema_data)

        return contract_data

    def before_work(self, contract_path: Path, baseline_git_sha: str) -> TargetLockReceipt:
        """Milestone A: Compute pre-work target lock binding all metadata (GAP-04)."""
        policy_data = self.load_policy()
        contract_data = self.load_contract(contract_path)

        policy_bytes = json.dumps(policy_data, sort_keys=True).encode("utf-8")
        policy_sha = hashlib.sha256(policy_bytes).hexdigest()

        contract_bytes = json.dumps(contract_data, sort_keys=True).encode("utf-8")
        contract_sha = hashlib.sha256(contract_bytes).hexdigest()

        from nautilus_harness_runtime.providers.knowledge_graph_provider import KnowledgeGraphProvider
        kg_provider = KnowledgeGraphProvider(self.root_dir)
        status = kg_provider.check_index_status()
        kg_index_sha = status.get("indexed_commit") or "UNINDEXED"

        receipt = TargetLockReceipt(
            task_id=self.task_id,
            run_id=self.run_id,
            risk_lane=contract_data.get("risk_lane", "normal"),
            baseline_git_sha=baseline_git_sha,
            gitnexus_index_sha=kg_index_sha,
            knowledge_graph_index_sha=kg_index_sha,
            policy_sha256=policy_sha,
            contract_sha256=contract_sha,
            allowed_files=contract_data.get("allowed_paths", []),
            allowed_symbols=contract_data.get("allowed_symbols", []),
            forbidden_paths=contract_data.get("forbidden_paths", []),
            canonical_owners=contract_data.get("canonical_owners", []),
            db_impact=contract_data.get("db_impact", "NONE"),
            declared_write_set=contract_data.get("declared_write_set", contract_data.get("allowed_paths", [])),
            ssot_impacts=contract_data.get("ssot_impacts", []),
            generated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

        self.run_dir.mkdir(parents=True, exist_ok=True)
        out_path = self.run_dir / "change_target_lock.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(receipt.to_dict(), f, indent=2)

        return receipt

    def record_source_context(
        self,
        impact_profile: Any,
        searched_queries: Optional[List[str]] = None,
        inspected_assets: Optional[List[str]] = None,
        reused_assets: Optional[List[str]] = None,
        new_asset_justifications: Optional[Dict[str, str]] = None,
        declared_write_set: Optional[List[str]] = None,
        ssot_impacts: Optional[List[str]] = None,
    ) -> Any:
        """Record pre-code source context discovery receipt (CAH1-01)."""
        receipt = SourceContextReceipt(
            task_id=self.task_id,
            run_id=self.run_id,
            impact_profile=impact_profile,
            searched_queries=searched_queries or [],
            inspected_assets=inspected_assets or [],
            reused_assets=reused_assets or [],
            new_asset_justifications=new_asset_justifications or {},
            declared_write_set=declared_write_set or [],
            ssot_impacts=ssot_impacts or [],
            generated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

        self.run_dir.mkdir(parents=True, exist_ok=True)
        out_path = self.run_dir / "source_context_receipt.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(receipt.to_dict(), f, indent=2)

        return receipt

    def after_work(
        self,
        contract_path: Optional[Path] = None,
        changed_files: Optional[List[str]] = None,
        new_files: Optional[List[str]] = None,
        deleted_files: Optional[List[str]] = None,
        task_id: Optional[str] = None,
        run_id: Optional[str] = None,
        run_dir: Optional[Path] = None,
    ) -> AssuranceManifest:
        """Milestone B & C: Execute verifiers and produce normalized manifest (GAP-01..GAP-04)."""
        eff_task_id = task_id or self.task_id
        eff_run_id = run_id or self.run_id
        eff_run_dir = Path(run_dir) if run_dir is not None else self.run_dir
        eff_run_dir.mkdir(parents=True, exist_ok=True)

        policy_data = self.load_policy()
        lock_path = eff_run_dir / "change_target_lock.json"
        lock_data: Dict[str, Any] = {}
        if lock_path.exists():
            try:
                lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as err:
                logger.warning("Failed to read change_target_lock.json: %s", err)

        contract_data: Dict[str, Any] = {}
        if contract_path is not None and Path(contract_path).exists():
            contract_data = self.load_contract(Path(contract_path))
        elif lock_data:
            contract_data = {
                "risk_lane": lock_data.get("risk_lane", "normal"),
                "allowed_paths": lock_data.get("allowed_paths", lock_data.get("allowed_files", [])),
                "forbidden_paths": lock_data.get("forbidden_paths", []),
                "db_impact": lock_data.get("db_impact", "NONE"),
                "waived_gates": lock_data.get("waived_gates", {}),
            }

        risk_lane = contract_data.get("risk_lane", lock_data.get("risk_lane", "normal"))
        allowed_paths = contract_data.get("allowed_paths", lock_data.get("allowed_paths", []))
        forbidden_paths = contract_data.get("forbidden_paths", lock_data.get("forbidden_paths", []))
        db_impact = contract_data.get("db_impact", lock_data.get("db_impact", "NONE"))
        new_asset_justifications = contract_data.get("new_asset_justifications", {})
        waived_gates: Dict[str, str] = dict(
            contract_data.get("waived_gates") or lock_data.get("waived_gates") or {}
        )

        policy_sha = hashlib.sha256(json.dumps(policy_data, sort_keys=True).encode("utf-8")).hexdigest()
        contract_sha = hashlib.sha256(json.dumps(contract_data, sort_keys=True).encode("utf-8")).hexdigest()

        # Resolve candidate diff (GAP-01)
        explicit_changed_files = changed_files is not None
        prepared_at_head = False
        if changed_files is None:
            base_commit = str(lock_data.get("baseline_git_sha") or "").strip()
            prep_path = eff_run_dir / "prepare_receipt.json"
            prep_status = ""
            if prep_path.exists():
                try:
                    prep_data = json.loads(prep_path.read_text(encoding="utf-8"))
                    if not base_commit:
                        base_commit = str(prep_data.get("git_commit") or "").strip()
                    prep_status = str(prep_data.get("status") or "").strip()
                except (OSError, json.JSONDecodeError) as err:
                    logger.warning("Failed to read prepare_receipt.json: %s", err)

            try:
                snap = GitService(self.root_dir).collect_candidate_diff(base_commit)
                changed_files = snap.changed_files
                new_files = snap.new_files
                deleted_files = snap.deleted_files
                if snap.base_commit == snap.head_commit and prep_status == "PREPARE_PASS":
                    prepared_at_head = True
            except PolicyViolationError as err:
                logger.warning("Candidate diff resolution failed in after_work: %s", err)
                block_manifest = AssuranceManifest(
                    task_id=eff_task_id,
                    run_id=eff_run_id,
                    risk_lane=risk_lane,
                    aggregate_verdict="BLOCK",
                    policy_sha256=policy_sha,
                    contract_sha256=contract_sha,
                    candidate_git_oid="unknown",
                    findings=[
                        GateFinding(
                            gate_id="CANDIDATE_DIFF_RESOLUTION",
                            rule_id="CANDIDATE_DIFF_RESOLUTION_FAILED",
                            verdict="BLOCK",
                            reason=str(err),
                        )
                    ],
                )
                out_path = eff_run_dir / "change_assurance_manifest.json"
                with open(out_path, "w", encoding="utf-8") as f:
                    json.dump(block_manifest.to_dict(), f, indent=2)
                return block_manifest

        changed_files = [f for f in (changed_files or []) if not is_runtime_transient(f)]
        new_files = [f for f in (new_files or []) if not is_runtime_transient(f)]
        deleted_files = [f for f in (deleted_files or []) if not is_runtime_transient(f)]

        effective_changed_files = sorted(set(changed_files + new_files))
        all_touched_paths = sorted(set(effective_changed_files + deleted_files))

        findings: List[GateFinding] = []

        # GAP-02: Non-empty candidate diff requirement (unless prepare was already locked at committed HEAD)
        if not all_touched_paths and (explicit_changed_files or not prepared_at_head):
            findings.append(
                GateFinding(
                    gate_id="CANDIDATE_DIFF_NON_EMPTY",
                    rule_id="EMPTY_CANDIDATE_DIFF",
                    verdict="BLOCK",
                    reason="EMPTY_CANDIDATE_DIFF: Zero touched files in candidate diff; cannot pass assurance on empty diff",
                )
            )

        # 0. Knowledge Graph Index Freshness (GAP-04)
        from nautilus_harness_runtime.providers.knowledge_graph_provider import KnowledgeGraphProvider
        kg_provider = KnowledgeGraphProvider(self.root_dir)
        freshness = kg_provider.verify_index_freshness(changed_files=effective_changed_files)
        has_index = (
            (self.root_dir / "graphify-out" / "graph.json").exists()
            or (self.root_dir / "graphify-out" / "meta.json").exists()
            or (self.root_dir / ".gitnexus").exists()
        )
        if freshness.get("fresh") or not has_index:
            findings.append(
                GateFinding(
                    gate_id="INDEX_FRESHNESS",
                    verdict="PASS",
                    reason="Knowledge Graph index is fresh or offline test mode active",
                    details=freshness,
                )
            )
        else:
            findings.append(
                GateFinding(
                    gate_id="INDEX_FRESHNESS",
                    verdict="BLOCK",
                    reason=f"Knowledge Graph index is stale ({freshness.get('status')}): stale_files={freshness.get('stale_files')}",
                    details=freshness,
                )
            )

        # 1. DuplicateDefinitionVerifier
        from nautilus_harness_runtime.verifiers.duplicate_definition_verifier import DuplicateDefinitionVerifier
        dup_verifier = DuplicateDefinitionVerifier(self.root_dir)
        findings.append(dup_verifier.verify(effective_changed_files))

        # 2. ChangeTargetVerifier (include deleted_files in all_touched_paths)
        from nautilus_harness_runtime.verifiers.change_target_verifier import ChangeTargetVerifier
        target_verifier = ChangeTargetVerifier(self.root_dir)
        findings.append(target_verifier.verify(all_touched_paths, allowed_paths, forbidden_paths))

        # 3. TestChangeVerifier
        from nautilus_harness_runtime.verifiers.test_change_verifier import TestChangeVerifier
        test_verifier = TestChangeVerifier(self.root_dir)
        findings.append(test_verifier.verify(effective_changed_files))

        # 4. RuntimePathVerifier
        from nautilus_harness_runtime.verifiers.runtime_path_verifier import RuntimePathVerifier
        path_verifier = RuntimePathVerifier(self.root_dir)
        findings.append(path_verifier.verify(effective_changed_files))

        # 5. Tiered AST Deduplication Verifier (CAH1-02)
        from nautilus_harness_runtime.verifiers.semantic_duplication_verifier import TieredASTDuplicateVerifier
        sem_verifier = TieredASTDuplicateVerifier(self.root_dir)
        findings.append(sem_verifier.verify(effective_changed_files))

        # 6. BranchSubsumptionVerifier
        from nautilus_harness_runtime.verifiers.branch_subsumption_verifier import BranchSubsumptionVerifier
        branch_verifier = BranchSubsumptionVerifier(self.root_dir)
        findings.append(branch_verifier.verify(effective_changed_files))

        # 7. SideEffectVerifier
        from nautilus_harness_runtime.verifiers.side_effect_verifier import SideEffectVerifier
        side_verifier = SideEffectVerifier(self.root_dir)
        findings.append(side_verifier.verify(effective_changed_files, risk_lane))

        # 8. ConditionalDBPreflightVerifier (CAH1-03)
        from nautilus_harness_runtime.verifiers.conditional_db_preflight_verifier import ConditionalDBPreflightVerifier
        db_verifier = ConditionalDBPreflightVerifier(self.root_dir)
        findings.append(
            db_verifier.verify(
                db_impact=db_impact,
                changed_files=all_touched_paths,
                run_dir=eff_run_dir,
            )
        )

        # 9. ArchitectureDomainVerifier (CAH1-04)
        from nautilus_harness_runtime.verifiers.architecture_domain_verifier import ArchitectureDomainVerifier
        arch_verifier = ArchitectureDomainVerifier(self.root_dir)
        findings.append(
            arch_verifier.verify(
                all_touched_paths,
                db_impact=db_impact,
                run_dir=eff_run_dir,
            )
        )

        # 10. DiffSSoTReconciliationVerifier (CAH1-05)
        from nautilus_harness_runtime.verifiers.diff_ssot_reconciliation_verifier import DiffSSoTReconciliationVerifier
        reconcile_verifier = DiffSSoTReconciliationVerifier(self.root_dir)
        findings.append(
            reconcile_verifier.verify(
                changed_files=all_touched_paths,
                new_files=new_files,
                allowed_files=allowed_paths,
                forbidden_paths=forbidden_paths,
                new_asset_justifications=new_asset_justifications,
                db_impact=db_impact,
            )
        )

        # 11. TraceabilityVerifier
        from nautilus_harness_runtime.verifiers.traceability_verifier import TraceabilityVerifier
        trace_verifier = TraceabilityVerifier(self.root_dir)
        findings.append(trace_verifier.verify(all_touched_paths))

        # 12. FailureInjectionVerifier
        from nautilus_harness_runtime.verifiers.failure_injection_verifier import FailureInjectionVerifier
        fail_verifier = FailureInjectionVerifier(self.root_dir)
        findings.append(
            fail_verifier.verify(
                risk_lane=risk_lane,
                changed_files=effective_changed_files,
                task_id=eff_task_id,
            )
        )

        # 13. DeliverableContentVerifier (GAP-06)
        from nautilus_harness_runtime.verifiers.deliverable_content_verifier import DeliverableContentVerifier
        deliv_verifier = DeliverableContentVerifier(self.root_dir)
        findings.append(
            deliv_verifier.verify(
                changed_files=effective_changed_files,
                required_deliverables=contract_data.get("required_deliverables"),
            )
        )

        # Apply explicit waivers while preserving WAIVED verdict (GAP-03)
        normalized_findings: List[GateFinding] = []
        for f in findings:
            if f.gate_id in waived_gates and f.verdict != "BLOCK":
                normalized_findings.append(
                    GateFinding(
                        gate_id=f.gate_id,
                        verdict="WAIVED",
                        reason=f"Waived: {waived_gates[f.gate_id]}",
                        rule_id=f.rule_id,
                        details=f.details,
                    )
                )
            elif f.gate_id in waived_gates and f.verdict == "BLOCK":
                normalized_findings.append(
                    GateFinding(
                        gate_id=f.gate_id,
                        verdict="WAIVED",
                        reason=f"Waived: {waived_gates[f.gate_id]} (original: {f.reason})",
                        rule_id=f.rule_id,
                        details=f.details,
                    )
                )
            else:
                normalized_findings.append(f)
        findings = normalized_findings

        # Enforce policy required_gates presence (GAP-03)
        required_gates = self._resolve_required_gates(policy_data, risk_lane)
        emitted_gate_ids = {f.gate_id for f in findings}
        for req_gate in required_gates:
            acceptable_ids = GATE_ID_ALIASES.get(req_gate, {req_gate})
            if not (emitted_gate_ids & acceptable_ids):
                findings.append(
                    GateFinding(
                        gate_id=req_gate,
                        rule_id="MISSING_REQUIRED_GATE",
                        verdict="BLOCK",
                        reason=f"MISSING_REQUIRED_GATE: Required gate '{req_gate}' for risk_lane '{risk_lane}' did not emit a finding",
                    )
                )

        has_block = any(
            f.verdict in ("BLOCK", "FAIL", "ERROR", "MISSING") for f in findings
        )
        aggregate_verdict = "BLOCK" if has_block or not findings else "PASS"

        candidate_oid = "unknown"
        try:
            res = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(self.root_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                candidate_oid = res.stdout.strip()
        except (OSError, subprocess.SubprocessError) as err:
            logger.warning("Failed to resolve HEAD in after_work: %s", err)

        manifest = AssuranceManifest(
            task_id=eff_task_id,
            run_id=eff_run_id,
            risk_lane=risk_lane,
            aggregate_verdict=aggregate_verdict,
            policy_sha256=policy_sha,
            contract_sha256=contract_sha,
            candidate_git_oid=candidate_oid,
            findings=findings,
        )

        out_path = eff_run_dir / "change_assurance_manifest.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(manifest.to_dict(), f, indent=2)

        return manifest

    def verify(self, manifest_path: Path) -> bool:
        """Milestone C: Read manifest aggregate verdict."""
        if not manifest_path.exists():
            return False
        with open(manifest_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("aggregate_verdict") == "PASS"
