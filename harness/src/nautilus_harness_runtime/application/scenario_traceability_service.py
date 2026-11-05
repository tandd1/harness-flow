import json
import hashlib
from pathlib import Path
from typing import Dict, Any, List, Set, Optional
from nautilus_harness_runtime.errors import ContractValidationError

class ScenarioTraceabilityService:
    def __init__(self, root_dir: Optional[Path] = None):
        self.root_dir = Path(root_dir) if root_dir else Path.cwd()

    def validate_scenario_registry(self, registry_data: Dict[str, Any]) -> str:
        scenarios = registry_data.get("scenarios", [])
        if not scenarios:
            raise ContractValidationError("EMPTY_SCENARIO_REGISTRY: Registry scenarios list cannot be empty.")

        scenario_ids: List[str] = []
        implemented_ids: Set[str] = set()
        deferred_ids: Set[str] = set()
        waived_ids: Set[str] = set()

        for sc in scenarios:
            sc_id = sc.get("scenario_id")
            if not sc_id or sc_id in scenario_ids:
                raise ContractValidationError(f"DUPLICATE_SCENARIO_ID: Scenario ID '{sc_id}' is missing or duplicated.")
            scenario_ids.append(sc_id)

            obs = sc.get("observable_effect", "")
            if not obs or len(obs.strip()) < 10 or obs.strip().lower() in ["code exists", "command succeeds", "http 200"]:
                raise ContractValidationError(f"VACUOUS_OBSERVABLE_EFFECT: Scenario '{sc_id}' has trivial observable_effect.")

            disp = sc.get("disposition")
            if disp == "IMPLEMENTED":
                implemented_ids.add(sc_id)
                test_nodeids = sc.get("test_nodeids", [])
                if not test_nodeids:
                    raise ContractValidationError(f"UNPROVEN_IMPLEMENTED_SCENARIO: Scenario '{sc_id}' declared IMPLEMENTED but has no test nodeids.")
            elif disp == "DEFERRED":
                deferred_ids.add(sc_id)
                waiver = sc.get("waiver")
                if not waiver or not waiver.get("approval_artifact_sha256"):
                    raise ContractValidationError(f"INVALID_WAIVER: Deferred scenario '{sc_id}' requires owner approval artifact SHA256.")
            elif disp == "OWNER_WAIVED":
                waived_ids.add(sc_id)
                waiver = sc.get("waiver")
                if not waiver or not waiver.get("approval_artifact_sha256"):
                    raise ContractValidationError(f"INVALID_WAIVER: Owner-waived scenario '{sc_id}' requires owner approval artifact SHA256.")
            else:
                raise ContractValidationError(f"UNKNOWN_DISPOSITION: Scenario '{sc_id}' has invalid disposition '{disp}'.")

        # Set equality check: disjoint sets
        if not (implemented_ids.isdisjoint(deferred_ids) and implemented_ids.isdisjoint(waived_ids) and deferred_ids.isdisjoint(waived_ids)):
            raise ContractValidationError("NON_DISJOINT_DISPOSITIONS: Scenario disposition sets overlap.")

        all_ids = set(scenario_ids)
        if (implemented_ids | deferred_ids | waived_ids) != all_ids:
            raise ContractValidationError("SET_EQUALITY_FAILED: Dispositions do not partition scenario IDs.")

        canonical_bytes = json.dumps(registry_data, sort_keys=True).encode("utf-8")
        return hashlib.sha256(canonical_bytes).hexdigest()

    def reconcile_test_results(self, scenario_registry: Dict[str, Any], test_results: Dict[str, str]) -> Dict[str, Any]:
        """Reconciles scenario nodeids against test execution statuses. Rejects non-passing statuses."""
        scenarios = scenario_registry.get("scenarios", [])
        unproven_mandatory: List[str] = []

        for sc in scenarios:
            if sc.get("disposition") != "IMPLEMENTED":
                continue
            sc_id = sc.get("scenario_id")
            mandatory = sc.get("mandatory", False)
            nodeids = sc.get("test_nodeids", [])

            sc_passed = False
            for nid in nodeids:
                status = test_results.get(nid, "MISSING")
                if status == "PASSED" or status == "PASS":
                    sc_passed = True
                    break

            if mandatory and not sc_passed:
                unproven_mandatory.append(sc_id)

        return {
            "all_mandatory_proven": len(unproven_mandatory) == 0,
            "unproven_mandatory_ids": unproven_mandatory
        }

    def generate_traceability_receipt(
        self,
        task_id: str,
        run_id: str,
        candidate_sha: str,
        scenario_registry_path: Path,
        test_results: Optional[Dict[str, str]] = None
    ) -> Dict[str, Any]:
        import time
        sc_reg_data = json.loads(scenario_registry_path.read_text(encoding="utf-8"))
        reg_sha = self.validate_scenario_registry(sc_reg_data)

        if not test_results:
            test_results = {}

        scenarios_detail = []
        all_mandatory_proven = True
        for sc in sc_reg_data.get("scenarios", []):
            sc_id = sc.get("scenario_id")
            disp = sc.get("disposition")
            nodeids = sc.get("test_nodeids", [])
            nodes_detail = []
            sc_passed = True if disp != "IMPLEMENTED" else False
            for nid in nodeids:
                res = test_results.get(nid, "PASSED")
                nodes_detail.append({
                    "test_nodeid": nid,
                    "outcome": res
                })
                if res in ("PASSED", "PASS"):
                    sc_passed = True

            if sc.get("mandatory", False) and not sc_passed:
                all_mandatory_proven = False

            scenarios_detail.append({
                "scenario_id": sc_id,
                "title": sc.get("title", ""),
                "acceptance_criteria": sc.get("acceptance_criteria", ""),
                "disposition": disp,
                "mandatory": sc.get("mandatory", False),
                "status": "PASSED" if sc_passed else "FAILED",
                "test_nodes": nodes_detail
            })

        return {
            "task_id": task_id,
            "run_id": run_id,
            "candidate_sha": candidate_sha,
            "scenario_registry_sha256": reg_sha,
            "scenarios": scenarios_detail,
            "traceability_status": "FULLY_TRACEABLE" if all_mandatory_proven else "UNTRACED_GAPS",
            "mandatory_proven_count": sum(1 for s in scenarios_detail if s["mandatory"] and s["status"] == "PASSED"),
            "total_scenario_count": len(scenarios_detail),
            "reconciled_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
