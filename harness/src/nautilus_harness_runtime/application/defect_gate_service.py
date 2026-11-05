import re
import json
import uuid
import yaml
from pathlib import Path
from datetime import datetime, timezone
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.application.bootstrap_service import BootstrapService

class DefectGateService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def record_and_classify_failure(
        self,
        task_id: str,
        stage: str,
        command_id: str,
        exit_code: int,
        exception_type: str,
        error_code: str,
        stack_origin_path: str = None,
        changed_paths: list[str] = None,
        database_mutations: list[str] = None
    ) -> str:
        """
        Record the structured failure, classify it, scaffold a defect candidate if it's core,
        and return the classification string.
        """
        # 1. Resolve phase and slug
        bootstrap_service = BootstrapService(self.root_dir)
        phase_id, slug = bootstrap_service.parse_task_id(task_id)

        # 2. Load core_component_map
        map_path = self.root_dir / "harness" / "config" / "core_component_map.yaml"
        core_paths = []
        shared_platform_paths = []
        
        if map_path.exists():
            with open(map_path, "r", encoding="utf-8") as f:
                comp_map = yaml.safe_load(f)
            core_paths = comp_map.get("core_paths", [])
            comp_map.get("excluded_phase_paths", [])
            shared_platform_paths = comp_map.get("shared_platform_paths", [])

        # 3. Detect if stack_origin_path or changed_paths match core boundaries
        in_core = False
        in_platform = False
        
        if stack_origin_path:
            norm_stack_path = stack_origin_path.replace("\\", "/")
            if any(self._path_matches(norm_stack_path, p) for p in core_paths):
                in_core = True
            elif any(self._path_matches(norm_stack_path, p) for p in shared_platform_paths):
                in_platform = True

        if changed_paths:
            for p in changed_paths:
                norm_p = p.replace("\\", "/")
                if any(self._path_matches(norm_p, pat) for pat in core_paths):
                    in_core = True
                elif any(self._path_matches(norm_p, pat) for pat in shared_platform_paths):
                    in_platform = True

        # 4. Check for phase specific tokens
        # E.g. phase names, specific DSNs, specific table names in query, etc.
        phase_specific_tokens = []
        
        # Check database mutations or stack trace for phase identifiers
        identifier_patterns = [
            r"phase[-_]?\d+", 
            r"cba[-_]?rb\d+", 
            r"nautilus[-_]?v\d+",
            r"distribution_rules",
            r"reconciliation_events",
            r"portfolio_risk",
            r"ticks"
        ]
        
        if database_mutations:
            for query in database_mutations:
                for pattern in identifier_patterns:
                    matches = re.findall(pattern, query, re.IGNORECASE)
                    if matches:
                        phase_specific_tokens.extend(matches)

        phase_specific_detected = len(phase_specific_tokens) > 0

        # 5. Classify the failure
        classification = "PHASE_IMPLEMENTATION_DEFECT"
        
        # Load defect_classification.yaml to map standard error codes
        class_cfg_path = self.root_dir / "harness" / "config" / "defect_classification.yaml"
        if class_cfg_path.exists():
            with open(class_cfg_path, "r", encoding="utf-8") as f:
                class_cfg = yaml.safe_load(f)
            class_map = class_cfg.get("classifications", {})
            if error_code in class_map:
                classification = class_map[error_code].get("category", "PHASE_IMPLEMENTATION_DEFECT")

        # Refine classification based on active paths and flags
        if in_core:
            if phase_specific_detected:
                # If it's a core component but has phase specific identifiers, it's a candidate
                classification = "CORE_DEFECT_CANDIDATE"
            else:
                classification = "CORE_DEFECT_CANDIDATE"
        elif in_platform:
            classification = "PLATFORM_SHARED_DEFECT"
            
        if error_code == "TEST_DATABASE_SAFETY_VIOLATION":
            classification = "ENVIRONMENT_CONFIGURATION"
            
        if error_code == "OUT_OF_SCOPE_WORKTREE_MUTATION":
            classification = "TASK_CONTRACT_ERROR"

        # 6. Generate structured failure event JSON
        failure_id = f"FAIL-{uuid.uuid4().hex[:8].upper()}"
        failure_event = {
            "failure_id": failure_id,
            "phase_id": phase_id,
            "task_id": task_id,
            "runtime_version": "NHR-1.1.5",
            "stage": stage,
            "command_id": command_id,
            "exit_code": exit_code,
            "exception_type": exception_type,
            "canonical_error_code": error_code,
            "stack_origin_path": stack_origin_path,
            "changed_paths": changed_paths or [],
            "database_mutations": database_mutations or [],
            "retry_attempt": 1,
            "phase_specific_tokens": list(set(phase_specific_tokens)),
            "generic_reproduction_status": "NOT_RUN",
            "logged_at_utc": datetime.now(timezone.utc).isoformat()
        }

        # Write failure report
        reports_dir = self.root_dir / "reports" / task_id
        reports_dir.mkdir(parents=True, exist_ok=True)
        with open(reports_dir / f"failure_event_{failure_id}.json", "w", encoding="utf-8") as f:
            json.dump(failure_event, f, indent=2)

        # 7. Handle Core Defect Candidate Blockade
        if classification == "CORE_DEFECT_CANDIDATE":
            defect_uuid = uuid.uuid4().hex[:6].upper()
            defect_date = datetime.now(timezone.utc).strftime("%Y%m%d")
            defect_id = f"CORE-DEFECT-{defect_date}-{defect_uuid}"
            
            # Load template
            candidate_template_path = self.root_dir / "harness" / "templates" / "core_defect_candidate.yaml"
            if candidate_template_path.exists():
                with open(candidate_template_path, "r", encoding="utf-8") as f:
                    candidate_data = yaml.safe_load(f)
            else:
                candidate_data = {}

            candidate_data.update({
                "defect_id": defect_id,
                "origin_phase": phase_id,
                "origin_task": task_id,
                "classification": "UNCLASSIFIED",
                "suspected_classification": "CORE_DEFECT_CANDIDATE",
                "status": "AWAITING_GENERIC_REPRODUCTION",
                "failure": {
                    "stage": stage,
                    "command": command_id,
                    "exception_type": exception_type,
                    "error_code": error_code
                },
                "suspected_component": {
                    "path": stack_origin_path or "unknown"
                },
                "phase_specific_identifiers_detected": phase_specific_detected,
                "generic_reproduction_status": "NOT_RUN",
                "generic_reproduction_required": True,
                "core_modification_allowed": False
            })

            # Write candidate record
            candidate_file = self.root_dir / "harness" / "defects" / "candidates" / f"{defect_id}.yaml"
            candidate_file.parent.mkdir(parents=True, exist_ok=True)
            with open(candidate_file, "w", encoding="utf-8") as f:
                yaml.safe_dump(candidate_data, f, default_flow_style=False)

            # Raise PolicyViolationError to block lifecycle
            raise PolicyViolationError(
                f"BLOCKED_BY_CORE_DEFECT_CANDIDATE: Core defect candidate detected ({defect_id}). "
                "Harness core modifications are blocked until generic reproduction passes. "
                f"Defect record scaffolded at: harness/defects/candidates/{defect_id}.yaml",
                "BLOCKED_BY_CORE_DEFECT_CANDIDATE"
            )

        return classification

    def _path_matches(self, file_path: str, pattern: str) -> bool:
        import fnmatch
        clean_pat = pattern.replace("**", "*")
        return fnmatch.fnmatch(file_path, clean_pat) or fnmatch.fnmatch(file_path, f"{clean_pat}/*")
