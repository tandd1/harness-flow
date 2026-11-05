"""
platform/nautilus_harness_runtime/application/context_preparation_service.py

Application service for preparing task execution context and validating resumes.
"""

import json
import hashlib
import logging
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import psycopg2

log = logging.getLogger("harness.runtime.context_preparation")


class ContextPreparationService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.docs_root = root_dir / "docs"
        self.reports_dir = root_dir / "reports"
        self.contracts_dir = self.docs_root / "governance" / "task_contracts"

    def _get_pg_conn(self):
        from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
        return psycopg2.connect(resolve_harness_runtime_dsn(), connect_timeout=10, options="-c statement_timeout=15000")

    def _get_git_head(self) -> str:
        res = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=str(self.root_dir))
        if res.returncode != 0:
            raise RuntimeError("Failed to get git HEAD: " + res.stderr)
        return res.stdout.strip()

    def _get_worktree_digest(self) -> str:
        res = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, cwd=str(self.root_dir))
        if res.returncode != 0:
            raise RuntimeError("Failed to get git status: " + res.stderr)
        content = res.stdout.strip()
        return hashlib.sha256(content.encode("utf-8")).hexdigest() if content else "clean"

    def _is_descendant(self, child: str, parent: str) -> bool:
        res = subprocess.run(["git", "merge-base", "--is-ancestor", parent, child], cwd=str(self.root_dir))
        return res.returncode == 0

    def _get_changed_paths(self, base_commit: str) -> List[str]:
        res = subprocess.run(["git", "diff", "--name-only", base_commit], capture_output=True, text=True, cwd=str(self.root_dir))
        if res.returncode != 0:
            return []
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]

    def _match_glob_patterns(self, path: str, patterns: List[str]) -> bool:
        import fnmatch
        for pattern in patterns:
            if fnmatch.fnmatch(path, pattern):
                return True
        return False

    def _compute_file_sha256(self, path: Path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()

    def _compute_canonical_contract_hash(self, contract: Dict[str, Any]) -> str:
        data = contract.copy()
        data.pop("contract_hash", None)
        serialized = json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
        return "sha256:" + hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def _load_contract(self, task_id: str) -> Tuple[Dict[str, Any], Path]:
        contract_file = self.contracts_dir / f"{task_id}_TASK_CONTRACT.json"
        if not contract_file.exists():
            contract_file = self.contracts_dir / f"{task_id}_TASK_CONTRACT.yaml"
        if not contract_file.exists():
            contract_file = self.contracts_dir / f"{task_id}_TASK_CONTRACT.yml"
            
        if not contract_file.exists():
            raise FileNotFoundError(f"Task contract not found for {task_id} under {self.contracts_dir}")

        if contract_file.suffix == ".json":
            with open(contract_file, "r", encoding="utf-8") as f:
                return json.load(f), contract_file
        else:
            import yaml
            with open(contract_file, "r", encoding="utf-8") as f:
                return yaml.safe_load(f), contract_file

    def _check_pre_spec_database_admission(self, task_id: str, contract: Dict[str, Any]) -> bool:
        workspace_root = self.root_dir / "phase_workspaces" / task_id
        assessment_file = workspace_root / "analysis" / "database_capability_assessment.yaml"
        
        # Load database capability requirement from program registry config
        prog_reg_path = self.root_dir / "harness" / "config" / "program_registry.yaml"
        db_required_programs = []
        if prog_reg_path.exists():
            try:
                import yaml
                with open(prog_reg_path, "r", encoding="utf-8") as rf:
                    prog_reg = yaml.safe_load(rf) or {}
                    db_required_programs = prog_reg.get("database_capability_required_programs", [])
            except Exception:
                pass

        program_id = contract.get("program_id")
        needs_db_check = False
        if (program_id and program_id in db_required_programs) or contract.get("allowed_databases"):
            needs_db_check = True
            
        if not needs_db_check:
            return True
            
        if not assessment_file.exists():
            log.error(f"Pre-spec database capability assessment missing: {assessment_file}")
            return False
            
        try:
            import yaml
            with open(assessment_file, "r", encoding="utf-8") as f:
                assessment = yaml.safe_load(f)
                
            required_fields = ["requirement_id", "phase_id", "data_requirement", "schema_snapshot", "candidate_objects", "decision"]
            for f in required_fields:
                if f not in assessment:
                    log.error(f"Assessment file missing required field: {f}")
                    return False
                    
            decision_obj = assessment["decision"]
            decision = decision_obj.get("outcome") if isinstance(decision_obj, dict) else decision_obj

            allowed_decisions = [
                "REUSE_AS_IS", "REUSE_WITH_QUERY", "REUSE_WITH_JOIN", 
                "DERIVE_AT_QUERY_TIME", "DERIVE_WITH_EXISTING_VIEW", 
                "EXTEND_EXISTING_OBJECT", "CREATE_NEW_OBJECT_REQUIRED", "NO_PERSISTENCE_REQUIRED"
            ]
            if decision not in allowed_decisions:
                log.error(f"Invalid database decision: {decision}")
                return False
                
            if decision in ("EXTEND_EXISTING_OBJECT", "CREATE_NEW_OBJECT_REQUIRED"):
                dbcr_dir = self.docs_root / "governance" / "database_change_requests"
                dbcr_files = list(dbcr_dir.glob(f"DBCR-{task_id}-*.yaml")) + list(dbcr_dir.glob(f"DBCR-{task_id}-*.json"))
                if not dbcr_files:
                    log.error(f"Database change decision is '{decision}' but no DBCR file found.")
                    return False
                    
                approved = False
                for dbcr_path in dbcr_files:
                    with open(dbcr_path, "r", encoding="utf-8") as df:
                        dbcr = json.load(df) if dbcr_path.suffix == ".json" else yaml.safe_load(df)
                    if dbcr.get("owner_approved") is True:
                        approved = True
                        break
                if not approved:
                    log.error("DBCR is present but not yet approved by owner.")
                    return False
                    
            log.info("Pre-spec database capability admission check PASSED.")
            return True
        except Exception as e:
            log.error(f"Failed to parse database capability assessment: {e}")
            return False

    def prepare_task(self, task_id: str, context_snapshot_id_arg: Optional[str] = None, repair_of_run_id: Optional[str] = None, run_id_arg: Optional[str] = None) -> Any:
        """Prepares execution context for a task run."""
        from nautilus_harness_runtime.application.prepare_service import PrepareService
        service = PrepareService(self.root_dir)
        return service.prepare_task(task_id, context_snapshot_id_arg, repair_of_run_id, run_id_arg)

    def resume_task(self, task_id: str, run_id: str) -> Dict[str, Any]:
        """Validates task run context for resumption."""
        run_dir = self.reports_dir / task_id / run_id
        checkpoint_file = run_dir / "context_checkpoint.json"
        contract_snapshot_file = run_dir / "task_contract_snapshot.json"

        if not checkpoint_file.exists() or not contract_snapshot_file.exists():
            raise FileNotFoundError(f"Run directory or checkpoint file not found for {task_id} / {run_id}")

        from nautilus_harness_runtime.checkpoint_store import CheckpointStore
        store = CheckpointStore(run_dir)
        try:
            checkpoint = store.load_checkpoint()
        except Exception as e:
            raise RuntimeError(f"Failed to load checkpoint: {e}")
            
        from nautilus_harness_runtime.models.task_contract import TaskContract
        schema_path = self.root_dir / "harness" / "schemas" / "task_contract.schema.json"
        try:
            contract = TaskContract.load_and_validate(contract_snapshot_file, schema_path)
        except Exception as e:
            raise RuntimeError(f"Failed to load task contract snapshot: {e}")

        git_head = self._get_git_head()
        worktree_digest = self._get_worktree_digest()
        mode = contract.execution_mode

        reconciliation = {
            "task_id": task_id,
            "run_id": run_id,
            "execution_mode": mode,
            "checkpoint_git_head": checkpoint.worktree_head_at_execution,
            "current_git_head": git_head,
            "checkpoint_worktree_digest": checkpoint.worktree_digest,
            "current_worktree_digest": worktree_digest,
            "resume_allowed": False,
            "verdict": "REPAIR_REQUIRED"
        }

        if mode == "AUTHORING":
            if git_head == checkpoint.worktree_head_at_execution:
                reconciliation["resume_allowed"] = True
                reconciliation["verdict"] = "SAFE_TO_RESUME"
            elif self._is_descendant(git_head, checkpoint.worktree_head_at_execution):
                changed_files = self._get_changed_paths(checkpoint.worktree_head_at_execution)
                non_governance_changes = []
                allowed_patterns = ["reports/**", "docs/governance/evidence/**", "docs/governance/closeouts/**", "docs/governance/deviations/**"]
                for f in changed_files:
                    if not self._match_glob_patterns(f, allowed_patterns):
                        non_governance_changes.append(f)
                if not non_governance_changes:
                    reconciliation["resume_allowed"] = True
                    reconciliation["verdict"] = "SAFE_TO_RESUME"
                else:
                    reconciliation["resume_allowed"] = False
                    reconciliation["verdict"] = "NEW_APPROVAL_REQUIRED"
                    reconciliation["detail"] = f"Non-governance changes detected during authoring resume: {non_governance_changes}"
            else:
                reconciliation["resume_allowed"] = False
                reconciliation["verdict"] = "NEW_APPROVAL_REQUIRED"
                reconciliation["detail"] = "Current Git HEAD is not a descendant of checkpoint Git HEAD."
                
        elif mode in ("READ_ONLY_VALIDATION", "DISPOSABLE_MUTATION", "FROZEN_EXECUTION"):
            if git_head == checkpoint.approved_execution_input_commit or git_head == checkpoint.worktree_head_at_execution:
                if worktree_digest == checkpoint.worktree_digest:
                    reconciliation["resume_allowed"] = True
                    reconciliation["verdict"] = "SAFE_TO_RESUME"
                else:
                    reconciliation["resume_allowed"] = False
                    reconciliation["verdict"] = "REPAIR_REQUIRED"
                    reconciliation["detail"] = "Worktree dirty digest changed during frozen/disposable execution."
            else:
                reconciliation["resume_allowed"] = False
                reconciliation["verdict"] = "REPAIR_REQUIRED"
                reconciliation["detail"] = f"HEAD commit drifted. Expected: {checkpoint.approved_execution_input_commit}, Got: {git_head}"

        with open(run_dir / "context_reconciliation_report.json", "w", encoding="utf-8") as f:
            json.dump(reconciliation, f, indent=2)

        return reconciliation

    def _validate_package_schemas(self, task_id: str, package_dir: Path) -> None:
        """Validate package schemas and check cross-validation rules.
        - Check task_contract.json/yaml
        - Check stage_graph.yaml
        - Check command_manifest.yaml
        - Check documentation_contract.yaml (if present)
        - Check evidence_contract.yaml (if present)
        """
        import jsonschema
        import yaml
        from nautilus_harness_runtime.errors import ContractValidationError

        # Helper to load yaml/json and validate
        def load_and_validate(file_path: Path, schema_name: str, required: bool = True) -> Optional[Dict[str, Any]]:
            if not file_path.exists():
                if required:
                    raise ContractValidationError(f"Required package file missing: {file_path.name}")
                return None
            schema_path = self.root_dir / "harness" / "schemas" / schema_name
            if not schema_path.exists():
                raise FileNotFoundError(f"Schema file missing: {schema_name}")

            with open(schema_path, "r", encoding="utf-8") as sf:
                schema = json.load(sf)

            if file_path.suffix in (".yaml", ".yml"):
                with open(file_path, "r", encoding="utf-8") as f:
                    try:
                        data = yaml.safe_load(f)
                    except Exception as e:
                        raise ContractValidationError(f"YAML_PARSE_FAILED ({file_path.name}): {e}")
            else:
                with open(file_path, "r", encoding="utf-8") as f:
                    try:
                        data = json.load(f)
                    except Exception as e:
                        raise ContractValidationError(f"JSON_PARSE_FAILED ({file_path.name}): {e}")

            # For stage_graph.yaml: if top-level stages key is missing, wrap it
            instance_data = data
            if schema_name == "stage_graph.schema.json" and data is not None:
                if "stages" not in data:
                    instance_data = {"stages": data}

            try:
                jsonschema.validate(instance=instance_data, schema=schema)
            except jsonschema.ValidationError as e:
                path_str = "$. " + ".".join(map(str, e.absolute_path))
                raise ContractValidationError(
                    f"SCHEMA_INVALID ({file_path.name}): path={path_str} expected={e.validator} actual={e.message}"
                )
            return data

        # 1. Load files
        if not package_dir.exists():
            raise ContractValidationError(f"Phase package directory not found: {package_dir}")

        contract_path = package_dir / "task_contract.json"
        if not contract_path.exists():
            contract_path = package_dir / "task_contract.yaml"
        if not contract_path.exists():
            contract_path = package_dir / "task_contract.yml"

        contract = load_and_validate(contract_path, "task_contract.schema.json", required=True)
        stage_graph = load_and_validate(package_dir / "stage_graph.yaml", "stage_graph.schema.json", required=True)
        manifest = load_and_validate(package_dir / "command_manifest.yaml", "command_manifest.schema.json", required=True)
        
        load_and_validate(package_dir / "documentation_contract.yaml", "documentation_contract.schema.json", required=False)
        load_and_validate(package_dir / "evidence_contract.yaml", "evidence_contract.schema.json", required=False)

        # 2. Cross-validation:
        # a. program_id check
        program_id = contract.get("program_id")
        if not program_id:
            raise ContractValidationError("program_id is missing or empty in task contract.")
        
        prog_reg_path = self.root_dir / "harness" / "config" / "program_registry.yaml"
        if prog_reg_path.exists():
            with open(prog_reg_path, "r", encoding="utf-8") as rf:
                prog_reg = yaml.safe_load(rf) or {}
            allowed_progs = prog_reg.get("allowed_programs", [])
            if program_id not in allowed_progs:
                raise ContractValidationError(f"PROGRAM_ID_NOT_IN_REGISTRY: program_id '{program_id}' is not in allowed_programs {allowed_progs}.")
        else:
            raise ContractValidationError("program_registry.yaml not found under harness/config/")

        # b. Commands in manifest check
        manifest_cmds = manifest.get("commands", {})
        verification_cmd_ids = contract.get("verification_command_ids", [])
        for cmd_id in verification_cmd_ids:
            if cmd_id not in manifest_cmds:
                raise ContractValidationError(f"COMMAND_NOT_IN_MANIFEST: Command ID '{cmd_id}' in task contract is not defined in command_manifest.yaml.")

        # c. Allowed paths format check
        allowed_paths = contract.get("allowed_paths", [])
        for path in allowed_paths:
            if path.startswith("/") or ".." in path or path.startswith("\\"):
                raise ContractValidationError(f"INVALID_ALLOWED_PATH: Allowed path '{path}' must be a relative glob pattern (cannot start with slash or contain '..').")

        # d. Stage graph commands matched to commands in manifest check
        stages_data = stage_graph
        if "stages" in stage_graph:
            stages_data = stage_graph["stages"]
            
        for stage_name, stage_info in stages_data.items():
            if not isinstance(stage_info, dict):
                continue
            for cmd_id in stage_info.get("commands", []):
                cmd_name = cmd_id
                if isinstance(cmd_id, dict):
                    cmd_name = next(iter(cmd_id.keys())) if cmd_id else None
                if cmd_name and cmd_name not in manifest_cmds:
                    raise ContractValidationError(f"STAGE_COMMAND_NOT_IN_MANIFEST: Command ID '{cmd_name}' in stage '{stage_name}' is not defined in command_manifest.yaml.")

