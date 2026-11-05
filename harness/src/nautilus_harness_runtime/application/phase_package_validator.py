import json
import jsonschema
import yaml
import fnmatch
from pathlib import Path
from typing import Any, Dict, Optional
from nautilus_harness_runtime.errors import ContractValidationError

class PhasePackageValidator:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def load_and_validate(self, file_path: Path, schema_name: str, required: bool = True) -> Optional[Dict[str, Any]]:
        """Loads a file and validates it against a schema."""
        if not file_path.exists():
            if required:
                raise ContractValidationError(f"Required package file missing: {file_path.name}")
            return None

        schema_path = self.root_dir / "harness" / "schemas" / schema_name
        content = file_path.read_text(encoding="utf-8")
        if file_path.suffix in (".yaml", ".yml"):
            try:
                data = yaml.safe_load(content)
            except Exception as e:
                raise ContractValidationError(f"YAML_PARSE_FAILED ({file_path.name}): {e}")
        else:
            try:
                data = json.load(file_path.open("r", encoding="utf-8"))
            except Exception as e:
                raise ContractValidationError(f"JSON_PARSE_FAILED ({file_path.name}): {e}")

        if not schema_path.exists():
            try:
                from nautilus_harness_runtime.resource_resolver import resolve_runtime_resource_path
                schema_path = resolve_runtime_resource_path(schema_name, self.root_dir)
            except Exception:
                pass

        if not schema_path.exists():
            if required:
                raise FileNotFoundError(f"Schema file missing: {schema_name}")
            return data

        with open(schema_path, "r", encoding="utf-8") as sf:
            schema = json.load(sf)

        # Wrap stage graph stages if stages key is missing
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

    def validate_package(self, task_id: str, package_dir: Path) -> None:
        """Runs validation and cross-validation for a phase package."""
        if not package_dir.exists():
            raise ContractValidationError(f"Phase package directory not found: {package_dir}")

        contract_path = package_dir / "task_contract.json"
        if not contract_path.exists():
            contract_path = package_dir / "task_contract.yaml"
        if not contract_path.exists():
            contract_path = package_dir / "task_contract.yml"

        contract = self.load_and_validate(contract_path, "task_contract.schema.json", required=True)
        stage_graph = self.load_and_validate(package_dir / "stage_graph.yaml", "stage_graph.schema.json", required=True)
        manifest = self.load_and_validate(package_dir / "command_manifest.yaml", "command_manifest.schema.json", required=True)
        doc_contract = self.load_and_validate(package_dir / "documentation_contract.yaml", "documentation_contract.schema.json", required=False)
        ev_contract = self.load_and_validate(package_dir / "evidence_contract.yaml", "evidence_contract.schema.json", required=False)
        identity_mapping = self.load_and_validate(package_dir / "identity_mapping.yaml", "identity_mapping.schema.json", required=False)

        # WP9A Change Assurance Contract validation
        ca_contract_path = package_dir / "change_assurance_contract.json"
        is_wp9a_task = task_id.startswith("WP9A") or ca_contract_path.exists()
        ca_contract = self.load_and_validate(ca_contract_path, "change_assurance_contract.schema.json", required=is_wp9a_task)
        if ca_contract:
            risk_lane = ca_contract.get("risk_lane")
            if risk_lane not in ("tiny", "normal", "high_risk"):
                raise ContractValidationError(f"INVALID_RISK_LANE: risk_lane '{risk_lane}' must be one of ['tiny', 'normal', 'high_risk']")
            if risk_lane in ("normal", "high_risk"):
                if not ca_contract.get("allowed_paths"):
                    raise ContractValidationError("MISSING_ALLOWED_PATHS: allowed_paths required for normal/high_risk lanes")
                if not ca_contract.get("canonical_owners"):
                    raise ContractValidationError("MISSING_CANONICAL_OWNERS: canonical_owners required for normal/high_risk lanes")

        # 1. Identity cross-validation
        if contract.get("task_id") != task_id:
            raise ContractValidationError(f"TASK_ID_MISMATCH: task_contract task_id '{contract.get('task_id')}' != '{task_id}'")

        if identity_mapping and identity_mapping.get("task_id") and identity_mapping.get("task_id") != task_id:
            raise ContractValidationError(f"TASK_ID_MISMATCH: identity_mapping task_id '{identity_mapping.get('task_id')}' != '{task_id}'")

        if doc_contract and doc_contract.get("task_id") and doc_contract.get("task_id") != task_id:
            raise ContractValidationError(f"TASK_ID_MISMATCH: documentation_contract task_id '{doc_contract.get('task_id')}' != '{task_id}'")

        phase_id = contract.get("phase_id")
        if not phase_id:
            raise ContractValidationError("phase_id is missing or empty in task contract.")

        # Program ID check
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

        # 2. Plan path validation (must be relative, inside repo, file must exist)
        if identity_mapping and "plan_path" in identity_mapping:
            p_path_str = identity_mapping["plan_path"]
            if Path(p_path_str).is_absolute() or p_path_str.startswith("/") or p_path_str.startswith("\\"):
                raise ContractValidationError(f"ABSOLUTE_PLAN_PATH_FORBIDDEN: Plan path must be relative to repo: '{p_path_str}'")
            full_plan_path = self.root_dir / p_path_str
            if not full_plan_path.exists():
                raise ContractValidationError(f"PLAN_FILE_NOT_FOUND: Plan file does not exist: '{p_path_str}'")

        # 3. Commands in manifest check
        manifest_cmds = manifest.get("commands", {})
        task_kind = contract.get("task_kind", "")
        if task_kind in ("PRODUCT_RUNTIME_CHANGE", "HARNESS_RUNTIME_CHANGE", "DATABASE_MIGRATION") and not manifest_cmds:
            raise ContractValidationError("EMPTY_COMMAND_MANIFEST: Command manifest cannot be empty for code/runtime tasks.")

        verification_cmd_ids = contract.get("verification_command_ids", [])
        for cmd_id in verification_cmd_ids:
            if cmd_id not in manifest_cmds:
                raise ContractValidationError(f"COMMAND_NOT_IN_MANIFEST: Command ID '{cmd_id}' in task contract is not defined in command_manifest.yaml.")

        # Check phase_validator has no raw argv details in contract
        goal_contract = contract.get("goal_contract", {})
        pv = goal_contract.get("phase_validator", {})
        if "argv" in pv and pv["argv"]:
            raise ContractValidationError("EXECUTABLE_DETAILS_IN_CONTRACT: task_contract must not contain executable argv details; use command_manifest.yaml.")

        # 4. Allowed paths vs Forbidden paths checks
        allowed_paths = contract.get("allowed_paths", [])
        forbidden_paths = contract.get("forbidden_paths", [])
        archive_allowed = contract.get("archive_allowed", False)

        for path in allowed_paths:
            if path.startswith("/") or path.startswith("\\") or Path(path).is_absolute():
                raise ContractValidationError(f"INVALID_ALLOWED_PATH: Absolute paths are forbidden: '{path}'")
            if ".." in path.split("/") or ".." in path.split("\\"):
                raise ContractValidationError(f"INVALID_ALLOWED_PATH: Parent directory references ('..') are forbidden: '{path}'")
            if not archive_allowed:
                if path.startswith("archive") or "/archive/" in path or "\\archive\\" in path:
                    raise ContractValidationError(f"INVALID_ALLOWED_PATH: Archive paths are forbidden when archive_allowed is false: '{path}'")

            # Check overlap between allowed_paths and forbidden_paths
            for f_pattern in forbidden_paths:
                if fnmatch.fnmatch(path, f_pattern) or path == f_pattern:
                    raise ContractValidationError(f"ALLOWED_FORBIDDEN_OVERLAP: Path '{path}' overlaps with forbidden path pattern '{f_pattern}'")

            # Product task forbidden path check
            if task_kind == "PRODUCT_RUNTIME_CHANGE" or (program_id != "NHR" and not program_id.startswith("NHR")):
                norm = path.replace("\\", "/").lower()
                for forbidden in ["harness/", "tools/harness/", "scripts/bin/", "bin/releases/", "agents.md", "claude.md", ".env", "node_modules/"]:
                    if norm.startswith(forbidden) or f"/{forbidden}" in norm:
                        raise ContractValidationError(f"PRODUCT_TASK_HARNESS_MUTATION_FORBIDDEN: Product task cannot modify '{path}'")

        # 5. Stage graph commands check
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

        # 6. Strict closure checks
        if doc_contract:
            req_before_close = doc_contract.get("required_before_close", {})
            if not req_before_close:
                raise ContractValidationError("EMPTY_CLOSURE_DOCS: required_before_close in documentation_contract cannot be empty.")
        if ev_contract:
            req_ev = ev_contract.get("required_evidence_runs", []) or ev_contract.get("required_evidence", [])
            if not req_ev:
                raise ContractValidationError("EMPTY_CLOSURE_EVIDENCE: required_evidence in evidence_contract cannot be empty.")

        # 7. Dependency cycles check
        self._validate_dependency_cycle(stages_data)

    def _validate_dependency_cycle(self, stages: Dict[str, Any]) -> None:
        """Checks for cycles in the stage graph dependencies."""
        visited = {}  # stage: 0 = unvisited, 1 = visiting, 2 = visited

        def dfs(stage: str):
            visited[stage] = 1
            info = stages.get(stage, {})
            deps = info.get("depends_on", []) if isinstance(info, dict) else []
            for dep in deps:
                if dep not in stages:
                    continue
                if visited.get(dep, 0) == 1:
                    raise ContractValidationError(f"STAGE_GRAPH_CYCLE_DETECTED: Dependency cycle detected involving stage '{dep}' and '{stage}'.")
                elif visited.get(dep, 0) == 0:
                    dfs(dep)
            visited[stage] = 2

        for stage in stages:
            if visited.get(stage, 0) == 0:
                dfs(stage)
