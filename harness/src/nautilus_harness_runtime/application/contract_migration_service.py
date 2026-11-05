"""
platform/nautilus_harness_runtime/application/contract_migration_service.py
"""
import json
import shutil
import yaml
from pathlib import Path

class ContractMigrationService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def migrate_contract(self, task_id: str, package_revision: str = "v1.0.0"):
        package_dir = self.root_dir / "phase_packages" / task_id / package_revision
        contract_path = package_dir / "task_contract.json"
        manifest_path = package_dir / "command_manifest.yaml"
        backup_dir = self.root_dir / ".harness-backup" / task_id
        
        if not contract_path.exists():
            raise FileNotFoundError(f"Contract file not found for migration: {contract_path}")

        # Load old contract raw dict
        with open(contract_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # Idempotency Check: if it already uses verification_command_ids, it is already migrated
        if "verification_command_ids" in data and "verification_commands" not in data:
            return

        # 1. Create backups
        backup_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(contract_path), str(backup_dir / "task_contract.json.bak"))
        if manifest_path.exists():
            shutil.copy2(str(manifest_path), str(backup_dir / "command_manifest.yaml.bak"))

        # 2. Extract verification commands
        verification_commands = data.get("verification_commands", [])
        verification_command_ids = []
        
        # Load existing command manifest if present
        manifest_data = {}
        if manifest_path.exists():
            try:
                with open(manifest_path, "r", encoding="utf-8") as f:
                    manifest_data = yaml.safe_load(f) or {}
            except Exception:
                manifest_data = {}
        
        if "commands" not in manifest_data:
            manifest_data["commands"] = {}

        # Convert verification commands to manifest references
        for idx, cmd in enumerate(verification_commands):
            if isinstance(cmd, str):
                # Unstructured string command is forbidden, migrate to python_script
                cmd_id = f"cmd_{idx}"
                # Guess command args
                parts = cmd.split()
                if len(parts) > 1 and parts[0] == "pytest":
                    cmd_cfg = {
                        "type": "python_module",
                        "module": "pytest",
                        "args": parts[1:],
                        "cwd": ".",
                        "timeout_seconds": 300
                    }
                else:
                    cmd_cfg = {
                        "type": "system",
                        "command": parts[0],
                        "args": parts[1:] if len(parts) > 1 else [],
                        "cwd": ".",
                        "timeout_seconds": 300
                    }
            elif isinstance(cmd, dict):
                cmd_id = cmd.get("id") or f"cmd_{idx}"
                argv = cmd.get("argv", [])
                
                # Unify execution resolver prefix checks: remove hardcoded python wrappers
                if argv and (argv[0] == "python" or argv[0] == "python.exe" or argv[0].endswith("python") or argv[0].endswith("python.exe")):
                    # It's a python run script
                    cmd_cfg = {
                        "type": "python_script",
                        "script": argv[1] if len(argv) > 1 else "",
                        "args": argv[2:] if len(argv) > 2 else [],
                        "cwd": cmd.get("cwd", "."),
                        "timeout_seconds": cmd.get("timeout_seconds", 300)
                    }
                elif argv and argv[0] == "pytest":
                    cmd_cfg = {
                        "type": "python_module",
                        "module": "pytest",
                        "args": argv[1:],
                        "cwd": cmd.get("cwd", "."),
                        "timeout_seconds": cmd.get("timeout_seconds", 300)
                    }
                else:
                    cmd_cfg = {
                        "type": "system",
                        "command": argv[0] if argv else "",
                        "args": argv[1:] if len(argv) > 1 else [],
                        "cwd": cmd.get("cwd", "."),
                        "timeout_seconds": cmd.get("timeout_seconds", 300)
                    }
            else:
                continue

            manifest_data["commands"][cmd_id] = cmd_cfg
            verification_command_ids.append(cmd_id)

        # 3. Update task_contract payload
        data["verification_command_ids"] = verification_command_ids
        data.pop("verification_commands", None)
        data["contract_schema_version"] = "1.1.7"
        
        # 4. Write manifest
        with open(manifest_path, "w", encoding="utf-8") as f:
            yaml.dump(manifest_data, f, default_flow_style=False, sort_keys=False)

        # 5. Write contract
        with open(contract_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

        # 6. Validate the output schemas
        from nautilus_harness_runtime.models.task_contract import TaskContract
        schema_path = self.root_dir / "harness" / "schemas" / "task_contract.schema.json"
        TaskContract.load_and_validate(contract_path, schema_path)
