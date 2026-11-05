"""
platform/nautilus_harness_runtime/contract_service.py
"""
import json
import jsonschema
from pathlib import Path
from .errors import ContractValidationError

class ContractService:
    def __init__(self, schema_path: Path):
        self.schema_path = schema_path
        with open(schema_path, "r", encoding="utf-8") as f:
            self.schema = json.load(f)

    def validate_contract(self, contract_path: Path) -> dict:
        if not contract_path.exists():
            raise ContractValidationError(f"Contract file not found: {contract_path}")
        try:
            with open(contract_path, "r", encoding="utf-8") as f:
                contract_data = json.load(f)
        except Exception as e:
            raise ContractValidationError(f"Invalid JSON in contract: {e}")

        try:
            jsonschema.validate(instance=contract_data, schema=self.schema)
        except jsonschema.ValidationError as e:
            raise ContractValidationError(f"Schema validation failed: {e.message}")

        return contract_data

    def freeze_contract_snapshot(self, contract_data: dict, target_dir: Path) -> Path:
        target_dir.mkdir(parents=True, exist_ok=True)
        snapshot_path = target_dir / "task_contract_snapshot.json"
        with open(snapshot_path, "w", encoding="utf-8") as f:
            json.dump(contract_data, f, indent=2)
        return snapshot_path
