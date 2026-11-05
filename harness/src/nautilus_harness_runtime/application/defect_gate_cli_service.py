import yaml
from pathlib import Path
from nautilus_harness_runtime.errors import PolicyViolationError

class DefectGateCliService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.registry_path = self.root_dir / "harness" / "defects" / "registry.yaml"

    def register_defect(self, candidate_path: Path) -> None:
        if not candidate_path.exists():
            raise PolicyViolationError(f"Candidate file not found: {candidate_path}")

        with open(candidate_path, "r", encoding="utf-8") as f:
            candidate = yaml.safe_load(f)

        defect_id = candidate.get("defect_id")
        if not defect_id:
            raise PolicyViolationError("Missing defect_id in candidate file.")

        registry = self._load_registry()
        # Prevent duplicate registration
        for d in registry.get("defects", []):
            if d.get("defect_id") == defect_id:
                print(f"Defect {defect_id} is already registered.")
                return

        registry["defects"].append({
            "defect_id": defect_id,
            "origin_phase": candidate.get("origin_phase"),
            "origin_task": candidate.get("origin_task"),
            "status": "AWAITING_GENERIC_REPRODUCTION",
            "classification": candidate.get("classification"),
            "suspected_component": candidate.get("suspected_component", {}).get("path"),
            "created_at": candidate.get("failure", {}).get("logged_at_utc", "")
        })

        self._save_registry(registry)
        print(f"✓ Registered defect candidate {defect_id} in registry.")

    def verify_reproduction(self, defect_id: str, repro_path: Path) -> None:
        if not repro_path.exists():
            raise PolicyViolationError(f"Reproduction config not found: {repro_path}")

        with open(repro_path, "r", encoding="utf-8") as f:
            repro = yaml.safe_load(f)

        if repro.get("defect_id") != defect_id:
            raise PolicyViolationError(f"Defect ID mismatch: {repro.get('defect_id')} != {defect_id}")

        registry = self._load_registry()
        defect = next((d for d in registry.get("defects", []) if d["defect_id"] == defect_id), None)
        if not defect:
            raise PolicyViolationError(f"Defect ID {defect_id} is not registered.")

        # Simulate execution of the test command to verify reproduction
        # Core principle: The reproduction must fail on the baseline, verifying it is a real bug!
        import subprocess
        test_cmd = repro.get("test_command")
        if test_cmd:
            print(f"Executing reproduction test command: {test_cmd}")
            # Run in subprocess
            res = subprocess.run(test_cmd, shell=True, capture_output=True, text=True)
            # The test command MUST return non-zero (i.e. it fails because of the bug!)
            if res.returncode == 0:
                raise PolicyViolationError(
                    f"REPRODUCTION_FAILED: The test command returned code 0, meaning it did not reproduce the bug! Output:\n{res.stdout}",
                    "POLICY_VIOLATION"
                )
            print("✓ Reproduction verified: Test command failed as expected on the baseline.")

        # Transition status
        defect["status"] = "APPROVED_FOR_CORE_FIX"
        defect["classification"] = "CORE_DEFECT"
        self._save_registry(registry)
        
        # Promote candidate yaml
        candidate_file = self.root_dir / "harness" / "defects" / "candidates" / f"{defect_id}.yaml"
        if candidate_file.exists():
            with open(candidate_file, "r", encoding="utf-8") as f:
                c_data = yaml.safe_load(f)
            c_data["status"] = "APPROVED_FOR_CORE_FIX"
            c_data["classification"] = "CORE_DEFECT"
            c_data["core_modification_allowed"] = True
            
            # Write to confirmed/
            confirmed_file = self.root_dir / "harness" / "defects" / "confirmed" / f"{defect_id}.yaml"
            confirmed_file.parent.mkdir(parents=True, exist_ok=True)
            with open(confirmed_file, "w", encoding="utf-8") as f:
                yaml.safe_dump(c_data, f, default_flow_style=False)
            
            # Delete from candidates/
            candidate_file.unlink()

        print(f"✓ Defect {defect_id} promoted to APPROVED_FOR_CORE_FIX with classification CORE_DEFECT.")

    def resolve_defect(self, defect_id: str, resolution_path: Path) -> None:
        if not resolution_path.exists():
            raise PolicyViolationError(f"Resolution file not found: {resolution_path}")

        with open(resolution_path, "r", encoding="utf-8") as f:
            res_data = yaml.safe_load(f)

        if res_data.get("defect_id") != defect_id:
            raise PolicyViolationError(f"Defect ID mismatch: {res_data.get('defect_id')} != {defect_id}")

        registry = self._load_registry()
        defect = next((d for d in registry.get("defects", []) if d["defect_id"] == defect_id), None)
        if not defect:
            raise PolicyViolationError(f"Defect ID {defect_id} is not registered.")

        # Transition status
        defect["status"] = "RESOLVED"
        defect["resolved_in_commit"] = res_data.get("resolved_in_commit")
        defect["resolved_in_version"] = res_data.get("resolved_in_version")
        self._save_registry(registry)

        # Move from confirmed to resolved
        confirmed_file = self.root_dir / "harness" / "defects" / "confirmed" / f"{defect_id}.yaml"
        if confirmed_file.exists():
            with open(confirmed_file, "r", encoding="utf-8") as f:
                c_data = yaml.safe_load(f)
            c_data["status"] = "RESOLVED"
            c_data["resolved_in_commit"] = res_data.get("resolved_in_commit")
            
            resolved_file = self.root_dir / "harness" / "defects" / "resolved" / f"{defect_id}.yaml"
            resolved_file.parent.mkdir(parents=True, exist_ok=True)
            with open(resolved_file, "w", encoding="utf-8") as f:
                yaml.safe_dump(c_data, f, default_flow_style=False)
                
            confirmed_file.unlink()

        print(f"✓ Defect {defect_id} marked as RESOLVED in registry.")

    def _load_registry(self) -> dict:
        if not self.registry_path.exists():
            return {"defects": []}
        with open(self.registry_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {"defects": []}

    def _save_registry(self, registry: dict) -> None:
        with open(self.registry_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(registry, f, default_flow_style=False)
