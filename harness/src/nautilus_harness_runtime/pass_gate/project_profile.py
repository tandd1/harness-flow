import yaml
from pathlib import Path
from typing import Dict, Any

class ProjectProfile:
    """Loads and validates repository project_profile.yaml."""

    def __init__(self, raw_config: Dict[str, Any]):
        self.raw_config = raw_config
        self.schema_version = raw_config.get("schema_version", 1)
        self.project_id = raw_config.get("project_id", "unknown")
        self.repository = raw_config.get("repository", {})
        self.verification = raw_config.get("verification", {})
        self.backends = raw_config.get("backends", {})
        self.governance = raw_config.get("governance", {})

    @classmethod
    def load_from_file(cls, path: Path) -> "ProjectProfile":
        from nautilus_harness_runtime.pass_gate.project_profile_schema import ProjectProfileSchemaValidator, ProjectProfileValidationError
        if not path.exists():
            raise FileNotFoundError(f"Project profile not found at {path}")
        try:
            content = path.read_text(encoding="utf-8")
            data = yaml.safe_load(content)
        except Exception as exc:
            raise ProjectProfileValidationError(f"Failed to parse YAML file at {path}: {exc}") from exc

        if not isinstance(data, dict):
            raise ProjectProfileValidationError(f"Project profile at {path} must parse into a dictionary.")

        ProjectProfileSchemaValidator.validate(data)
        return cls(data)

    @property
    def protected_paths(self) -> list[str]:
        return self.repository.get("protected_paths", [])

    @property
    def canonical_suites(self) -> dict:
        return self.verification.get("canonical_suites", {})
