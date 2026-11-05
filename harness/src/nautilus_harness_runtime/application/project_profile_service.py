import fnmatch
import yaml  # type: ignore[import-untyped]
from pathlib import Path
from typing import Dict, Any, List, Optional
from nautilus_harness_runtime.errors import ContractValidationError

class ProjectProfileService:
    def __init__(self, root_dir: Optional[Path] = None):
        self.root_dir = Path(root_dir) if root_dir else Path.cwd()
        self.profile_path = self.root_dir / "harness" / "config" / "project_profile.yaml"

    def load_profile(self) -> Dict[str, Any]:

        if not self.profile_path.exists():
            raise ContractValidationError(f"Project profile missing at {self.profile_path}")
        with open(self.profile_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}

    def classify_path(self, rel_path: str) -> str:
        profile = self.load_profile()
        layers = profile.get("layers", {})
        norm_path = rel_path.replace("\\", "/")

        for layer_name in ["CORE", "CONFIG", "EXTENSION"]:
            patterns = layers.get(layer_name, [])
            for pat in patterns:
                if fnmatch.fnmatch(norm_path, pat) or fnmatch.fnmatch(norm_path, f"**/{pat}"):
                    return layer_name
        return "EXTENSION"

    def validate_doc_only_paths(self, changed_paths: List[str]) -> bool:
        """Validates that a DOC_ONLY task does not contain CORE/CONFIG code changes."""
        for path in changed_paths:
            norm = path.replace("\\", "/")
            if norm.startswith("docs/"):
                continue
            if norm.endswith(".md") or norm.endswith(".txt"):
                continue
            layer = self.classify_path(norm)
            if layer in ("CORE", "CONFIG") or norm.endswith(".py") or norm.endswith(".sql") or norm.endswith(".json"):
                return False
        return True
