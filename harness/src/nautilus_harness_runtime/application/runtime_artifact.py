from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sys

from nautilus_harness_runtime.errors import PolicyViolationError


@dataclass(frozen=True)
class RuntimeArtifact:
    binary_path: Path
    manifest_path: Path
    release_id: str
    source_commit: str
    binary_sha256: str


class RuntimeArtifactResolver:
    @staticmethod
    def resolve() -> RuntimeArtifact:
        if getattr(sys, "frozen", False):
            binary_path = Path(sys.executable).resolve()
            manifest_path = binary_path.with_name("runtime_manifest.json")
            if manifest_path.is_file():
                try:
                    m_data = json.loads(manifest_path.read_text(encoding="utf-8"))
                    b_rel = m_data.get("binary_path")
                    if b_rel:
                        # If binary_path in manifest points to target runtime binary, resolve it
                        candidate_root = binary_path.parents[1] if binary_path.parent.name == "bin" else binary_path.parent
                        candidate_bin = (candidate_root / b_rel).resolve()
                        if candidate_bin.is_file():
                            binary_path = candidate_bin
                except Exception:
                    pass
        else:
            binary_value = os.getenv("HARNESS_RUNTIME_BINARY_PATH")
            manifest_value = os.getenv("HARNESS_RUNTIME_MANIFEST_PATH")

            if not binary_value or not manifest_value:
                try:
                    import yaml
                    root = Path(__file__).resolve().parents[4]
                    reg_path = root / "harness" / "config" / "runtime_registry.yaml"
                    if reg_path.exists():
                        with open(reg_path, "r", encoding="utf-8") as f:
                            reg_data = yaml.safe_load(f) or {}
                        active_id = reg_data.get("active_runtime")
                        for rel in reg_data.get("runtime_releases", []):
                            if rel.get("release_id") == active_id:
                                m_rel = rel.get("manifest_path")
                                if m_rel:
                                    m_path = root / m_rel
                                    if m_path.exists():
                                        m_json = json.loads(m_path.read_text(encoding="utf-8"))
                                        b_rel = m_json.get("binary_path")
                                        if b_rel:
                                            binary_value = str((root / b_rel).resolve())
                                            manifest_value = str(m_path.resolve())
                                            break
                except Exception:
                    pass

            if not binary_value or not manifest_value:
                raise PolicyViolationError(
                    "RUNTIME_ARTIFACT_PATHS_REQUIRED"
                )

            binary_path = Path(binary_value).resolve()
            manifest_path = Path(manifest_value).resolve()

        if not binary_path.is_file():
            raise PolicyViolationError("RUNTIME_BINARY_MISSING")

        if not manifest_path.is_file():
            raise PolicyViolationError("RUNTIME_MANIFEST_MISSING")

        manifest = json.loads(
            manifest_path.read_text(encoding="utf-8")
        )

        required = {
            "release_id",
            "source_commit",
            "binary_sha256",
        }
        missing = sorted(required - manifest.keys())
        if missing:
            raise PolicyViolationError(
                f"RUNTIME_MANIFEST_FIELDS_MISSING:{missing}"
            )

        actual_sha = hashlib.sha256(
            binary_path.read_bytes()
        ).hexdigest()

        if actual_sha != manifest["binary_sha256"]:
            raise PolicyViolationError(
                "RUNTIME_BINARY_HASH_MISMATCH"
            )

        return RuntimeArtifact(
            binary_path=binary_path,
            manifest_path=manifest_path,
            release_id=manifest["release_id"],
            source_commit=manifest["source_commit"],
            binary_sha256=actual_sha,
        )
