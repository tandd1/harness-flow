"""
Execution Runtime Resolver: Shared capability-based runtime binding resolver and validator.
"""

from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, Any, List, Optional
import hashlib
import os

from nautilus_harness_runtime.errors import PolicyViolationError, ContractValidationError


@dataclass(frozen=True)
class RuntimeBinding:
    kind: str  # "INTERNAL", "PYTHON", "NATIVE", "SHELL", "CONTAINER_DB"
    executable_path: Optional[str]
    executable_sha256: Optional[str]
    details: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ExecutionRuntimeResolver:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def resolve_python_venv_path(self) -> Path:
        if os.name == "nt":
            path = self.root_dir / ".venv" / "Scripts" / "python.exe"
        else:
            path = self.root_dir / ".venv" / "bin" / "python"
        if not path.exists():
            from nautilus_harness_runtime.infrastructure.python_runtime_resolver import PythonRuntimeResolver
            try:
                resolved = PythonRuntimeResolver(self.root_dir).resolve()
                return Path(resolved.executable)
            except Exception:
                pass
        return path

    def resolve_runtime_binding(
        self,
        command_manifest: Dict[str, Any],
        verification_command_ids: List[str],
    ) -> RuntimeBinding:
        commands_cfg = command_manifest.get("commands", {})

        if not verification_command_ids:
            return RuntimeBinding(
                kind="INTERNAL",
                executable_path=None,
                executable_sha256=None,
                details={"message": "Internal lifecycle task without workload commands"},
            )

        invalid_command_ids = [
            cmd_id for cmd_id in verification_command_ids if not isinstance(cmd_id, str) or not cmd_id.strip()
        ]
        if invalid_command_ids:
            raise PolicyViolationError(
                "INVALID_VERIFICATION_COMMAND_ID: Every verification command ID must be a non-empty string.",
                "INVALID_VERIFICATION_COMMAND_ID",
            )
        if len(set(verification_command_ids)) != len(verification_command_ids):
            raise PolicyViolationError(
                "DUPLICATE_VERIFICATION_COMMAND_IDS: verification_command_ids must not contain duplicates.",
                "DUPLICATE_VERIFICATION_COMMAND_IDS",
            )

        requires_python = False
        native_executables: List[Path] = []
        shell_commands: List[str] = []
        db_container_commands: List[str] = []

        for cmd_id in verification_command_ids:
            cmd_cfg = commands_cfg.get(cmd_id)
            if not cmd_cfg:
                raise ContractValidationError(
                    f"COMMAND_NOT_IN_MANIFEST: Command ID '{cmd_id}' in task contract is not defined in command_manifest.yaml."
                )

            runner = str(cmd_cfg.get("runner", cmd_cfg.get("type", ""))).upper()

            if runner in ("PROJECT_PYTHON_MODULE", "PYTHON_MODULE", "PROJECT_PYTHON_SCRIPT", "PYTHON_SCRIPT", "PROJECT_PYTHON"):
                requires_python = True
            elif runner in ("NATIVE", "NATIVE_EXECUTABLE"):
                executable_rel = cmd_cfg.get("executable") or cmd_cfg.get("command")
                if not executable_rel:
                    raise PolicyViolationError(f"NATIVE_EXECUTABLE_UNDECLARED: Executable path missing for command {cmd_id}")
                native_executables.append(self.root_dir / executable_rel)
            elif runner in ("SHELL", "SYSTEM"):
                cmd_str = cmd_cfg.get("command", "")
                shell_commands.append(cmd_str)
            elif runner in ("CONTAINER", "MIGRATION", "DATABASE", "DB"):
                db_container_commands.append(cmd_id)
            else:
                raise PolicyViolationError(
                    f"EXECUTION_RUNTIME_UNDECLARED: Unclassified runner kind '{runner}' for command '{cmd_id}'.",
                    "EXECUTION_RUNTIME_UNDECLARED",
                )

        staged_binary = self.root_dir / "bin" / "releases" / "NHR-1.2.0" / "nautilus-harness-runtime.exe"
        if staged_binary.exists():
            sha256 = hashlib.sha256(staged_binary.read_bytes()).hexdigest()
            rel_path = str(staged_binary.relative_to(self.root_dir)).replace("\\", "/")
            return RuntimeBinding(
                kind="NATIVE",
                executable_path=rel_path,
                executable_sha256=sha256,
                details={"release_id": "NHR-1.2.0", "verification_command_ids": verification_command_ids},
            )

        if requires_python:
            venv_python = self.resolve_python_venv_path()
            if not venv_python.exists():
                raise PolicyViolationError(
                    f"COMMAND_INTERPRETER_UNAVAILABLE: Venv python not found at {venv_python}.",
                    "COMMAND_INTERPRETER_UNAVAILABLE",
                )

            sha256 = hashlib.sha256(venv_python.read_bytes()).hexdigest()
            try:
                rel_path = str(venv_python.relative_to(self.root_dir)).replace("\\", "/")
            except ValueError:
                rel_path = str(venv_python).replace("\\", "/")
            return RuntimeBinding(
                kind="PYTHON",
                executable_path=rel_path,
                executable_sha256=sha256,
                details={"verification_command_ids": verification_command_ids},
            )

        if native_executables:
            exe_path = native_executables[0]
            if not exe_path.exists():
                raise PolicyViolationError(f"NATIVE_EXECUTABLE_NOT_FOUND: {exe_path}")
            sha256 = hashlib.sha256(exe_path.read_bytes()).hexdigest()
            rel_path = str(exe_path.relative_to(self.root_dir)).replace("\\", "/")
            return RuntimeBinding(
                kind="NATIVE",
                executable_path=rel_path,
                executable_sha256=sha256,
                details={"executables": [str(p) for p in native_executables]},
            )

        if shell_commands or db_container_commands:
            return RuntimeBinding(
                kind="SHELL" if shell_commands else "CONTAINER_DB",
                executable_path=None,
                executable_sha256=None,
                details={"commands": shell_commands or db_container_commands},
            )

        return RuntimeBinding(
            kind="INTERNAL",
            executable_path=None,
            executable_sha256=None,
            details={"message": "Internal lifecycle task"},
        )

    def verify_binding_drift(self, expected_binding: Dict[str, Any], current_binding: RuntimeBinding) -> None:
        if expected_binding.get("kind") != current_binding.kind:
            raise PolicyViolationError(
                f"RUNTIME_BINDING_DRIFT: Runtime kind mismatch ({expected_binding.get('kind')} != {current_binding.kind})"
            )

        if expected_binding.get("executable_path") != current_binding.executable_path:
            raise PolicyViolationError(
                f"RUNTIME_BINDING_DRIFT: Executable path mismatch ({expected_binding.get('executable_path')} != {current_binding.executable_path})"
            )

        if expected_binding.get("executable_sha256") and expected_binding.get("executable_sha256") != current_binding.executable_sha256:
            raise PolicyViolationError(
                f"RUNTIME_BINDING_DRIFT: Executable hash mismatch ({expected_binding.get('executable_sha256')} != {current_binding.executable_sha256})"
            )
