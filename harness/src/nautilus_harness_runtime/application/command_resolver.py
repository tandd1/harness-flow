import sys
import subprocess
from pathlib import Path
from typing import List, Dict, Any
from nautilus_harness_runtime.errors import PolicyViolationError

class CommandResolver:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def resolve_python_path(self) -> Path:
        """Resolves the path to the virtual environment python interpreter."""
        if sys.platform == "win32":
            path = self.root_dir / ".venv" / "Scripts" / "python.exe"
        else:
            path = self.root_dir / ".venv" / "bin" / "python"
        return path

    def validate_and_resolve(self, cmd_id: str, cmd_cfg: Dict[str, Any]) -> List[str]:
        """
        Validates the command configuration and resolves it to a full argv list.
        Performs dependency availability checks.
        """
        # Command Injection Prevention Check
        forbidden_operators = [";", "&&", "||", "|", "&", "\n", "\r", ">", "<", "`", "$"]
        for arg in cmd_cfg.get("args", cmd_cfg.get("argv", [])):
            if not isinstance(arg, str):
                continue
            if any(op in arg for op in forbidden_operators):
                raise PolicyViolationError(f"COMMAND_INJECTION_DETECTED: Forbidden operator found in argument: '{arg}'", "COMMAND_INJECTION_DETECTED")
            # Check for inline script execution attempts
            lowered = arg.lower().strip()
            if lowered.startswith("-c") or lowered.startswith("-encodedcommand") or lowered.startswith("/c") or lowered.startswith("powershell") or lowered.startswith("cmd"):
                raise PolicyViolationError(f"COMMAND_INJECTION_DETECTED: Shell execution attempt in argument: '{arg}'", "COMMAND_INJECTION_DETECTED")
        cwd = cmd_cfg.get("cwd", ".")
        target_cwd = self.root_dir / cwd
        if not target_cwd.exists():
            raise PolicyViolationError(f"COMMAND_CWD_NOT_FOUND: Working directory '{cwd}' does not exist.")

        runner = cmd_cfg.get("runner", cmd_cfg.get("type"))
        if not runner:
            raise PolicyViolationError("COMMAND_RUNNER_MISSING: Command configuration lacks runner/type.")

        argv = []
        if runner in ("PROJECT_PYTHON_MODULE", "python_module"):
            python_exe = self.resolve_python_path()
            if not python_exe.exists():
                raise PolicyViolationError(f"COMMAND_INTERPRETER_UNAVAILABLE: Venv python not found at {python_exe}.")

            module = cmd_cfg.get("module")
            if not module:
                raise PolicyViolationError("COMMAND_MODULE_MISSING: Module name not specified.")

            # Test if module can be imported/run
            try:
                # Run `python -c "import module"` to test availability
                res = subprocess.run(
                    [str(python_exe), "-c", f"import {module}"],
                    capture_output=True,
                    text=True,
                    cwd=str(self.root_dir)
                )
                if res.returncode != 0:
                    raise PolicyViolationError(f"COMMAND_MODULE_UNAVAILABLE: {module} (stderr: {res.stderr.strip()})", "COMMAND_MODULE_UNAVAILABLE")
            except Exception as e:
                if "COMMAND_MODULE_UNAVAILABLE" in str(e):
                    raise
                raise PolicyViolationError(f"COMMAND_MODULE_UNAVAILABLE: {module} ({e})", "COMMAND_MODULE_UNAVAILABLE")

            argv = [str(python_exe), "-m", module]
            argv.extend(cmd_cfg.get("args", []))

        elif runner in ("PROJECT_PYTHON", "PROJECT_PYTHON_SCRIPT", "python_script"):
            python_exe = self.resolve_python_path()
            if not python_exe.exists():
                raise PolicyViolationError(f"COMMAND_INTERPRETER_UNAVAILABLE: Venv python not found at {python_exe}.")

            script = cmd_cfg.get("script")
            if not script:
                raise PolicyViolationError("COMMAND_SCRIPT_MISSING: Script name not specified.")

            script_path = self.root_dir / script
            if not script_path.exists():
                raise PolicyViolationError(f"COMMAND_SCRIPT_NOT_FOUND: Script '{script}' not found.")

            argv = [str(python_exe), str(script_path)]
            argv.extend(cmd_cfg.get("args", cmd_cfg.get("argv", [])))

        elif runner in ("SYSTEM", "system"):
            command = cmd_cfg.get("command")
            if not command:
                raise PolicyViolationError("COMMAND_BINARY_MISSING: Command binary not specified.")
            argv = [command]
            argv.extend(cmd_cfg.get("args", cmd_cfg.get("argv", [])))

        else:
            raise PolicyViolationError(f"COMMAND_RUNNER_UNSUPPORTED: Unsupported runner '{runner}'.")

        return argv
