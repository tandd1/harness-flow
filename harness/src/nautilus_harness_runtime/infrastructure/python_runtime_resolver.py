"""
platform/nautilus_harness_runtime/infrastructure/python_runtime_resolver.py
"""
import os
import sys
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

class PythonResolverException(Exception):
    pass

@dataclass(frozen=True)
class ResolvedPython:
    argv_prefix: Tuple[str, ...]
    source: str
    executable: str
    version: str

class PythonRuntimeResolver:
    def __init__(self, root_dir: Path, interpreter_path: Optional[str] = None):
        self.root_dir = root_dir
        self.interpreter_path = interpreter_path

    def _probe_candidate(self, cmd_prefix: Tuple[str, ...], source_name: str) -> Optional[ResolvedPython]:
        # Probe command: <python> -c "import sys; print(sys.executable); print('.'.join(map(str, sys.version_info[:3])))"
        probe_code = "import sys; print(sys.executable); print('.'.join(map(str, sys.version_info[:3])))"
        argv = list(cmd_prefix) + ["-c", probe_code]
        try:
            res = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=5,
                shell=False
            )
            if res.returncode == 0:
                lines = res.stdout.strip().splitlines()
                if len(lines) >= 2:
                    resolved_exe = lines[0].strip()
                    version = lines[1].strip()
                    # Validate version fits minimum (e.g. 3.8+)
                    v_parts = list(map(int, version.split('.')))
                    if v_parts[0] < 3 or (v_parts[0] == 3 and v_parts[1] < 8):
                        return None
                    return ResolvedPython(
                        argv_prefix=cmd_prefix,
                        source=source_name,
                        executable=resolved_exe,
                        version=version
                    )
        except Exception:
            pass
        return None

    def resolve(self) -> ResolvedPython:
        # Candidate 1: Declared in runtime config
        if self.interpreter_path:
            p = Path(self.interpreter_path)
            if p.is_absolute() and p.exists():
                res = self._probe_candidate((str(p),), "runtime_config")
                if res:
                    return res

        # Candidate 2: Env NAUTILUS_HARNESS_PYTHON
        env_py = os.getenv("NAUTILUS_HARNESS_PYTHON")
        if env_py:
            res = self._probe_candidate((env_py,), "env_nautilus_harness_python")
            if res:
                return res

        # Candidate 3: Project virtualenv
        if os.name == 'nt':
            venv_path = self.root_dir / ".venv" / "Scripts" / "python.exe"
        else:
            venv_path = self.root_dir / ".venv" / "bin" / "python"

        if venv_path.exists():
            res = self._probe_candidate((str(venv_path),), "project_venv")
            if res:
                return res

        # Candidate 4: sys.executable (if not frozen)
        if not getattr(sys, 'frozen', False):
            res = self._probe_candidate((sys.executable,), "sys_executable")
            if res:
                return res

        # Candidate 5: Windows Python launcher
        if os.name == 'nt':
            res = self._probe_candidate(("py", "-3"), "windows_launcher")
            if res:
                return res

        # Candidate 6: PATH python
        res = self._probe_candidate(("python",), "path_python")
        if res:
            return res

        raise PythonResolverException("PYTHON_INTERPRETER_NOT_RESOLVED: Failed to resolve a valid Python 3.8+ interpreter candidate.")
