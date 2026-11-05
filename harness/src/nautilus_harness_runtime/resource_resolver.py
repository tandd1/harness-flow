"""
platform/nautilus_harness_runtime/resource_resolver.py

Canonical resolution for schemas, templates, and runtime assets without manual file copying.
"""
import sys
import json
import logging
from pathlib import Path
from typing import Dict, Any

log = logging.getLogger("harness.runtime.resource_resolver")

def resolve_runtime_resource_path(filename: str, root_dir: Path = None) -> Path:
    """Resolve a runtime resource file path from candidate locations without manual copying."""
    candidates = []
    if root_dir:
        candidates.append(root_dir / "harness" / "schemas" / filename)
        candidates.append(root_dir / "harness" / "config" / filename)
    
    # Executable or MEIPASS bundled directory
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "harness" / "schemas" / filename)
        candidates.append(Path(meipass) / "harness" / "config" / filename)
        
    exe_dir = Path(sys.executable).parent
    candidates.append(exe_dir / "harness" / "schemas" / filename)
    candidates.append(exe_dir / "harness" / "config" / filename)
    
    # Internal module resources fallback
    resource_pkg = Path(__file__).parent / "resources" / filename
    candidates.append(resource_pkg)

    for path in candidates:
        if path.is_file():
            return path
            
    raise FileNotFoundError(f"Runtime resource '{filename}' not found across candidate paths: {[str(c) for c in candidates]}")

def load_json_schema(filename: str, root_dir: Path = None) -> Dict[str, Any]:
    """Load JSON schema from resolved canonical location."""
    path = resolve_runtime_resource_path(filename, root_dir)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
