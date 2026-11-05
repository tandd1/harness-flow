"""
harness/tests/governance/test_resource_resolver.py

Comprehensive tests for canonical resource resolution across source mode and frozen PyInstaller environments.
"""
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from nautilus_harness_runtime.resource_resolver import resolve_runtime_resource_path, load_json_schema

ROOT = Path(__file__).resolve().parents[3]

def test_source_mode_resolution():
    """Verify source mode resolves schemas directly from harness/schemas/ without resources copy."""
    path = resolve_runtime_resource_path("task_contract.schema.json", root_dir=ROOT)
    assert path.exists()
    assert "harness" in str(path)
    assert "schemas" in str(path)

    schema = load_json_schema("task_contract.schema.json", root_dir=ROOT)
    assert isinstance(schema, dict)
    assert "$schema" in schema or "properties" in schema

def test_frozen_meipass_resolution():
    """Verify frozen mode resolves schemas from sys._MEIPASS when running as a PyInstaller bundle."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_meipass = Path(tmpdir)
        mock_schemas = tmp_meipass / "harness" / "schemas"
        mock_schemas.mkdir(parents=True, exist_ok=True)
        mock_file = mock_schemas / "task_contract.schema.json"
        mock_file.write_text('{"title": "FrozenMeipassSchema"}', encoding="utf-8")

        with patch.object(sys, "_MEIPASS", str(tmp_meipass), create=True):
            resolved_path = resolve_runtime_resource_path("task_contract.schema.json")
            assert resolved_path == mock_file
            
            schema = load_json_schema("task_contract.schema.json")
            assert schema.get("title") == "FrozenMeipassSchema"

def test_frozen_exe_dir_resolution():
    """Verify frozen mode fallback resolves schemas from executable parent directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_exe_dir = Path(tmpdir)
        mock_exe = tmp_exe_dir / "nautilus-harness-runtime.exe"
        mock_schemas = tmp_exe_dir / "harness" / "schemas"
        mock_schemas.mkdir(parents=True, exist_ok=True)
        mock_file = mock_schemas / "task_contract.schema.json"
        mock_file.write_text('{"title": "FrozenExeDirSchema"}', encoding="utf-8")

        with patch.object(sys, "executable", str(mock_exe)):
            # Ensure _MEIPASS is not set
            if hasattr(sys, "_MEIPASS"):
                delattr(sys, "_MEIPASS")
            resolved_path = resolve_runtime_resource_path("task_contract.schema.json")
            assert resolved_path == mock_file
            
            schema = load_json_schema("task_contract.schema.json")
            assert schema.get("title") == "FrozenExeDirSchema"
