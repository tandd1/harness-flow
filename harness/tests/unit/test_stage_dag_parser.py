"""
harness/tests/unit/test_stage_dag_parser.py

Unit test suite for Command Role Contract & Stage DAG Parser (WP4).
Includes strict negative type validation and fail-closed manifest boundary checks.
"""

import pytest
from nautilus_harness_runtime.parsers.command_manifest_parser import (
    CommandManifestValidationError,
    CommandRole,
    CommandType,
    parse_command_manifest,
)
from nautilus_harness_runtime.parsers.stage_dag_parser import (
    StageDAGValidationError,
    parse_stage_dag,
)


def test_command_manifest_parser_success():
    yaml_text = """
commands:
  - command_id: cmd_01
    command_role: PREPARE
    command_type: PYTHON_SCRIPT
    argv: ["python", "scripts/prepare.py"]
    cwd: "workspaces/run_01"
    timeout_seconds: 60
  - command_id: cmd_02
    command_role: VERIFY
    command_type: SHELL_CMD
    argv: ["pytest", "tests/"]
    cwd: "workspaces/run_01"
    timeout_seconds: 300
"""
    manifest = parse_command_manifest(yaml_text)
    assert manifest.has_command("cmd_01")
    cmd1 = manifest.get_command("cmd_01")
    assert cmd1.command_role == CommandRole.PREPARE
    assert cmd1.command_type == CommandType.PYTHON_SCRIPT
    assert cmd1.timeout_seconds == 60


def test_command_manifest_parser_strict_type_validations():
    # 1. command_id is int (123) instead of string
    bad_id = """
commands:
  - command_id: 123
    command_role: PREPARE
    command_type: BINARY
    argv: ["./bin"]
    cwd: "ws"
    timeout_seconds: 10
"""
    with pytest.raises(CommandManifestValidationError) as exc:
        parse_command_manifest(bad_id)
    assert "INVALID_COMMAND_ID" in str(exc.value)

    # 2. cwd is null / None instead of string
    bad_cwd_null = """
commands:
  - command_id: c2
    command_role: CYCLE
    command_type: BINARY
    argv: ["./bin"]
    cwd: null
    timeout_seconds: 10
"""
    with pytest.raises(CommandManifestValidationError) as exc:
        parse_command_manifest(bad_cwd_null)
    assert "INVALID_CWD" in str(exc.value)

    # 3. timeout_seconds is boolean (true) instead of positive int
    bad_timeout_bool = """
commands:
  - command_id: c3
    command_role: CYCLE
    command_type: BINARY
    argv: ["./bin"]
    cwd: "ws"
    timeout_seconds: true
"""
    with pytest.raises(CommandManifestValidationError) as exc:
        parse_command_manifest(bad_timeout_bool)
    assert "INVALID_TIMEOUT" in str(exc.value)


def test_stage_dag_parser_strict_type_and_manifest_requirements():
    manifest_yaml = """
commands:
  - command_id: c1
    command_role: PREPARE
    command_type: BINARY
    argv: ["bin"]
    cwd: "ws"
    timeout_seconds: 10
"""
    manifest = parse_command_manifest(manifest_yaml)

    # 1. stage_id is null / None
    bad_stage_null = """
stages:
  - stage_id: null
    command_ids: ["c1"]
    depends_on: []
"""
    with pytest.raises(StageDAGValidationError) as exc:
        parse_stage_dag(bad_stage_null, manifest)
    assert "INVALID_STAGE_ID" in str(exc.value)

    # 2. Manifest omitted / None raises MANIFEST_REQUIRED
    valid_stage = """
stages:
  - stage_id: s1
    command_ids: ["c1"]
    depends_on: []
"""
    with pytest.raises(StageDAGValidationError) as exc:
        parse_stage_dag(valid_stage, manifest=None)
    assert "MANIFEST_REQUIRED" in str(exc.value)
