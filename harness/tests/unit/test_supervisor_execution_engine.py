"""
harness/tests/unit/test_supervisor_execution_engine.py

Unit test suite for Signed Supervisor Subprocess Execution Engine (WP5).
Verifies exact entrypoint matching, 4-field scope binding, workspace containment, and strict worker environment allowlist filtering.
"""

from unittest.mock import MagicMock, patch
import pytest
from nautilus_harness_runtime.engine.supervisor_execution_engine import (
    SignedExecutionToken,
    SupervisorExecutionEngine,
    SupervisorExecutionError,
    assert_worker_cannot_mutate_lifecycle_db,
)
from nautilus_harness_runtime.parsers.command_manifest_parser import (
    CommandDefinition,
    CommandRole,
    CommandType,
)


def test_signed_execution_token_verification_and_scope():
    token = SignedExecutionToken.create(
        task_id="TASK-WP5-1",
        run_id="RUN-WP5-1",
        stage_id="stage_cycle",
        command_id="cmd_verify",
        secret_key="secret_key_123",
    )
    assert token.verify("secret_key_123") is True
    assert token.verify("wrong_secret_key") is False

    with pytest.raises(ValueError):
        SignedExecutionToken.create("T", "R", "S", "C", secret_key="")


def test_supervisor_execution_strict_entrypoint_and_workspace_containment(tmp_path):
    engine = SupervisorExecutionEngine(secret_key="secret_key_123")

    # 1. Invalid Entrypoint -> must raise ENTRYPOINT_VIOLATION
    bad_entrypoint_cmd = CommandDefinition(
        command_id="cmd_unauthorized",
        command_role=CommandRole.CYCLE,
        command_type=CommandType.SHELL_CMD,
        argv=["python", "scratch_script.py"],
        cwd=".",
        timeout_seconds=10,
    )
    token = SignedExecutionToken.create("TASK-WP5-1", "RUN-WP5-1", "stage_cycle", "cmd_unauthorized", "secret_key_123")

    with pytest.raises(SupervisorExecutionError) as exc:
        engine.execute_subprocess(
            command_def=bad_entrypoint_cmd,
            token=token,
            task_id="TASK-WP5-1",
            run_id="RUN-WP5-1",
            stage_id="stage_cycle",
            workspace_root=str(tmp_path),
        )
    assert "ENTRYPOINT_VIOLATION" in str(exc.value)

    # 2. Token Scope Mismatch
    valid_cli_cmd = CommandDefinition(
        command_id="cmd_valid",
        command_role=CommandRole.CYCLE,
        command_type=CommandType.BINARY,
        argv=["harness-cli", "cycle"],
        cwd=".",
        timeout_seconds=10,
    )
    token_mismatch = SignedExecutionToken.create("TASK-WP5-DIFFERENT", "RUN-WP5-1", "stage_cycle", "cmd_valid", "secret_key_123")

    with pytest.raises(SupervisorExecutionError) as exc:
        engine.execute_subprocess(
            command_def=valid_cli_cmd,
            token=token_mismatch,
            task_id="TASK-WP5-1",
            run_id="RUN-WP5-1",
            stage_id="stage_cycle",
            workspace_root=str(tmp_path),
        )
    assert "TOKEN_SCOPE_MISMATCH" in str(exc.value)

    # 3. Workspace Escape Violation
    escape_cmd = CommandDefinition(
        command_id="cmd_escape",
        command_role=CommandRole.CYCLE,
        command_type=CommandType.BINARY,
        argv=["harness-cli", "cycle"],
        cwd="../outside_workspace",
        timeout_seconds=10,
    )
    token_escape = SignedExecutionToken.create("TASK-WP5-1", "RUN-WP5-1", "stage_cycle", "cmd_escape", "secret_key_123")

    with pytest.raises(SupervisorExecutionError) as exc:
        engine.execute_subprocess(
            command_def=escape_cmd,
            token=token_escape,
            task_id="TASK-WP5-1",
            run_id="RUN-WP5-1",
            stage_id="stage_cycle",
            workspace_root=str(tmp_path),
        )
    assert "WORKSPACE_ESCAPE_VIOLATION" in str(exc.value)


@patch("subprocess.run")
def test_worker_environment_allowlist_filters_subprocess_call(mock_subprocess_run, tmp_path, monkeypatch):
    """Verify via mocked subprocess.run that actual env passed to subprocess contains NO DB credentials."""
    # Inject DB credentials into parent process environment
    monkeypatch.setenv("HARNESS_RUNTIME_DB_URL", "postgresql://user:pass@localhost:5432/prod_db")
    monkeypatch.setenv("POSTGRES_TEST_DSN", "postgresql://user:pass@localhost:5432/test_db")
    monkeypatch.setenv("POSTGRES_PASSWORD", "super_secret_pw")
    monkeypatch.setenv("PGPASSFILE", "/path/to/pgpass")
    monkeypatch.setenv("PATH", "/usr/bin")

    # Mock subprocess return value
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.stdout = "worker stdout"
    mock_proc.stderr = ""
    mock_subprocess_run.return_value = mock_proc

    engine = SupervisorExecutionEngine(secret_key="secret_key_123")
    cmd_def = CommandDefinition(
        command_id="cmd_valid",
        command_role=CommandRole.CYCLE,
        command_type=CommandType.BINARY,
        argv=["harness-cli", "cycle"],
        cwd=".",
        timeout_seconds=10,
    )
    token = SignedExecutionToken.create("TASK-WP5-1", "RUN-WP5-1", "stage_cycle", "cmd_valid", "secret_key_123")

    # Also pass DB credentials in env_override
    env_override = {
        "PGPASSWORD": "override_secret",
        "DATABASE_URL": "postgresql://user:pass@localhost:5432/override_db",
        "PYTHONPATH": "src",
    }

    res = engine.execute_subprocess(
        command_def=cmd_def,
        token=token,
        task_id="TASK-WP5-1",
        run_id="RUN-WP5-1",
        stage_id="stage_cycle",
        workspace_root=str(tmp_path),
        env_override=env_override,
    )

    assert res.is_success is True
    mock_subprocess_run.assert_called_once()
    passed_env = mock_subprocess_run.call_args.kwargs["env"]

    # Verify that NO DB credential keys exist in passed_env
    forbidden_keys = ["HARNESS_RUNTIME_DB_URL", "POSTGRES_TEST_DSN", "POSTGRES_PASSWORD", "PGPASSWORD", "PGPASSFILE", "DATABASE_URL"]
    for f_key in forbidden_keys:
        assert f_key not in passed_env, f"Forbidden credential key '{f_key}' found in subprocess environment!"

    # Assert allowed variables and injected metadata are present
    assert passed_env["HARNESS_EXECUTION_ROLE"] == "WORKER_SUBPROCESS"
    assert passed_env["HARNESS_STAGE_ID"] == "stage_cycle"
    assert passed_env["HARNESS_COMMAND_ID"] == "cmd_valid"
    assert passed_env["PATH"] == "/usr/bin"
    assert passed_env["PYTHONPATH"] == "src"

    # Security check helper succeeds on sanitized env
    assert_worker_cannot_mutate_lifecycle_db(passed_env)
