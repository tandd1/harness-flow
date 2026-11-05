import pytest
from unittest.mock import MagicMock
from nautilus_harness_runtime.application.task_identity_service import TaskIdentityService
from nautilus_harness_runtime.errors import (
    TaskAliasNotFoundError,
    TaskAliasAmbiguousError,
    TaskAliasCycleError,
    PolicyViolationError
)

def create_mock_repo(fetch_results=None):
    repo_mock = MagicMock()
    conn_mock = MagicMock()
    conn_mock.__bool__ = lambda self: True
    cur_mock = MagicMock()
    repo_mock._get_pg_conn.return_value = conn_mock
    conn_mock.cursor.return_value.__enter__.return_value = cur_mock
    if fetch_results is not None:
        cur_mock.fetchall.side_effect = fetch_results
    else:
        cur_mock.fetchall.return_value = []
        cur_mock.fetchone.return_value = None
    return repo_mock, cur_mock

def test_exact_canonical_lookup_succeeds():
    repo_mock, _ = create_mock_repo()
    service = TaskIdentityService(repository=repo_mock)
    canonical_id = "nva-2e-native-cache-bfed28"
    service.validate_legacy_task_id(canonical_id, "normal", "Title")

def test_prefix_lookup_fails():
    repo_mock, _ = create_mock_repo()
    service = TaskIdentityService(repository=repo_mock)
    with pytest.raises(PolicyViolationError) as exc:
        service.validate_legacy_task_id("NHR_1.1.18_PREFIX*", "normal", "Title")
    assert exc.value.code == "LEGACY_ID_GENERATOR_FORBIDDEN"

def test_truncated_id_lookup_fails():
    repo_mock, cur_mock = create_mock_repo()
    cur_mock.fetchone.return_value = ("nhr-1-1-18-full-canonical-id",)
    
    service = TaskIdentityService(repository=repo_mock)
    with pytest.raises(PolicyViolationError) as exc:
        service.validate_legacy_task_id("nhr-1-1-18-trunc", "normal", "Title")
    assert "truncated alias" in exc.value.message

def test_valid_alias_resolves():
    repo_mock, _ = create_mock_repo([
        [("nhr-1.1.18-canonical-target",)],
        []
    ])
    service = TaskIdentityService(repository=repo_mock)
    resolved = service.resolve_alias("alias-old-task-id")
    assert resolved == "nhr-1.1.18-canonical-target"

def test_unknown_alias_fails():
    repo_mock, _ = create_mock_repo([[]])
    service = TaskIdentityService(repository=repo_mock)
    with pytest.raises(TaskAliasNotFoundError) as exc:
        service.resolve_alias("unknown-alias-123")
    assert exc.value.code == "TASK_ALIAS_NOT_FOUND"

def test_duplicate_alias_fails():
    repo_mock, _ = create_mock_repo([
        [("canonical-target-1",), ("canonical-target-2",)]
    ])
    service = TaskIdentityService(repository=repo_mock)
    with pytest.raises(TaskAliasAmbiguousError) as exc:
        service.resolve_alias("ambiguous-alias")
    assert exc.value.code == "TASK_ALIAS_AMBIGUOUS"

def test_alias_cycle_fails():
    repo_mock, _ = create_mock_repo([
        [("alias-b",)],
        [("alias-a",)]
    ])
    service = TaskIdentityService(repository=repo_mock)
    with pytest.raises(TaskAliasCycleError) as exc:
        service.resolve_alias("alias-a")
    assert exc.value.code == "TASK_ALIAS_CYCLE"

def test_canonical_id_bypasses_alias_lookup():
    repo_mock, _ = create_mock_repo([
        [("nhr-1.1.18-canonical-self",)]
    ])
    service = TaskIdentityService(repository=repo_mock)
    resolved = service.resolve_alias("nhr-1.1.18-canonical-self")
    assert resolved == "nhr-1.1.18-canonical-self"
