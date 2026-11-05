import pytest
from unittest.mock import MagicMock
from nautilus_harness_runtime.database.unit_of_work import UnitOfWork
from nautilus_harness_runtime.application.task_identity_service import TaskIdentityService
from nautilus_harness_runtime.errors import (
    PlanHashConflictError,
    DatabaseUnavailableError
)

def create_mock_repo():
    repo_mock = MagicMock()
    conn_mock = MagicMock()
    conn_mock.__bool__ = lambda self: True
    cur_mock = MagicMock()
    repo_mock._get_pg_conn.return_value = conn_mock
    conn_mock.cursor.return_value.__enter__.return_value = cur_mock
    repo_mock.get_story.return_value = None
    return repo_mock, conn_mock, cur_mock

def test_unit_of_work_commit_on_success():
    repo_mock, conn_mock, _ = create_mock_repo()
    uow = UnitOfWork(repo_mock)
    with uow as conn:
        assert conn == conn_mock
    conn_mock.commit.assert_called_once()
    conn_mock.rollback.assert_not_called()

def test_unit_of_work_rollback_on_exception():
    repo_mock, conn_mock, _ = create_mock_repo()
    uow = UnitOfWork(repo_mock)
    with pytest.raises(ValueError):
        with uow:
            raise ValueError("Simulated DB operation error")
    conn_mock.rollback.assert_called_once()

def test_unit_of_work_unavailable_database():
    repo_mock = MagicMock()
    repo_mock._get_pg_conn.return_value = None
    uow = UnitOfWork(repo_mock)
    with pytest.raises(DatabaseUnavailableError) as exc:
        with uow:
            pass
    assert exc.value.code == "DATABASE_UNAVAILABLE"

def test_plan_hash_conflict_fails(tmp_path):
    repo_mock, _, _ = create_mock_repo()
    service = TaskIdentityService(root_dir=tmp_path, repository=repo_mock)
    
    # Setup mapping file with hash-A
    pkg_dir = tmp_path / "phase_packages" / "nhr-1-1-18-test" / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    mapping_file = pkg_dir / "identity_mapping.yaml"
    mapping_file.write_text("plan_sha256: hash-A\n")
    
    # Re-checking with different plan hash hash-B must raise PlanHashConflictError
    with pytest.raises(PlanHashConflictError) as exc:
        service.check_collision("nhr-1-1-18-test", "hash-B")
    assert exc.value.code == "PLAN_HASH_CONFLICT"

def test_idempotent_bootstrap_reexecution(tmp_path):
    repo_mock, _, _ = create_mock_repo()
    service = TaskIdentityService(root_dir=tmp_path, repository=repo_mock)
    
    # Setup mapping file with hash-A
    pkg_dir = tmp_path / "phase_packages" / "nhr-1-1-18-test" / "v1.0.0"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    mapping_file = pkg_dir / "identity_mapping.yaml"
    mapping_file.write_text("plan_sha256: hash-A\n")
    
    # Re-checking with same plan hash hash-A returns mapping idempotently
    mapping = service.check_collision("nhr-1-1-18-test", "hash-A")
    assert mapping["plan_sha256"] == "hash-A"
