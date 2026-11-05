import json
import pytest
from pathlib import Path
from unittest.mock import MagicMock, patch

from nautilus_harness_runtime.errors import PhaseBoundaryError
from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
from nautilus_harness_runtime.execution_service import ExecutionService

def test_verify_successor_dependencies_not_closed():
    repo = HarnessRepository()
    
    # Mock postgres connection and cursor
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    
    # Predecessor found but in state 'STARTED' (not CLOSED)
    mock_cur.fetchone.side_effect = [
        ("story-auto-20260716-phase-6.2-policy-distribution",), # story_id
        ("STARTED",) # lifecycle state
    ]
    
    contract = {
        "successor_dependencies": [
            {"phase_id": "PHASE-6.2", "status": "CLOSED"}
        ]
    }
    
    with patch.object(repo, "_get_pg_conn", return_value=mock_conn):
        with pytest.raises(PhaseBoundaryError) as exc_info:
            repo.verify_successor_dependencies(contract)
        assert "is in status 'STARTED'" in str(exc_info.value)

def test_verify_successor_dependencies_closed():
    repo = HarnessRepository()
    
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    
    # Predecessor found and in state 'CLOSED_WITH_EVIDENCE'
    mock_cur.fetchone.side_effect = [
        ("story-auto-20260716-phase-6.2-policy-distribution",), # story_id
        ("CLOSED_WITH_EVIDENCE",) # lifecycle state
    ]
    
    contract = {
        "successor_dependencies": [
            {"phase_id": "PHASE-6.2", "status": "CLOSED"}
        ]
    }
    
    with patch.object(repo, "_get_pg_conn", return_value=mock_conn):
        # Should not raise any error
        repo.verify_successor_dependencies(contract)

def test_db_target_lock_invalid_mode():
    root = Path(".")
    exec_service = ExecutionService(root, "test-task", "run_123")
    
    # Write a dummy contract
    contract = {
        "database_change": {
            "mode": "INVALID_MODE"
        }
    }
    contract_path = exec_service.run_dir / "task_contract.json"
    with open(contract_path, "w", encoding="utf-8") as f:
        json.dump(contract, f)
        
    code, out, err = exec_service._execute_stage_logic("db_target_lock", {}, contract_path)
    assert code == 1
    assert "Invalid database change mode" in err

def test_db_permission_diff_verify_public_grants():
    root = Path(".")
    exec_service = ExecutionService(root, "test-task", "run_123")
    
    # Mock lock file
    lock_file = exec_service.run_dir / "db_lock.json"
    with open(lock_file, "w") as lf:
        json.dump({"target_database": "test_db"}, lf)
        
    # Mock DatabaseAdapter to return a public grant
    mock_adapter = MagicMock()
    mock_adapter.execute_query.return_value = [("PUBLIC", "some_table", "SELECT")]
    
    with patch("nautilus_harness_runtime.adapters.database_adapter.DatabaseAdapter", return_value=mock_adapter):
        code, out, err = exec_service._execute_stage_logic("db_permission_diff_verify", {}, Path("dummy"))
        assert code == 1
        assert "PUBLIC_GRANTS_VIOLATION" in err
