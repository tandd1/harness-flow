import pytest
from unittest.mock import patch
from nautilus_harness_runtime.secure_vault import SecureVault
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.application.release_workflow_service import ReleaseWorkflowService
from nautilus_harness_runtime.cli import main

def get_mock_init(tmp_path, vault_file):
    def mock_init(self):
        self.vault_dir = tmp_path
        self.vault_path = vault_file
        self._ensure_init()
    return mock_init

def test_secure_vault_owner_config(tmp_path):
    vault_file = tmp_path / "harness_secrets.dpapi"
    
    with patch.object(SecureVault, "__init__", get_mock_init(tmp_path, vault_file)):
        vault = SecureVault()
        assert not vault.is_owner_configured()
        
        # Initialize owner
        vault.init_owner("my_secure_owner_token_123")
        assert vault.is_owner_configured()
        assert vault.verify_owner_token("my_secure_owner_token_123")
        assert not vault.verify_owner_token("wrong_token")
        
        # Rotate owner
        vault.rotate_owner("new_owner_token_456")
        assert vault.verify_owner_token("new_owner_token_456")
        assert not vault.verify_owner_token("my_secure_owner_token_123")

def test_release_service_owner_validation_gates(tmp_path):
    vault_file = tmp_path / "harness_secrets.dpapi"
    
    with patch.object(SecureVault, "__init__", get_mock_init(tmp_path, vault_file)):
        vault = SecureVault()
        vault.init_owner("secret_owner_999")
        
        service = ReleaseWorkflowService(tmp_path)
        
        # approve_release with invalid token should fail
        with pytest.raises(PolicyViolationError) as exc:
            service.approve_release("NHR-1.1.14", "wrong_token")
        assert "OWNER_AUTH_REQUIRED" in str(exc.value)

        # promote_release with invalid token should fail
        with pytest.raises(PolicyViolationError) as exc:
            service.promote_release("NHR-1.1.14", "wrong_token")
        assert "OWNER_AUTH_REQUIRED" in str(exc.value)

def test_cli_vault_status(capsys, tmp_path):
    vault_file = tmp_path / "harness_secrets.dpapi"
    
    with patch.object(SecureVault, "__init__", get_mock_init(tmp_path, vault_file)):
        # When owner not configured
        main(["vault", "status"])
        out, _ = capsys.readouterr()
        assert "owner_configured: false" in out

        # Configure owner
        vault = SecureVault()
        vault.init_owner("some_token")
        
        main(["vault", "status"])
        out, _ = capsys.readouterr()
        assert "owner_configured: true" in out
        assert "some_token" not in out  # ensure token is not leaked

def test_cli_vault_init_mismatch_fails(capsys, tmp_path):
    vault_file = tmp_path / "harness_secrets.dpapi"
    
    with patch.object(SecureVault, "__init__", get_mock_init(tmp_path, vault_file)), \
         patch("getpass.getpass", side_effect=["pass1", "pass2"]), \
         patch("getpass.getuser", return_value="daodu"), \
         patch("sys.stdin.isatty", return_value=True), \
         patch("sys.stdout.isatty", return_value=True):
         
        exit_code = main(["vault", "init-owner"])
        assert exit_code == 1
        _, err = capsys.readouterr()
        assert "Tokens do not match" in err

def test_non_owner_identity_rejected(capsys, tmp_path):
    vault_file = tmp_path / "harness_secrets.dpapi"
    with patch.object(SecureVault, "__init__", get_mock_init(tmp_path, vault_file)), \
         patch("getpass.getuser", return_value="attacker"):
        
        exit_code = main(["vault", "init-owner"])
        assert exit_code == 1
        _, err = capsys.readouterr()
        assert "OWNER_AUTH_REQUIRED" in err

def test_piped_stdin_vault_init_rejected(capsys, tmp_path):
    vault_file = tmp_path / "harness_secrets.dpapi"
    with patch.object(SecureVault, "__init__", get_mock_init(tmp_path, vault_file)), \
         patch("getpass.getuser", return_value="daodu"), \
         patch("sys.stdin.isatty", return_value=False):
        
        exit_code = main(["vault", "init-owner"])
        assert exit_code == 1
        _, err = capsys.readouterr()
        assert "OWNER_INTERACTIVE_CONSOLE_REQUIRED" in err

def test_piped_stdin_approve_rejected(capsys, tmp_path):
    vault_file = tmp_path / "harness_secrets.dpapi"
    with patch.object(SecureVault, "__init__", get_mock_init(tmp_path, vault_file)), \
         patch("getpass.getuser", return_value="daodu"), \
         patch("sys.stdin.isatty", return_value=False):
        
        exit_code = main(["release", "approve", "--run-id", "NHR-1.1.14"])
        assert exit_code == 1
        _, err = capsys.readouterr()
        assert "OWNER_AUTH_REQUIRED: Interactive console required." in err

