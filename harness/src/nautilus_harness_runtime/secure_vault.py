import os
import json
import hmac
import hashlib
import ctypes
from ctypes import wintypes
from pathlib import Path

# DPAPI Ctypes Definitions
class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte))
    ]

# Manage memory allocations via LocalFree
try:
    LocalFree = ctypes.windll.kernel32.LocalFree
    LocalFree.argtypes = [wintypes.HLOCAL]
    LocalFree.restype = wintypes.HLOCAL

    CryptProtectData = ctypes.windll.crypt32.CryptProtectData
    CryptProtectData.argtypes = [
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p
    ]
    CryptProtectData.restype = wintypes.BOOL

    CryptUnprotectData = ctypes.windll.crypt32.CryptUnprotectData
    CryptUnprotectData.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p
    ]
    CryptUnprotectData.restype = wintypes.BOOL
    HAS_DPAPI = True
except Exception:
    HAS_DPAPI = False

class SecureVault:
    def __init__(self):
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            self.vault_dir = Path(local_app_data) / "NautilusHarness"
        else:
            self.vault_dir = Path.home() / "AppData" / "Local" / "NautilusHarness"
            
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.vault_path = self.vault_dir / "harness_secrets.dpapi"
        
        # Ensure initialization
        self._ensure_init()

    def _encrypt(self, data: bytes) -> bytes:
        if not HAS_DPAPI:
            # Fallback for non-Windows test environments (plain base64 or obfuscation)
            import base64
            return base64.b64encode(data)
            
        data_in = DATA_BLOB()
        data_in.cbData = len(data)
        data_in.pbData = ctypes.cast(ctypes.create_string_buffer(data), ctypes.POINTER(ctypes.c_byte))
        
        data_out = DATA_BLOB()
        if not CryptProtectData(ctypes.byref(data_in), "harness_secrets", None, None, None, 0, ctypes.byref(data_out)):
            raise OSError("CryptProtectData failed")
        
        result = ctypes.string_at(data_out.pbData, data_out.cbData)
        LocalFree(data_out.pbData)
        return result

    def _decrypt(self, data: bytes) -> bytes:
        if not HAS_DPAPI:
            import base64
            return base64.b64decode(data)
            
        data_in = DATA_BLOB()
        data_in.cbData = len(data)
        data_in.pbData = ctypes.cast(ctypes.create_string_buffer(data), ctypes.POINTER(ctypes.c_byte))
        
        data_out = DATA_BLOB()
        if not CryptUnprotectData(ctypes.byref(data_in), None, None, None, None, 0, ctypes.byref(data_out)):
            raise OSError("CryptUnprotectData failed")
            
        result = ctypes.string_at(data_out.pbData, data_out.cbData)
        LocalFree(data_out.pbData)
        return result

    def _ensure_init(self):
        if not self.vault_path.exists():
            defaults = {
                "builder_token": "default_builder_token_secret_123",
                "owner_token": None,
                "hmac_key": "default_hmac_key_secret_789"
            }
            serialized = json.dumps(defaults).encode("utf-8")
            encrypted = self._encrypt(serialized)
            with open(self.vault_path, "wb") as f:
                f.write(encrypted)

    def _load_secrets(self) -> dict:
        with open(self.vault_path, "rb") as f:
            encrypted = f.read()
        decrypted = self._decrypt(encrypted)
        return json.loads(decrypted.decode("utf-8"))

    def verify_builder_token(self, token: str) -> bool:
        if not token:
            return False
        secrets = self._load_secrets()
        return secrets.get("builder_token") == token

    def verify_owner_token(self, token: str) -> bool:
        if not token:
            return False
        secrets = self._load_secrets()
        return secrets.get("owner_token") == token

    def is_owner_configured(self) -> bool:
        try:
            secrets = self._load_secrets()
            return secrets.get("owner_token") is not None
        except Exception:
            return False

    def resolve_owner_token(self) -> str:
        """Public canonical method to resolve Owner token securely."""
        token = os.environ.get("HARNESS_OWNER_TOKEN")
        if token and self.verify_owner_token(token):
            return token
        secrets = self._load_secrets()
        owner_tok = secrets.get("owner_token")
        if owner_tok:
            return owner_tok
        raise RuntimeError("BLOCKED_CANONICAL_CREDENTIAL_INJECTION_UNAVAILABLE: Owner token not configured in SecureVault.")

    def resolve_builder_token(self) -> str:
        """Public canonical method to resolve Builder token securely."""
        token = os.environ.get("HARNESS_RELEASE_BUILDER_TOKEN")
        if token and self.verify_builder_token(token):
            return token
        secrets = self._load_secrets()
        b_tok = secrets.get("builder_token")
        if b_tok:
            return b_tok
        raise RuntimeError("BLOCKED_CANONICAL_CREDENTIAL_INJECTION_UNAVAILABLE: Builder token not configured in SecureVault.")

    def init_owner(self, token: str) -> None:
        if not token:
            raise ValueError("Token cannot be empty.")
        secrets = self._load_secrets()
        secrets["owner_token"] = token
        serialized = json.dumps(secrets).encode("utf-8")
        encrypted = self._encrypt(serialized)
        with open(self.vault_path, "wb") as f:
            f.write(encrypted)

    def rotate_owner(self, token: str) -> None:
        self.init_owner(token)

    def sign_input_hmac(self, data: bytes) -> str:
        secrets = self._load_secrets()
        key = secrets.get("hmac_key", "default_hmac_key_secret_789")
        return hmac.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest()
