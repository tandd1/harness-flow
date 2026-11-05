"""
platform/nautilus_harness_runtime/secret_scanner.py
"""
import re
from pathlib import Path
from nautilus_harness_runtime.errors import SecretLeakDetectedError

class SecretScanner:
    def __init__(self):
        # Scan for generic passwords, API keys, DSN credentials
        self.patterns = [
            re.compile(r"password\s*=\s*['\"][a-zA-Z0-9_/]{8,}['\"]", re.IGNORECASE),
            re.compile(r"api_key\s*=\s*['\"][a-zA-Z0-9_/]{16,}['\"]", re.IGNORECASE),
            re.compile(r"postgresql://[a-zA-Z0-9_]+:[a-zA-Z0-9_]+@[a-zA-Z0-9_\-\.]+:\d+/[a-zA-Z0-9_]+"),
            re.compile(r"\d{8,10}:[a-zA-Z0-9_\-]{35}") # Telegram bot token regex
        ]
        self.registered_secrets = set()

    def register_secret(self, secret: str):
        if secret and len(secret) >= 8:
            # Avoid registering dummy placeholders or empty strings
            if not any(placeholder in secret.upper() for placeholder in ["PLACEHOLDER", "YOUR_", "DUMMY", "TEST"]):
                self.registered_secrets.add(secret)

    def redact(self, text: str) -> str:
        if not text:
            return ""
        
        # Redact registered dynamic secrets first
        for secret in self.registered_secrets:
            text = text.replace(secret, "<REDACTED>")

        # Redact using structural patterns
        # Redact Telegram bot tokens
        text = re.sub(r"\d{8,10}:[a-zA-Z0-9_\-]{35}", "<REDACTED_TELEGRAM_TOKEN>", text)
        # Redact PostgreSQL DSN credentials
        text = re.sub(r"postgresql://[a-zA-Z0-9_]+:[a-zA-Z0-9_]+@", "postgresql://nautilus_user:<REDACTED_PASSWORD>@", text)
        
        return text

    def scan_file(self, file_path: Path):
        if not file_path.exists():
            return
        # Skip binaries or cached directories
        if file_path.suffix not in [".py", ".json", ".yaml", ".yml", ".sql", ".sh", ".ps1"]:
            return
            
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                
            for pattern in self.patterns:
                match = pattern.search(content)
                if match:
                    matched_str = match.group(0)
                    if "PLACEHOLDER" not in matched_str.upper() and "YOUR_" not in matched_str.upper() and "REDACTED" not in matched_str.upper():
                        raise SecretLeakDetectedError(f"Security violation: Plaintext secret leak detected in {file_path}: {matched_str[:20]}...")
        except SecretLeakDetectedError:
            raise
        except Exception:
            pass
            
    def scan_directory(self, dir_path: Path):
        for p in dir_path.rglob("*"):
            if p.is_file():
                self.scan_file(p)
