"""
platform/nautilus_harness_runtime/adapters/closeout_adapter.py
"""
import re
from pathlib import Path

class CloseoutAdapter:
    def __init__(self, closeout_path: Path):
        self.closeout_path = closeout_path

    def validate_sections(self, required_sections: list[str]) -> list[str]:
        if not self.closeout_path.exists():
            return [f"Closeout file missing: {self.closeout_path}"]

        with open(self.closeout_path, "r", encoding="utf-8") as f:
            content = f.read()

        failures = []
        for sec in required_sections:
            # Check for header presence
            pattern = re.compile(rf"##\s+\d*\.?\s*{re.escape(sec)}", re.IGNORECASE)
            if not pattern.search(content):
                failures.append(f"Missing required closeout section: {sec}")

        return failures
