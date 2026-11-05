"""
platform/nautilus_harness_runtime/adapters/trace_adapter.py
"""
import json
from pathlib import Path

class TraceAdapter:
    def __init__(self, trace_dir: Path):
        self.trace_dir = trace_dir

    def load_trace_journal(self, run_id: str) -> list:
        journal_path = self.trace_dir / run_id / "execution_journal.jsonl"
        if not journal_path.exists():
            return []
            
        entries = []
        with open(journal_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    entries.append(json.loads(line))
        return entries
