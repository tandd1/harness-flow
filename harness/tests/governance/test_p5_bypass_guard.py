import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = ROOT / "harness" / "src" / "nautilus_harness_runtime"


def test_p5_static_bypass_guard():
    """
    Static AST scan enforcing that no direct SQL updates to 'harness.tasks' or
    direct inserts into 'harness.task_lifecycle_events' exist outside 'lifecycle_state_machine.py'.
    """
    violations = []
    forbidden_patterns = [
        re.compile(r"UPDATE\s+harness\.tasks", re.IGNORECASE),
        re.compile(r"INSERT\s+INTO\s+harness\.task_lifecycle_events", re.IGNORECASE)
    ]

    for py_file in SRC_DIR.rglob("*.py"):
        if py_file.name == "lifecycle_state_machine.py":
            continue

        content = py_file.read_text(encoding="utf-8")
        for line_num, line in enumerate(content.splitlines(), 1):
            for pattern in forbidden_patterns:
                if pattern.search(line):
                    violations.append(f"{py_file.relative_to(ROOT)}:{line_num} -> '{line.strip()}'")

    assert not violations, "FOUND DIRECT STATE MUTATION BYPASS VIOLATIONS:\n" + "\n".join(violations)
