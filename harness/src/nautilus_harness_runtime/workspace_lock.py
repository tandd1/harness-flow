import json
from pathlib import Path
from nautilus_harness_runtime.errors import PolicyViolationError

def assert_workspace_not_frozen(root_dir: Path, current_task_id: str) -> None:
    """Verifies that the workspace is not frozen under a lock belonging to another task."""
    lock_file = root_dir / "harness" / "generated" / "workspace_freeze.lock"
    if lock_file.exists():
        try:
            with open(lock_file, "r", encoding="utf-8") as f:
                lock_data = json.load(f)
            locked_task = lock_data.get("task_id")
            if locked_task and locked_task != current_task_id:
                raise PolicyViolationError(
                    f"WORKSPACE_FROZEN: Workspace is frozen for task '{locked_task}'. "
                    f"Cannot execute prepare/cycle/resume for task '{current_task_id}'.",
                    "WORKSPACE_FROZEN"
                )
        except PolicyViolationError:
            raise
        except Exception:
            # If the lock file is corrupt or unreadable, assume it exists and block other tasks
            raise PolicyViolationError(
                "WORKSPACE_FROZEN: Workspace freeze lock file is present but unreadable.",
                "WORKSPACE_FROZEN"
            )
