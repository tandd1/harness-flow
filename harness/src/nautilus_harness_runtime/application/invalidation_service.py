import os
import json
import time
import subprocess
from pathlib import Path
from nautilus_harness_runtime.checkpoint_store import CheckpointStore

class InvalidationService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.reports_dir = root_dir / "reports"

    def _get_git_head(self) -> str:
        res = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=str(self.root_dir))
        if res.returncode != 0:
            return "unknown"
        return res.stdout.strip()

    def invalidate_run(self, task_id: str, run_id: str, reason: str) -> None:
        run_dir = self.reports_dir / task_id / run_id
        if not run_dir.exists():
            run_dir = self.root_dir / "docs" / "governance" / "evidence" / task_id / run_id
        if not run_dir.exists():
            raise FileNotFoundError(f"Run directory not found: {run_id}")

        # Load Checkpoint to check status
        store = CheckpointStore(run_dir)
        checkpoint = store.load_checkpoint()

        if checkpoint.run_status == "INVALIDATED":
            print(f"[WARNING] Run {run_id} is already invalidated.")
            return

        # Update run status
        checkpoint.run_status = "INVALIDATED"
        store.save_checkpoint(checkpoint)

        # Audit event inside journal
        journal_file = run_dir / "execution_journal.jsonl"
        audit_entry = {
            "step_id": "INVALIDATED",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "reason": reason,
            "git_head": self._get_git_head()
        }
        with open(journal_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(audit_entry) + "\n")

        # Clear active lease if it belongs to this run
        active_lease_file = self.reports_dir / "active_lease.json"
        if active_lease_file.exists():
            try:
                with open(active_lease_file, "r", encoding="utf-8") as lf:
                    lease_data = json.load(lf)
                if lease_data.get("task_id") == task_id and lease_data.get("run_id") == run_id:
                    os.remove(active_lease_file)
                    print("✓ Active lease removed.")
            except Exception as e:
                print(f"[WARNING] Failed to update active lease: {e}")

        # Clear task-specific workspace lease if it belongs to this run (WP3)
        task_lease_file = self.reports_dir / task_id / "workspace_lease.json"
        if task_lease_file.exists():
            try:
                with open(task_lease_file, "r", encoding="utf-8") as tf:
                    tlease_data = json.load(tf)
                if tlease_data.get("run_id") == run_id:
                    os.remove(task_lease_file)
                    print("✓ Task workspace lease removed.")
            except Exception as e:
                print(f"[WARNING] Failed to update task workspace lease: {e}")

        # Revert story_lifecycle.state in PostgreSQL database to planned/open!
        from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
        repo = HarnessRepository(self.root_dir)
        try:
            repo.update_story_lifecycle_state(task_id, "open")
            repo.update_story_status(task_id, "planned")
            print("✓ Story status reverted to planned in registry database.")
        except Exception as e:
            print(f"[WARNING] Failed to update registry database: {e}")

        # Reset vNext task and run state to permit clean re-preparation
        conn = repo._get_pg_conn()
        if conn:
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE harness.tasks SET state = 'BOOTSTRAPPED', updated_at = NOW() WHERE task_id = %s;",
                        (task_id,)
                    )
                    cur.execute(
                        "UPDATE harness.vnext_tasks SET selected_run_id = NULL, current_state = 'BOOTSTRAPPED', updated_at = NOW() WHERE task_id = %s;",
                        (task_id,)
                    )
                    cur.execute(
                        "UPDATE harness.vnext_runs SET current_state = 'INVALIDATED', updated_at = NOW() WHERE run_id = %s;",
                        (run_id,)
                    )
                conn.commit()
                print("✓ vNext task and run state reset to BOOTSTRAPPED.")
            except Exception as pg_err:
                conn.rollback()
                print(f"[WARNING] Failed to reset vNext task/run state: {pg_err}")

