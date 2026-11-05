"""
platform/nautilus_harness_runtime/checkpoint_store.py
"""
import os
import json
import time
import logging
from pathlib import Path
from nautilus_harness_runtime.stage_graph import StageGraph
from nautilus_harness_runtime.models.checkpoint import Checkpoint, StageState, StageNotFoundException
from nautilus_harness_runtime.infrastructure.file_lock import FileLock

log = logging.getLogger("harness.runtime.checkpoint_store")

class CheckpointStore:
    def __init__(self, run_dir: Path):
        import sys
        self.run_dir = run_dir
        self.checkpoint_path = run_dir / "context_checkpoint.json"
        if getattr(sys, 'frozen', False):
            meipass = getattr(sys, '_MEIPASS', '')
            candidates = [
                Path(meipass) / "schemas" / "checkpoint.schema.json",
                Path(__file__).resolve().parents[1] / "schemas" / "checkpoint.schema.json",
                Path.cwd() / "harness" / "schemas" / "checkpoint.schema.json",
                Path(__file__).resolve().parents[2] / "schemas" / "checkpoint.schema.json",
            ]
        else:
            candidates = [
                Path.cwd() / "harness" / "schemas" / "checkpoint.schema.json",
                Path(__file__).resolve().parents[2] / "schemas" / "checkpoint.schema.json",
                Path(__file__).resolve().parents[1] / "schemas" / "checkpoint.schema.json",
            ]
        self.schema_path = next((c for c in candidates if c.exists()), candidates[0])

    def load_checkpoint(self) -> Checkpoint:
        if not self.checkpoint_path.exists():
            raise FileNotFoundError(f"Checkpoint file not found: {self.checkpoint_path}")
        return Checkpoint.load_and_validate(self.checkpoint_path, self.schema_path)

    def load_or_initialize_checkpoint(
        self,
        task_id: str,
        stage_graph: StageGraph,
        checkpoint_schema_version: str = "1.0",
        stage_graph_version: str = "1.0"
    ) -> Checkpoint:
        lock_path = self.run_dir / f"{task_id}_checkpoint.lock"
        lock = FileLock(lock_path, task_id, "checkpoint_initialize")
        lock.acquire()
        try:
            if self.checkpoint_path.exists():
                try:
                    checkpoint = self.load_checkpoint()
                    # Check graph stages match
                    for stage in stage_graph.get_topological_order():
                        if stage not in checkpoint.stages:
                            raise ValueError(f"CHECKPOINT_STAGE_GRAPH_MISMATCH: Missing stage {stage}")
                    return checkpoint
                except Exception as e:
                    log.warning(f"Existing checkpoint corrupt or mismatched: {e}. Re-initializing.")

            # Create new checkpoint stages shell
            stages = {}
            for stage in stage_graph.get_topological_order():
                stages[stage] = StageState(
                    status="PENDING",
                    attempt=0
                )

            checkpoint = Checkpoint(
                checkpoint_schema_version=checkpoint_schema_version,
                stage_graph_version=stage_graph_version,
                task_id=task_id,
                run_id=self.run_dir.name,
                run_status="RUN_CREATED",
                stages=stages
            )
            self.save_checkpoint(checkpoint)
            return checkpoint
        finally:
            lock.release()

    def save_checkpoint(self, checkpoint: Checkpoint):
        self.run_dir.mkdir(parents=True, exist_ok=True)
        temp_path = self.checkpoint_path.with_suffix(".tmp")
        
        # Write to temporary file
        fd = os.open(str(temp_path), os.O_CREAT | os.O_WRONLY | os.O_TRUNC)
        try:
            serialized = json.dumps(checkpoint.to_dict(), indent=2)
            os.write(fd, serialized.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
            
        # Atomic replace with Windows file lock retry defense
        if self.checkpoint_path.exists():
            try:
                os.chmod(str(self.checkpoint_path), 0o666)
            except Exception:
                pass
        for attempt in range(15):
            try:
                os.replace(str(temp_path), str(self.checkpoint_path))
                break
            except (PermissionError, OSError):
                if attempt == 14:
                    raise
                time.sleep(0.05)

    def validate_checkpoint_reuse(self, stage_id: str, current_hashes: dict, stage_graph: StageGraph) -> bool:
        try:
            checkpoint = self.load_checkpoint()
        except Exception:
            return False

        try:
            stage_data = checkpoint.stage(stage_id)
        except StageNotFoundException:
            return False

        if stage_data.status != "PASS":
            return False

        # Verify all generic structural hashes to guarantee reuse safety
        mismatch = False
        for key in ["input_hash", "package_hash", "runtime_hash", "git_head"]:
            if getattr(stage_data, key, None) != current_hashes.get(key):
                mismatch = True
                break
                
        # Compare validator hashes dictionary
        expected_validators = stage_data.validator_hashes or {}
        actual_validators = current_hashes.get("validator_hashes", {})
        if expected_validators != actual_validators:
            mismatch = True

        if mismatch:
            # Invalidate this stage and all downstream descendants
            self.invalidate_stage(stage_id, stage_graph)
            return False

        return True

    def invalidate_stage(self, stage_id: str, stage_graph: StageGraph):
        try:
            checkpoint = self.load_checkpoint()
        except Exception:
            return

        descendants = stage_graph.get_descendants(stage_id)
        targets = {stage_id} | descendants
        
        for tgt in targets:
            if tgt in checkpoint.stages:
                # Mark as STALE to force re-execution
                checkpoint.stages[tgt].status = "STALE"
                
        self.save_checkpoint(checkpoint)
