"""
platform/nautilus_harness_runtime/repair_service.py
"""
import json
import logging
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional

import yaml

log = logging.getLogger("harness.runtime.repair")


class RepairService:
    def __init__(
        self,
        run_dir: Path,
        max_attempts: int = 2,
        max_retries: int = 2,
        root_dir: Optional[Path] = None,
    ):
        self.run_dir = Path(run_dir)
        self.max_attempts = max_attempts
        self.max_retries = max_retries
        self.root_dir = Path(root_dir) if root_dir else None

    def _resolve_root(self) -> Path:
        if self.root_dir:
            return self.root_dir
        p = self.run_dir.resolve()
        for parent in [p] + list(p.parents):
            if (parent / ".git").exists() or (parent / "pyproject.toml").exists():
                return parent
        return Path.cwd()

    def generate_failure_bundle(self, stage_name: str, error_msg: str, cmd_argv: list) -> Path:
        bundle_path = self.run_dir / "failure_bundle.yaml"
        bundle_data = {
            "failed_stage": stage_name,
            "error": error_msg,
            "command": cmd_argv,
            "timestamp": Path(__file__).stat().st_mtime,
            "repairable": True,
        }
        with open(bundle_path, "w", encoding="utf-8") as f:
            yaml.dump(bundle_data, f, default_flow_style=False)
        log.info("✓ Failure bundle generated at: %s", bundle_path)
        return bundle_path

    def execute_clean_slate_rollback(
        self,
        task_id: str,
        baseline_commit: str,
        allowed_paths: Optional[List[str]] = None,
    ) -> bool:
        """
        Rollback mutated paths to the baseline commit using git checkout.
        Restricts rollback strictly to allowed_paths when provided.
        """
        root = self._resolve_root()
        rolled_back_paths = []
        success = True

        try:
            if allowed_paths:
                for p in allowed_paths:
                    clean_p = p.rstrip("/*") if p.endswith("/**") else p
                    cmd = ["git", "checkout", baseline_commit, "--", clean_p]
                    res = subprocess.run(
                        cmd,
                        cwd=str(root),
                        capture_output=True,
                        text=True,
                        shell=False,
                    )
                    if res.returncode == 0:
                        rolled_back_paths.append(clean_p)
                    else:
                        log.warning(
                            "Failed to rollback path '%s' from commit %s: %s",
                            clean_p,
                            baseline_commit,
                            res.stderr.strip(),
                        )
                        success = False
            else:
                cmd = ["git", "checkout", baseline_commit, "--", "."]
                res = subprocess.run(
                    cmd,
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    shell=False,
                )
                if res.returncode == 0:
                    rolled_back_paths.append(".")
                else:
                    log.warning(
                        "Failed to rollback working tree from commit %s: %s",
                        baseline_commit,
                        res.stderr.strip(),
                    )
                    success = False

            receipt_data = {
                "task_id": task_id,
                "baseline_commit": baseline_commit,
                "allowed_paths": allowed_paths,
                "rolled_back_paths": rolled_back_paths,
                "status": "SUCCESS" if success else "FAILED",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

            reports_dir = root / "reports" / task_id
            reports_dir.mkdir(parents=True, exist_ok=True)
            receipt_path = reports_dir / "rollback_receipt.json"
            receipt_path.write_text(json.dumps(receipt_data, indent=2), encoding="utf-8")
            log.info("✓ Rollback receipt generated at: %s", receipt_path)

            if self.run_dir.exists():
                (self.run_dir / "rollback_receipt.json").write_text(
                    json.dumps(receipt_data, indent=2), encoding="utf-8"
                )

            return success
        except Exception as ex:
            log.error("Clean-slate rollback encountered exception: %s", ex)
            return False

    def should_allow_repair(
        self,
        checkpoint: Any,
        stage_name: str,
        task_id: Optional[str] = None,
        baseline_commit: Optional[str] = None,
        allowed_paths: Optional[List[str]] = None,
    ) -> bool:
        attempts = 0
        if isinstance(checkpoint, dict):
            stages = checkpoint.get("stages", {})
            stage_data = stages.get(stage_name, {})
            if isinstance(stage_data, dict):
                attempts = stage_data.get("attempt", 0)
            elif hasattr(stage_data, "attempt"):
                attempts = getattr(stage_data, "attempt", 0)
        elif hasattr(checkpoint, "stage"):
            try:
                stage_state = checkpoint.stage(stage_name)
                attempts = getattr(stage_state, "attempt", 0)
            except Exception:
                attempts = 0
        elif hasattr(checkpoint, "stages"):
            stages = getattr(checkpoint, "stages", {})
            if isinstance(stages, dict):
                stage_data = stages.get(stage_name)
                if stage_data:
                    attempts = getattr(stage_data, "attempt", 0)

        if attempts >= self.max_attempts:
            if baseline_commit:
                self.execute_clean_slate_rollback(
                    task_id=task_id or "default",
                    baseline_commit=baseline_commit,
                    allowed_paths=allowed_paths,
                )
            log.warning(
                "REPAIR_EXHAUSTED: max repair attempts reached, clean-slate rollback executed"
            )
            return False

        return True
