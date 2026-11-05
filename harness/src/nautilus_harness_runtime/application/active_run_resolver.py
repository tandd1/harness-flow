"""
Active Run Resolver: Common resolver for active run ID used by CLI and verification services.
"""

from pathlib import Path
import json


def resolve_active_run_id(root: Path, task_id: str) -> str | None:
    """
    Resolve the active run ID for a task.
    Priority 1 (Authoritative): context_manifest.yaml (root or reports/task_id)
    Priority 2: workspace_lease.json (reports/task_id)
    Priority 3 (Legacy Non-Authoritative Fallback): reports/active_lease.json
    Priority 4: Most recent run directory in reports/task_id
    """
    # 1. Authoritative: context_manifest.yaml
    for candidate in [root / "context_manifest.yaml", root / "reports" / task_id / "context_manifest.yaml"]:
        if candidate.exists():
            try:
                from nautilus_harness_runtime.context.context_resolver import ContextResolver
                manifest = ContextResolver().resolve(candidate)
                if manifest.task_id == task_id and manifest.execution_id:
                    cand_id = str(manifest.execution_id)
                    if (root / "reports" / task_id / cand_id).is_dir():
                        return cand_id
                    if cand_id.startswith("exec_"):
                        alt_cand = "run_" + cand_id[5:]
                        if (root / "reports" / task_id / alt_cand).is_dir():
                            return alt_cand
                    raw_run_id = getattr(manifest, "raw_dict", {}).get("run_id")
                    if raw_run_id and (root / "reports" / task_id / str(raw_run_id)).is_dir():
                        return str(raw_run_id)
                    return cand_id
            except Exception:
                pass

    # 2. workspace_lease.json
    lease_path = root / "reports" / task_id / "workspace_lease.json"
    if lease_path.exists():
        try:
            with open(lease_path, "r", encoding="utf-8") as lf:
                lease_data = json.load(lf)
            if lease_data.get("task_id") == task_id:
                run_id = lease_data.get("run_id")
                if run_id:
                    # Defensive check: ensure candidate run was not invalidated (WP3)
                    chk_file = root / "reports" / task_id / str(run_id) / "checkpoint.json"
                    if chk_file.is_file():
                        try:
                            chk_data = json.loads(chk_file.read_text(encoding="utf-8"))
                            if chk_data.get("run_status") == "INVALIDATED":
                                run_id = None
                        except Exception:
                            pass
                    if run_id:
                        return str(run_id)
        except Exception:
            pass

    # 3. Legacy Non-Authoritative Fallback: active_lease.json
    active_lease_file = root / "reports" / "active_lease.json"
    if active_lease_file.exists():
        try:
            with open(active_lease_file, "r", encoding="utf-8") as lf:
                lease_data = json.load(lf)
            if lease_data.get("task_id") == task_id:
                run_id = lease_data.get("run_id")
                if run_id:
                    # Defensive check: ensure candidate run was not invalidated (WP3)
                    chk_file = root / "reports" / task_id / str(run_id) / "checkpoint.json"
                    if chk_file.is_file():
                        try:
                            chk_data = json.loads(chk_file.read_text(encoding="utf-8"))
                            if chk_data.get("run_status") == "INVALIDATED":
                                run_id = None
                        except Exception:
                            pass
                    if run_id:
                        return str(run_id)
        except Exception:
            pass

    # 4. Reports Directory Scan
    reports_task_dir = root / "reports" / task_id
    if reports_task_dir.exists():
        runs = sorted(
            [d for d in reports_task_dir.iterdir() if d.is_dir() and d.name.startswith("run_2")],
            key=lambda x: x.name,
        )
        if runs:
            return runs[-1].name

    return None
