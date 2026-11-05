import logging
import yaml
from pathlib import Path


log = logging.getLogger("harness.runtime.workflow")

DEFAULT_PROFILE = "standard_task"

class WorkflowResolver:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.workflows_dir = root_dir / "harness" / "config" / "workflows"

    def resolve(self, task_contract: dict) -> dict:
        """Load workflow profile from contract. Defaults to standard_task."""
        profile_name = task_contract.get("workflow_profile")
        if not profile_name:
            workflow_cfg = task_contract.get("workflow", {})
            if workflow_cfg.get("runtime_risk") == "HARNESS_GOVERNANCE" or workflow_cfg.get("lifecycle_profile") == "BROWNFIELD_B5_ARCHITECTURE_CHANGE":
                profile_name = "harness_task"
            else:
                profile_name = DEFAULT_PROFILE
        profile_path = self.workflows_dir / f"{profile_name}.yaml"
        
        if not profile_path.exists():
            log.warning("Workflow profile '%s' not found at %s, falling back to '%s'", 
                       profile_name, profile_path, DEFAULT_PROFILE)
            profile_path = self.workflows_dir / f"{DEFAULT_PROFILE}.yaml"
            if not profile_path.exists():
                # Fallback to hardcoded default for tests/missing configurations
                profile = {
                    "workflow_profile": "standard_task",
                    "description": "Fallback standard task profile",
                    "verification": {
                        "lint_scope": "changed_files",
                        "test_source": "task_contract",
                        "forbidden_scopes": ["harness/**", "archive/harness_legacy/**"]
                    },
                    "allowed_capabilities": ["targeted_pytest", "changed_files_ruff", "knowledge_graph_query", "gitnexus_read_query"],
                    "knowledge_graph_checkpoints": {
                        "before_work": True,
                        "after_work": True,
                        "before_close": True
                    },
                    "gitnexus_checkpoints": {
                        "before_work": True,
                        "after_work": True,
                        "before_close": True
                    }
                }
            else:
                with open(profile_path, "r", encoding="utf-8") as f:
                    profile = yaml.safe_load(f) or {}
        else:
            with open(profile_path, "r", encoding="utf-8") as f:
                profile = yaml.safe_load(f) or {}
        
        # Merge task-contract-specific data
        profile["_resolved_tests"] = task_contract.get("verification_command_ids", [])
        profile["_resolved_docs"] = task_contract.get("required_docs", [])
        profile["_resolved_evidence"] = task_contract.get("required_evidence", [])
        profile["_task_allowed_paths"] = task_contract.get("allowed_paths", [])
        profile["_task_forbidden_paths"] = task_contract.get("forbidden_paths", [])
        
        return profile

    def resolve_capabilities(self, profile: dict, task_contract: dict) -> list:
        """Generate concrete commands from capability templates + contract data.
        
        Capability templates:
        - targeted_pytest → pytest <required_tests from contract>
        - changed_files_ruff → ruff check <changed_python_files>
        - gitnexus_read_query → gitnexus query/context (read-only)
        """
        capabilities = profile.get("allowed_capabilities", [])
        resolved = []
        
        for cap in capabilities:
            if cap == "targeted_pytest":
                tests = task_contract.get("verification_command_ids", [])
                resolved.append({
                    "capability": "targeted_pytest",
                    "description": "Run targeted pytest on contract-specified tests",
                    "test_ids": tests
                })
            elif cap == "changed_files_ruff":
                resolved.append({
                    "capability": "changed_files_ruff",
                    "description": "Run ruff check on changed Python files only"
                })
            elif cap in ("knowledge_graph_query", "gitnexus_read_query"):
                resolved.append({
                    "capability": cap,
                    "description": "Read-only Knowledge Graph query and context lookups"
                })
            else:
                log.warning("Unknown capability template: %s", cap)
        
        return resolved

    def get_knowledge_graph_checkpoints(self, profile: dict) -> dict:
        """Return which Knowledge Graph checkpoints are enabled."""
        if "knowledge_graph_checkpoints" in profile:
            return profile["knowledge_graph_checkpoints"]
        return profile.get("gitnexus_checkpoints", {
            "before_work": True,
            "after_work": True,
            "before_close": True
        })

    def get_gitnexus_checkpoints(self, profile: dict) -> dict:
        """Return which GitNexus checkpoints are enabled (deprecated alias)."""
        return self.get_knowledge_graph_checkpoints(profile)

    def get_forbidden_scopes(self, profile: dict) -> list:
        """Return forbidden scopes from the workflow profile."""
        verification = profile.get("verification", {})
        scopes = list(verification.get("forbidden_scopes", []))
        task_allowed = profile.get("_task_allowed_paths", [])
        if any(p.startswith("harness/") or p == "harness/**" for p in task_allowed):
            scopes = [s for s in scopes if not (s.startswith("harness/") or s == "harness/**")]
        return scopes
