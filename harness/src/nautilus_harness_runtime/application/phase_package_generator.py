import json
import logging
import shutil
import yaml
import psycopg2
from pathlib import Path
from typing import Dict, Any
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.application.phase_package_validator import PhasePackageValidator

logger = logging.getLogger(__name__)

class PhasePackageGenerator:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.validator = PhasePackageValidator(root_dir)

    def _get_pg_conn(self):
        from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
        return psycopg2.connect(resolve_harness_runtime_dsn(), connect_timeout=10, options="-c statement_timeout=15000")

    def _resolve_next_revision(self, task_dir: Path) -> str:
        registry_path = task_dir / "package_registry.yaml"
        if not registry_path.exists():
            return "v1.0.0"

        try:
            with open(registry_path, "r", encoding="utf-8") as f:
                registry = yaml.safe_load(f) or {}
            revisions = registry.get("revisions", {})
            if not revisions:
                return "v1.0.0"

            # Parse highest patch version
            max_minor = 0
            max_patch = 0
            for rev in revisions.keys():
                rev_str = str(rev).lstrip("v")
                parts = rev_str.split(".")
                if len(parts) == 3:
                    try:
                        major, minor, patch = map(int, parts)
                        if (minor, patch) > (max_minor, max_patch):
                            max_minor, max_patch = minor, patch
                    except (ValueError, TypeError) as parse_err:
                        logger.warning("Could not parse version parts: %s", parse_err)
            return f"v1.{max_minor}.{max_patch + 1}"
        except (yaml.YAMLError, OSError, KeyError, ValueError) as err:
            logger.warning("Error resolving next revision: %s", err)
            return "v1.0.0"

    def _update_package_registry(self, task_dir: Path, new_revision: str, package_sha: str) -> None:
        registry_path = task_dir / "package_registry.yaml"
        registry = {"active_revision": new_revision, "revisions": {}}

        if registry_path.exists():
            try:
                with open(registry_path, "r", encoding="utf-8") as f:
                    existing = yaml.safe_load(f) or {}
                if isinstance(existing.get("revisions"), dict):
                    registry["revisions"] = existing["revisions"]
            except (yaml.YAMLError, OSError, KeyError, ValueError) as err:
                logger.warning("Error loading package registry: %s", err)

        # Mark all previous ACTIVE revisions as SUPERSEDED
        for rev_id, rev_info in registry["revisions"].items():
            if isinstance(rev_info, dict) and rev_info.get("status") == "ACTIVE":
                rev_info["status"] = "SUPERSEDED"

        registry["revisions"][new_revision] = {
            "status": "ACTIVE",
            "package_sha256": package_sha
        }
        registry["active_revision"] = new_revision

        with open(registry_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(registry, f, default_flow_style=False)

    def generate_package(self, metadata: Dict[str, Any], git_head: str, tree_hash: str) -> str:
        """
        Generates the package files in a temporary location, validates them,
        moves them to the resolved revision directory, and updates package_registry.yaml.
        Returns the resolved package revision string (e.g. 'v1.0.0').
        """
        task_id = metadata["task_id"]
        task_dir = self.root_dir / "phase_packages" / task_id
        task_dir.mkdir(parents=True, exist_ok=True)

        package_revision = metadata.get("package_revision") or self._resolve_next_revision(task_dir)
        metadata["package_revision"] = package_revision

        temp_dir = self.root_dir / "reports" / f"tmp_package_{task_id}_{package_revision}"
        if temp_dir.exists():
            shutil.rmtree(temp_dir)
        temp_dir.mkdir(parents=True, exist_ok=True)

        try:
            # 1. Resolve configuration from templates/registries
            templates_path = self.root_dir / "harness" / "config" / "task_kind_templates.yaml"
            if not templates_path.exists():
                raise FileNotFoundError(f"task_kind_templates.yaml not found at {templates_path}")
            with open(templates_path, "r", encoding="utf-8") as f:
                templates = yaml.safe_load(f) or {}

            task_kind = metadata["task_kind"]
            template = templates.get(task_kind)
            if not template:
                raise PolicyViolationError(
                    f"BOOTSTRAP_PLAN_METADATA_INVALID: Task kind '{task_kind}' not found in task_kind_templates.yaml.",
                    "BOOTSTRAP_PLAN_METADATA_INVALID"
                )

            # Resolve verification profile
            v_profiles_path = self.root_dir / "harness" / "config" / "verification_profiles.yaml"
            v_profiles = {}
            if v_profiles_path.exists():
                with open(v_profiles_path, "r", encoding="utf-8") as f:
                    v_profiles = yaml.safe_load(f) or {}
            v_profile_name = metadata.get("verification_profile", template.get("default_command_profile", "DEFAULT"))
            v_profile = v_profiles.get(v_profile_name, {"commands": {}})

            # Resolve documentation profile
            d_profiles_path = self.root_dir / "harness" / "config" / "documentation_profiles.yaml"
            d_profiles = {}
            if d_profiles_path.exists():
                with open(d_profiles_path, "r", encoding="utf-8") as f:
                    d_profiles = yaml.safe_load(f) or {}
            d_profile_name = metadata.get("documentation_profile", template.get("default_documentation_profile", "DEFAULT"))
            d_profile = d_profiles.get(d_profile_name, {})

            profile_commands = v_profile.get("commands", {})
            verification_command_ids = list(profile_commands.keys())

            # 2. Write command_manifest.yaml
            manifest_data = {"commands": {}}
            for cmd_id, cmd_cfg in profile_commands.items():
                cmd_copy = cmd_cfg.copy() if isinstance(cmd_cfg, dict) else {}
                if "cwd" not in cmd_copy:
                    cmd_copy["cwd"] = "."
                if "timeout_seconds" not in cmd_copy:
                    cmd_copy["timeout_seconds"] = 300
                manifest_data["commands"][cmd_id] = cmd_copy
            with open(temp_dir / "command_manifest.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(manifest_data, f, default_flow_style=False)

            # 3. Write stage_graph.yaml
            stage_graph_data = {"stages": {}}
            required_stages = template.get("required_stages", [])
            prev_stage = None
            for stage in required_stages:
                stage_cfg = {
                    "depends_on": [prev_stage] if prev_stage else [],
                    "commands": [stage] if stage in profile_commands else []
                }
                stage_graph_data["stages"][stage] = stage_cfg
                prev_stage = stage
            with open(temp_dir / "stage_graph.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(stage_graph_data, f, default_flow_style=False)

            # 4. Write documentation_contract.yaml
            doc_contract_data = {
                "schema_version": "1.0",
                "phase_id": metadata["phase_id"],
                "task_id": task_id,
                "title": metadata["title"],
                "required_before_execution": {
                    "story": {"path": f"docs/Stories/{task_id}.md"},
                    "specification": {"path": f"docs/Specs/{metadata['phase_id']}_SPEC.md"},
                    "implementation_plan": {"path": metadata["plan_path"]}
                },
                "declared_impacts": d_profile.get("declared_impacts", {
                    "database_schema": False,
                    "database_permissions": False,
                    "runtime_architecture": False,
                    "deployment": False,
                    "operations": False,
                    "api_contract": False
                }),
                "required_before_close": {
                    "phase_source_of_truth": f"docs/implementation/{metadata['program_id']}/MANIFEST.yaml",
                    "closeout": f"docs/governance/closeouts/{task_id}_CLOSEOUT.md",
                    "evidence_bundle": f"reports/{task_id}/evidence_manifest.json"
                }
            }
            with open(temp_dir / "documentation_contract.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(doc_contract_data, f, default_flow_style=False)

            # 5. Write evidence_contract.yaml
            required_evidence = template.get("required_evidence", [])
            evidence_data = {
                "schema_version": "1.0",
                "required_evidence_runs": required_evidence,
                "required_evidence": [
                    {"id": ev, "artifact_path": f"{ev}.json", "ledger_stage": "verification"}
                    for ev in required_evidence
                ],
                "allow_partial_runs": False,
                "verify_matching_hashes": True
            }
            with open(temp_dir / "evidence_contract.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(evidence_data, f, default_flow_style=False)

            # 6. Write task_contract.json
            forbidden_paths = template.get("default_forbidden_paths", [])
            workflow_profile = metadata.get("workflow_profile", "standard_task")

            task_contract_data = {
                "task_id": task_id,
                "program_id": metadata["program_id"],
                "phase_id": metadata["phase_id"],
                "task_kind": task_kind,
                "risk_lane": metadata.get("risk_lane", "normal"),
                "canonical_owners": metadata.get("canonical_owners", ["owner@nautilus.internal"]),
                "verification_profile": v_profile_name,
                "objective": metadata["title"],
                "execution_mode": metadata.get("execution_mode", "DISPOSABLE_MUTATION"),
                "workflow_profile": workflow_profile,
                "archive_allowed": metadata.get("archive_allowed", False),
                "live_mutation_allowed": metadata.get("live_mutation_allowed", False),
                "package_revision": package_revision,
                "allowed_paths": metadata.get("allowed_paths", []),
                "forbidden_paths": forbidden_paths,
                "allowed_databases": [],
                "input_commits": {
                    "approved_execution_input_commit": None,  # Resolved at prepare-time from HEAD
                    "pre_run_approval_commit": git_head
                },
                "verification_command_ids": verification_command_ids,
                "repair_policy": {
                    "auto_repair_allowed": metadata.get("auto_repair_allowed", template.get("auto_repair_allowed", True)),
                    "max_repair_iterations": metadata.get("max_repair_iterations", template.get("max_repair_iterations", 2)),
                    "allowed_paths": metadata.get("allowed_paths", []),
                    "forbidden_paths": forbidden_paths
                },
                "goal_contract": {
                    "goal_id": f"G-{task_id}",
                    "completion_mode": "STRICT_ALL_GATES",
                    "required_metrics": {},
                    "forbidden_artifact_values": [],
                    "phase_validator": {"command_id": "phase_validate"}
                },
                "successor_dependencies": [],
                "closure_mode": "STRICT_ENFORCED"
            }
            if template.get("requires_repair"):
                task_contract_data["goal_contract"]["repair"] = {
                    "max_iterations": 2,
                    "allowed_paths": metadata.get("allowed_paths", [])
                }

            with open(temp_dir / "task_contract.json", "w", encoding="utf-8") as f:
                json.dump(task_contract_data, f, indent=2)

            # 7. Write identity_mapping.yaml
            # 7b. Write scenario_registry.json
            sc_data = {
                "schema_version": 1,
                "task_id": task_id,
                "scenarios": [
                    {
                        "scenario_id": f"AC-{metadata['phase_id']}-001",
                        "requirement_id": f"REQ-{metadata['phase_id']}-001",
                        "title": f"Validation scenario for phase {metadata['phase_id']}",
                        "mandatory": True,
                        "observable_effect": "All contract gates pass cleanly",
                        "proof_layer": "BLACK_BOX_RUNTIME",
                        "round_trip_required": True,
                        "producer_consumer_join_required": True,
                        "test_nodeids": ["harness/tests/governance/test_candidate_identity_model.py::TestPrepareResolvesNullCandidateSHA::test_prepare_receipt_contains_resolved_sha"],
                        "disposition": "IMPLEMENTED"
                    }
                ]
            }
            with open(temp_dir / "scenario_registry.json", "w", encoding="utf-8") as f:
                json.dump(sc_data, f, indent=2)
            gov_dir = self.root_dir / "docs" / "governance" / "task_contracts"
            gov_dir.mkdir(parents=True, exist_ok=True)
            with open(gov_dir / f"{task_id}_scenario_registry.json", "w", encoding="utf-8") as f:
                json.dump(sc_data, f, indent=2)

            identity_data = {
                "task_id": task_id,
                "phase_id": metadata["phase_id"],
                "original_title": metadata["title"],
                "plan_path": metadata["plan_path"],
                "plan_sha256": metadata["plan_sha256"]
            }
            with open(temp_dir / "identity_mapping.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(identity_data, f, default_flow_style=False)

            # 8. Validate all package files in temp directory
            self.validator.validate_package(task_id, temp_dir)

            # 9. Compute package checksum and move to target revision directory
            import hashlib
            h = hashlib.sha256()
            for f_name in sorted(["command_manifest.yaml", "stage_graph.yaml", "documentation_contract.yaml", "evidence_contract.yaml", "task_contract.json", "identity_mapping.yaml", "scenario_registry.json"]):
                f_p = temp_dir / f_name
                if f_p.exists():
                    h.update(f_p.read_bytes())
            package_sha = h.hexdigest()

            target_dir = task_dir / package_revision
            if target_dir.exists():
                shutil.rmtree(target_dir)
            target_dir.mkdir(parents=True, exist_ok=True)

            for item in temp_dir.iterdir():
                shutil.move(str(item), str(target_dir / item.name))

            # Update package_registry.yaml
            self._update_package_registry(task_dir, package_revision, package_sha)

            # Copy task_contract.json to governance directory
            gov_dir = self.root_dir / "docs" / "governance" / "task_contracts"
            gov_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target_dir / "task_contract.json", gov_dir / f"{task_id}_TASK_CONTRACT.json")

            # 10. Write markdown story file
            stories_dir = self.root_dir / "docs" / "Stories"
            stories_dir.mkdir(parents=True, exist_ok=True)
            story_path = stories_dir / f"{task_id}.md"

            story_lines = [
                "---",
                f"story_id: {task_id}",
                f"title: \"{metadata['title']}\"",
                f"project: \"{metadata['program_id']}\"",
                f"github_issue: \"#{metadata['phase_id']}\"",
                f"risk_lane: \"{metadata.get('risk_lane', 'normal')}\"",
                "status: \"open\"",
                "---",
                "",
                "# Objective",
                metadata["title"],
                "",
                "# Acceptance Criteria",
                "- [ ] Verification stages execute and pass successfully.",
                ""
            ]
            story_path.write_text("\n".join(story_lines) + "\n", encoding="utf-8")

            return package_revision

        finally:
            if temp_dir.exists():
                shutil.rmtree(temp_dir)
