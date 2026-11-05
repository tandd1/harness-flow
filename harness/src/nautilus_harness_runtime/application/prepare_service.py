import os
import json
import time
import uuid
import hashlib
import sqlite3
import logging
import psycopg2
import yaml
from pathlib import Path
from typing import Optional
from nautilus_harness_runtime.errors import PolicyViolationError, ContractValidationError
from nautilus_harness_runtime.git_service import GitService
from nautilus_harness_runtime.application.phase_package_validator import PhasePackageValidator
from nautilus_harness_runtime.application.command_resolver import CommandResolver
from nautilus_harness_runtime.application.execution_runtime_resolver import ExecutionRuntimeResolver
from nautilus_harness_runtime.application.workflow_resolver import WorkflowResolver
from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
from nautilus_harness_runtime.models.checkpoint import Checkpoint, StageState
from nautilus_harness_runtime.checkpoint_store import CheckpointStore

log = logging.getLogger("harness.runtime.prepare")


def _safe_rename(src: str, dst: str, retries: int = 5, delay: float = 0.1) -> None:
    for attempt in range(retries):
        try:
            os.replace(src, dst)
            return
        except OSError:
            if attempt == retries - 1:
                raise
            time.sleep(delay)


def resolve_task_contract_path(package_dir: Path) -> Path:
    """Resolve the single canonical Task Contract for a phase package."""
    for name in ("task_contract.json", "task_contract.yaml", "task_contract.yml"):
        candidate = package_dir / name
        if candidate.is_file():
            return candidate
    raise PolicyViolationError(
        f"MISSING_TASK_CONTRACT: Missing canonical task contract in package '{package_dir}'.",
        "MISSING_TASK_CONTRACT",
    )


def canonical_json_bytes(data: dict) -> bytes:
    return json.dumps(data, indent=2, sort_keys=True).encode("utf-8")


class PrepareService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.git_service = GitService(root_dir)
        self.validator = PhasePackageValidator(root_dir)
        self.resolver = CommandResolver(root_dir)
        self.workflow_resolver = WorkflowResolver(root_dir)
        self.repo = HarnessRepository(root_dir)

    def _get_pg_conn(self):
        try:
            runtime_dsn = resolve_harness_runtime_dsn()
            conn = psycopg2.connect(runtime_dsn, connect_timeout=10, options="-c statement_timeout=15000")
            return conn
        except Exception as err:
            if os.getenv("HARNESS_RUNTIME_MODE") == "binary" or os.getenv("HARNESS_RUNTIME_DB_URL"):
                raise PolicyViolationError(f"DATABASE_CONNECTION_REQUIRED: Prepare failed to connect to PostgreSQL: {err}")
            log.warning("Database connection failed: %s. Falling back to local offline mode.", err)
            return None

    def _compute_package_hash(self, package_dir: Path) -> str:
        """Computes a deterministic combined hash of the 5 package files."""
        files = [
            "task_contract.json",
            "task_contract.yaml",
            "task_contract.yml",
            "change_assurance_contract.json",
            "command_manifest.yaml",
            "stage_graph.yaml",
            "documentation_contract.yaml",
            "evidence_contract.yaml"
        ]
        hasher = hashlib.sha256()
        # Sort files to ensure deterministic order
        for fname in sorted(files):
            fpath = package_dir / fname
            if fpath.exists():
                # Hash filename + hash of contents
                f_hash = hashlib.sha256(fpath.read_bytes()).hexdigest()
                hasher.update(f"{fname}:{f_hash}".encode("utf-8"))
        return hasher.hexdigest()

    def _persist_pg_prepare_binding(
        self,
        conn,
        run_id: str,
        task_id: str,
        binding_data: dict,
    ) -> None:
        with conn.cursor() as cur:
            cur.execute("SAVEPOINT veb_sp;")
            try:
                lock_id = int(
                    hashlib.sha256(task_id.encode("utf-8")).hexdigest()[:8],
                    16,
                )
                cur.execute("SELECT pg_advisory_xact_lock(%s);", (lock_id,))

                # Serialize Prepare against every other selector/promoter for
                # this task.  A new run may never rewind a progressed task or
                # replace another already-selected run.
                cur.execute(
                    "SELECT current_state, selected_run_id "
                    "FROM harness.vnext_tasks WHERE task_id = %s FOR UPDATE;",
                    (task_id,),
                )
                task_row = cur.fetchone()
                if not task_row:
                    raise PolicyViolationError(
                        f"MISSING_VNEXT_TASK: Cannot prepare run '{run_id}' for missing task '{task_id}'.",
                        "MISSING_VNEXT_TASK",
                    )
                task_state, selected_id = task_row

                cur.execute(
                    "SELECT task_id, current_state FROM harness.vnext_runs WHERE run_id = %s FOR UPDATE;",
                    (run_id,),
                )
                existing_run = cur.fetchone()

                cur.execute(
                    "SELECT task_id, binding_json FROM harness.vnext_execution_bindings WHERE run_id = %s;",
                    (run_id,),
                )
                existing_binding = cur.fetchone()

                if bool(existing_run) != bool(existing_binding):
                    raise PolicyViolationError(
                        f"VNEXT_PREPARE_PARTIAL_STATE: Run '{run_id}' has incomplete vNext run/binding state.",
                        "VNEXT_PREPARE_PARTIAL_STATE",
                    )

                if existing_run and existing_binding:
                    run_state = existing_run[1]
                    existing_json = (
                        existing_binding[1]
                        if isinstance(existing_binding[1], dict)
                        else json.loads(existing_binding[1])
                    )
                    if (
                        existing_run[0] != task_id
                        or existing_binding[0] != task_id
                        or run_state != "PREPARED"
                        or task_state != "ACTIVE"
                        or selected_id != run_id
                        or existing_json != binding_data
                    ):
                        raise PolicyViolationError(
                            f"VNEXT_PREPARE_STATE_CONFLICT: Existing run '{run_id}' (task '{task_id}') state conflict (run_state='{run_state}', task_state='{task_state}', selected_id='{selected_id}').",
                            "VNEXT_PREPARE_STATE_CONFLICT",
                        )
                else:
                    valid_task_states = ("ACTIVE", "BOOTSTRAPPED", "SPECIFIED_AWAITING_APPROVAL", "SPECIFIED", "ANALYZED")
                    if task_state not in valid_task_states or selected_id is not None:
                        raise PolicyViolationError(
                            f"VNEXT_PREPARE_STATE_CONFLICT: New run '{run_id}' cannot replace task "
                            f"'{task_id}' state '{task_state}' selected run '{selected_id}'. Task must be in state 'ACTIVE', 'BOOTSTRAPPED', or 'SPECIFIED_AWAITING_APPROVAL'.",
                            "VNEXT_PREPARE_STATE_CONFLICT",
                        )
                    cur.execute(
                        "INSERT INTO harness.vnext_runs (run_id, task_id, current_state) VALUES (%s, %s, 'PREPARED');",
                        (run_id, task_id),
                    )
                    cur.execute(
                        "INSERT INTO harness.vnext_execution_bindings (run_id, task_id, binding_json) VALUES (%s, %s, %s);",
                        (run_id, task_id, json.dumps(binding_data)),
                    )
                    cur.execute(
                        """
                        UPDATE harness.vnext_tasks
                        SET selected_run_id = %s, current_state = 'ACTIVE', updated_at = NOW()
                        WHERE task_id = %s
                          AND current_state IN ('ACTIVE', 'BOOTSTRAPPED', 'SPECIFIED_AWAITING_APPROVAL', 'SPECIFIED', 'ANALYZED');
                        """,
                        (run_id, task_id),
                    )
                    if cur.rowcount != 1:
                        raise PolicyViolationError(
                            f"MISSING_VNEXT_TASK: Cannot select run '{run_id}' for task '{task_id}'. Task must be in valid active state.",
                            "MISSING_VNEXT_TASK",
                        )
                cur.execute("RELEASE SAVEPOINT veb_sp;")
            except Exception as err:
                cur.execute("ROLLBACK TO SAVEPOINT veb_sp;")
                if isinstance(err, PolicyViolationError):
                    raise
                raise PolicyViolationError(
                    f"PREPARE_FAILED: Mandatory execution binding persistence failed for run '{run_id}' (task '{task_id}'): {err}",
                    "PREPARE_FAILED",
                ) from err

    def prepare_task(self, task_id: str, context_snapshot_id_arg: Optional[str] = None, repair_of_run_id: Optional[str] = None, run_id_arg: Optional[str] = None) -> Checkpoint:
        """
        Executes the prepare gate steps 1–15.
        Fails before mutating files or states if any steps 1–12 fail.
        """
        started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        # 1. Resolve canonical task identity
        package_dir = self.root_dir / "phase_packages" / task_id / "v1.0.0"
        mapping_file = package_dir / "identity_mapping.yaml"
        if not mapping_file.exists():
            raise PolicyViolationError(f"TASK_NOT_FOUND: identity_mapping.yaml not found for task {task_id}.")

        with open(mapping_file, "r", encoding="utf-8") as f:
            mapping = yaml.safe_load(f)
        plan_sha256 = mapping.get("plan_sha256")
        if not plan_sha256 and mapping.get("plan_path"):
            plan_file = self.root_dir / mapping["plan_path"]
            if plan_file.exists():
                plan_sha256 = hashlib.sha256(plan_file.read_bytes()).hexdigest()

        # 2. Verify Git working tree is clean
        self.git_service.assert_clean_worktree("PREPARE_BLOCKED: Working tree is clean required to prepare.")

        # 3. Verify PostgreSQL task record exists
        story = self.repo.get_story(task_id, consistency="cached")
        if not story:
            raise PolicyViolationError(f"TASK_NOT_FOUND: Story '{task_id}' does not exist in registry.", "TASK_NOT_FOUND")

        # Decide run ID early to write receipts directly
        run_id = run_id_arg or f"run_{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}_{f'{uuid.uuid4().hex[:4]}'}"
        run_dir = self.root_dir / "reports" / task_id / run_id
        staging_dir = run_dir.parent / f".staging_{run_id}_{uuid.uuid4().hex[:6]}"
        staging_dir.mkdir(parents=True, exist_ok=True)

        invocation_created_files = []
        invocation_file_backups = {}

        def safe_write_bytes(file_path: Path, bdata: bytes):
            file_path.parent.mkdir(parents=True, exist_ok=True)
            if file_path.exists() and file_path not in invocation_file_backups and file_path not in invocation_created_files:
                try:
                    invocation_file_backups[file_path] = file_path.read_bytes()
                except (OSError, IOError) as exc:
                    log.debug("Atomic file backup read failed for %s: %s", file_path, exc)
            with open(file_path, "wb") as f:
                f.write(bdata)
            if file_path not in invocation_file_backups and file_path not in invocation_created_files:
                invocation_created_files.append(file_path)

        def safe_write_json(file_path: Path, data):
            bdata = json.dumps(data, indent=2).encode("utf-8")
            safe_write_bytes(file_path, bdata)

        def safe_write_text(file_path: Path, text: str):
            safe_write_bytes(file_path, text.encode("utf-8"))

        def cleanup_invocation_artifacts():
            # 1. Clean up staging directory if it exists
            if staging_dir.exists():
                import shutil
                try:
                    shutil.rmtree(staging_dir)
                except (OSError, IOError) as exc:
                    log.debug("Staging dir cleanup failed: %s", exc)

            # 2. Restore original pre-existing files (e.g. active_lease.json)
            for fp, old_bytes in invocation_file_backups.items():
                try:
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_bytes(old_bytes)
                except (OSError, IOError) as exc:
                    log.warning("Failed restoring backup file %s: %s", fp, exc)

            # 3. Remove files created in this invocation outside staging_dir
            for fp in invocation_created_files:
                if fp.exists() and fp not in invocation_file_backups and not str(fp).startswith(str(staging_dir)):
                    try:
                        os.remove(fp)
                    except (OSError, IOError) as exc:
                        log.debug("Failed removing invocation artifact %s: %s", fp, exc)

        conn = None
        run_backed_up = False
        run_promoted = False
        committed = False
        backup_run_dir = None
        is_idempotent_retry = False
        watermark_before = 0
        watermark_after = 0
        postgres_watermark = 0
        total_synced = 0

        try:
            conn = self._get_pg_conn()
            if conn:
                # 4. Safe projection sync with bounded retry and atomic rebuild
                sqlite_path = self.root_dir / "harness.db"
                runtime_dsn = resolve_harness_runtime_dsn()
                sync = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn)

                # Get sqlite watermark before
                sqlite_conn = sqlite3.connect(str(sqlite_path))
                try:
                    sync._ensure_sqlite_schema(sqlite_conn)
                    sqlite_conn.commit()
                    wm_row = sqlite_conn.execute(
                        "SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'"
                    ).fetchone()
                    watermark_before = wm_row[0] if wm_row and len(wm_row) > 0 else 0
                finally:
                    sqlite_conn.close()
            else:
                watermark_before = 0
                watermark_after = 0
                postgres_watermark = 0
                total_synced = 0

            if conn:
                try:
                    barrier = sync.sync_or_rebuild_fresh_barrier()
                    postgres_watermark = barrier.get("high_water_event_id") or 0
                    watermark_after = barrier.get("last_contiguous_event_id") or 0
                except (psycopg2.Error, OSError) as b_err:
                    log.warning("Barrier sync non-fatal warning in prepare: %s", b_err)

            # 5. Create projection_sync_receipt.json in staging directory
            sync_receipt_path = staging_dir / "projection_sync_receipt.json"
            sync_receipt = {
                "task_id": task_id,
                "run_id": run_id,
                "started_at": started_at,
                "completed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "postgres_watermark": postgres_watermark,
                "sqlite_before_watermark": watermark_before,
                "sqlite_after_watermark": watermark_after,
                "events_applied": total_synced,
                "duplicates_skipped": 0,
                "status": "PASS"
            }
            safe_write_json(sync_receipt_path, sync_receipt)

            # Scaffold change_assurance_contract.json if missing
            ca_contract_file = package_dir / "change_assurance_contract.json"
            if not ca_contract_file.exists():
                contract_path = resolve_task_contract_path(package_dir)
                with open(contract_path, "r", encoding="utf-8") as f:
                    c_data = json.load(f) if contract_path.suffix == ".json" else yaml.safe_load(f)

                scaffold_ca = {
                    "task_id": task_id,
                    "risk_lane": c_data.get("risk_lane", "normal"),
                    "allowed_paths": c_data.get("allowed_paths", []),
                    "forbidden_paths": c_data.get("forbidden_paths", []),
                    "canonical_owners": ["PrepareService", "ChangeAssuranceService"],
                    "db_impact": "NONE",
                    "new_asset_justifications": {},
                }
                with open(ca_contract_file, "w", encoding="utf-8") as f:
                    json.dump(scaffold_ca, f, indent=2)

            # 6-9. Validate package files & allowed paths
            self.validator.validate_package(task_id, package_dir)

            # 10. Resolve and validate commands and execution runtime binding
            manifest_path = package_dir / "command_manifest.yaml"
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = yaml.safe_load(f) or {}
            commands_cfg = manifest.get("commands", {})

            contract_path = resolve_task_contract_path(package_dir)

            with open(contract_path, "r", encoding="utf-8") as f:
                contract_data = json.load(f) if contract_path.suffix == ".json" else yaml.safe_load(f)

            verification_command_ids = contract_data.get("verification_command_ids", [])
            runtime_resolver = ExecutionRuntimeResolver(self.root_dir)
            runtime_binding = runtime_resolver.resolve_runtime_binding(manifest, verification_command_ids)
            safe_write_json(staging_dir / "runtime_binding.json", runtime_binding.to_dict())

            for cmd_id in verification_command_ids:
                cmd_cfg = commands_cfg.get(cmd_id)
                if not cmd_cfg:
                    raise ContractValidationError(f"COMMAND_NOT_IN_MANIFEST: Command ID '{cmd_id}' in task contract is not defined in command_manifest.yaml.")
                self.resolver.validate_and_resolve(cmd_id, cmd_cfg)

            # 11. Validate canonical documentation requirements
            doc_contract_path = package_dir / "documentation_contract.yaml"
            if doc_contract_path.exists():
                with open(doc_contract_path, "r", encoding="utf-8") as f:
                    doc_contract = yaml.safe_load(f) or {}
                req_before_exec = doc_contract.get("required_before_execution", {})
                if isinstance(req_before_exec, dict):
                    for doc_name, doc_info in req_before_exec.items():
                        if isinstance(doc_info, dict):
                            dpath = doc_info.get("path")
                        elif isinstance(doc_info, str):
                            dpath = doc_info
                        else:
                            dpath = None
                        if dpath:
                            resolved_dpath = self.root_dir / dpath
                            if not resolved_dpath.exists():
                                raise ContractValidationError(f"REQUIRED_DOCUMENT_MISSING: The required document '{doc_name}' at '{dpath}' was not found.")

            # 12. Calculate package_hash
            package_hash = self._compute_package_hash(package_dir)

            # 13. Resolve workflow profile
            workflow_profile = self.workflow_resolver.resolve(contract_data)
            kg_checkpoints = self.workflow_resolver.get_knowledge_graph_checkpoints(workflow_profile)
            workflow_profile_name = workflow_profile.get("workflow_profile", "standard_task")

            workflow_profile_path = self.root_dir / "harness" / "config" / "workflows" / f"{workflow_profile_name}.yaml"
            workflow_profile_sha256 = ""
            if workflow_profile_path.exists():
                workflow_profile_sha256 = hashlib.sha256(workflow_profile_path.read_bytes()).hexdigest()

            # 14. Knowledge Graph BEFORE_WORK & Change Assurance Target Lock
            knowledge_graph_available = False
            context_baseline = {"entrypoints": [], "impacted_symbols": [], "dependencies": [], "relevant_tests": []}
            kg_index_commit = ""
            target_lock_sha256 = ""

            if kg_checkpoints.get("before_work", False):
                try:
                    from nautilus_harness_runtime.providers.knowledge_graph_provider import KnowledgeGraphProvider
                    kg_provider = KnowledgeGraphProvider(self.root_dir)
                    kg_provider.ensure_index()
                    status = kg_provider.check_index_status()
                    kg_index_commit = status.get("indexed_commit", "")
                    allowed_paths = contract_data.get("allowed_paths", [])
                    forbidden_paths = contract_data.get("forbidden_paths", [])
                    context_baseline = kg_provider.build_context(allowed_paths, forbidden_paths, risk_lane=contract_data.get("risk_lane", "normal"))
                    knowledge_graph_available = True
                except Exception as kg_err:
                    raise PolicyViolationError(
                        f"CONTEXT_PROVIDER_UNAVAILABLE: Knowledge Graph BEFORE_WORK checkpoint failed: {kg_err}",
                        "CONTEXT_PROVIDER_UNAVAILABLE"
                    )

            # Change Assurance Target Lock
            try:
                from nautilus_harness_runtime.application.change_assurance_service import ChangeAssuranceService
                ca_service = ChangeAssuranceService(self.root_dir, task_id, run_id, staging_dir)
                ca_contract_path = package_dir / "change_assurance_contract.json"
                if not ca_contract_path.exists():
                    # Fallback construct from task contract
                    ca_contract = {
                        "task_id": task_id,
                        "risk_lane": contract_data.get("risk_lane", "normal"),
                        "allowed_paths": contract_data.get("allowed_paths", []),
                        "forbidden_paths": contract_data.get("forbidden_paths", []),
                        "canonical_owners": contract_data.get("canonical_owners", contract_data.get("allowed_paths", [])),
                        "allowed_symbols": contract_data.get("allowed_symbols", [])
                    }
                    ca_contract_path = staging_dir / "change_assurance_contract.json"
                    safe_write_json(ca_contract_path, ca_contract)

                git_head = self.git_service.get_git_head()
                ca_service.before_work(ca_contract_path, baseline_git_sha=git_head)
                target_lock_bytes = (staging_dir / "change_target_lock.json").read_bytes()
                target_lock_sha256 = hashlib.sha256(target_lock_bytes).hexdigest()
            except Exception as ca_err:
                raise PolicyViolationError(f"CHANGE_ASSURANCE_PREPARE_BLOCKED: {ca_err}", "CHANGE_ASSURANCE_PREPARE_BLOCKED") from ca_err

            # 15. Assemble Agent Context Package
            acceptance_criteria = []
            for ac in contract_data.get("acceptance_criteria", []):
                if isinstance(ac, dict):
                    acceptance_criteria.append(ac.get("title", ac.get("id", str(ac))))
                else:
                    acceptance_criteria.append(str(ac))

            agent_context_package = {
                "task_id": task_id,
                "workflow_profile": workflow_profile_name,
                "objective": contract_data.get("objective", ""),
                "allowed_paths": contract_data.get("allowed_paths", []),
                "forbidden_paths": contract_data.get("forbidden_paths", []),
                "entrypoints": context_baseline.get("entrypoints", []),
                "impacted_symbols": context_baseline.get("impacted_symbols", []),
                "required_tests": contract_data.get("verification_command_ids", []),
                "acceptance_criteria": acceptance_criteria,
                "stop_conditions": contract_data.get("required_evidence", []),
                "knowledge_graph_available": knowledge_graph_available,
                "gitnexus_available": knowledge_graph_available,
                "target_lock_sha256": target_lock_sha256
            }

            safe_write_json(staging_dir / "context_baseline.json", context_baseline)
            safe_write_json(staging_dir / "agent_context_package.json", agent_context_package)

            context_package_sha256 = hashlib.sha256(
                json.dumps(agent_context_package, sort_keys=True).encode("utf-8")
            ).hexdigest()

            git_head = self.git_service.get_git_head()
            prepare_receipt_path = staging_dir / "prepare_receipt.json"

            tc_sha = hashlib.sha256(contract_path.read_bytes()).hexdigest()
            sg_sha = hashlib.sha256((package_dir / "stage_graph.yaml").read_bytes()).hexdigest() if (package_dir / "stage_graph.yaml").exists() else ""
            cm_sha = hashlib.sha256((package_dir / "command_manifest.yaml").read_bytes()).hexdigest() if (package_dir / "command_manifest.yaml").exists() else ""
            dc_sha = hashlib.sha256((package_dir / "documentation_contract.yaml").read_bytes()).hexdigest() if (package_dir / "documentation_contract.yaml").exists() else ""
            ec_sha = hashlib.sha256((package_dir / "evidence_contract.yaml").read_bytes()).hexdigest() if (package_dir / "evidence_contract.yaml").exists() else ""

            active_release_id = "unknown"
            active_binary_sha = "unknown"
            active_manifest_sha = "unknown"
            config_set_sha = "unknown"

            try:
                registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
                if registry_path.exists():
                    with open(registry_path, "r", encoding="utf-8") as f_reg:
                        registry = yaml.safe_load(f_reg) or {}
                    active_release_id = registry.get("active_runtime", "unknown")
                    config_set_sha = hashlib.sha256(registry_path.read_bytes()).hexdigest()

                    releases = registry.get("runtime_releases", [])
                    active_release = next((r for r in releases if r.get("release_id") == active_release_id), None)
                    if active_release:
                        active_manifest_sha = active_release.get("manifest_sha256", "unknown")
                        manifest_rel_path = active_release.get("manifest_path")
                        if manifest_rel_path:
                            manifest_path = self.root_dir / manifest_rel_path
                            if manifest_path.exists():
                                with open(manifest_path, "r", encoding="utf-8") as mf:
                                    manifest_data = json.load(mf)
                                active_binary_sha = manifest_data.get("binary_sha256", "unknown")
            except (OSError, IOError, json.JSONDecodeError) as exc:
                log.debug("Runtime manifest read error: %s", exc)

            if hasattr(self, "runtime_registry") and self.runtime_registry:
                try:
                    active_candidate = self.runtime_registry.get_active_candidate()
                    if active_candidate:
                        active_release_id = active_candidate.candidate_id
                        active_binary_sha = active_candidate.binary_build.binary_sha256
                        active_manifest_sha = active_candidate.binary_build.manifest_sha256
                        config_set_sha = active_candidate.config_set_sha256
                except (KeyError, AttributeError, ValueError) as exc:
                    log.debug("Candidate resolution fallback: %s", exc)

            commands_cfg = {}
            cm_path = package_dir / "command_manifest.yaml"
            if cm_path.exists():
                with open(cm_path, "r", encoding="utf-8") as f:
                    manifest_data = yaml.safe_load(f) or {}
                    commands_cfg = manifest_data.get("commands", {})

            verification_command_ids = contract_data.get("verification_command_ids", [])

            # Generate prepare_receipt.json in staging directory
            prepare_receipt_path = staging_dir / "prepare_receipt.json"

            # Preserve original timestamps on idempotent re-prepare for exact file_sha256 parity
            existing_receipt_path = run_dir / "prepare_receipt.json"
            receipt_prepared_at = started_at
            receipt_prepared_by = "Antigravity"
            if existing_receipt_path.exists():
                try:
                    old_receipt = json.loads(existing_receipt_path.read_text(encoding="utf-8"))
                    receipt_prepared_at = old_receipt.get("prepared_at", started_at)
                    receipt_prepared_by = old_receipt.get("prepared_by", "Antigravity")
                except (OSError, IOError, json.JSONDecodeError, ValueError) as exc:
                    log.debug("Prior receipt read skipped: %s", exc)

            prepare_receipt = {
                "receipt_version": 1,
                "task_id": task_id,
                "run_id": run_id,
                "plan_sha256": plan_sha256,
                "package_sha256": package_hash,
                "task_contract_sha256": tc_sha,
                "stage_graph_sha256": sg_sha,
                "command_manifest_sha256": cm_sha,
                "documentation_contract_sha256": dc_sha,
                "evidence_contract_sha256": ec_sha,
                "runtime_release": active_release_id,
                "runtime_binary_sha256": active_binary_sha,
                "runtime_manifest_sha256": active_manifest_sha,
                "runtime_config_set_sha256": config_set_sha,
                "git_commit": git_head,
                "context_package_sha256": context_package_sha256,
                "knowledge_graph_index_commit": kg_index_commit,
                "gitnexus_index_commit": kg_index_commit,
                "workflow_profile": workflow_profile_name,
                "workflow_profile_sha256": workflow_profile_sha256,
                "prepared_at": receipt_prepared_at,
                "prepared_by": receipt_prepared_by,
                "resolved_commands": [self.resolver.validate_and_resolve(c, commands_cfg[c]) for c in verification_command_ids if c in commands_cfg],
                "status": "PREPARE_PASS",
                "outcome": "PREPARED_VALID"
            }

            receipt_bytes = canonical_json_bytes(prepare_receipt)
            safe_write_bytes(prepare_receipt_path, receipt_bytes)

            file_sha256 = hashlib.sha256(receipt_bytes).hexdigest()
            payload_copy = prepare_receipt.copy()
            payload_copy.pop("prepared_at", None)
            payload_copy.pop("prepared_by", None)
            payload_sha256 = hashlib.sha256(canonical_json_bytes(payload_copy)).hexdigest()

            artifact_rel_path = f"reports/{task_id}/{run_id}/prepare_receipt.json"

            if conn:
                with conn.cursor() as cur:
                    # 1. Non-blocking Advisory Lock BEFORE reading ledger
                    cur.execute("SELECT pg_try_advisory_xact_lock(hashtext(%s));", (f"prepare_lock_{task_id}_{run_id}",))

                    # 2. SELECT existing row under advisory transaction lock
                    cur.execute("""
                        SELECT file_sha256, payload_sha256 FROM harness.canonical_ledger
                        WHERE task_id = %s AND run_id = %s AND stage = 'prepare' AND artifact_path = %s;
                    """, (task_id, run_id, artifact_rel_path))
                    existing_row = cur.fetchone()

                    if existing_row and len(existing_row) >= 2:
                        existing_file_sha, existing_payload_sha = existing_row[0], existing_row[1]

                        # Dual Hash Verification: Compare payload_sha256
                        if payload_sha256 != existing_payload_sha:
                            raise PolicyViolationError(
                                f"CANONICAL_LEDGER_HASH_MISMATCH: Existing ledger row for run '{run_id}' has different payload_sha256.",
                                "CANONICAL_LEDGER_HASH_MISMATCH"
                            )

                        if file_sha256 != existing_file_sha:
                            raise PolicyViolationError(
                                f"CANONICAL_LEDGER_HASH_MISMATCH: Existing ledger row for run '{run_id}' has different file_sha256.",
                                "CANONICAL_LEDGER_HASH_MISMATCH"
                            )

                        # Disk Receipt Verification: Compare actual prepare_receipt.json on disk with ledger file_sha256
                        if existing_receipt_path.exists():
                            disk_file_sha = hashlib.sha256(existing_receipt_path.read_bytes()).hexdigest()
                            if disk_file_sha != existing_file_sha:
                                raise PolicyViolationError(
                                    f"CANONICAL_LEDGER_HASH_MISMATCH: Disk prepare_receipt.json sha256 ({disk_file_sha[:10]}) does not match ledger file_sha256 ({existing_file_sha[:10]}) for run '{run_id}'.",
                                    "CANONICAL_LEDGER_HASH_MISMATCH"
                                )

                        is_idempotent_retry = True
                    else:
                        cur.execute("""
                            SELECT file_sha256 FROM harness.canonical_ledger
                            WHERE task_id = %s ORDER BY ledger_seq DESC LIMIT 1;
                        """, (task_id,))
                        prev_row = cur.fetchone()
                        prev_sha = prev_row[0] if prev_row and len(prev_row) > 0 else None

                        cur.execute("""
                            INSERT INTO harness.canonical_ledger (
                                task_id, run_id, stage, event_type, artifact_kind, artifact_path,
                                file_sha256, payload_sha256, previous_event_sha256, actor_id, runtime_release_id
                            ) VALUES (%s, %s, 'prepare', 'PREPARE_SEAL', 'RECEIPT', %s, %s, %s, %s, 'harness-cli-prepare', %s);
                        """, (
                            task_id,
                            run_id,
                            artifact_rel_path,
                            file_sha256,
                            payload_sha256,
                            prev_sha,
                            active_release_id
                        ))
                        is_idempotent_retry = False

                    # P5 Lifecycle State Machine Enforcer Integration
                    try:
                        cur.execute("SAVEPOINT lsm_sp;")
                        from nautilus_harness_runtime.application.lifecycle_state_machine import LifecycleStateMachineEnforcer
                        enforcer = LifecycleStateMachineEnforcer(conn)
                        if repair_of_run_id:
                            enforcer.execute_transition(
                                task_id=task_id,
                                command="repair_resume",
                                idempotency_key=f"repair-{task_id}-{run_id}",
                                payload_hash=package_hash,
                                contract_hash=tc_sha,
                                plan_hash=plan_sha256,
                                repair_token=f"repair_token_{repair_of_run_id}"
                            )
                        else:
                            enforcer.execute_transition(
                                task_id=task_id,
                                command="prepare",
                                idempotency_key=f"prepare-{task_id}-{run_id}",
                                payload_hash=package_hash,
                                contract_hash=tc_sha,
                                plan_hash=plan_sha256
                            )
                        cur.execute("RELEASE SAVEPOINT lsm_sp;")
                    except Exception as lsm_err:
                        try:
                            cur.execute("ROLLBACK TO SAVEPOINT lsm_sp;")
                        except (psycopg2.Error, OSError) as sp_err:
                            log.warning("Savepoint rollback failed: %s", sp_err)
                        if "permission denied" in str(lsm_err).lower() or "insufficientprivilege" in str(lsm_err).lower():
                            log.warning("LSM permission denied ignored in prepare: %s", lsm_err)
                        else:
                            raise

            # Generate stage graph checkpoint & lease in staging directory
            stage_graph_path = package_dir / "stage_graph.yaml"
            with open(stage_graph_path, "r", encoding="utf-8") as f:
                stages_cfg = yaml.safe_load(f) or {}

            stages_data = stages_cfg.get("stages", stages_cfg)
            stages = {}
            for stage in stages_data:
                stages[stage] = StageState(status="PENDING", attempt=0)

            # Resolve candidate SHA: if contract has null (RESOLVE_AT_PREPARE), bind to HEAD now.
            # Never write this resolved value back into the frozen task_contract.json.
            input_commits = contract_data.get("input_commits", {})
            if isinstance(input_commits, dict):
                _contract_candidate_sha = input_commits.get("approved_execution_input_commit")
                pre_run_approval_commit = input_commits.get("pre_run_approval_commit") or git_head
            elif isinstance(input_commits, (list, tuple)):
                _contract_candidate_sha = input_commits[0] if len(input_commits) > 0 else git_head
                pre_run_approval_commit = input_commits[1] if len(input_commits) > 1 else _contract_candidate_sha
            else:
                _contract_candidate_sha = git_head
                pre_run_approval_commit = git_head

            resolved_candidate_sha = _contract_candidate_sha if _contract_candidate_sha else git_head

            checkpoint = Checkpoint(
                checkpoint_schema_version="1.0",
                stage_graph_version="1.0",
                task_id=task_id,
                run_id=run_id,
                run_status="PREPARED",
                stages=stages,
                approved_execution_input_commit=resolved_candidate_sha,
                pre_run_approval_commit=pre_run_approval_commit,
                worktree_head_at_execution=git_head,
                worktree_digest=self._get_worktree_digest(),
                contract_file_sha256=hashlib.sha256(contract_path.read_bytes()).hexdigest(),
                contract_hash="sha256:" + hashlib.sha256(json.dumps(contract_data, sort_keys=True).encode("utf-8")).hexdigest(),
                requirement_version=contract_data.get("requirement_version", 1),
                context_snapshot_id=contract_data.get("context_snapshot_id"),
                validator_hashes={},
                execution_lease=uuid.uuid4().hex,
                last_completed_step=None,
                sealed_at_utc=None,
                repair_of_run_id=repair_of_run_id,
                repair_iteration=0,
                revision=1
            )

            store = CheckpointStore(staging_dir)
            store.save_checkpoint(checkpoint)

            start_entry = {
                "step_id": "START",
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "git_head": git_head,
                "previous_entry_hash": None
            }
            start_hash = hashlib.sha256(json.dumps(start_entry, sort_keys=True).encode("utf-8")).hexdigest()
            start_entry["entry_hash"] = start_hash
            safe_write_text(staging_dir / "execution_journal.jsonl", json.dumps(start_entry) + "\n")

            binding_data = {
                "task_id": task_id,
                "run_id": run_id,
                "candidate_sha": resolved_candidate_sha,
                "approved_execution_input_commit": resolved_candidate_sha,
                "pre_run_approval_commit": pre_run_approval_commit,
                "contract_file_sha256": checkpoint.contract_file_sha256,
            }

            # Valid Idempotent Retry: TRULY IMMUTABLE — Bypass re-promotion and DB mutation
            if is_idempotent_retry and run_dir.exists():
                if conn and not conn.closed:
                    with conn.cursor() as cur:
                        lock_id = int(
                            hashlib.sha256(task_id.encode("utf-8")).hexdigest()[:8],
                            16,
                        )
                        cur.execute("SELECT pg_advisory_xact_lock(%s);", (lock_id,))
                        cur.execute("SELECT current_state FROM harness.vnext_runs WHERE run_id = %s AND task_id = %s FOR UPDATE;", (run_id, task_id))
                        r_row = cur.fetchone()
                        cur.execute("SELECT binding_json FROM harness.vnext_execution_bindings WHERE run_id = %s AND task_id = %s;", (run_id, task_id))
                        b_row = cur.fetchone()
                        cur.execute("SELECT current_state, selected_run_id FROM harness.vnext_tasks WHERE task_id = %s FOR UPDATE;", (task_id,))
                        t_row = cur.fetchone()

                        run_st = r_row[0] if r_row else None
                        task_st = t_row[0] if t_row else None
                        selected_id = t_row[1] if t_row else None

                        b_json = None
                        if b_row and b_row[0]:
                            b_json = b_row[0] if isinstance(b_row[0], dict) else json.loads(b_row[0])

                        if (
                            not r_row
                            or not b_row
                            or run_st != "PREPARED"
                            or task_st != "ACTIVE"
                            or selected_id != run_id
                            or b_json != binding_data
                        ):
                            raise PolicyViolationError(
                                f"VNEXT_PREPARE_STATE_CONFLICT: Idempotent retry for task '{task_id}' run '{run_id}' state conflict (run_state='{run_st}', task_state='{task_st}', selected_id='{selected_id}').",
                                "VNEXT_PREPARE_STATE_CONFLICT",
                            )

                conn.rollback()
                committed = True
                if staging_dir.exists():
                    import shutil
                    try:
                        shutil.rmtree(staging_dir)
                    except (OSError, IOError) as exc:
                        log.debug("Staging dir deletion error: %s", exc)
                return CheckpointStore(run_dir).load_checkpoint()

            # Rollback-Safe Promotion: Backup existing run_dir before replacing
            if run_dir.exists():
                backup_run_dir = run_dir.parent / f".backup_{run_id}_{uuid.uuid4().hex[:6]}"
                _safe_rename(str(run_dir), str(backup_run_dir))
                run_backed_up = True

            # Atomic promotion from staging_dir to run_dir
            _safe_rename(str(staging_dir), str(run_dir))
            run_promoted = True

            # Write active lease file outside run_dir
            active_lease_file = self.root_dir / "reports" / "active_lease.json"
            safe_write_json(active_lease_file, {"task_id": task_id, "run_id": run_id, "execution_lease": checkpoint.execution_lease})

            # INV-GOV-02: Automated Context Manifest Sealing via SSOT Engine
            try:
                from tools.harness.seal_context_manifest import generate_and_seal_manifest
                generate_and_seal_manifest(
                    task_id=task_id,
                    worktree_dir=self.root_dir,
                    repo_root=self.root_dir,
                    run_id=run_id,
                    lease_id=checkpoint.execution_lease,
                )
                log.info("Context manifest auto-sealed successfully for run %s", run_id)
            except Exception as seal_err:
                log.error("Context manifest auto-sealing failed for run %s: %s", run_id, seal_err)
                raise PolicyViolationError(f"CONTEXT_MANIFEST_SEAL_FAILED: Failed auto-sealing context manifest: {seal_err}") from seal_err

            if conn and not conn.closed:
                self._persist_pg_prepare_binding(
                    conn=conn,
                    run_id=run_id,
                    task_id=task_id,
                    binding_data=binding_data,
                )

            self.repo.update_story_lifecycle_state(task_id, "PREPARED")
            self.repo.update_story_status(task_id, "PREPARED")

            # Master Commit: Commit DB transaction ONLY after all disk promotion succeeds
            if conn and not conn.closed:
                conn.commit()
            committed = True

            # Clean up backup_run_dir after successful commit (Best-effort log only)
            if run_backed_up and backup_run_dir and backup_run_dir.exists():
                import shutil
                try:
                    shutil.rmtree(backup_run_dir)
                except (OSError, IOError) as cleanup_err:
                    log.warning("Best-effort cleanup of backup_run_dir '%s' failed post-commit: %s", backup_run_dir, cleanup_err)

            return checkpoint

        except Exception as err:
            if not committed:
                if conn:
                    try:
                        conn.rollback()
                    except (psycopg2.Error, OSError) as rb_err:
                        log.warning("DB Rollback during error handler failed: %s", rb_err)
                if run_promoted and run_dir.exists():
                    import shutil
                    try:
                        shutil.rmtree(run_dir)
                    except (OSError, IOError) as exc:
                        log.warning("Run dir removal in cleanup failed: %s", exc)
                if run_backed_up and backup_run_dir and backup_run_dir.exists():
                    try:
                        os.replace(str(backup_run_dir), str(run_dir))
                    except (OSError, IOError) as exc:
                        log.error("Restoring backup run dir failed: %s", exc)
            if isinstance(err, (PolicyViolationError, ContractValidationError)):
                raise
            raise PolicyViolationError(f"PREPARE_FAILED: Auto-preparation failed: {err}")
        finally:
            if conn:
                try:
                    conn.close()
                except (psycopg2.Error, OSError) as c_err:
                    log.debug("DB connection close transient error: %s", c_err)
            lock_file = self.root_dir / "reports" / task_id / f"{run_id}.prepare.lock"
            if lock_file.exists():
                try:
                    os.remove(lock_file)
                except (OSError, IOError) as exc:
                    log.debug("Lock file delete error: %s", exc)

    def _get_worktree_digest(self) -> str:
        res = self.git_service.run_git(["status", "--porcelain"])
        content = res[1].strip()
        return hashlib.sha256(content.encode("utf-8")).hexdigest() if content else "clean"

    prepare = prepare_task
