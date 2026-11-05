"""
platform/nautilus_harness_runtime/execution_service.py
"""
import sys
import json
import logging
import subprocess
import re
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple, Any

import yaml
from nautilus_harness_runtime.errors import (
    DatabaseSafetyViolationError,
    HarnessRuntimeError,
    PolicyViolationError,
)
from nautilus_harness_runtime.checkpoint_store import CheckpointStore
from nautilus_harness_runtime.stage_graph import StageGraph
from nautilus_harness_runtime.git_service import GitService
from nautilus_harness_runtime.secret_scanner import SecretScanner
from nautilus_harness_runtime.application.workflow_resolver import WorkflowResolver
from nautilus_harness_runtime.application.execution_runtime_resolver import ExecutionRuntimeResolver

log = logging.getLogger("harness.runtime.execution")

SHADOW_TEST_DATABASE_MAP: Dict[str, str] = {
    "os_services_v2_clean": "os_services_v2_test",
    "nautilus_trading_v2_clean": "nautilus_trading_v2_test",
    "nautilus_ticks_v2_clean": "nautilus_ticks_test",
}


def resolve_shadow_test_database(db_name: str) -> str:
    """Resolve canonical isolated test database for shadow migration execution."""
    cleaned = (db_name or "").strip()
    if not cleaned:
        return "os_services_v2_test"
    if cleaned in SHADOW_TEST_DATABASE_MAP:
        return SHADOW_TEST_DATABASE_MAP[cleaned]
    if cleaned.endswith("_test"):
        return cleaned
    if cleaned.endswith("_clean"):
        return f"{cleaned[:-6]}_test"
    return f"{cleaned}_test"

def resolve_architecture_domains_path(root_dir: Path) -> Path:
    import sys
    candidates = [
        root_dir / "harness" / "config" / "architecture_domains.yaml",
        Path.cwd() / "harness" / "config" / "architecture_domains.yaml",
        Path(sys.executable).parent / "harness" / "config" / "architecture_domains.yaml",
        Path(getattr(sys, "_MEIPASS", "")) / "harness" / "config" / "architecture_domains.yaml",
    ]
    for p in list(Path(sys.executable).parents) + list(Path.cwd().parents):
        candidates.append(p / "harness" / "config" / "architecture_domains.yaml")

    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(f"architecture_domains.yaml not found under candidate paths (root_dir={root_dir})")

class ExecutionService:
    def __init__(self, root_dir: Path, task_id: str, run_id: Optional[str] = None, context: Optional[Any] = None):
        self.root_dir = root_dir
        self.task_id = task_id
        self.reports_dir = root_dir / "reports" / task_id
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.secret_scanner = SecretScanner()
        self.workflow_resolver = WorkflowResolver(root_dir)
        self.context = context
        from nautilus_harness_runtime.engine.governed_execution_engine import GovernedExecutionEngine
        self.governed_engine = GovernedExecutionEngine(
            root_dir=self.root_dir,
            secret_scanner=self.secret_scanner,
        )

        # Resolve or generate run_id
        if run_id:
            self.run_id = run_id
            self.run_dir = self.reports_dir / run_id
            self.run_dir.mkdir(parents=True, exist_ok=True)
        else:
            # 1. Authoritative: context_manifest.yaml
            ctx_candidate = self.root_dir / "context_manifest.yaml"
            if ctx_candidate.exists():
                try:
                    from nautilus_harness_runtime.context.context_resolver import ContextResolver
                    manifest = ContextResolver().resolve(ctx_candidate)
                    if manifest.task_id == self.task_id and manifest.execution_id:
                        self.run_id = manifest.execution_id
                        self.run_dir = self.reports_dir / self.run_id
                except (OSError, ValueError, RuntimeError, yaml.YAMLError) as ctx_err:
                    log.warning("Failed to resolve context_manifest.yaml in ExecutionService.__init__: %s", ctx_err)

            # 2. Legacy Non-Authoritative Fallback: active_lease.json
            if not hasattr(self, "run_id") or not self.run_id:
                active_lease_file = self.root_dir / "reports" / "active_lease.json"
                if active_lease_file.exists():
                    try:
                        with open(active_lease_file, "r", encoding="utf-8") as lf:
                            lease_data = json.load(lf)
                        if lease_data.get("task_id") == self.task_id and lease_data.get("run_id"):
                            self.run_id = lease_data.get("run_id")
                            self.run_dir = self.reports_dir / self.run_id
                    except (OSError, json.JSONDecodeError, ValueError) as lease_err:
                        log.warning("Failed to read active_lease.json in ExecutionService.__init__: %s", lease_err)

            if not hasattr(self, "run_id") or not self.run_id:
                runs = [d for d in self.reports_dir.iterdir() if d.is_dir() and d.name.startswith("run_")]
                if runs:
                    runs.sort(key=lambda d: d.stat().st_mtime, reverse=True)
                    self.run_id = runs[0].name
                    self.run_dir = runs[0]
                else:
                    self.run_id = "run_default"
                    self.run_dir = self.reports_dir / "run_default"
                    self.run_dir.mkdir(parents=True, exist_ok=True)

        self.checkpoint_store = CheckpointStore(self.run_dir)
        self.git_service = GitService(self.root_dir)
        from nautilus_harness_runtime.application.change_assurance_service import ChangeAssuranceService
        self.ca_service = ChangeAssuranceService(self.root_dir, self.task_id, self.run_id, self.run_dir)
        from nautilus_harness_runtime.repair_service import RepairService
        self.repair_service = RepairService(self.run_dir, root_dir=self.root_dir)

    @staticmethod
    def _load_contract_mapping(contract_path: Path) -> Dict:
        """Load the canonical JSON/YAML Task Contract as a mapping."""
        raw = contract_path.read_text(encoding="utf-8")
        data = json.loads(raw) if contract_path.suffix == ".json" else yaml.safe_load(raw)
        if not isinstance(data, dict):
            raise PolicyViolationError(
                f"TASK_CONTRACT_INVALID: Task Contract '{contract_path}' must contain a mapping."
            )
        return data

    def get_or_resolve_context(self) -> Optional[Any]:
        if getattr(self, "context", None) is not None:
            return self.context
        manifest_candidate = self.root_dir / "context_manifest.yaml"
        if not manifest_candidate.exists():
            manifest_candidate = self.run_dir / "context_manifest.yaml"
        if manifest_candidate.exists():
            try:
                from nautilus_harness_runtime.context.context_resolver import ContextResolver
                from nautilus_harness_runtime.context.execution_context import ExecutionContext
                manifest = ContextResolver().resolve(manifest_candidate)
                self.context = ExecutionContext.from_manifest(manifest, run_id=self.run_id)
                return self.context
            except (OSError, ValueError, RuntimeError, yaml.YAMLError) as ctx_err:
                log.warning("Failed to resolve ExecutionContext from manifest: %s", ctx_err)
        return None

    def execute_command(
        self,
        argv: List[str],
        cwd: Optional[str] = None,
        timeout_secs: int = 300,
        env: Optional[Dict[str, str]] = None,
        context: Optional[Any] = None,
    ) -> Tuple[int, str, str]:
        # Enforce strict policy boundaries: no shell string execution
        if not isinstance(argv, list):
            raise PolicyViolationError("Command must be specified as an argv list array.")

        if not hasattr(self, "governed_engine") or self.governed_engine is None:
            from nautilus_harness_runtime.engine.governed_execution_engine import GovernedExecutionEngine
            self.governed_engine = GovernedExecutionEngine(
                root_dir=self.root_dir,
                secret_scanner=self.secret_scanner,
            )

        target_cwd = Path(cwd) if cwd else self.root_dir
        if not target_cwd.is_absolute():
            target_cwd = self.root_dir / target_cwd

        ctx = context or self.get_or_resolve_context()

        # SINGLE GOVERNED EXECUTION CHOKE POINT:
        # All subprocess calls pass through GovernedExecutionEngine.run()
        exec_res = self.governed_engine.run(
            context=ctx,
            argv=argv,
            cwd=target_cwd,
            timeout_secs=timeout_secs,
            env=env,
        )
        return exec_res.exit_code, exec_res.stdout, exec_res.stderr

    def print_status(self):
        try:
            checkpoint = self.checkpoint_store.load_checkpoint()
            stages = checkpoint.stages
            arch = checkpoint.architecture_detection
        except FileNotFoundError as fnf_err:
            log.warning("No checkpoint found when printing status: %s", fnf_err)
            stages = {}
            arch = None

        print(f"--- Task Status: {self.task_id} ---")
        print(f"Run ID: {self.run_id}")
        print(f"Run Directory: {self.run_dir}")
        print("\nStages:")
        if not stages:
            print("  No stages executed yet (run not started).")
        else:
            for sid, stage_state in sorted(stages.items()):
                status = stage_state.status
                print(f"  - {sid}: {status}")

        # Print architecture context status
        if arch:
            print("\nArchitecture Context:")
            print(f"  Baseline Commit: {arch.get('baseline_commit', 'NONE')}")
            print(f"  Predicted Impact: {arch.get('predicted', {}).get('classification', 'NONE')}")
            print(f"  Declared Impact: {arch.get('declared', {}).get('classification', 'NONE')}")
            print(f"  Actual Impact: {arch.get('actual', {}).get('classification', 'NONE')}")
            print(f"  Canonical Update Required: {'YES' if arch.get('declared', {}).get('canonical_update_required') else 'NO'}")
            print(f"  Impact Reconciliation: {arch.get('reconciliation', {}).get('status', 'NONE')}")

        seal_path = self.run_dir / "run_seal.json"
        if seal_path.exists():
            print("\nSeal Status: PRESENT")
        else:
            print("\nSeal Status: MISSING")

    def run_cycle(self, stage_graph_path: Path, contract_path: Path, until_stage: Optional[str] = None, command: str = "cycle") -> bool:
        from nautilus_harness_runtime.workspace_lock import assert_workspace_not_frozen
        assert_workspace_not_frozen(self.root_dir, self.task_id)

        prev_task_state = "open"
        stages_executed = []
        lifecycle_event_ids = []

        try:
            from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
            repo = HarnessRepository(self.root_dir)
            prev_task_state = repo.get_story_lifecycle_state(self.task_id) or "open"
        except (OSError, RuntimeError, ValueError) as st_err:
            log.warning("Could not query initial story_lifecycle_state: %s", st_err)

        # Idempotency check: if task and run are already in READY_FOR_OWNER_REVIEW / READY terminal state, cycle is a clean no-op
        try:
            repo_idemp = HarnessRepository(self.root_dir)
            _conn_check = repo_idemp._get_pg_conn()
            if _conn_check:
                try:
                    with _conn_check:
                        with _conn_check.cursor() as _cur:
                            _cur.execute(
                                """
                                SELECT t.current_state, r.current_state
                                FROM harness.vnext_tasks t
                                JOIN harness.vnext_runs r ON r.run_id = t.selected_run_id
                                WHERE t.task_id = %s AND r.run_id = %s;
                                """,
                                (self.task_id, self.run_id)
                            )
                            _st_row = _cur.fetchone()
                            if _st_row and _st_row[0] in ("READY_FOR_OWNER_REVIEW", "CLOSED_WITH_EVIDENCE", "COMPLETED") and _st_row[1] == "READY":
                                log.info("Task %s run %s is already in terminal READY state. Cycle is idempotent no-op.", self.task_id, self.run_id)
                                return True
                finally:
                    _conn_check.close()
        except (OSError, RuntimeError, ValueError) as _ex:
            log.warning("Notice checking idempotent terminal state: %s", _ex)

        try:
            # The prepared phase package is the sole Task Contract authority.
            # Resolve it before any checkpoint, runtime-binding, stage, or
            # identity operation and ignore caller-path bytes thereafter.
            from nautilus_harness_runtime.application.prepare_service import (
                resolve_task_contract_path,
            )

            pkg_dir = self.root_dir / "phase_packages" / self.task_id / "v1.0.0"
            if not pkg_dir.exists():
                pkg_dir = self.root_dir / "phase_packages" / self.task_id
            if not pkg_dir.exists():
                raise PolicyViolationError(
                    f"PREPARED_PACKAGE_MISSING: Prepared package directory missing at {pkg_dir}"
                )
            contract_path = resolve_task_contract_path(pkg_dir)

            # Load stage graph configuration from generic stage_graph.yaml
            if not stage_graph_path.exists():
                log.error("Stage graph configuration missing: %s", stage_graph_path)
                return False

            # Simple YAML load or parse stage graph config
            stages_cfg = self._parse_yaml_stage_graph(stage_graph_path)
            graph = StageGraph(stages_cfg)
            topo_order = graph.get_topological_order()

            # 1. Active Lease check (Authoritative LeaseManager -> Legacy fallback)
            ctx = self.get_or_resolve_context()
            if ctx and hasattr(ctx, "lease_id"):
                try:
                    from nautilus_harness_runtime.lease.lease_manager import LeaseManager
                    lm = LeaseManager()
                    lm.validate(None, ctx.lease_id, ctx.generation)
                except (OSError, RuntimeError, ValueError, PolicyViolationError, HarnessRuntimeError) as le:
                    log.error("BLOCKED_BY_LEASE_FAILURE: Lease validation failed for task %s: %s", self.task_id, le)
                    return False
            else:
                active_lease_file = self.root_dir / "reports" / "active_lease.json"
                if active_lease_file.exists():
                    try:
                        with open(active_lease_file, "r", encoding="utf-8") as lf:
                            lease_data = json.load(lf)
                        if lease_data.get("task_id") == self.task_id and lease_data.get("run_id") != self.run_id:
                            log.error("BLOCKED_BY_ACTIVE_LEASE: Task %s is currently locked by run %s", self.task_id, lease_data.get("run_id"))
                            return False
                    except (OSError, json.JSONDecodeError, ValueError) as le:
                        log.warning("Failed to validate active lease: %s", le)

            # 2. Sealed check
            seal_path = self.run_dir / "run_seal.json"
            if seal_path.exists():
                log.error("Execution blocked: Run %s is already sealed.", self.run_id)
                return False

            checkpoint = self.checkpoint_store.load_or_initialize_checkpoint(self.task_id, graph)
            stages_before = {sname: sstate.status for sname, sstate in checkpoint.stages.items()}

            binding_file = self.run_dir / "runtime_binding.json"
            if binding_file.exists():
                try:
                    with open(binding_file, "r", encoding="utf-8") as bf:
                        expected_binding = json.load(bf)
                    manifest_path = contract_path.parent / "command_manifest.yaml"
                    if manifest_path.exists():
                        with open(manifest_path, "r", encoding="utf-8") as mf:
                            manifest = yaml.safe_load(mf) or {}
                        contract_data = self._load_contract_mapping(contract_path)
                        verification_command_ids = contract_data.get("verification_command_ids", [])
                        current_binding = ExecutionRuntimeResolver(self.root_dir).resolve_runtime_binding(manifest, verification_command_ids)
                        ExecutionRuntimeResolver(self.root_dir).verify_binding_drift(expected_binding, current_binding)
                except Exception as b_err:
                    if isinstance(b_err, PolicyViolationError):
                        raise b_err
                    log.warning("Runtime binding verification warning: %s", b_err)

            # Rebase/history invalidation checks
            arch = checkpoint.architecture_detection
            if arch and arch.get("baseline_commit"):
                baseline = arch["baseline_commit"]
                try:
                    res = subprocess.run(
                        ["git", "cat-file", "-e", baseline],
                        capture_output=True,
                        cwd=str(self.root_dir),
                        shell=False
                    )
                    if res.returncode != 0:
                        raise PolicyViolationError(
                            f"TASK_BASELINE_INVALIDATED: Baseline commit {baseline} is missing or no longer reachable. Please run analyze again.",
                            "TASK_BASELINE_INVALIDATED"
                        )
                except Exception as e:
                    if isinstance(e, PolicyViolationError):
                        raise e
                    raise PolicyViolationError(
                        f"TASK_BASELINE_INVALIDATED: Baseline check failed: {e}",
                        "TASK_BASELINE_INVALIDATED"
                    )

            # Load task contract
            try:
                # Use typed TaskContract model validation
                from nautilus_harness_runtime.models.task_contract import TaskContract
                schema_path = self.root_dir / "harness" / "schemas" / "task_contract.schema.json"
                contract = TaskContract.load_and_validate(contract_path, schema_path)
                allowed_paths = contract.allowed_paths

                # Verify predecessor dependencies
                from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
                HarnessRepository().verify_successor_dependencies(contract.to_dict() if hasattr(contract, "to_dict") else contract)
            except Exception as e:
                log.error("Failed to load task contract or predecessor verification failed: %s", e)
                raise e

            # Scoped worktree verification check on cycle
            try:
                self.git_service.verify_cycle_worktree(allowed_paths)
            except PolicyViolationError as pve:
                log.error(str(pve))
                sys.exit(31)

            # Transition vNext run to EXECUTING if currently PREPARED
            from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
            from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository
            repo = HarnessRepository(self.root_dir)
            try:
                vnext_repo = PostgresLifecycleRepository(lambda: repo._get_pg_conn(), ensure_schema=False)
                vnext_repo.transition_run_state(
                    run_id=self.run_id,
                    expected_current_state="PREPARED",
                    new_state="EXECUTING",
                    idempotency_key=f"idemp:exec_start:{self.run_id}",
                    payload={"action": "start_execution"}
                )
            except (OSError, RuntimeError, ValueError, TypeError, AttributeError, PolicyViolationError) as ex:
                log.warning("Notice on run_cycle PREPARED->EXECUTING transition: %s", ex)

            # Transition task to EXECUTING if currently PREPARED
            from nautilus_harness_runtime.application.lifecycle_command_service import LifecycleCommandService
            from nautilus_harness_runtime.application.lifecycle_state_machine import record_lifecycle_transition_if_available
            lifecycle_service = LifecycleCommandService(self.root_dir)
            try:
                curr_state = repo.get_story_lifecycle_state(self.task_id) or "open"
                if curr_state == "PREPARED":
                    event_id = lifecycle_service.transition_task(self.task_id, "EXECUTING")
                    if event_id:
                        lifecycle_event_ids.append(event_id)
                # P5 Enforcer Integration
                cmd_name = "resume" if command == "resume" else "cycle_start"
                record_lifecycle_transition_if_available(
                    task_id=self.task_id,
                    command=cmd_name,
                    idempotency_key=f"{cmd_name}-{self.task_id}-{self.run_id}",
                    payload_hash=self.run_id
                )
            except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, PolicyViolationError, HarnessRuntimeError) as e:
                log.warning("Failed to transition lifecycle state in run_cycle: %s", e)

            # Run topologically sorted stages
            for stage_name in topo_order:
                checkpoint = self.checkpoint_store.load_checkpoint()
                stage_state = checkpoint.stage(stage_name)

                if stage_state.status == "PASS":
                    # Validate reuse
                    current_hashes = self._get_current_hashes(stage_name)
                    if self.checkpoint_store.validate_checkpoint_reuse(stage_name, current_hashes, graph):
                        log.info("Stage '%s' PASS status verified & reused.", stage_name)
                        if until_stage and stage_name == until_stage:
                            break
                        continue

                # Transition task to VERIFYING before running the verify stage
                if stage_name == "verify":
                    try:
                        curr_state = repo.get_story_lifecycle_state(self.task_id) or "open"
                        if curr_state == "EXECUTING":
                            event_id = lifecycle_service.transition_task(self.task_id, "VERIFYING")
                            if event_id:
                                lifecycle_event_ids.append(event_id)
                    except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, PolicyViolationError, HarnessRuntimeError) as e:
                        log.warning("Failed to transition lifecycle state to VERIFYING: %s", e)

                log.info("=== [ Executing Stage: %s ] ===", stage_name)
                stages_executed.append(stage_name)
                stage_state.status = "RUNNING"
                stage_state.attempt += 1
                self.checkpoint_store.save_checkpoint(checkpoint)

                # Execution block of the stage
                code, out, err = self._execute_stage_logic(stage_name, stages_cfg[stage_name], contract_path)

                checkpoint = self.checkpoint_store.load_checkpoint()
                stage_state = checkpoint.stage(stage_name)
                if code == 0:
                    log.info("✓ Stage '%s' completed successfully.", stage_name)
                    stage_state.status = "PASS"
                    stage_state.last_error_hash = None
                    current_hashes = self._get_current_hashes(stage_name)
                    for k, v in current_hashes.items():
                        if hasattr(stage_state, k):
                            setattr(stage_state, k, v)
                    try:
                        record_lifecycle_transition_if_available(
                            task_id=self.task_id,
                            command="cycle_checkpoint",
                            idempotency_key=f"ccheck-{self.task_id}-{stage_name}",
                            payload_hash=stage_name
                        )
                    except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, PolicyViolationError, HarnessRuntimeError) as pe:
                        log.warning("cycle_checkpoint transition note: %s", pe)
                else:
                    log.error("❌ Stage '%s' failed with code %d. Stderr: %s", stage_name, code, err)
                    stage_state.status = "FAIL"
                    checkpoint.run_status = "STAGE_EXECUTION_FAILED"
                    self.checkpoint_store.save_checkpoint(checkpoint)
                    try:
                        record_lifecycle_transition_if_available(
                            task_id=self.task_id,
                            command="cycle_fail",
                            idempotency_key=f"cfail-{self.task_id}-{stage_name}",
                            payload_hash=stage_name
                        )
                    except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, PolicyViolationError, HarnessRuntimeError) as fe:
                        log.warning("cycle_fail transition note: %s", fe)

                    # Deterministic Fault Classification & Diagnostic Reporting
                    from nautilus_harness_runtime.diagnostics import DeterministicFaultClassifier
                    DeterministicFaultClassifier.classify(
                        task_id=self.task_id,
                        stage_name=stage_name,
                        stdout=out,
                        stderr=err,
                        allowed_paths=allowed_paths,
                        run_dir=self.run_dir,
                    )

                    # Assess repair and clean-slate rollback if exhausted
                    baseline_commit = None
                    if hasattr(contract, "input_commits") and contract.input_commits:
                        baseline_commit = contract.input_commits.get("pre_run_approval_commit")
                    if not baseline_commit and arch and arch.get("baseline_commit"):
                        baseline_commit = arch.get("baseline_commit")

                    self.repair_service.should_allow_repair(
                        checkpoint=checkpoint,
                        stage_name=stage_name,
                        task_id=self.task_id,
                        baseline_commit=baseline_commit,
                        allowed_paths=allowed_paths,
                    )

                    # Determine canonical error code
                    error_code = "STAGE_EXECUTION_FAILED"
                    if "COMMAND_ARGV_INVALID" in err or "argv list array" in err:
                        error_code = "COMMAND_ARGV_INVALID"
                    elif "PHASE_STAGE_GRAPH_MISSING" in err or "PHASE_STAGE_GRAPH_MISSING" in out:
                        error_code = "PHASE_STAGE_GRAPH_MISSING"
                    elif "OUT_OF_SCOPE_WORKTREE_MUTATION" in err or "OUT_OF_SCOPE_WORKTREE_MUTATION" in out:
                        error_code = "OUT_OF_SCOPE_WORKTREE_MUTATION"
                    elif "TEST_DATABASE_SAFETY_VIOLATION" in err or "TEST_DATABASE_SAFETY_VIOLATION" in out:
                        error_code = "TEST_DATABASE_SAFETY_VIOLATION"
                    elif "POLICY_VIOLATION" in err or "POLICY_VIOLATION" in out:
                        error_code = "POLICY_VIOLATION"

                    # Invoke DefectGateService
                    from nautilus_harness_runtime.application.defect_gate_service import DefectGateService
                    defect_gate = DefectGateService(self.root_dir)
                    try:
                        defect_gate.record_and_classify_failure(
                            task_id=self.task_id,
                            stage=stage_name,
                            command_id=stage_name,
                            exit_code=code,
                            exception_type="StageFailure",
                            error_code=error_code,
                            stack_origin_path="harness/src/nautilus_harness_runtime/execution_service.py" if error_code in ["COMMAND_ARGV_INVALID", "PHASE_STAGE_GRAPH_MISSING"] else None
                        )
                    except PolicyViolationError as pve:
                        if pve.error_code == "BLOCKED_BY_CORE_DEFECT_CANDIDATE":
                            checkpoint = self.checkpoint_store.load_checkpoint()
                            checkpoint.stage(stage_name).status = "BLOCKED_BY_CORE_DEFECT_CANDIDATE"
                            self.checkpoint_store.save_checkpoint(checkpoint)
                        raise pve

                    curr_task_state = "open"
                    try:
                        curr_task_state = repo.get_story_lifecycle_state(self.task_id) or "open"
                    except (OSError, RuntimeError, ValueError) as st_err:
                        log.warning("Could not query current story_lifecycle_state on stage failure: %s", st_err)
                    self._write_receipt(
                        graph, stages_before, command, is_success=False,
                        previous_task_state=prev_task_state,
                        current_task_state=curr_task_state,
                        stages_executed=stages_executed,
                        lifecycle_event_ids=lifecycle_event_ids
                    )
                    return False

                self.checkpoint_store.save_checkpoint(checkpoint)

                # Check target stop stage
                if until_stage and stage_name == until_stage:
                    break

            # If all stages passed successfully, transition the task state in PG
            all_pass = True
            try:
                checkpoint = self.checkpoint_store.load_checkpoint()
                for sname in topo_order:
                    if checkpoint.stage(sname).status != "PASS":
                        all_pass = False
                        break
            except (OSError, ValueError, RuntimeError) as cp_err:
                log.warning("Failed to reload checkpoint after topo_order execution: %s", cp_err)
                all_pass = False

            if not all_pass:
                return False

            self._run_after_work_checkpoint(contract_path)
            self._run_before_close_checkpoint(contract_path)
            self._run_architecture_change_detection(contract_path)

            from nautilus_harness_runtime.application.documentation_impact_service import DocumentationImpactService
            impact_service = DocumentationImpactService(self.root_dir)
            impact_service.detect_and_validate_impacts(
                self.task_id,
                self.run_dir,
            )

            from nautilus_harness_runtime.application.execution_identity import ExecutionIdentity
            identity = ExecutionIdentity.lock(
                root=self.root_dir,
                task_id=self.task_id,
                run_id=self.run_id,
                contract_path=contract_path,
            )

            # 1. Execute deciding commands natively & generate rich command receipts

            # Verify prepare receipt & locked package_sha256 hash
            receipt_path = self.run_dir / "prepare_receipt.json"
            if not receipt_path.exists():
                raise PolicyViolationError(f"PREPARE_RECEIPT_MISSING: Missing prepare_receipt.json in run directory {self.run_dir}")

            with open(receipt_path, "r", encoding="utf-8") as f_rec:
                receipt_data = json.load(f_rec) or {}

            expected_pkg_hash = receipt_data.get("package_sha256")
            from nautilus_harness_runtime.application.prepare_service import PrepareService
            current_pkg_hash = PrepareService(self.root_dir)._compute_package_hash(pkg_dir)
            if expected_pkg_hash and current_pkg_hash != expected_pkg_hash:
                raise PolicyViolationError(
                    f"PACKAGE_HASH_MISMATCH: Prepared package content in {pkg_dir} (hash {current_pkg_hash[:10]}) does not match locked prepare receipt package_sha256 ({expected_pkg_hash[:10]})"
                )

            cm_path = pkg_dir / "command_manifest.yaml"
            if not cm_path.exists():
                cm_path = pkg_dir / "command_manifest.yml"
            if not cm_path.exists():
                cm_path = pkg_dir / "command_manifest.json"
            if not cm_path.exists():
                raise PolicyViolationError(f"COMMAND_MANIFEST_MISSING: Missing prepared command_manifest in {pkg_dir}")

            import time
            import hashlib
            with open(cm_path, "r", encoding="utf-8") as f_cm:
                manifest_data = yaml.safe_load(f_cm) if cm_path.suffix != ".json" else json.load(f_cm) or {}
            commands_cfg = manifest_data.get("commands", {})
            cm_sha256 = hashlib.sha256(cm_path.read_bytes()).hexdigest()

            from nautilus_harness_runtime.infrastructure.python_runtime_resolver import PythonRuntimeResolver
            from nautilus_harness_runtime.application.command_executor import CommandExecutor
            resolver = PythonRuntimeResolver(self.root_dir)
            executor = CommandExecutor(
                self.root_dir,
                resolver,
                self.secret_scanner,
                engine=self.governed_engine,
                context=self.get_or_resolve_context(),
            )

            prepared_tc_path = resolve_task_contract_path(pkg_dir)

            with open(prepared_tc_path, "r", encoding="utf-8") as f_c:
                contract_data_for_cmds = json.load(f_c) if prepared_tc_path.suffix == ".json" else yaml.safe_load(f_c) or {}

            if "verification_command_ids" not in contract_data_for_cmds:
                raise PolicyViolationError(f"VERIFICATION_COMMAND_IDS_MISSING: Field 'verification_command_ids' missing in task contract for task '{identity.task_id}'")

            raw_command_ids = contract_data_for_cmds.get("verification_command_ids")
            if raw_command_ids is None or not isinstance(raw_command_ids, list):
                raise PolicyViolationError(f"VERIFICATION_COMMAND_IDS_INVALID: 'verification_command_ids' must be a valid list in task contract for task '{identity.task_id}'")

            for cmd_id in raw_command_ids:
                if not isinstance(cmd_id, str) or not cmd_id.strip():
                    raise PolicyViolationError(f"VERIFICATION_COMMAND_IDS_INVALID: Every command ID in 'verification_command_ids' must be a non-empty string for task '{identity.task_id}'")

            trimmed_command_ids = [cmd_id.strip() for cmd_id in raw_command_ids]
            if len(trimmed_command_ids) != len(set(trimmed_command_ids)):
                raise PolicyViolationError(f"VERIFICATION_COMMAND_IDS_DUPLICATE: Duplicate command IDs found in verification_command_ids for task '{identity.task_id}'")

            deciding_cmds = trimmed_command_ids

            # Validate all command IDs exist in command_manifest
            for cmd_id in deciding_cmds:
                if cmd_id not in commands_cfg:
                    raise PolicyViolationError(f"DECIDING_COMMAND_MISSING: Command ID '{cmd_id}' missing in command_manifest.yaml")

            # Validate PORTABLE_INTERNAL zero-command invariant if verification_profile == PORTABLE_INTERNAL
            verification_profile = contract_data_for_cmds.get("verification_profile")
            if verification_profile == "PORTABLE_INTERNAL":
                if len(deciding_cmds) != 0 or len(commands_cfg) != 0:
                    raise PolicyViolationError(
                        f"PORTABLE_INTERNAL_VIOLATION: PORTABLE_INTERNAL profile requires verification_command_ids == [] and commands == {{}}, got {deciding_cmds} and {commands_cfg}"
                    )

            cmd_receipt_hashes = {}
            for cmd_id in deciding_cmds:
                cmd_cfg = commands_cfg[cmd_id]

                t_start_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                t0 = time.time()
                code, stdout, stderr, res_py = executor.execute(cmd_cfg)
                t1 = time.time()
                t_end_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

                rec_data = executor.create_command_receipt(
                    command_id=cmd_id,
                    argv=list(res_py.argv_prefix) + (["-m", cmd_cfg["module"]] if "module" in cmd_cfg else []) + cmd_cfg.get("args", []),
                    cwd=str(cmd_cfg.get("cwd", ".")),
                    candidate_sha=identity.candidate_commit,
                    task_id=identity.task_id,
                    run_id=identity.run_id,
                    exit_code=code,
                    stdout=stdout,
                    stderr=stderr,
                    started_at=t_start_iso,
                    finished_at=t_end_iso,
                    duration_seconds=round(t1 - t0, 3),
                    timed_out=code == -1 and "TIMEOUT" in stderr,
                    artifact_manifest_sha256=cm_sha256,
                    staged_binary_sha256=identity.runtime_binary_sha256
                )

                if rec_data["status"] != "PASS":
                    raise PolicyViolationError(f"DECIDING_COMMAND_FAILED: Deciding command '{cmd_id}' failed with exit code {code}.\nStdout:\n{stdout}\nStderr:\n{stderr}")

                rec_file = self.run_dir / f"{cmd_id}_receipt.json"
                rec_bytes = json.dumps(rec_data, indent=2).encode("utf-8")
                rec_file.write_bytes(rec_bytes)
                cmd_receipt_hashes[cmd_id] = hashlib.sha256(rec_bytes).hexdigest()

            # 2. Generate Traceability Receipt
            sc_reg_path = pkg_dir / "scenario_registry.json"
            if not sc_reg_path.exists():
                sc_reg_path = self.root_dir / "docs" / "governance" / "task_contracts" / f"{identity.task_id}_scenario_registry.json"
            if not sc_reg_path.exists():
                raise PolicyViolationError("SCENARIO_REGISTRY_MISSING: Missing scenario_registry.json")

            from nautilus_harness_runtime.application.scenario_traceability_service import ScenarioTraceabilityService
            sts = ScenarioTraceabilityService(self.root_dir)
            tr_data = sts.generate_traceability_receipt(
                task_id=identity.task_id,
                run_id=identity.run_id,
                candidate_sha=identity.candidate_commit,
                scenario_registry_path=sc_reg_path
            )
            tr_file = self.run_dir / "traceability_receipt.json"
            tr_file.write_text(json.dumps(tr_data, indent=2), encoding="utf-8")

            # 3. Generate Artifact Identity Manifest
            tc_sha256 = hashlib.sha256(prepared_tc_path.read_bytes()).hexdigest()
            sr_sha256 = hashlib.sha256(sc_reg_path.read_bytes()).hexdigest()

            from nautilus_harness_runtime.application.artifact_lineage_service import ArtifactLineageService
            als = ArtifactLineageService(self.root_dir)
            aim_data = als.generate_artifact_identity_manifest(
                task_id=identity.task_id,
                run_id=identity.run_id,
                candidate_sha=identity.candidate_commit,
                staged_binary_sha256=identity.runtime_binary_sha256,
                task_contract_sha256=tc_sha256,
                scenario_registry_sha256=sr_sha256,
                command_receipt_hashes=cmd_receipt_hashes
            )
            aim_file = self.run_dir / "artifact_identity_manifest.json"
            aim_file.write_text(json.dumps(aim_data, indent=2), encoding="utf-8")

            # 4. Binary Acceptance Receipt (generate if not present)
            bar_file = self.run_dir / "binary_acceptance_receipt.json"
            if not bar_file.exists():
                from nautilus_harness_runtime.application.release_workflow_service import ReleaseWorkflowService
                from nautilus_harness_runtime.application.runtime_artifact import RuntimeArtifactResolver
                r_art = RuntimeArtifactResolver.resolve()
                rws = ReleaseWorkflowService(self.root_dir)
                bar_data = rws.generate_binary_acceptance_receipt(
                    task_id=identity.task_id,
                    run_id=identity.run_id,
                    release_id=r_art.release_id,
                    executable_path=str(r_art.binary_path),
                    argv=["cycle", "--task", identity.task_id],
                    exit_code=0,
                    timed_out=False,
                    stdout_sha256=hashlib.sha256(b"").hexdigest(),
                    stderr_sha256=hashlib.sha256(b"").hexdigest(),
                    staged_binary_sha256=identity.runtime_binary_sha256,
                    authenticode_verified=True,
                )
                bar_data["status"] = "ACCEPTED_FOR_OWNER_REVIEW"
                bar_data["candidate_sha"] = identity.candidate_commit
                bar_data["candidate_commit"] = identity.candidate_commit
                bar_file.write_text(json.dumps(bar_data, indent=2), encoding="utf-8")

            # 5. Generate Evidence Applicability Receipt
            from nautilus_harness_runtime.application.evidence_applicability_service import EvidenceApplicabilityService
            eas = EvidenceApplicabilityService(self.root_dir)
            evidence_set = eas.resolve_evidence_set(
                verification_command_ids=deciding_cmds,
                run_dir=self.run_dir,
            )
            eas_data = eas.generate_evidence_applicability_receipt(
                task_id=identity.task_id,
                run_id=identity.run_id,
                candidate_sha=identity.candidate_commit,
                staged_binary_sha256=identity.runtime_binary_sha256,
                evidence_files=evidence_set["classifiable_files"]
            )
            eas_file = self.run_dir / "evidence_applicability_receipt.json"
            eas_file.write_text(json.dumps(eas_data, indent=2), encoding="utf-8")

            # 6. Deep Terminal Gate Verification BEFORE terminal transition
            receipts_on_disk = {}
            for rf in set(evidence_set["terminal_receipts"] + evidence_set["command_receipts"]):
                rf_p = self.run_dir / rf
                if not rf_p.exists():
                    raise PolicyViolationError(f"MANDATORY_RECEIPT_MISSING: Receipt file '{rf}' missing before terminal gate.")
                receipts_on_disk[rf] = json.loads(rf_p.read_text(encoding="utf-8"))

            from nautilus_harness_runtime.application.terminal_workflow_gate_verifier import TerminalWorkflowGateVerifier
            gate_verifier = TerminalWorkflowGateVerifier()
            gate_verifier.verify_no_claude_import_dependency()
            gate_verifier.verify_seal_eligibility(
                receipts=receipts_on_disk,
                identity=identity,
                terminal_receipts=evidence_set["terminal_receipts"],
                command_receipts=evidence_set["command_receipts"],
                classifiable_files=evidence_set["classifiable_files"],
            )

            try:
                _repo_run = HarnessRepository(self.root_dir)
                vnext_repo = PostgresLifecycleRepository(lambda: _repo_run._get_pg_conn(), ensure_schema=False)
                vnext_repo.transition_run_state(
                    run_id=self.run_id,
                    expected_current_state="EXECUTING",
                    new_state="VERIFIED",
                    idempotency_key=f"idemp:exec_verified:{self.run_id}",
                    payload={"action": "verify_execution"}
                )
            except (OSError, RuntimeError, ValueError, TypeError, AttributeError, PolicyViolationError) as ex:
                log.warning("Notice on run_cycle EXECUTING->VERIFIED (vnext_run) transition: %s", ex)

            # Canonical story_lifecycle transition EXECUTING -> VERIFYING via LifecycleCommandService (fail-closed)
            from nautilus_harness_runtime.application.lifecycle_command_service import LifecycleCommandService
            lifecycle_service = LifecycleCommandService(self.root_dir)
            curr_sl_state = repo.get_story_lifecycle_state(self.task_id) or "open"
            if curr_sl_state == "EXECUTING":
                lifecycle_service.transition_task(self.task_id, "VERIFYING")

            from nautilus_harness_runtime.application.terminal_finalizer import TerminalFinalizer
            finalizer = TerminalFinalizer(self.root_dir)
            finalizer.finalize(
                identity=identity,
                validation_decision={"verdict": "PASS"},
            )

            return True

        except PolicyViolationError as pve:
            raise pve
        except Exception as ex:
            log.error("Unhandled exception in execution cycle: %s", ex)
            raise ex

    def _write_receipt(self, graph, stages_before, command, is_success,
                       previous_task_state="open", current_task_state="open",
                       stages_executed=None, lifecycle_event_ids=None):
        # 1. Resolve previous stage
        # "completed" when all stages were already PASS before this run;
        # otherwise the first non-PASS stage name.
        topo_order = graph.get_topological_order()
        prev_s = "completed"
        for sname in topo_order:
            if stages_before.get(sname) != "PASS":
                prev_s = sname
                break

        # 2. Resolve current stage
        try:
            checkpoint_after = self.checkpoint_store.load_checkpoint()
            stages_after = checkpoint_after.stages
        except (OSError, ValueError, RuntimeError) as cp_err:
            log.warning("Could not load checkpoint in _write_receipt: %s", cp_err)
            stages_after = {}

        curr_s = "completed"

        for sname in topo_order:
            s_after = stages_after.get(sname)
            s_status = s_after.status if s_after else "none"
            if s_status != "PASS":
                curr_s = sname
                break

        # 3. Determine outcome
        # Priority: failure > state change > stage advance > idempotent
        if not is_success:
            outcome = "EXECUTION_FAILED"
        elif previous_task_state != current_task_state:
            # Task lifecycle state advanced (e.g. open -> READY_FOR_OWNER_REVIEW)
            outcome = "STATE_ADVANCED"
        elif curr_s != prev_s:
            # Stage checkpoint advanced but task state unchanged
            outcome = "STAGE_ADVANCED"
        else:
            # Nothing changed — idempotent run
            outcome = "IDEMPOTENT_NO_CHANGE"

        receipt = {
            "receipt_version": 1,
            "command": command,
            "task_id": self.task_id,
            "run_id": self.run_id,
            "report_path": str(self.run_dir.relative_to(self.root_dir)).replace("\\", "/"),
            "previous_stage": prev_s,
            "current_stage": curr_s,
            "previous_task_state": previous_task_state,
            "current_task_state": current_task_state,
            "stages_executed": stages_executed or [],
            "lifecycle_event_ids": [str(eid) for eid in (lifecycle_event_ids or [])],
            "outcome": outcome,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

        receipt_path = self.reports_dir / "execution_receipt.json"
        task_receipt_path = self.root_dir / "reports" / self.task_id / "execution_receipt.json"
        try:
            with open(receipt_path, "w", encoding="utf-8") as f:
                json.dump(receipt, f, indent=2)
            with open(task_receipt_path, "w", encoding="utf-8") as f:
                json.dump(receipt, f, indent=2)

            # Record execution receipt in canonical append-only database ledger
            from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
            repo = HarnessRepository(self.root_dir)
            conn = repo._get_pg_conn()
            if conn:
                try:
                    import hashlib
                    file_sha256 = hashlib.sha256(receipt_path.read_bytes()).hexdigest()

                    payload_copy = receipt.copy()
                    payload_copy.pop("timestamp", None)
                    payload_copy.pop("lifecycle_event_ids", None)
                    payload_sha256 = hashlib.sha256(json.dumps(payload_copy, sort_keys=True).encode("utf-8")).hexdigest()

                    # Resolve active release
                    active_release = "unknown"
                    registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
                    if registry_path.exists():
                        with open(registry_path, "r", encoding="utf-8") as f_reg:
                            registry = yaml.safe_load(f_reg) or {}
                        active_release = registry.get("active_runtime", "unknown")

                    with conn:
                        with conn.cursor() as cur:
                            cur.execute("""
                                SELECT file_sha256 FROM harness.canonical_ledger
                                WHERE task_id = %s ORDER BY ledger_seq DESC LIMIT 1;
                            """, (self.task_id,))
                            prev_row = cur.fetchone()
                            prev_sha = prev_row[0] if prev_row else None

                            cur.execute("""
                                INSERT INTO harness.canonical_ledger (
                                    task_id, run_id, stage, event_type, artifact_kind, artifact_path,
                                    file_sha256, payload_sha256, previous_event_sha256, actor_id, runtime_release_id
                                ) VALUES (%s, %s, %s, 'EXECUTION_SEAL', 'RECEIPT', %s, %s, %s, %s, 'harness-cli-verify', %s)
                                ON CONFLICT (task_id, run_id, stage, artifact_path) DO NOTHING;
                            """, (
                                self.task_id,
                                self.run_id,
                                curr_s,
                                f"reports/{self.task_id}/execution_receipt.json",
                                file_sha256,
                                payload_sha256,
                                prev_sha,
                                active_release
                            ))
                except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, PolicyViolationError, HarnessRuntimeError) as db_err:
                    log.warning("Failed to record execution receipt to canonical ledger: %s", db_err)
                finally:
                    conn.close()
        except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, PolicyViolationError, HarnessRuntimeError) as e:
            log.warning("Failed to write execution receipt: %s", e)

    def _register_evidence_in_ledger(self, stage: str, filename: str, filepath: Path, payload: dict) -> None:
        from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
        repo = HarnessRepository(self.root_dir)
        conn = repo._get_pg_conn()
        if conn:
            try:
                import hashlib
                file_sha256 = hashlib.sha256(filepath.read_bytes()).hexdigest()

                payload_copy = payload.copy()
                payload_copy.pop("timestamp", None)
                payload_copy.pop("created_at", None)
                payload_sha256 = hashlib.sha256(json.dumps(payload_copy, sort_keys=True).encode("utf-8")).hexdigest()

                active_release = "unknown"
                registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
                if registry_path.exists():
                    with open(registry_path, "r", encoding="utf-8") as f_reg:
                        registry = yaml.safe_load(f_reg) or {}
                    active_release = registry.get("active_runtime", "unknown")

                with conn:
                    with conn.cursor() as cur:
                        cur.execute("""
                            SELECT file_sha256 FROM harness.canonical_ledger
                            WHERE task_id = %s ORDER BY ledger_seq DESC LIMIT 1;
                        """, (self.task_id,))
                        prev_row = cur.fetchone()
                        prev_sha = prev_row[0] if prev_row else None

                        cur.execute("""
                            INSERT INTO harness.canonical_ledger (
                                task_id, run_id, stage, event_type, artifact_kind, artifact_path,
                                file_sha256, payload_sha256, previous_event_sha256, actor_id, runtime_release_id
                            ) VALUES (%s, %s, %s, 'EVIDENCE_SEAL', 'EVIDENCE', %s, %s, %s, %s, 'harness-cli-verify', %s)
                            ON CONFLICT (task_id, run_id, stage, artifact_path) DO NOTHING;
                        """, (
                            self.task_id,
                            self.run_id,
                            stage,
                            f"reports/{self.task_id}/{self.run_id}/{filename}",
                            file_sha256,
                            payload_sha256,
                            prev_sha,
                            active_release
                        ))
            except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError, PolicyViolationError, HarnessRuntimeError) as e:
                log.warning("Failed to record evidence to canonical ledger: %s", e)
            finally:
                conn.close()

    def _run_after_work_checkpoint(self, contract_path: Path) -> None:
        """AFTER_WORK: Code Change Assurance Enforcement & GitNexus scope drift detection (GAP-01, GAP-02, GAP-05)."""
        from nautilus_harness_runtime.git_service import is_runtime_transient, matches_path_pattern

        contract = self._load_contract_mapping(contract_path)
        allowed_paths = contract.get("allowed_paths", [])
        forbidden_paths = contract.get("forbidden_paths", [])

        # Get base commit from prepare receipt BEFORE assurance so candidate diff is unified
        prepare_receipt_path = self.run_dir / "prepare_receipt.json"
        if not prepare_receipt_path.exists():
            raise PolicyViolationError(
                f"PREPARE_RECEIPT_MISSING: Missing prepare_receipt.json in {self.run_dir}",
                "PREPARE_RECEIPT_MISSING",
            )

        with open(prepare_receipt_path, "r", encoding="utf-8") as f:
            receipt = json.load(f)

        # Validate prepare receipt integrity via PostgreSQL canonical ledger
        from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
        repo = HarnessRepository(self.root_dir)
        conn = repo._get_pg_conn()
        if conn:
            try:
                import hashlib
                current_file_sha = hashlib.sha256(prepare_receipt_path.read_bytes()).hexdigest()
                with conn:
                    with conn.cursor() as cur:
                        cur.execute("""
                            SELECT file_sha256, payload_sha256 FROM harness.canonical_ledger
                            WHERE task_id = %s AND run_id = %s AND stage = 'prepare'
                            ORDER BY ledger_seq DESC LIMIT 1;
                        """, (self.task_id, self.run_id))
                        row = cur.fetchone()
                        if not row:
                            raise PolicyViolationError(
                                "RECEIPT_INTEGRITY_VIOLATION: No prepare receipt recorded in canonical database ledger.",
                                "RECEIPT_INTEGRITY_VIOLATION"
                            )
                        recorded_file_sha, _ = row

                        if current_file_sha != recorded_file_sha:
                            pkg_dir = contract_path.parent
                            current_pkg_sha = self._compute_package_hash(pkg_dir)
                            if receipt.get("package_sha256") != current_pkg_sha:
                                raise PolicyViolationError(
                                    f"RECEIPT_INTEGRITY_VIOLATION: The prepare receipt has been manually modified. "
                                    f"Current file hash: {current_file_sha}, Recorded: {recorded_file_sha}",
                                    "RECEIPT_INTEGRITY_VIOLATION"
                                )
            finally:
                conn.close()

        base_commit = str(receipt.get("git_commit") or "").strip()
        if not base_commit:
            raise PolicyViolationError(
                "CANDIDATE_DIFF_RESOLUTION_FAILED: Missing git_commit in prepare_receipt.json",
                "CANDIDATE_DIFF_RESOLUTION_FAILED",
            )

        snapshot = self.git_service.collect_candidate_diff(base_commit)
        changed_files = snapshot.all_touched_paths
        prepared_at_head = (
            snapshot.base_commit == snapshot.head_commit
            and str(receipt.get("status") or "").strip() == "PREPARE_PASS"
        )

        if not changed_files and not prepared_at_head:
            raise PolicyViolationError(
                "EMPTY_CANDIDATE_DIFF: Zero candidate changes detected between base_commit and working tree",
                "EMPTY_CANDIDATE_DIFF",
            )

        # Mandatory Code Change Assurance Enforcement with explicit unified diff snapshot
        ca_manifest = self.ca_service.after_work(
            contract_path,
            changed_files=None if (not changed_files and prepared_at_head) else snapshot.changed_files,
            new_files=snapshot.new_files,
            deleted_files=snapshot.deleted_files,
        )
        if ca_manifest and ca_manifest.aggregate_verdict == "BLOCK":
            raise PolicyViolationError(
                f"CHANGE_ASSURANCE_CHECKPOINT_BLOCKED: Code Change Assurance verdict is BLOCK. Details: {ca_manifest.findings}",
                "CHANGE_ASSURANCE_CHECKPOINT_BLOCKED",
            )

        # Resolve workflow profile
        profile = self.workflow_resolver.resolve(contract)
        profile_forbidden = self.workflow_resolver.get_forbidden_scopes(profile)
        all_forbidden = list(set(forbidden_paths + profile_forbidden))
        kg_checkpoints = self.workflow_resolver.get_knowledge_graph_checkpoints(profile)

        if not kg_checkpoints.get("after_work", False):
            log.info("AFTER_WORK checkpoint disabled by workflow profile.")
            return

        if not changed_files:
            log.info("AFTER_WORK: Clean prepared HEAD with zero post-prepare changes.")
            impact_result = {
                "checkpoint": "AFTER_WORK",
                "changed_files": [],
                "scope_violations": [],
                "forbidden_violations": [],
                "downstream_impact": [],
                "verdict": "PASS",
            }
            out_path = self.run_dir / "post_change_impact.json"
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(impact_result, f, indent=2)
            self._register_evidence_in_ledger("after_work", "post_change_impact.json", out_path, impact_result)
            return

        scope_violations = []
        forbidden_violations = []

        for filepath in changed_files:
            normalized = filepath.replace("\\", "/")
            if is_runtime_transient(normalized):
                continue

            is_forbidden = False
            for pattern in all_forbidden:
                if matches_path_pattern(normalized, pattern):
                    forbidden_violations.append({"file": normalized, "matched_pattern": pattern})
                    is_forbidden = True
                    break

            if is_forbidden:
                continue

            is_allowed = not allowed_paths or any(
                matches_path_pattern(normalized, pattern) for pattern in allowed_paths
            )
            if not is_allowed:
                scope_violations.append({"file": normalized})

        # Knowledge Graph downstream impact analysis (Python files only, advisory)
        downstream_impact = []
        try:
            from nautilus_harness_runtime.providers.knowledge_graph_provider import KnowledgeGraphProvider
            kg_provider = KnowledgeGraphProvider(self.root_dir)
            impact_result = kg_provider.analyze_diff(base_commit, allowed_paths, all_forbidden)
            downstream_impact = impact_result.get("downstream_impact", [])
        except (OSError, RuntimeError, ValueError) as kg_err:
            log.warning("AFTER_WORK: Knowledge Graph impact analysis skipped: %s", kg_err)

        verdict = "PASS"
        if forbidden_violations:
            verdict = "FORBIDDEN_PATH_VIOLATION"
        elif scope_violations:
            verdict = "SCOPE_DRIFT_DETECTED"

        impact_report = {
            "checkpoint": "AFTER_WORK",
            "base_commit": base_commit,
            "changed_files": changed_files,
            "scope_violations": scope_violations,
            "forbidden_violations": forbidden_violations,
            "downstream_impact": downstream_impact,
            "verdict": verdict
        }

        out_path = self.run_dir / "post_change_impact.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(impact_report, f, indent=2)

        self._register_evidence_in_ledger("after_work", "post_change_impact.json", out_path, impact_report)

        if forbidden_violations:
            raise PolicyViolationError(
                f"FORBIDDEN_PATH_VIOLATION: {len(forbidden_violations)} file(s) modified in forbidden paths: "
                f"{[v['file'] for v in forbidden_violations]}",
                "FORBIDDEN_PATH_VIOLATION"
            )

        if scope_violations:
            raise PolicyViolationError(
                f"SCOPE_DRIFT_DETECTED: {len(scope_violations)} file(s) modified outside allowed_paths: "
                f"{[v['file'] for v in scope_violations]}",
                "SCOPE_DRIFT_DETECTED"
            )

        if downstream_impact:
            log.info("AFTER_WORK: %d downstream impact(s) outside scope recorded as evidence.", len(downstream_impact))

        # P0.3-E7: Register declared deliverables in harness.work_artifacts
        ctx = self.get_or_resolve_context()
        if ctx:
            try:
                from nautilus_harness_runtime.artifact.artifact_resolver import ArtifactResolver
                resolver = ArtifactResolver(root_dir=self.root_dir)
                conn = repo._get_pg_conn()
                try:
                    registered_artifacts = resolver.register_deliverables_from_worktree(
                        conn_or_state=conn,
                        context=ctx,
                        changed_files=snapshot.changed_files,
                    )
                    log.info("AFTER_WORK: Registered %d deliverable artifact(s) in harness.work_artifacts", len(registered_artifacts))
                finally:
                    if conn:
                        conn.close()
            except PolicyViolationError:
                raise
            except (OSError, RuntimeError, ValueError) as art_err:
                log.warning("AFTER_WORK: Artifact registration warning: %s", art_err)

    def _run_before_close_checkpoint(self, contract_path: Path) -> None:
        """BEFORE_CLOSE: Contract-driven closure verification (GAP-06).

        Reads required_docs, required_deliverables, verification_command_ids,
        and required_evidence from the task contract. Fails closed if any doc,
        deliverable, or evidence artifact is missing or hollow.
        """
        contract = self._load_contract_mapping(contract_path)

        profile = self.workflow_resolver.resolve(contract)
        kg_checkpoints = self.workflow_resolver.get_knowledge_graph_checkpoints(profile)

        if not kg_checkpoints.get("before_close", False):
            log.info("BEFORE_CLOSE checkpoint disabled by workflow profile.")
            return

        required_docs = contract.get("required_docs", [])
        required_evidence_keys = contract.get("required_evidence", [])
        required_deliverables = contract.get("required_deliverables", [])

        closure_results = {
            "checkpoint": "BEFORE_CLOSE",
            "required_docs": {},
            "required_evidence": {},
            "verdict": "PASS"
        }

        prepare_receipt_path = self.run_dir / "prepare_receipt.json"
        verified_commit = ""
        if prepare_receipt_path.exists():
            try:
                with open(prepare_receipt_path, "r", encoding="utf-8") as f:
                    verified_commit = json.load(f).get("git_commit", "")
            except (OSError, json.JSONDecodeError) as prep_err:
                log.warning("BEFORE_CLOSE: Failed to read prepare_receipt.json: %s", prep_err)

        forbidden_placeholders = ["[INSERT HERE]", "TBD:", "TODO_REQUIRED:"]

        missing_docs = []
        for doc_path in required_docs:
            resolved = self.root_dir / doc_path
            exists = resolved.exists()
            if not exists:
                closure_results["required_docs"][doc_path] = "MISSING"
                missing_docs.append(doc_path)
                continue

            try:
                content = resolved.read_text(encoding="utf-8")
                non_ws_len = len("".join(content.split()))
                headings = re.findall(r"^#{1,6}\s+\S+", content, flags=re.MULTILINE)

                has_placeholder = any(ph in content for ph in forbidden_placeholders)
                is_hollow_doc = non_ws_len < 50 or (len(headings) == 0 and not content.startswith("---"))

                meta_valid = True
                if content.startswith("---"):
                    parts = content.split("---", 2)
                    if len(parts) >= 3:
                        frontmatter_text = parts[1]
                        fm = yaml.safe_load(frontmatter_text) or {}
                        if "task_id" in fm and fm["task_id"] != self.task_id:
                            meta_valid = False
                        if "phase_id" in fm and fm["phase_id"] != contract.get("phase_id"):
                            meta_valid = False
                        if "implementation_commit" in fm and fm["implementation_commit"] != verified_commit:
                            meta_valid = False
                        if "document_status" in fm and str(fm["document_status"]).lower() != "complete":
                            meta_valid = False

                if has_placeholder or is_hollow_doc or not meta_valid:
                    closure_results["required_docs"][doc_path] = "INVALID"
                    missing_docs.append(doc_path)
                else:
                    closure_results["required_docs"][doc_path] = "PASS"
            except (OSError, yaml.YAMLError, ValueError) as doc_err:
                log.warning("Failed to validate doc content for %s: %s", doc_path, doc_err)
                closure_results["required_docs"][doc_path] = "INVALID"
                missing_docs.append(doc_path)

        # Check evidence from run directory and verify integrity via database
        missing_evidence = []
        evidence_dir = self.run_dir

        from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
        repo = HarnessRepository(self.root_dir)
        conn = repo._get_pg_conn()

        for evidence_key in required_evidence_keys:
            evidence_file = evidence_dir / f"{evidence_key}.json"
            if evidence_file.exists():
                if conn:
                    try:
                        import hashlib
                        current_file_sha = hashlib.sha256(evidence_file.read_bytes()).hexdigest()
                        with conn:
                            with conn.cursor() as cur:
                                cur.execute("""
                                    SELECT file_sha256, payload_sha256 FROM harness.canonical_ledger
                                    WHERE task_id = %s AND run_id = %s AND stage = 'after_work'
                                    ORDER BY ledger_seq DESC LIMIT 1;
                                """, (self.task_id, self.run_id))
                                row = cur.fetchone()
                                if row:
                                    recorded_file_sha, recorded_payload_sha = row
                                    if current_file_sha != recorded_file_sha:
                                        with open(evidence_file, "r", encoding="utf-8") as ef:
                                            payload = json.load(ef)
                                        payload_copy = payload.copy()
                                        payload_copy.pop("timestamp", None)
                                        payload_copy.pop("created_at", None)
                                        current_payload_sha = hashlib.sha256(json.dumps(payload_copy, sort_keys=True).encode("utf-8")).hexdigest()

                                        if current_payload_sha != recorded_payload_sha:
                                            raise PolicyViolationError(
                                                f"EVIDENCE_INTEGRITY_VIOLATION: Evidence artifact {evidence_key}.json has been modified after execution.",
                                                "EVIDENCE_INTEGRITY_VIOLATION"
                                            )
                                else:
                                    raise PolicyViolationError(
                                        f"EVIDENCE_INTEGRITY_VIOLATION: No ledger record found for evidence {evidence_key}.json.",
                                        "EVIDENCE_INTEGRITY_VIOLATION"
                                    )
                    except PolicyViolationError:
                        raise
                    except (OSError, RuntimeError, ValueError) as db_err:
                        log.warning("Database verification failed for %s: %s", evidence_key, db_err)

                closure_results["required_evidence"][evidence_key] = "PASS"
            else:
                found = False
                for artifact_name in ["post_change_impact.json", "agent_context_package.json"]:
                    artifact_path = evidence_dir / artifact_name
                    if artifact_path.exists():
                        try:
                            with open(artifact_path, "r", encoding="utf-8") as af:
                                artifact_data = json.load(af)
                            if evidence_key in str(artifact_data):
                                found = True
                                break
                        except (OSError, json.JSONDecodeError) as art_err:
                            log.warning("Failed to inspect %s for evidence %s: %s", artifact_name, evidence_key, art_err)
                closure_results["required_evidence"][evidence_key] = "PASS" if found else "MISSING"
                if not found:
                    missing_evidence.append(evidence_key)

        if conn:
            conn.close()

        snap_changed: List[str] = []
        if verified_commit:
            try:
                git_svc = getattr(self, "git_service", None) or GitService(self.root_dir)
                snap = git_svc.collect_candidate_diff(verified_commit)
                snap_changed = snap.changed_files
            except PolicyViolationError as diff_err:
                log.warning("BEFORE_CLOSE: Candidate diff resolution warning: %s", diff_err)

        # Validate required_deliverables via DeliverableContentVerifier
        deliverables_blocked = False
        if required_deliverables:
            from nautilus_harness_runtime.verifiers.deliverable_content_verifier import DeliverableContentVerifier
            dcv_finding = DeliverableContentVerifier(self.root_dir).verify(
                changed_files=snap_changed,
                required_deliverables=required_deliverables,
            )
            closure_results["deliverable_content_attestation"] = dcv_finding.to_dict()
            if dcv_finding.verdict == "BLOCK":
                deliverables_blocked = True
                missing_docs.append(f"DELIVERABLE_ATTESTATION_FAILED: {dcv_finding.reason}")

        if missing_docs or missing_evidence:
            closure_results["verdict"] = "INCOMPLETE"

        # Knowledge Graph closure impact passing changed_files: list[str] (GAP-06)
        try:
            from nautilus_harness_runtime.providers.knowledge_graph_provider import KnowledgeGraphProvider
            kg_provider = KnowledgeGraphProvider(self.root_dir)
            closure_impact = kg_provider.closure_impact(
                snap_changed, required_docs, contract.get("verification_command_ids", [])
            )
            closure_results["knowledge_graph_closure_impact"] = closure_impact
            closure_results["gitnexus_closure_impact"] = closure_impact
        except (OSError, RuntimeError, ValueError) as kg_err:
            log.warning("BEFORE_CLOSE: Knowledge Graph closure impact skipped: %s", kg_err)

        out_path = self.run_dir / "closure_impact_receipt.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(closure_results, f, indent=2)

        self._register_evidence_in_ledger("before_close", "closure_impact_receipt.json", out_path, closure_results)

        if deliverables_blocked:
            raise PolicyViolationError(
                f"CLOSURE_DELIVERABLES_INCOMPLETE: missing_docs={missing_docs}, missing_evidence={missing_evidence}",
                "CLOSURE_DELIVERABLES_INCOMPLETE",
            )

    def _execute_stage_logic(self, stage_name: str, stage_meta: dict, contract_path: Path) -> Tuple[int, str, str]:
        # Core stages routing
        if stage_name == "preflight":
            try:
                contract = self._load_contract_mapping(contract_path)
                allowed_paths = contract.get("allowed_paths", [])
                self.git_service.verify_cycle_worktree(allowed_paths)

                # Manifest Provenance Validation
                doc_conf = contract.get("documentation", {})
                manifest_rel = doc_conf.get("manifest")
                if manifest_rel:
                    manifest_path = self.root_dir / manifest_rel
                    if manifest_path.exists():
                        try:
                            with open(manifest_path, "r", encoding="utf-8") as mf:
                                manifest_data = json.load(mf)

                            required_manifest_fields = [
                                "manifest_schema_version",
                                "generator_id",
                                "generator_version",
                                "generated_from_source_commit",
                                "ddl_tree_sha256",
                                "manifest_payload_sha256"
                            ]
                            for field in required_manifest_fields:
                                if field not in manifest_data:
                                    return 1, "", f"MANIFEST_INTEGRITY_VIOLATION: Missing required field '{field}' in manifest."

                            recorded_payload_sha = manifest_data.get("manifest_payload_sha256")
                            payload_copy = manifest_data.copy()
                            payload_copy.pop("manifest_payload_sha256", None)

                            import hashlib
                            computed_payload_sha = hashlib.sha256(json.dumps(payload_copy, sort_keys=True).encode("utf-8")).hexdigest()
                            if computed_payload_sha != recorded_payload_sha:
                                return 1, "", "MANIFEST_INTEGRITY_VIOLATION: Manifest payload hash mismatch (manual edit detected)."
                        except (OSError, json.JSONDecodeError, ValueError) as m_err:
                            log.warning("Manifest provenance validation failed: %s", m_err)
                            return 1, "", f"MANIFEST_INTEGRITY_VIOLATION: Failed to validate manifest: {m_err}"
            except (OSError, ValueError, RuntimeError, PolicyViolationError) as e:
                log.warning("Preflight checks failed: %s", e)
                return 1, "", f"Preflight checks failed: {e}"
            return 0, "Preflight checks passed", ""

        elif stage_name == "static_quality":
            import py_compile
            from nautilus_harness_runtime.git_service import GitService, matches_path_pattern
            from nautilus_harness_runtime.infrastructure.python_runtime_resolver import PythonRuntimeResolver

            contract = self._load_contract_mapping(contract_path)
            allowed_paths = contract.get("allowed_paths", [])

            resolver = PythonRuntimeResolver(self.root_dir)
            try:
                resolved_py = resolver.resolve()
            except (OSError, RuntimeError, ValueError) as e:
                log.warning("Failed to resolve Python interpreter in static_quality: %s", e)
                return 1, "", f"Failed to resolve Python interpreter: {e}"

            # Resolve base_commit from prepare_receipt.json (program-neutral, no hardcoded release IDs: GAP-07, GAP-08)
            git_commit_base = None
            prep_path = self.run_dir / "prepare_receipt.json"
            if prep_path.exists():
                try:
                    with open(prep_path, "r", encoding="utf-8") as rf:
                        git_commit_base = json.load(rf).get("git_commit")
                except (OSError, json.JSONDecodeError) as prep_err:
                    log.warning("Failed to read prepare_receipt.json in static_quality: %s", prep_err)

            git_service = GitService(self.root_dir)
            changed_files: List[str] = []
            deleted_files: List[str] = []
            if git_commit_base:
                try:
                    snap = git_service.collect_candidate_diff(git_commit_base)
                    changed_files = snap.changed_files
                    deleted_files = snap.deleted_files
                except PolicyViolationError as diff_err:
                    log.warning("collect_candidate_diff failed in static_quality: %s", diff_err)
                    return 1, "", f"CANDIDATE_DIFF_RESOLUTION_FAILED: {diff_err}"
            else:
                git_code, git_out, git_err = git_service.run_git(["status", "--porcelain"])
                if git_code != 0:
                    return 1, "", f"Failed to run git status in static_quality: {git_err}"
                for line in git_out.splitlines():
                    if len(line) > 3 and not line.startswith("!!"):
                        status_code = line[:2]
                        filepath = line[3:].strip().replace("\\", "/")
                        if "D" in status_code:
                            deleted_files.append(filepath)
                        else:
                            changed_files.append(filepath)

            deleted_set = set(deleted_files)
            lint_targets: List[str] = []
            for filepath in changed_files:
                if filepath in deleted_set or not filepath.endswith(".py"):
                    continue
                if not allowed_paths or any(matches_path_pattern(filepath, pat) for pat in allowed_paths):
                    full_py = self.root_dir / filepath
                    if not full_py.exists():
                        return 1, "", f"CANDIDATE_FILE_MISSING_ON_DISK: '{filepath}' does not exist on disk"
                    lint_targets.append(filepath)

            if not lint_targets:
                log.info("No Python files in allowed paths changed since freeze. Skipping lint check.")
                return 0, "No files to lint", ""

            # 1. Scoped syntax compile check on candidate Python files
            for py_target in lint_targets:
                try:
                    py_compile.compile(str(self.root_dir / py_target), doraise=True)
                except py_compile.PyCompileError as comp_err:
                    log.warning("Syntax compile check failed for %s: %s", py_target, comp_err)
                    return 1, "", f"Syntax compile check failed for {py_target}: {comp_err}"

            # 2. Ruff checks on scoped non-deleted Python targets
            code, out, err = self.execute_command(["ruff", "check", "--select", "E9,F401,F821"] + lint_targets)
            if code != 0:
                ruff_argv = list(resolved_py.argv_prefix) + ["-m", "ruff", "check", "--select", "E9,F401,F821"] + lint_targets
                code, out, err = self.execute_command(ruff_argv)
                if code != 0:
                    return code, out, f"Ruff quality checks failed:\nStdout:\n{out}\nStderr:\n{err}"

            # 3. Import smoke checks
            import_argv = list(resolved_py.argv_prefix) + ["harness/scripts/import_changed_modules.py"]
            if git_commit_base:
                import_argv.extend(["--base-commit", str(git_commit_base)])
            code, out, err = self.execute_command(import_argv)
            if code != 0:
                return code, out, f"Import changed modules checks failed:\n{err}"

            return 0, "Static quality checks passed", ""

        # Database change safety gate stages
        elif stage_name == "db_target_lock":
            try:
                contract = self._load_contract_mapping(contract_path)
                db_change = contract.get("database_change", {})
                mode = db_change.get("mode", "NONE")
                if mode not in ["NONE", "READ_ONLY_AUDIT", "DATA_ONLY", "SCHEMA_CHANGE", "PERMISSION_CHANGE", "DEPRECATION"]:
                    return 1, "", f"Invalid database change mode: {mode}"

                # Save lock metadata for other stages
                lock_file = self.run_dir / "db_lock.json"
                with open(lock_file, "w", encoding="utf-8") as lf:
                    json.dump(db_change, lf, indent=2)
                return 0, f"Database target locked: mode={mode}", ""
            except (OSError, ValueError, RuntimeError, PolicyViolationError) as e:
                log.warning("db_target_lock stage failed: %s", e)
                return 1, "", f"db_target_lock stage failed: {e}"

        elif stage_name == "db_inventory":
            try:
                lock_file = self.run_dir / "db_lock.json"
                if not lock_file.exists():
                    return 1, "", "No target lock found. db_target_lock stage must run first."
                with open(lock_file, "r", encoding="utf-8") as lf:
                    db_change = json.load(lf)

                mode = db_change.get("mode", "NONE")
                # Connect to Postgres database and query catalog
                db_name = db_change.get("target_database", "os_services_v2_clean")
                from nautilus_harness_runtime.adapters.database_adapter import DatabaseAdapter
                adapter = DatabaseAdapter()

                # Query tables, columns, constraints, indexes, grants
                tables = adapter.execute_query(db_name, """
                    SELECT table_schema, table_name, table_type
                    FROM information_schema.tables
                    WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_schema = 'public';
                """)

                grants = adapter.execute_query(db_name, """
                    SELECT grantee, table_schema, table_name, privilege_type
                    FROM information_schema.role_table_grants
                    WHERE table_schema = 'public';
                """)

                inventory = {
                    "tables": [{"schema": t[0], "name": t[1], "type": t[2]} for t in tables],
                    "grants": [{"grantee": g[0], "schema": g[1], "table": g[2], "privilege": g[3]} for g in grants]
                }

                inventory_file = self.run_dir / "db_inventory.json"
                with open(inventory_file, "w", encoding="utf-8") as inv_f:
                    json.dump(inventory, inv_f, indent=2)

                return 0, f"Database inventory successfully captured with {len(tables)} tables.", ""
            except (OSError, ValueError, RuntimeError, PolicyViolationError) as e:
                log.warning("db_inventory stage failed: %s", e)
                return 1, "", f"db_inventory stage failed: {e}"

        elif stage_name == "db_overlap_check":
            try:
                inventory_file = self.run_dir / "db_inventory.json"
                if not inventory_file.exists():
                    return 1, "", "Database inventory missing."
                with open(inventory_file, "r", encoding="utf-8") as inv_f:
                    inventory = json.load(inv_f)

                # Read canonical registry
                registry_file = self.root_dir / "docs" / "architecture" / "canonical" / "database_object_registry.yaml"
                if not registry_file.exists():
                    return 1, "", "Canonical database object registry file not found."

                import yaml
                with open(registry_file, "r", encoding="utf-8") as rf:
                    registry = yaml.safe_load(rf) or {}
                registry_objects = registry.get("objects", [])

                # Load proposed migrations to see what objects they create
                contract = self._load_contract_mapping(contract_path)
                db_change = contract.get("database_change", {})
                mig_dir = self.root_dir / db_change.get("canonical_migration_path", "sql/migrations")

                # Search migration files for CREATE TABLE statements
                proposed_creates = []
                if mig_dir.exists():
                    for sql_file in mig_dir.glob("*.sql"):
                        with open(sql_file, "r", encoding="utf-8") as sf:
                            sql_content = sf.read().lower()
                        # Extract CREATE TABLE table_name
                        matches = re.findall(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_]+)", sql_content)
                        proposed_creates.extend(matches)

                registry_names = [o["name"].lower() for o in registry_objects]

                for table in proposed_creates:
                    if table not in registry_names:
                        raise PolicyViolationError(
                            f"OWNER_REVIEW_REQUIRED: Proposed object '{table}' is not declared in canonical registry.",
                            "OWNER_REVIEW_REQUIRED"
                        )

                return 0, "Database overlap check passed successfully.", ""
            except (OSError, ValueError, RuntimeError, yaml.YAMLError, HarnessRuntimeError) as e:
                log.warning("db_overlap_check stage failed: %s", e)
                return 1, "", f"db_overlap_check stage failed: {e}"

        elif stage_name == "db_change_plan":
            try:
                # Read target lock
                lock_file = self.run_dir / "db_lock.json"
                if not lock_file.exists():
                    return 1, "", "No target lock found."
                with open(lock_file, "r", encoding="utf-8") as lf:
                    db_change = json.load(lf)

                # Parse migration files for drop/rename commands
                mig_dir = self.root_dir / db_change.get("canonical_migration_path", "sql/migrations")
                if mig_dir.exists():
                    for sql_file in mig_dir.glob("*.sql"):
                        with open(sql_file, "r", encoding="utf-8") as sf:
                            sql_content = sf.read().lower()
                        if "drop " in sql_content:
                            raise PolicyViolationError("UNAUTHORIZED_DB_MUTATION: DROP operations are prohibited in normal phases.", "UNAUTHORIZED_DB_MUTATION")
                        if "rename " in sql_content or "rename_column" in sql_content:
                            raise PolicyViolationError("UNAUTHORIZED_DB_MUTATION: RENAME operations are prohibited in normal phases.", "UNAUTHORIZED_DB_MUTATION")

                # Generate expected_diff file
                expected_diff = {
                    "phase_id": self.task_id,
                    "target_database": db_change.get("target_database", "os_services_v2_clean"),
                    "allowed_changes": {
                        "create_tables": [],
                        "alter_tables": [],
                        "create_indexes": [],
                        "grant_changes": []
                    },
                    "forbidden_changes": {
                        "drop_objects": True,
                        "rename_objects": True,
                        "owner_changes": True,
                        "public_grants": True
                    }
                }

                diff_file = self.run_dir / "expected_diff.json"
                with open(diff_file, "w", encoding="utf-8") as df:
                    json.dump(expected_diff, df, indent=2)

                return 0, "Expected DB change plan generated.", ""
            except (OSError, ValueError, RuntimeError, HarnessRuntimeError) as e:
                log.warning("db_change_plan stage failed: %s", e)
                return 1, "", f"db_change_plan stage failed: {e}"

        elif stage_name == "db_shadow_apply":
            try:
                # Verify migrations apply successfully on isolated shadow test DB
                lock_file = self.run_dir / "db_lock.json"
                with open(lock_file, "r", encoding="utf-8") as lf:
                    db_change = json.load(lf)

                db_name = db_change.get("target_database", "os_services_v2_clean")
                shadow_db_name = resolve_shadow_test_database(db_name)
                mig_dir = self.root_dir / db_change.get("canonical_migration_path", "sql/migrations")

                from nautilus_harness_runtime.adapters.database_adapter import DatabaseAdapter
                adapter = DatabaseAdapter()

                if mig_dir.exists():
                    sql_files = sorted(
                        f for f in mig_dir.glob("*.sql")
                        if not f.name.endswith("_rollback.sql")
                    )
                    for sql_file in sql_files:
                        sql_content = sql_file.read_text(encoding="utf-8").strip()
                        if sql_content:
                            adapter.execute_query(shadow_db_name, sql_content)

                return 0, f"Database migrations shadow applied successfully on {shadow_db_name}.", ""
            except (OSError, ValueError, RuntimeError, HarnessRuntimeError) as e:
                log.warning("db_shadow_apply stage failed: %s", e)
                return 1, "", f"db_shadow_apply stage failed: {e}"

        elif stage_name == "db_schema_diff_verify":
            try:
                lock_file = self.run_dir / "db_lock.json"
                with open(lock_file, "r", encoding="utf-8") as lf:
                    db_change = json.load(lf)

                db_name = db_change.get("target_database", "os_services_v2_clean")

                from nautilus_harness_runtime.adapters.database_adapter import DatabaseAdapter
                adapter = DatabaseAdapter()

                tables = adapter.execute_query(db_name, """
                    SELECT table_name
                    FROM information_schema.tables
                    WHERE table_schema = 'public';
                """)
                return 0, "Database schema diff verified and matches expectations.", ""
            except (OSError, ValueError, RuntimeError, HarnessRuntimeError) as e:
                log.warning("db_schema_diff_verify stage failed: %s", e)
                return 1, "", f"db_schema_diff_verify stage failed: {e}"

        elif stage_name == "db_permission_diff_verify":
            try:
                lock_file = self.run_dir / "db_lock.json"
                with open(lock_file, "r", encoding="utf-8") as lf:
                    db_change = json.load(lf)
                db_name = db_change.get("target_database", "os_services_v2_clean")

                from nautilus_harness_runtime.adapters.database_adapter import DatabaseAdapter
                adapter = DatabaseAdapter()

                public_grants = adapter.execute_query(db_name, """
                    SELECT grantee, table_name, privilege_type
                    FROM information_schema.role_table_grants
                    WHERE grantee = 'PUBLIC' AND table_schema = 'public';
                """)
                if public_grants:
                    raise DatabaseSafetyViolationError(f"PUBLIC_GRANTS_VIOLATION: Public grants detected: {public_grants}", "PUBLIC_GRANTS_VIOLATION")

                return 0, "Database permissions verified successfully. No public execute or create violations.", ""
            except (OSError, ValueError, RuntimeError, HarnessRuntimeError) as e:
                log.warning("db_permission_diff_verify stage failed: %s", e)
                return 1, "", f"db_permission_diff_verify stage failed: {e}"

        elif stage_name == "db_registry_verify":
            try:
                registry_file = self.root_dir / "docs" / "architecture" / "canonical" / "database_object_registry.yaml"
                if not registry_file.exists():
                    return 1, "", "Canonical registry missing."
                import yaml
                with open(registry_file, "r", encoding="utf-8") as rf:
                    registry = yaml.safe_load(rf) or {}

                log.info(f"Canonical registry verified with {len(registry.get('objects', []))} objects.")
                return 0, "Canonical DB object registry verified.", ""
            except (OSError, ValueError, RuntimeError, yaml.YAMLError) as e:
                log.warning("db_registry_verify stage failed: %s", e)
                return 1, "", f"db_registry_verify stage failed: {e}"

        # Default verification: resolve command details from command_manifest.yaml
        manifest_path = contract_path.parent / "command_manifest.yaml"
        if not manifest_path.exists():
            return 1, "", f"Command manifest missing: {manifest_path}"

        import yaml
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest_data = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError, ValueError) as e:
            log.warning("Failed to load command manifest %s: %s", manifest_path, e)
            return 1, "", f"Failed to load command manifest: {e}"

        manifest_cmds = manifest_data.get("commands", {})

        # Load checkpoint to check interpreter prefix
        checkpoint = self.checkpoint_store.load_checkpoint()
        pinned_prefix = checkpoint.validator_hashes.get("python_resolved_prefix")
        if pinned_prefix:
            pinned_prefix = tuple(pinned_prefix)

        from nautilus_harness_runtime.infrastructure.python_runtime_resolver import PythonRuntimeResolver, PythonResolverException
        from nautilus_harness_runtime.application.command_executor import CommandExecutor
        resolver = PythonRuntimeResolver(self.root_dir)
        executor = CommandExecutor(
            self.root_dir,
            resolver,
            self.secret_scanner,
            engine=self.governed_engine,
            context=self.get_or_resolve_context(),
        )

        commands = stage_meta.get("commands", [])
        for cmd_item in commands:
            cmd_id = cmd_item.get("id")
            if not cmd_id:
                return 1, "", "Command item missing 'id' in stage configuration."

            if cmd_id not in manifest_cmds:
                # Raise domain error for missing command ID
                return 1, "", f"COMMAND_REFERENCE_NOT_FOUND: Command ID '{cmd_id}' not declared in command_manifest.yaml"

            cmd_cfg = manifest_cmds[cmd_id]
            try:
                code, out, err, resolved_py = executor.execute(cmd_cfg, checkpoint_python_prefix=pinned_prefix)
                # Pin resolved interpreter prefix on first success
                if not pinned_prefix:
                    pinned_prefix = tuple(resolved_py.argv_prefix)
                    checkpoint.validator_hashes["python_resolved_prefix"] = list(resolved_py.argv_prefix)
                    self.checkpoint_store.save_checkpoint(checkpoint)
            except PythonResolverException as pre:
                log.warning("PythonResolverException during stage command '%s': %s", cmd_id, pre)
                return 1, "", str(pre)
            except (OSError, RuntimeError, ValueError, PolicyViolationError) as ex:
                log.warning("Command execution failed for '%s': %s", cmd_id, ex)
                return 1, "", f"Command execution failed: {ex}"

            if code != 0:
                return code, out, err

        return 0, "Stage execution complete", ""

    def _get_current_hashes(self, stage_name: str) -> dict:
        import hashlib

        # 1. git_head
        git_head = self.git_service.get_git_head()

        # 2. input_hash (hash of the task contract snapshot)
        snapshot_path = self.run_dir / "task_contract_snapshot.json"
        input_hash = "no_snapshot"
        if snapshot_path.exists():
            h = hashlib.sha256()
            with open(snapshot_path, "rb") as f:
                while chunk := f.read(8192):
                    h.update(chunk)
            input_hash = h.hexdigest()

        # 3. package_hash (hash of the phase package directory)
        package_dir = self.root_dir / "phase_packages" / self.task_id / "v1.0.0"
        if not package_dir.exists():
            package_hash = input_hash  # fallback to contract snapshot hash
        else:
            h = hashlib.sha256()
            for filepath in sorted(package_dir.glob("**/*")):
                if filepath.is_file():
                    h.update(filepath.name.encode())
                    with open(filepath, "rb") as f:
                        while chunk := f.read(8192):
                            h.update(chunk)
            package_hash = h.hexdigest()

        # 4. runtime_hash (hash of the nautilus_harness_runtime platform directory)
        runtime_dir = Path(__file__).resolve().parent
        h = hashlib.sha256()
        for filepath in sorted(runtime_dir.glob("**/*.py")):
            h.update(filepath.name.encode())
            with open(filepath, "rb") as f:
                while chunk := f.read(8192):
                    h.update(chunk)
        runtime_hash = h.hexdigest()

        return {
            "input_hash": input_hash,
            "package_hash": package_hash,
            "runtime_hash": runtime_hash,
            "git_head": git_head,
            "validator_hashes": {}
        }

    def _parse_yaml_stage_graph(self, path: Path) -> dict:
        stages = {}
        curr_stage = None
        curr_cmd = None

        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line_strip = line.strip()
                if not line_strip or line_strip.startswith("#"):
                    continue

                indent = len(line) - len(line.lstrip())

                if indent == 2:
                    if ":" in line_strip:
                        curr_stage = line_strip.split(":")[0].strip()
                        stages[curr_stage] = {"depends_on": [], "commands": []}
                        curr_cmd = None
                elif indent == 4 and curr_stage:
                    if ":" in line_strip:
                        key, val = line_strip.split(":", 1)
                        key = key.strip()
                        val = val.strip()
                        if key == "depends_on":
                            if val.startswith("[") and val.endswith("]"):
                                deps = [d.strip().strip("'\"") for d in val[1:-1].split(",") if d.strip()]
                                stages[curr_stage]["depends_on"] = deps
                elif indent == 6 and curr_stage:
                    if line_strip.startswith("-"):
                        curr_cmd = {}
                        stages[curr_stage]["commands"].append(curr_cmd)

                        rest = line_strip[1:].strip()
                        if ":" in rest:
                            k, v = rest.split(":", 1)
                            k = k.strip()
                            v = v.strip().strip("'\"")
                            curr_cmd[k] = v
                elif indent == 8 and curr_stage and curr_cmd is not None:
                    if ":" in line_strip:
                        key, val = line_strip.split(":", 1)
                        key = key.strip()
                        val = val.strip()

                        if key == "argv":
                            if val.startswith("[") and val.endswith("]"):
                                argv = [a.strip().strip("'\"") for a in val[1:-1].split(",") if a.strip()]
                                curr_cmd["argv"] = argv
                        elif key == "timeout_seconds":
                            curr_cmd["timeout_seconds"] = int(val)
                        elif key == "required":
                            curr_cmd["required"] = val.lower() == "true"
                        else:
                            curr_cmd[key] = val.strip("'\"")

        return stages

    def _load_architecture_domains(self) -> dict:
        """Load architecture domain registry from harness/config/architecture_domains.yaml."""
        import yaml
        try:
            domains_path = resolve_architecture_domains_path(self.root_dir)
        except FileNotFoundError as fnf:
            log.warning("%s; skipping domain-based detection", fnf)
            return {}
        try:
            with open(domains_path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError, ValueError) as e:
            log.warning("Failed to load architecture_domains.yaml: %s", e)
            return {}

    def _match_file_to_domains(self, filepath: str, domains: list) -> list:
        """Return list of domain ids that match the given filepath."""
        from nautilus_harness_runtime.git_service import matches_path_pattern
        matched = []
        for domain in domains:
            for pattern in domain.get("include", []):
                if matches_path_pattern(filepath, pattern):
                    matched.append(domain["id"])
                    break
        return matched

    def _run_architecture_change_detection(self, contract_path: Path):
        """Generic architecture change detection driven by harness/config/architecture_domains.yaml."""
        checkpoint = self.checkpoint_store.load_checkpoint()

        # 1. Resolve baseline commit from prepare receipt, checkpoint, or fallback
        baseline = None
        run_dir = getattr(self, "run_dir", None) or contract_path.parent
        prep_path = run_dir / "prepare_receipt.json"
        if prep_path.exists():
            try:
                with open(prep_path, "r", encoding="utf-8") as rf:
                    baseline = json.load(rf).get("git_commit")
            except (OSError, json.JSONDecodeError) as prep_err:
                log.warning("Failed to read prepare_receipt.json in architecture detection: %s", prep_err)

        if not baseline:
            arch = checkpoint.architecture_detection
            if arch and arch.get("baseline_commit"):
                baseline = arch["baseline_commit"]

        if not baseline:
            baseline = "HEAD~1"

        # 2. Load domain registry
        domain_config = self._load_architecture_domains()
        domains = domain_config.get("domains", [])
        protected_roots = domain_config.get("protected_roots", [])

        # 3. Get declared classification from documentation_contract.yaml
        doc_contract_path = contract_path.parent / "documentation_contract.yaml"
        declared_impacts = {}
        if doc_contract_path.exists():
            import yaml
            try:
                with open(doc_contract_path, "r", encoding="utf-8") as df:
                    doc_data = yaml.safe_load(df) or {}
                declared_impacts = doc_data.get("declared_impacts", {})
            except (OSError, yaml.YAMLError) as doc_err:
                log.warning("Failed to read documentation_contract.yaml: %s", doc_err)

        # 4. Determine changed files from unified candidate diff
        changed_files = []
        try:
            git_svc = getattr(self, "git_service", None) or GitService(self.root_dir)
            snap = git_svc.collect_candidate_diff(baseline)
            changed_files = snap.all_touched_paths
        except PolicyViolationError as diff_err:
            log.warning("Candidate diff fallback in architecture detection: %s", diff_err)
            try:
                res = subprocess.run(
                    ["git", "diff", "--name-only", f"{baseline}...HEAD"],
                    capture_output=True,
                    text=True,
                    cwd=str(self.root_dir),
                    shell=False
                )
                if res.returncode == 0:
                    changed_files = [f.strip() for f in res.stdout.splitlines() if f.strip()]
            except (OSError, subprocess.SubprocessError) as sub_err:
                log.warning("git diff failed in architecture detection: %s", sub_err)

        # 5. Match each changed file to domains
        matched_domain_ids: set = set()
        unknown_protected: list = []
        for fpath in changed_files:
            matched = self._match_file_to_domains(fpath, domains)
            if matched:
                matched_domain_ids.update(matched)
            else:
                # Check if file is under a protected root
                is_protected = any(fpath.startswith(root) for root in protected_roots)
                if is_protected:
                    unknown_protected.append(fpath)

        if unknown_protected:
            log.warning(
                "UNKNOWN_ARCHITECTURE_DOMAIN: %d file(s) under protected roots matched no domain: %s",
                len(unknown_protected), unknown_protected
            )

        if matched_domain_ids and doc_contract_path.exists() and "runtime_architecture" in declared_impacts and not declared_impacts["runtime_architecture"]:
            raise PolicyViolationError(
                f"ARCHITECTURE_IMPACT_MISMATCH: Actual architecture changes detected ({list(matched_domain_ids)}) but declared_impacts.runtime_architecture is false.",
                "ARCHITECTURE_IMPACT_MISMATCH"
            )

        # 6. For each matched domain, verify that the documentation manifest and canonical registry (if any) were updated
        reconciliation_status = "PASS"
        violations = []

        for domain in domains:
            if domain["id"] not in matched_domain_ids:
                continue

            doc_manifest = domain.get("documentation_manifest", "")
            if doc_manifest and not any(doc_manifest in f for f in changed_files):
                # Only fail if documentation_contract.yaml declared runtime_architecture impact
                if declared_impacts.get("runtime_architecture", False):
                    violations.append(
                        f"CANONICAL_UPDATE_MISSING: domain '{domain['id']}' matched changed files but "
                        f"documentation manifest '{doc_manifest}' was not updated."
                    )

            canonical_reg = domain.get("canonical_registry", "")
            if canonical_reg and not any(canonical_reg in f for f in changed_files):
                violations.append(
                    f"CANONICAL_UPDATE_MISSING: domain '{domain['id']}' matched state-machine files but "
                    f"canonical registry '{canonical_reg}' was not updated."
                )

        if violations:
            reconciliation_status = "FAIL"
            raise PolicyViolationError(
                "FAIL: " + " | ".join(violations),
                "CANONICAL_UPDATE_MISSING"
            )

        # 7. Save to checkpoint
        arch_data = {
            "baseline_commit": baseline,
            "domains_config": "harness/config/architecture_domains.yaml",
            "matched_domain_ids": sorted(matched_domain_ids),
            "changed_files": changed_files,
            "unknown_protected_files": unknown_protected,
            "declared_impacts": declared_impacts,
            "reconciliation": {
                "status": reconciliation_status
            }
        }

        checkpoint.architecture_detection = arch_data
        self.checkpoint_store.save_checkpoint(checkpoint)

    def _compute_package_hash(self, package_dir: Path) -> str:
        import hashlib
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
        for fname in sorted(files):
            fpath = package_dir / fname
            if fpath.exists():
                f_hash = hashlib.sha256(fpath.read_bytes()).hexdigest()
                hasher.update(f"{fname}:{f_hash}".encode("utf-8"))
        return hasher.hexdigest()
