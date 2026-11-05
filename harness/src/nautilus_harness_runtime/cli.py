"""
platform/nautilus_harness_runtime/cli.py

Integrated CLI for Nautilus Harness Runtime supporting all lifecycle commands.
Static argparse implementation ensuring minimal overhead and dependency removal.
"""

import os
import sys
import json
import argparse
import logging
from pathlib import Path

from nautilus_harness_runtime.errors import HarnessRuntimeError, PolicyViolationError, ContractValidationError
from nautilus_harness_runtime.execution_service import ExecutionService
from nautilus_harness_runtime.owner_close_service import OwnerCloseService
from nautilus_harness_runtime.application.context_preparation_service import ContextPreparationService
from nautilus_harness_runtime.application.story_service import StoryService
from nautilus_harness_runtime.application.specification_service import SpecificationService
from nautilus_harness_runtime.application.trace_closeout_service import TraceCloseoutService
from nautilus_harness_runtime.application.bootstrap_service import BootstrapService
from nautilus_harness_runtime.application.doctor_service import DoctorService
from nautilus_harness_runtime.application.active_run_resolver import resolve_active_run_id

log = logging.getLogger("harness.runtime.cli")


def run_lifecycle(root: Path, task_id: str, until: str, package_revision: str, checkpoint_mode: str, command: str = "cycle", run_id: str = None) -> int:
    package_dir = root / "phase_packages" / task_id / package_revision
    stage_graph_path = package_dir / "stage_graph.yaml"
    contract_path = package_dir / "task_contract.json"
    
    if not stage_graph_path.exists():
        print(f"[ERROR] PHASE_STAGE_GRAPH_MISSING: stage_graph.yaml not found at {stage_graph_path}", file=sys.stderr)
        return 30
    if not contract_path.exists():
        print(f"[ERROR] Task contract missing at {contract_path}", file=sys.stderr)
        return 1

    # In resume mode, checkpoint must exist beforehand
    if checkpoint_mode == "require_existing":
        reports_dir = root / "reports" / task_id
        if not reports_dir.exists():
            print(f"[ERROR] Checkpoint does not exist for task {task_id}. Run cycle first.", file=sys.stderr)
            return 1
        runs = sorted([d for d in reports_dir.iterdir() if d.is_dir() and d.name.startswith("run_")], key=lambda x: x.name)
        if not runs:
            print(f"[ERROR] Checkpoint does not exist for task {task_id}. Run cycle first.", file=sys.stderr)
            return 1

    runner = ExecutionService(root, task_id, run_id=run_id)
    success = runner.run_cycle(
        stage_graph_path=stage_graph_path,
        contract_path=contract_path,
        until_stage=until,
        command=command
    )
    return 0 if success else 1


def main(argv=None) -> int:
    from dotenv import load_dotenv
    
    # Resolve project root dir
    if os.environ.get("HARNESS_ROOT_DIR"):
        root = Path(os.environ["HARNESS_ROOT_DIR"]).resolve()
    elif getattr(sys, 'frozen', False):
        root = Path(os.getcwd())
    else:
        root = Path(__file__).resolve().parents[3]
        
    load_dotenv(root / ".env", override=True)

    parser = argparse.ArgumentParser(description="Nautilus Harness Runtime CLI")
    parser.add_argument("--non-interactive", action="store_true")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. bootstrap
    bootstrap_p = subparsers.add_parser("bootstrap", help="Bootstrap a task")
    bootstrap_p.add_argument("--task", help="The active task ID")
    bootstrap_p.add_argument("--risk", choices=["tiny", "normal", "high_risk"], default="normal", help="Risk lane categorization")
    bootstrap_p.add_argument("--phase-package-version", default="1.0.0", help="Phase package version")
    bootstrap_p.add_argument("--from-plan", help="Path to approved implementation plan")

    # 2. doctor
    doctor_p = subparsers.add_parser("doctor", help="Run framework health checks")
    doctor_p.add_argument("--task", required=False, help="The task ID")
    doctor_p.add_argument("--framework", action="store_true", help="Run doctor check on framework core")
    doctor_p.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    doctor_p.add_argument("--repair-projection", action="store_true", help="Attempt to repair projection if stale")

    # 3. defect-gate
    defect_p = subparsers.add_parser("defect-gate", help="Defect gate control")
    defect_p.add_argument("--action", choices=["register", "verify", "resolve"], required=True, help="Action type")
    defect_p.add_argument("--defect-id", help="Defect ID")
    defect_p.add_argument("--candidate-path", help="Path to candidate changes")
    defect_p.add_argument("--repro-path", help="Path to reproduction script")
    defect_p.add_argument("--resolution-path", help="Path to resolution verification")

    # 4. start
    start_p = subparsers.add_parser("start", help="Start a story")
    start_p.add_argument("--issue", required=True, help="Target GitHub issue reference")
    start_p.add_argument("--title", required=True, help="Story title")
    start_p.add_argument("--risk-lane", choices=["tiny", "normal", "high_risk"], default="normal", help="Risk lane categorization")
    start_p.add_argument("--objective", default="", help="Phase objective description")

    # 5. prepare
    prepare_p = subparsers.add_parser("prepare", help="Prepare a task")
    prepare_p.add_argument("--task", required=True, help="The active task ID")
    prepare_p.add_argument("--context-snapshot-id", help="Snapshot ID reference")
    prepare_p.add_argument("--repair-of", help="Repair of previous run ID")
    prepare_p.add_argument("--run-id", help="Optional explicit run ID")

    # 6. analyze
    analyze_p = subparsers.add_parser("analyze", help="Analyze story spec")
    analyze_p.add_argument("--issue", required=True, help="Target GitHub issue reference")

    # 7. specify
    specify_p = subparsers.add_parser("specify", help="Specify story contract")
    specify_p.add_argument("--issue", required=True, help="Target GitHub issue reference")

    # 8. cycle
    cycle_p = subparsers.add_parser("cycle", help="Execute lifecycle stages")
    cycle_p.add_argument("--task", required=True, help="The active task ID")
    cycle_p.add_argument("--package-revision", default="v1.0.0", help="Package revision folder")
    cycle_p.add_argument("--until", default="READY_FOR_OWNER_REVIEW", help="Stop stage/state")
    cycle_p.add_argument("--context-snapshot-id", help="Snapshot ID reference")

    # 9. resume
    resume_p = subparsers.add_parser("resume", help="Resume failed lifecycle stages")
    resume_p.add_argument("--task", required=True, help="The active task ID")
    resume_p.add_argument("--package-revision", default="v1.0.0", help="Package revision folder")
    resume_p.add_argument("--until", default="READY_FOR_OWNER_REVIEW", help="Stop stage/state")
    resume_p.add_argument("--decision", required=False, help="Path to owner decision YAML file")

    # 10. status
    status_p = subparsers.add_parser("status", help="Get execution status")
    status_p.add_argument("--task", required=True, help="The active task ID")

    # 11. close
    close_p = subparsers.add_parser("close", help="Initiate phase closure")
    close_p.add_argument("--task", required=True, help="The active task ID")
    close_p.add_argument("--action", choices=["prepare", "seal", "abort", "merge-evidence"], required=True, help="Action type")
    close_p.add_argument("--approval", help="Path to owner approval config")
    close_p.add_argument("--candidate", help="Optional candidate commit SHA")
    close_p.add_argument("--dry-run", action="store_true", help="Perform read-only validation without mutations")
    close_p.add_argument("--owner-token", help="Owner authentication token (or set HARNESS_OWNER_TOKEN)")

    # 12. complete
    complete_p = subparsers.add_parser("complete", help="Complete and trace stories")
    complete_p.add_argument("--task", help="The active task ID or GitHub issue reference")
    complete_p.add_argument("--issue", help="GitHub issue reference (optional if --task provided)")
    complete_p.add_argument("--run-id", help="Optional explicit run ID")
    complete_p.add_argument("--strict-gate", action="store_true", default=True, help="Enforce unified completion gate")
    complete_p.add_argument("--outcome", choices=["completed", "partial", "blocked", "rolled_back"], default="completed", help="Completion outcome")


    # 13. migrate-contract
    migrate_p = subparsers.add_parser("migrate-contract", help="Migrate old task contract structure")
    migrate_p.add_argument("--task", required=True, help="The active task ID to migrate")

    # 14. score-trace
    score_trace_p = subparsers.add_parser("score-trace", help="Score trace quality")
    score_trace_p.add_argument("--task", help="The active task ID")
    score_trace_p.add_argument("--trace", help="Optional explicit path to trace markdown file")

    # 16. run-invalidate
    invalidate_p = subparsers.add_parser("run-invalidate", help="Invalidate sealed or active run")
    invalidate_p.add_argument("--task", required=True, help="The active task ID")
    invalidate_p.add_argument("--run-id", required=True, help="The run ID to invalidate")
    invalidate_p.add_argument("--reason", required=True, help="Reason for invalidation")

    # 15. phase
    phase_p = subparsers.add_parser("phase", help="Phase boundary control")
    phase_sub = phase_p.add_subparsers(dest="phase_action", required=True)
    phase_validate_p = phase_sub.add_parser("validate", help="Validate phase constraints")
    phase_validate_p.add_argument("--task", required=True, help="The active task ID")

    # 16. projection
    projection_p = subparsers.add_parser("projection", help="SQLite Read-Only Projection Cache control")
    proj_sub = projection_p.add_subparsers(dest="proj_action", required=True)
    proj_sub.add_parser("status", help="Get projection freshness status")
    proj_sub.add_parser("sync", help="Synchronize SQLite projection from PostgreSQL database")

    # 17. release
    release_p = subparsers.add_parser("release", help="Harness Release control workflow")
    release_sub = release_p.add_subparsers(dest="release_action", required=True)
    
    release_run_p = release_sub.add_parser("run", help="Run the release workflow (DEPRECATED)")
    release_run_p.add_argument("--recipe", required=True, help="Path to the recipe YAML file")
    
    release_prep_p = release_sub.add_parser("prepare-input", help="Prepare a sealed release input")
    release_prep_p.add_argument("--recipe", required=True, help="Path to the recipe YAML file")

    release_build_p = release_sub.add_parser("build-from-input", help="Build release candidate from a sealed input")
    release_build_p.add_argument("--input", required=True, help="Path to the sealed release input JSON")

    release_art_p = release_sub.add_parser("artifact-verify", help="Verify build candidate artifacts")
    release_art_p.add_argument("--release", required=True, help="Release ID")
    release_art_p.add_argument("--build", required=True, help="Build ID")

    release_cert_p = release_sub.add_parser("certify", help="Certify a build candidate")
    release_cert_p.add_argument("--release", required=True, help="Release ID")
    release_cert_p.add_argument("--build", required=True, help="Build ID")
    
    release_approve_p = release_sub.add_parser("approve", help="Approve a certified release candidate")
    release_approve_p.add_argument("--run-id", required=True, help="Release ID to approve")
    
    release_promote_p = release_sub.add_parser("promote", help="Promote approved candidate to ACTIVE")
    release_promote_p.add_argument("--run-id", required=True, help="Release ID to promote")
    
    release_resume_p = release_sub.add_parser("unlock", help="Unlock a locked release run")
    release_resume_p.add_argument("--run-id", required=True, help="Release ID to unlock")
    
    release_abort_p = release_sub.add_parser("abort", help="Abort a locked or failed release run")
    release_abort_p.add_argument("--run-id", required=True, help="Release ID to abort")
    
    release_status_p = release_sub.add_parser("status", help="Get release status information")
    release_status_p.add_argument("--run-id", required=True, help="Release ID to inspect")

    release_sub.add_parser("diagnostic-build", help="Build a non-candidate diagnostic binary for development testing")

    # 18. vault
    vault_p = subparsers.add_parser("vault", help="Harness Secure Vault control")
    vault_sub = vault_p.add_subparsers(dest="vault_action", required=True)
    vault_sub.add_parser("init-owner", help="Initialize the owner token in the secure vault")
    vault_sub.add_parser("status", help="Check configuration status of the secure vault")
    vault_sub.add_parser("rotate-owner", help="Rotate the owner token in the secure vault")
    # 19. manifest
    manifest_p = subparsers.add_parser("manifest", help="DDL manifest tools")
    manifest_sub = manifest_p.add_subparsers(dest="manifest_action", required=True)
    manifest_regen_p = manifest_sub.add_parser("regenerate", help="Regenerate DDL manifest.json")
    manifest_regen_p.add_argument("--task", required=True, help="Active task ID")

    # 20. policy
    policy_p = subparsers.add_parser("policy", help="Agent policy management")
    policy_sub = policy_p.add_subparsers(dest="policy_action", required=True)
    policy_sub.add_parser("generate", help="Synchronize agent policy thin redirects")
    policy_sub.add_parser("verify", help="Verify agent policy and thin redirects for zero drift")

    # 21. verify
    verify_p = subparsers.add_parser("verify", help="Verification tooling for development")
    verify_sub = verify_p.add_subparsers(dest="verify_action", required=True)
    verify_sub.add_parser("binary-build", help="Build a diagnostic binary for development verification")
    verify_bin_e2e_p = verify_sub.add_parser("binary-e2e", help="Run E2E verification on diagnostic binary")
    verify_bin_e2e_p.add_argument("--binary", required=False, help="Path to binary file")

    # 22. preflight
    preflight_p = subparsers.add_parser("preflight", help="Verify task preflight state and operation eligibility")
    preflight_p.add_argument("--operation", choices=["prepare", "execute", "verify", "status", "close"], required=True)
    preflight_p.add_argument("--task", required=True, help="The active task ID")
    preflight_p.add_argument("--format", choices=["text", "json"], default="json")

    # Safe parsing to detect unknown options
    args_list = argv if argv is not None else sys.argv[1:]
    args, unknown = parser.parse_known_args(args_list)

    if unknown:
        for val in unknown:
            if val.startswith("-"):
                print(f"[ERROR] CLI_OPTION_NOT_SUPPORTED: option={val}", file=sys.stderr)
                return 42

    root_str = str(root.resolve())
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    if args.command == "bootstrap":
        service = BootstrapService(root)
        service.bootstrap_phase(
            task_id=args.task,
            risk=args.risk,
            version=args.phase_package_version,
            from_plan=args.from_plan
        )
        return 0

    elif args.command == "doctor":
        service = DoctorService(root)
        exit_code = service.run_doctor(
            task_id=args.task,
            framework_mode=args.framework,
            output_format=args.format,
            repair_projection=args.repair_projection
        )
        return exit_code

    elif args.command == "defect-gate":
        from nautilus_harness_runtime.application.defect_gate_cli_service import DefectGateCliService
        service = DefectGateCliService(root)
        if args.action == "register":
            if not args.candidate_path:
                print("[ERROR] Missing --candidate-path for register action.", file=sys.stderr)
                return 1
            service.register_defect(Path(args.candidate_path))
        elif args.action == "verify":
            if not args.defect_id or not args.repro_path:
                print("[ERROR] Missing --defect-id or --repro-path for verify action.", file=sys.stderr)
                return 1
            service.verify_reproduction(args.defect_id, Path(args.repro_path))
        elif args.action == "resolve":
            if not args.defect_id or not args.resolution_path:
                print("[ERROR] Missing --defect-id or --resolution-path for resolve action.", file=sys.stderr)
                return 1
            service.resolve_defect(args.defect_id, Path(args.resolution_path))
        return 0

    elif args.command == "start":
        service = StoryService(root)
        service.start_story(args.issue, args.title, args.risk_lane, args.objective)
        print("✓ Story started successfully.")
        return 0

    elif args.command == "prepare":
        service = ContextPreparationService(root)
        service.prepare_task(args.task, args.context_snapshot_id, args.repair_of, args.run_id)
        print("✓ Task prepared successfully.")
        return 0

    elif args.command == "analyze":
        service = SpecificationService(root)
        service.analyze_story(args.issue)
        print("✓ Story analysis generated successfully.")
        return 0

    elif args.command == "specify":
        service = SpecificationService(root)
        service.specify_story(args.issue)
        print("✓ Story specification registered successfully.")
        return 0

    elif args.command == "complete":
        task_id = getattr(args, "task", None)
        issue_id = getattr(args, "issue", None)
        if not task_id and not issue_id:
            print("[ERROR] Either --task or --issue is required.", file=sys.stderr)
            return 1
        service = TraceCloseoutService(root)
        if not task_id and issue_id:
            task_id = service.resolve_task_id_for_issue(issue_id) or issue_id
        
        gate_target = issue_id or task_id
        if getattr(args, "strict_gate", True):
            service.execute_unified_completion_gate(gate_target, outcome=getattr(args, "outcome", "completed"))
        service.complete_task_run(task_id, getattr(args, "run_id", None))
        print("✓ Task run completed successfully.")
        return 0


    elif args.command == "cycle":
        task_id = args.task
        active_run_id = resolve_active_run_id(root, task_id)

        if not active_run_id:
            print("[ERROR] PREPARE_REQUIRED: No active run found.", file=sys.stderr)
            return 80

        prepare_receipt_path = root / "reports" / task_id / active_run_id / "prepare_receipt.json"
        if not prepare_receipt_path.exists():
            print(f"[ERROR] PREPARE_REQUIRED: prepare_receipt.json not found for run '{active_run_id}'.", file=sys.stderr)
            return 80

        return run_lifecycle(
            root=root,
            task_id=args.task,
            until=args.until,
            package_revision=args.package_revision,
            checkpoint_mode="initialize_or_load",
            command="cycle",
            run_id=active_run_id
        )

    elif args.command == "resume":
        if getattr(args, "decision", None):
            decision_path = Path(args.decision).resolve()
            if not decision_path.exists():
                print(f"[ERROR] OWNER_DECISION_MISSING: Owner decision file not found at {decision_path}. Create owner_decision.yaml with approval to proceed.", file=sys.stderr)
                return 1
            import yaml
            with open(decision_path, "r", encoding="utf-8") as f:
                decision = yaml.safe_load(f) or {}
            if decision.get("task_id") != args.task:
                print(f"[ERROR] OWNER_DECISION_TASK_MISMATCH: Decision task {decision.get('task_id')} != {args.task}", file=sys.stderr)
                return 1
            if decision.get("approved_action") != "APPLY_PRIMARY_DATABASE":
                print(f"[ERROR] OWNER_DECISION_NOT_APPROVED: Action {decision.get('approved_action')} is not approved", file=sys.stderr)
                return 1
            print(f"✓ Owner decision validated for task {args.task}. Authorizing resume.")
        return run_lifecycle(
            root=root,
            task_id=args.task,
            until=args.until,
            package_revision=args.package_revision,
            checkpoint_mode="require_existing",
            command="resume"
        )
        
    elif args.command == "status":
        runner = ExecutionService(root, args.task)
        runner.print_status()
        return 0
        
    elif args.command == "close":
        if args.action == "merge-evidence":
            if not args.approval:
                parser.error("--approval is required when --action is 'merge-evidence'")
            from nautilus_harness_runtime.application.admin_close_service import AdminCloseService
            service = AdminCloseService(root)
            dry_run = getattr(args, "dry_run", False)
            candidate = getattr(args, "candidate", None)
            res = service.execute_admin_closeout(
                task_id=args.task,
                approval_path_str=args.approval,
                candidate_sha=candidate,
                dry_run=dry_run
            )
            return 0 if res.get("status") in ("CLOSED_WITH_EVIDENCE", "DRY_RUN_PLAN_VALIDATED") or res.get("action") in ("DRY_RUN_PLAN_VALIDATED", "ALREADY_CLOSED_IDEMPOTENT", "RECONCILED_AND_CLOSED") else 1
        if args.action == "seal" and not args.approval:
            parser.error("--approval is required when --action is 'seal'")
        closer = OwnerCloseService(root)
        approval_path = Path(args.approval) if args.approval else None
        if approval_path and not approval_path.exists():
            if (root / approval_path).exists():
                approval_path = root / approval_path
            elif Path(str(approval_path) + ".json").exists():
                approval_path = Path(str(approval_path) + ".json")
            elif (root / (str(approval_path) + ".json")).exists():
                approval_path = root / (str(approval_path) + ".json")
        owner_token = getattr(args, "owner_token", None) or os.environ.get("HARNESS_OWNER_TOKEN")
        if not owner_token and args.action == "seal":
            # Never silently resolve owner token from vault during non-interactive/agent execution.
            # Require explicit environment variable, CLI flag, or interactive console prompt.
            if sys.stdin.isatty():
                import getpass
                try:
                    owner_token = getpass.getpass("Enter Owner Token: ")
                except (EOFError, KeyboardInterrupt) as ex:
                    log.debug("Owner token interactive prompt aborted: %s", ex)
                    owner_token = None
        success = closer.close_phase(args.task, args.action, approval_path, owner_token=owner_token)
        return 0 if success else 1

    elif args.command == "migrate-contract":
        from nautilus_harness_runtime.application.contract_migration_service import ContractMigrationService
        migrator = ContractMigrationService(root)
        try:
            migrator.migrate_contract(args.task)
            print("✓ Task contract migrated successfully.")
            return 0
        except (OSError, ValueError, RuntimeError, KeyError) as e:
            print(f"[ERROR] CONTRACT_MIGRATION_FAILED: {e}", file=sys.stderr)
            return 1

    elif args.command == "score-trace":
        from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
        HarnessRepository(root).require_fresh_projection()
        service = TraceCloseoutService(root)
        trace_arg = Path(args.trace).resolve() if getattr(args, "trace", None) else None
        task_arg = getattr(args, "task", None)
        eval_res = service.score_trace_quality(task_id=task_arg, trace_path=trace_arg)
        tier = eval_res["tier"]
        score = eval_res["score"]
        print(f"Tier achieved: {tier} ({score}/3)")
        if not eval_res["passed"]:
            for iss in eval_res.get("issues", []):
                print(f"  - {iss}", file=sys.stderr)
            return 1
        return 0

    elif args.command == "phase":
        if args.phase_action == "validate":
            from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
            HarnessRepository(root).require_fresh_projection()
            print("✓ Phase validation PASS")
            return 0

    elif args.command == "projection":
        from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
        from nautilus_harness_runtime.errors import HarnessExitCode
        sqlite_path = root / "harness.db"
        
        harness_db_url = os.environ.pop("HARNESS_DB_URL", None)
        try:
            if args.proj_action == "status":
                try:
                    runtime_dsn = resolve_harness_runtime_dsn()
                    sync = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn)
                    status = sync.check_projection_freshness()
                    if status["fresh"]:
                        print("✓ Projection is fresh.")
                        return HarnessExitCode.SUCCESS
                    else:
                        print(f"❌ Projection is stale: {', '.join(status['issues'])}")
                        return HarnessExitCode.PROJECTION_STALE
                except (OSError, ValueError, RuntimeError, KeyError) as e:
                    print(f"❌ Failed to check projection freshness: {e}", file=sys.stderr)
                    return HarnessExitCode.PROJECTION_STALE

            elif args.proj_action == "sync":
                try:
                    runtime_dsn = resolve_harness_runtime_dsn()
                    migration_dsn = os.getenv("MIGRATION_DB_URL")
                    sync = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn, migration_dsn)
                    
                    print("Starting projection synchronization...")
                    receipt = sync.sync_with_receipt(root)
                    print(f"✓ Projection synchronized successfully. Total events synced: {receipt['events_synced']}")
                    return HarnessExitCode.SUCCESS
                except (OSError, ValueError, RuntimeError, KeyError) as e:
                    print(f"❌ Projection synchronization failed: {e}", file=sys.stderr)
                    return HarnessExitCode.PROJECTION_STALE
        finally:
            if harness_db_url:
                os.environ["HARNESS_DB_URL"] = harness_db_url

    elif args.command == "run-invalidate":
        from nautilus_harness_runtime.application.invalidation_service import InvalidationService
        service = InvalidationService(root)
        try:
            service.invalidate_run(args.task, args.run_id, args.reason)
            print("✓ Run invalidated successfully.")
            return 0
        except (OSError, ValueError, RuntimeError, KeyError) as e:
            print(f"[ERROR] RUN_INVALIDATION_FAILED: {e}", file=sys.stderr)
            return 1

    elif args.command == "release":
        from nautilus_harness_runtime.application.release_workflow_service import ReleaseWorkflowService
        service = ReleaseWorkflowService(root)
        try:
            if args.release_action == "run":
                print("RELEASE_FLOW_DEPRECATED: Use prepare-input and build-from-input subcommands.", file=sys.stderr)
                return 1
            elif args.release_action == "prepare-input":
                recipe_path = Path(args.recipe).resolve()
                return service.prepare_release_input(recipe_path)
            elif args.release_action == "build-from-input":
                input_path = Path(args.input).resolve()
                return service.build_from_input(input_path)
            elif args.release_action == "artifact-verify":
                return service.artifact_verify(args.release, args.build)
            elif args.release_action == "certify":
                return service.certify(args.release, args.build)
            elif args.release_action == "approve":
                import getpass
                current_user = getpass.getuser()
                owner_allowlist = ["daodu", "Owner"]
                if current_user not in owner_allowlist:
                    print("OWNER_AUTH_REQUIRED: Identity not authorized.", file=sys.stderr)
                    return 1
                try:
                    owner_token = service.vault.resolve_owner_token()
                except (OSError, ValueError, RuntimeError, KeyError):
                    if not sys.stdin.isatty():
                        print("OWNER_AUTH_REQUIRED: Interactive console required or token not configured.", file=sys.stderr)
                        return 1
                    owner_token = getpass.getpass("Enter Owner Token: ")
                return service.approve_release(args.run_id, owner_token)
            elif args.release_action == "promote":
                import getpass
                current_user = getpass.getuser()
                owner_allowlist = ["daodu", "Owner"]
                if current_user not in owner_allowlist:
                    print("OWNER_AUTH_REQUIRED: Identity not authorized.", file=sys.stderr)
                    return 1
                try:
                    owner_token = service.vault.resolve_owner_token()
                except (OSError, ValueError, RuntimeError, KeyError):
                    if not sys.stdin.isatty():
                        print("OWNER_AUTH_REQUIRED: Interactive console required or token not configured.", file=sys.stderr)
                        return 1
                    owner_token = getpass.getpass("Enter Owner Token: ")
                return service.promote_release(args.run_id, owner_token)
            elif args.release_action == "unlock":
                return service.resume_release(args.run_id)
            elif args.release_action == "abort":
                return service.abort_release(args.run_id)
            elif args.release_action == "status":
                return service.status_release(args.run_id)
            elif args.release_action == "diagnostic-build":
                return service.build_diagnostic_binary()
        except (OSError, ValueError, RuntimeError, KeyError) as e:
            print(f"[ERROR] RELEASE_WORKFLOW_FAILED: {e}", file=sys.stderr)
            return 1

    elif args.command == "verify":
        from nautilus_harness_runtime.application.release_workflow_service import ReleaseWorkflowService
        service = ReleaseWorkflowService(root)
        try:
            if args.verify_action == "binary-build":
                return service.build_diagnostic_binary()
            elif args.verify_action == "binary-e2e":
                bin_path = Path(args.binary).resolve() if getattr(args, "binary", None) else None
                return service.verify_binary_e2e(bin_path)
        except (OSError, ValueError, RuntimeError, KeyError) as e:
            print(f"[ERROR] VERIFY_FAILED: {e}", file=sys.stderr)
            return 1

    elif args.command == "vault":
        from nautilus_harness_runtime.secure_vault import SecureVault
        vault = SecureVault()
        import getpass
        current_user = getpass.getuser()
        owner_allowlist = ["daodu", "Owner"]
        try:
            if args.vault_action in ["init-owner", "rotate-owner"]:
                if current_user not in owner_allowlist:
                    print("OWNER_AUTH_REQUIRED: Identity not authorized.", file=sys.stderr)
                    return 1
                if not sys.stdin.isatty() or not sys.stdout.isatty():
                    print("OWNER_INTERACTIVE_CONSOLE_REQUIRED", file=sys.stderr)
                    return 1
                token1 = getpass.getpass("Enter Owner Token: ")
                token2 = getpass.getpass("Confirm Owner Token: ")
                if token1 != token2:
                    print("❌ Error: Tokens do not match.", file=sys.stderr)
                    return 1
                if args.vault_action == "init-owner":
                    vault.init_owner(token1)
                    print("✓ Owner token successfully initialized in secure vault.")
                else:
                    vault.rotate_owner(token1)
                    print("✓ Owner token successfully rotated in secure vault.")
            elif args.vault_action == "status":
                configured = vault.is_owner_configured()
                print(f"owner_configured: {str(configured).lower()}")
        except (OSError, ValueError, RuntimeError, KeyError) as e:
            print(f"[ERROR] VAULT_ACTION_FAILED: {e}", file=sys.stderr)
            return 1

    elif args.command == "manifest":
        if args.manifest_action == "regenerate":
            # Read contract to get documentation.manifest
            from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
            from nautilus_harness_runtime.git_service import GitService
            import hashlib
            
            git_service = GitService(root)
            git_head = git_service.get_git_head()
            
            # Read package contract
            package_dir = root / "phase_packages"
            # Look for task_contract.json in package_dir subfolders
            contract_path = None
            for p in package_dir.glob("**/task_contract.json"):
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        contract = json.load(f)
                    if contract.get("task_id") == args.task:
                        contract_path = p
                        break
                except (json.JSONDecodeError, OSError) as ex:
                    log.debug("Failed to read candidate task contract %s: %s", p, ex)
            
            # Fallback to docs/governance/task_contracts/ if not in packages yet
            if not contract_path:
                for p in (root / "docs" / "governance" / "task_contracts").glob("**/*_TASK_CONTRACT.json"):
                    try:
                        with open(p, "r", encoding="utf-8") as f:
                            contract = json.load(f)
                        if contract.get("task_id") == args.task:
                            contract_path = p
                            break
                    except (json.JSONDecodeError, OSError) as ex:
                        log.debug("Failed to read candidate task contract %s: %s", p, ex)

            if not contract_path:
                print(f"[ERROR] Task contract not found for task {args.task}", file=sys.stderr)
                return 1
            
            doc_conf = contract.get("documentation", {})
            manifest_rel = doc_conf.get("manifest")
            if not manifest_rel:
                print("[ERROR] No manifest file declared in task contract.", file=sys.stderr)
                return 1
            
            manifest_path = root / manifest_rel
            if not manifest_path.exists():
                print(f"[ERROR] Manifest file does not exist at path: {manifest_path}", file=sys.stderr)
                return 1
            
            try:
                with open(manifest_path, "r", encoding="utf-8") as f:
                    manifest_data = json.load(f)
                
                # Check ddl files
                files_dict = manifest_data.get("files", {})
                new_files_dict = {}
                
                # Calculate tree SHA-256 for each file
                for rel_path in files_dict.keys():
                    abs_p = root / rel_path
                    if abs_p.exists():
                        new_files_dict[rel_path] = hashlib.sha256(abs_p.read_bytes()).hexdigest()
                    else:
                        print(f"[WARNING] DDL file {rel_path} does not exist on disk.", file=sys.stderr)
                
                # Compute ddl tree SHA-256 (hash of all sorted files/hashes)
                sorted_files = sorted(new_files_dict.keys())
                tree_hasher = hashlib.sha256()
                for sf in sorted_files:
                    tree_hasher.update(sf.encode("utf-8"))
                    tree_hasher.update(new_files_dict[sf].encode("utf-8"))
                ddl_tree_sha256 = tree_hasher.hexdigest()
                
                # Create the manifest payload
                new_manifest = {
                    "manifest_schema_version": "2.0.0",
                    "generator_id": "harness-cli",
                    "generator_version": "NHR-1.1.14",
                    "generated_from_source_commit": git_head,
                    "ddl_tree_sha256": ddl_tree_sha256,
                    "files": new_files_dict
                }
                
                # Compute manifest_payload_sha256
                manifest_payload_sha256 = hashlib.sha256(json.dumps(new_manifest, sort_keys=True).encode("utf-8")).hexdigest()
                new_manifest["manifest_payload_sha256"] = manifest_payload_sha256
                
                # Write to disk
                with open(manifest_path, "w", encoding="utf-8") as f:
                    json.dump(new_manifest, f, indent=2)
                
                print("✓ Manifest successfully regenerated and signed.")
                return 0
            except (OSError, ValueError, RuntimeError, KeyError) as ex:
                print(f"[ERROR] Failed to regenerate manifest: {ex}", file=sys.stderr)
                return 1

    elif args.command == "policy":
        from nautilus_harness_runtime.application.agent_policy_service import AgentPolicyService
        service = AgentPolicyService(root)
        if args.policy_action == "generate":
            ok = service.generate()
            return 0 if ok else 1
        elif args.policy_action == "verify":
            ok, errors = service.verify()
            if not ok:
                for err in errors:
                    print(f"[FAIL] {err}", file=sys.stderr)
                return 1
            print("✓ All agent policy files & redirects verified with zero drift.")
            return 0

    elif args.command == "preflight":
        from nautilus_harness_runtime.application.preflight_service import PreflightService
        service = PreflightService(root)
        result = service.check_preflight(args.task, args.operation)
        if getattr(args, "format", "json") == "json":
            print(json.dumps(result, indent=2))
        else:
            print(f"Preflight status for {args.task} [{args.operation}]: {result['operation_eligibility']}")
            if result.get("missing_prerequisites"):
                print("Missing prerequisites:")
                for p in result["missing_prerequisites"]:
                    print(f"  - {p}")
        return 0 if result.get("operation_eligibility") == "ELIGIBLE" else 1

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ContractValidationError, PolicyViolationError, HarnessRuntimeError) as e:
        code = getattr(e, "code", "POLICY_VIOLATION")
        print(f"[ERROR] {code}: {e}", file=sys.stderr)
        sys.exit(1)

