import json
import yaml
import logging
from pathlib import Path
from datetime import datetime, timezone

log = logging.getLogger("harness.runtime.doctor")

class DoctorService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def run_doctor(self, task_id: str, framework_mode: bool = False, output_format: str = "text", repair_projection: bool = False) -> int:
        from nautilus_harness_runtime.errors import HarnessExitCode
        if framework_mode:
            print("=== Running Harness Framework Validation ===")
            success = self._validate_framework()
            return HarnessExitCode.SUCCESS if success else 1

        if not task_id:
            print("❌ [ERROR] Missing task ID for doctor validation.")
            return 1

        # 1. Attempt to repair projection if requested
        if repair_projection:
            import os
            harness_db_url = os.environ.pop("HARNESS_DB_URL", None)
            try:
                from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
                sqlite_path = self.root_dir / "harness.db"
                runtime_dsn = resolve_harness_runtime_dsn()
                migration_dsn = os.getenv("MIGRATION_DB_URL")
                sync = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn, migration_dsn)
                total_synced = 0
                while True:
                    count = sync.sync_once()
                    if count <= 0:
                        break
                    total_synced += count
                if output_format == "text":
                    print(f"✓ Projection repair synchronized {total_synced} events.")
            except Exception as e:
                if output_format == "text":
                    print(f"❌ Projection repair failed: {e}")
            finally:
                if harness_db_url:
                    os.environ["HARNESS_DB_URL"] = harness_db_url

        # 2. Check stores for task existence
        from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
        repo = HarnessRepository(self.root_dir)
        pg_story = None
        pg_exists = False
        try:
            pg_story = repo._get_pg_story(task_id)
            pg_exists = pg_story is not None
        except Exception:
            pass

        sqlite_story = None
        sqlite_exists = False
        try:
            sqlite_story = repo._get_sqlite_story(task_id)
            sqlite_exists = sqlite_story is not None
        except Exception:
            pass

        # 3. Check projection freshness & checkpoints
        checkpoint_id = "0"
        projection_fresh = True

        import os
        harness_db_url = os.environ.pop("HARNESS_DB_URL", None)
        try:
            from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
            sqlite_path = self.root_dir / "harness.db"
            runtime_dsn = resolve_harness_runtime_dsn()
            sync = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn)
            freshness = sync.check_projection_freshness()
            projection_fresh = freshness["fresh"]
            freshness["issues"]
        except Exception as e:
            projection_fresh = False
            [str(e)]
        finally:
            if harness_db_url:
                os.environ["HARNESS_DB_URL"] = harness_db_url

        sqlite_path = self.root_dir / "harness.db"
        if sqlite_path.exists():
            import sqlite3
            try:
                conn = sqlite3.connect(str(sqlite_path))
                row = conn.execute(
                    "SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'"
                ).fetchone()
                if row:
                    checkpoint_id = str(row[0])
                conn.close()
            except Exception:
                pass

        # Resolve latest event ID from Postgres for stale diagnostics
        if not projection_fresh:
            try:
                import psycopg2
                from nautilus_harness_runtime.sqlite_projection import resolve_harness_runtime_dsn
                runtime_dsn = resolve_harness_runtime_dsn()
                pg_conn = psycopg2.connect(runtime_dsn)
                with pg_conn:
                    with pg_conn.cursor() as cur:
                        cur.execute("SELECT COALESCE(MAX(event_id), 0) FROM harness.projection_outbox;")
                        row = cur.fetchone()
                        if row and row[0] is not None:
                            str(row[0])
            except Exception:
                pass

        # 4. Check active runtime registry
        active_runtime = "unknown"
        runtime_manifest_path = "unknown"
        runtime_binary_path = "unknown"
        registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
        if registry_path.exists():
            try:
                with open(registry_path, "r", encoding="utf-8") as f:
                    registry = yaml.safe_load(f) or {}
                    active_runtime = registry.get("active_runtime", "unknown")
                    releases = registry.get("runtime_releases", [])
                    active_release = next((r for r in releases if r.get("release_id") == active_runtime), None)
                    if active_release:
                        runtime_manifest_path = active_release.get("manifest_path", "unknown")
                        # Read actual binary_path from manifest
                        p = self.root_dir / runtime_manifest_path
                        if p.exists():
                            with open(p, "r", encoding="utf-8") as mf:
                                manifest_data = json.load(mf)
                                runtime_binary_path = manifest_data.get("binary_path", "unknown")
            except Exception:
                pass

        # 5. Resolve contract metadata & Program ID context
        package_dir = self.root_dir / "phase_packages" / task_id / "v1.0.0"
        contract_path = package_dir / "task_contract.json"
        package_dir / "documentation_contract.yaml"
        contract_exists = contract_path.exists()

        contract_obj = None
        if contract_exists:
            try:
                from nautilus_harness_runtime.models.task_contract import TaskContract
                schema_path = self.root_dir / "harness" / "schemas" / "task_contract.schema.json"
                contract_obj = TaskContract.load_and_validate(contract_path, schema_path)
            except Exception:
                pass

        program_context = None
        program_error = None
        try:
            program_context = self._resolve_program_context(task_id, contract_obj)
        except Exception as e:
            program_error = str(e)
            program_context = {
                "program_id": None,
                "phase_id": None,
                "root": None,
                "manifest": None,
                "current_phase": None,
                "architecture_version": "unknown",
                "state_machine_version": "unknown"
            }

        current_state = "unknown"
        if pg_exists and pg_story:
            current_state = pg_story.get("status", "unknown")
        elif sqlite_exists and sqlite_story:
            current_state = sqlite_story.get("status", "unknown")

        reports_dir = self.root_dir / "reports" / task_id
        last_run = "none"
        if reports_dir.exists():
            runs = sorted([p.name for p in reports_dir.iterdir() if p.is_dir() and p.name.startswith("run_")])
            if runs:
                last_run = runs[-1]

        next_command = "cycle"
        if current_state == "CLOSED_WITH_EVIDENCE":
            next_command = "complete"
        elif current_state == "READY_FOR_OWNER_REVIEW":
            next_command = "close"

        # 6. Print diagnostics
        if output_format == "json":
            diag = {
                "healthy": pg_exists and sqlite_exists and projection_fresh and contract_exists and program_error is None,
                "task_id": task_id,
                "phase_id": program_context.get("phase_id"),
                "program_id": program_context.get("program_id"),
                "task_state": current_state,
                "postgres_status": "FOUND" if pg_exists else "MISSING",
                "projection_status": "HEALTHY" if projection_fresh else "STALE",
                "contract_status": "FOUND" if contract_exists else "MISSING",
                "documentation": {
                    "manifest_status": "FOUND" if (program_context.get("manifest") and (self.root_dir / program_context["manifest"]).exists()) else "MISSING",
                    "root": program_context.get("root"),
                    "phase_root": (program_context.get("root") + "/phases/" + program_context.get("phase_id")) if (program_context.get("root") and program_context.get("phase_id")) else None
                },
                "execution": {
                    "last_run_id": last_run,
                    "last_receipt": "FOUND" if ((self.root_dir / "reports" / task_id / "execution_receipt.json").exists() if task_id else False) else "MISSING",
                    "next_valid_command": next_command
                },
                "program_metadata": {
                    "architecture_version": program_context.get("architecture_version"),
                    "state_machine_version": program_context.get("state_machine_version")
                }
            }
            print(json.dumps(diag, indent=2))
        else:
            # text format
            print(f"=== Harness Doctor Diagnostics for Task: {task_id} ===")
            print(f"Active runtime: {active_runtime}")
            print(f"Runtime binary: {runtime_binary_path}")
            print(f"Runtime manifest: {runtime_manifest_path}")
            print(f"Task exists in PostgreSQL: {str(pg_exists).lower()}")
            print(f"Task exists in SQLite projection: {str(sqlite_exists).lower()}")
            print(f"Projection checkpoint: {checkpoint_id}")
            print(f"Task contract path: {contract_path}")
            print(f"Phase package path: {package_dir}")
            print(f"Documentation manifest: {program_context.get('manifest') or 'none'}")
            print(f"Current state: {current_state}")
            print(f"Last run: {last_run}")
            print(f"Next valid command: {next_command}")
            if program_context.get("program_id"):
                print(f"Program: {program_context['program_id']}")
                print(f"Documentation root: {program_context['root']}")
                print(f"Current phase: {program_context['phase_id'] or program_context['current_phase']}")
                print(f"Architecture version: {program_context['architecture_version']}")
                print(f"State machine version: {program_context['state_machine_version']}")
            print("====================================================")

        # 7. Evaluate and return exit codes
        if not pg_exists and not sqlite_exists:
            if output_format == "text":
                print("❌ [ERROR] TASK_NOT_FOUND")
            return HarnessExitCode.TASK_NOT_FOUND

        if not contract_exists:
            if output_format == "text":
                print("❌ [ERROR] CONTRACT_NOT_FOUND")
            return HarnessExitCode.CONTRACT_NOT_FOUND

        if not projection_fresh:
            if output_format == "text":
                print("❌ [ERROR] PROJECTION_STALE")
            return HarnessExitCode.PROJECTION_STALE

        if program_error:
            if output_format == "text":
                print(f"❌ [ERROR] {program_error}")
            return HarnessExitCode.PROGRAM_CONTEXT_NOT_FOUND

        if output_format == "text":
            print("✓ All Doctor checks passed successfully.")
        return HarnessExitCode.SUCCESS

    def _resolve_program_context(self, task_id: str, contract: object = None) -> dict:
        program_id = None
        phase_id = None
        doc_root = None
        doc_manifest = None
        current_phase = None
        arch_version = "unknown"
        sm_version = "unknown"

        # 1. Try contract first
        if contract:
            program_id = getattr(contract, "program_id", None)
            phase_id = getattr(contract, "phase_id", None)
            doc_info = getattr(contract, "documentation", {})
            if doc_info:
                doc_root = doc_info.get("root")
                doc_manifest = doc_info.get("manifest")

        # 2. Validate manifest.program_id matches contract if both are present
        if program_id and doc_manifest:
            manifest_path = self.root_dir / doc_manifest
            if manifest_path.exists():
                try:
                    with open(manifest_path, "r", encoding="utf-8") as f:
                        manifest_data = yaml.safe_load(f) or {}
                    m_program_id = manifest_data.get("program_id")
                    if m_program_id and m_program_id != program_id:
                        raise ValueError(f"PROGRAM_ID_MISMATCH: contract program_id '{program_id}' does not match manifest program_id '{m_program_id}'")
                except Exception as e:
                    if "PROGRAM_ID_MISMATCH" in str(e):
                        raise e

        # 3. Fallback to explicit legacy mapping if program_id is missing
        if not program_id:
            registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
            if registry_path.exists():
                try:
                    with open(registry_path, "r", encoding="utf-8") as f:
                        registry = yaml.safe_load(f) or {}
                    mapping = registry.get("legacy_task_program_mapping", {})
                    
                    # Search for prefix match or exact match
                    match_key = None
                    for key in mapping.keys():
                        if task_id == key:
                            match_key = key
                            break
                    if match_key:
                        info = mapping[match_key]
                        program_id = info.get("program_id")
                        phase_id = info.get("phase_id")
                        doc_manifest = info.get("manifest")
                        if doc_manifest:
                            doc_root = str(Path(doc_manifest).parent).replace("\\", "/")
                        import sys
                        print(f"[WARNING] PROGRAM_CONTEXT_RESOLVED_BY_LEGACY_MAPPING: task_id={task_id} mapped to program_id={program_id}", file=sys.stderr)
                except Exception as e:
                    log.warning(f"Failed to resolve legacy task program mapping: {e}")

        # 4. If still not found, fail closed
        if not program_id:
            raise ValueError("PROGRAM_CONTEXT_NOT_FOUND: Failed to resolve a valid program context for the task.")

        # 5. Read manifest details
        if doc_manifest:
            manifest_path = self.root_dir / doc_manifest
            if manifest_path.exists():
                try:
                    with open(manifest_path, "r", encoding="utf-8") as f:
                        manifest_data = yaml.safe_load(f) or {}
                    current_phase = manifest_data.get("current_phase")
                    auth_docs = manifest_data.get("authoritative_documents", {})
                    arch_info = auth_docs.get("architecture", {})
                    arch_version = arch_info.get("version", "unknown")
                    sm_info = manifest_data.get("state_machine", {})
                    sm_version = sm_info.get("current_version", "unknown")
                except Exception:
                    pass

        return {
            "program_id": program_id,
            "phase_id": phase_id,
            "root": doc_root,
            "manifest": doc_manifest,
            "current_phase": current_phase,
            "architecture_version": arch_version,
            "state_machine_version": sm_version
        }

    def _validate_framework(self) -> bool:
        success = True
        
        # 1. No config/schema/template outside harness/ (except allowed registry mirror docs/governance/runtime_registry.yaml)
        config_files_outside = []
        for p in self.root_dir.glob("**/runtime_registry.yaml"):
            rel_p = str(p.relative_to(self.root_dir)).replace("\\", "/")
            if "harness" not in p.parts:
                if rel_p == "docs/governance/runtime_registry.yaml":
                    canonical_reg = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
                    if canonical_reg.exists():
                        with open(canonical_reg, "r", encoding="utf-8") as cf:
                            canonical_content = "".join([line for line in cf.readlines() if not line.startswith("#")]).strip()
                        with open(p, "r", encoding="utf-8") as mf:
                            mirror_lines = mf.readlines()
                        actual_mirror = "".join([line for line in mirror_lines if not line.startswith("#")]).strip()
                        if actual_mirror != canonical_content:
                            print("❌ [HARNESS_REGISTRY_MIRROR_MISMATCH] docs/governance/runtime_registry.yaml does not match canonical config.")
                            success = False
                    else:
                        print("❌ [HARNESS_CANONICAL_REGISTRY_MISSING] Canonical runtime_registry.yaml is missing.")
                        success = False
                elif "reports" not in p.parts and ".harness-state" not in p.parts and "build" not in p.parts and ".build-factory" not in p.parts and "scratch" not in p.parts and ".worktrees" not in p.parts:
                    config_files_outside.append(rel_p)
        for p in self.root_dir.glob("**/documentation_routing.yaml"):
            if "harness" not in p.parts and "reports" not in p.parts and ".harness-state" not in p.parts and "build" not in p.parts and ".build-factory" not in p.parts and "scratch" not in p.parts and ".worktrees" not in p.parts:
                config_files_outside.append(str(p.relative_to(self.root_dir)))

        if config_files_outside:
            print(f"❌ [HARNESS_DUPLICATE_CONFIG] Config files found outside harness/: {config_files_outside}")
            success = False

        schema_files_outside = []
        harness_schemas = ["task_contract.schema.json", "stage_graph.schema.json", "documentation_contract.schema.json", "evidence_contract.schema.json"]
        for p in self.root_dir.glob("**/*.schema.json"):
            if "harness" not in p.parts and "node_modules" not in p.parts and ".git" not in p.parts and ".worktrees" not in p.parts:
                if p.name in harness_schemas:
                    schema_files_outside.append(str(p.relative_to(self.root_dir)))
                
        if schema_files_outside:
            print(f"❌ [HARNESS_DUPLICATE_SCHEMA] Harness schema files found outside harness/: {schema_files_outside}")
            success = False

        # 2. Verify thin launchers/adapters
        flow_filename = "harness_" + "flow.py"
        flow_path = self.root_dir / "tools" / "harness" / flow_filename
        if flow_path.exists():
            with open(flow_path, "r", encoding="utf-8") as f:
                flow_content = f.read()
            if "RETIRED_WP12_TOMBSTONE" not in flow_content:
                print(f"❌ [HARNESS_DUPLICATE_ROUTER] tools/harness/{flow_filename} is not properly tombstoned.")
                success = False

        # 3. Check agent policy & thin redirect drift (when run in workspace with AGENTS.md)
        if (self.root_dir / "AGENTS.md").exists():
            try:
                from nautilus_harness_runtime.application.agent_policy_service import AgentPolicyService
                service = AgentPolicyService(self.root_dir)
                ok, errors = service.verify()
                if not ok:
                    for err in errors:
                        print(f"❌ [HARNESS_AGENT_POLICY_DRIFT] {err}")
                    success = False
            except Exception as ex:
                print(f"❌ [HARNESS_AGENT_POLICY_ERROR] Error verifying agent policy: {ex}")
                success = False

        # 4. Verify architecture_domains.yaml loads correctly via execution_service helper
        try:
            from nautilus_harness_runtime.execution_service import ExecutionService, resolve_architecture_domains_path
            es = ExecutionService.__new__(ExecutionService)
            es.root_dir = self.root_dir
            domains_cfg = es._load_architecture_domains()
            if not domains_cfg or "domains" not in domains_cfg:
                print("❌ [HARNESS_DOMAINS_CONFIG_INVALID] Failed to load architecture_domains.yaml or 'domains' key missing.")
                success = False
            else:
                resolved_path = resolve_architecture_domains_path(self.root_dir)
                print(f"✓ Architecture domains config loaded successfully from: {resolved_path}")
        except Exception as ex:
            print(f"❌ [HARNESS_DOMAINS_CONFIG_ERROR] Exception while loading domains configuration: {ex}")
            success = False

        # 5. Verify PostgreSQL DB schema, privileges, DDL scan, and emit readiness receipt
        db_ok = self.verify_db_readiness()
        if not db_ok:
            success = False

        if success:
            print("✓ Harness Framework layout checks passed successfully.")
        return success

    def scan_runtime_ddl(self) -> dict:
        """Statically scans harness/src/nautilus_harness_runtime and sql/migrations for forbidden DDL or PUBLIC grant statements."""
        violations = []
        runtime_src = self.root_dir / "harness" / "src" / "nautilus_harness_runtime"
        migrations_dir = self.root_dir / "sql" / "migrations"
        forbidden_keywords = ["CREATE TABLE", "ALTER TABLE", "DROP TABLE", "TRUNCATE TABLE", "CREATE SCHEMA"]
        
        # 1. Scan runtime Python source for forbidden DDL
        if runtime_src.exists():
            for py_file in runtime_src.glob("**/*.py"):
                if py_file.name in ["sqlite_projection.py", "doctor_service.py", "postgres_lifecycle_repository.py"]:
                    continue
                try:
                    with open(py_file, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    lines = content.splitlines()
                    in_pg_cursor = False
                    for idx, line in enumerate(lines, 1):
                        stripped = line.strip()
                        if stripped.startswith("#"):
                            continue
                        if "cur.execute" in line or "cursor.execute" in line:
                            in_pg_cursor = True
                        if in_pg_cursor:
                            upper_line = line.upper()
                            for kw in forbidden_keywords:
                                if kw in upper_line:
                                    violations.append({
                                        "file": str(py_file.relative_to(self.root_dir)),
                                        "line": idx,
                                        "keyword": kw,
                                        "snippet": line.strip()
                                    })
                        if in_pg_cursor and (")" in line or '""")' in line or "''')" in line):
                            in_pg_cursor = False
                except Exception:
                    pass

        # 2. Scan SQL migrations for forbidden GRANT ... TO PUBLIC
        if migrations_dir.exists():
            for sql_file in migrations_dir.glob("*.sql"):
                try:
                    with open(sql_file, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    for idx, line in enumerate(content.splitlines(), 1):
                        stripped = line.strip()
                        if stripped.startswith("--"):
                            continue
                        upper_line = stripped.upper()
                        if "GRANT" in upper_line and "TO PUBLIC" in upper_line:
                            violations.append({
                                "file": str(sql_file.relative_to(self.root_dir)),
                                "line": idx,
                                "keyword": "GRANT TO PUBLIC",
                                "snippet": line.strip()
                            })
                except Exception:
                    pass

        return {
            "passed": len(violations) == 0,
            "violations": violations
        }

    def verify_db_readiness(self) -> bool:
        """Comprehensive read-only verification of PostgreSQL DB schema, constraints, role privileges, and DML probe."""
        import uuid
        receipt = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "BLOCKED",
            "checks": {},
            "violations": []
        }

        # Step 1: Static DDL Scan
        ddl_result = self.scan_runtime_ddl()
        receipt["checks"]["static_ddl_scan"] = ddl_result
        if not ddl_result["passed"]:
            print(f"❌ [HARNESS_RUNTIME_DDL_VIOLATION] Found {len(ddl_result['violations'])} DDL statements in runtime source!")
            for v in ddl_result["violations"]:
                print(f"   - {v['file']}:{v['line']} -> {v['keyword']}")
            receipt["violations"].append("Runtime source contains forbidden DDL statements.")

        # Step 2: Database Schema & Privileges Verification
        from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
        repo = HarnessRepository(self.root_dir)
        conn = repo._get_pg_conn()
        
        db_success = ddl_result["passed"]
        if not conn:
            print("ℹ️ PostgreSQL DB not configured (offline mode). Skipping PostgreSQL DB readiness probe.")
            receipt["checks"]["postgres_connection"] = "SKIPPED_OFFLINE"
            receipt["status"] = "READY" if db_success else "BLOCKED"
            self._write_db_receipt(receipt)
            return db_success

        try:
            with conn:
                with conn.cursor() as cur:
                    # 2.1 Table & View Existence
                    required_tables = ["bootstrap_operations", "task_identity_aliases", "story_packets", "projection_outbox"]
                    table_checks = {}
                    for t in required_tables:
                        cur.execute("SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'harness' AND table_name = %s);", (t,))
                        exists = cur.fetchone()[0]
                        table_checks[t] = exists
                        if not exists:
                            print(f"❌ [HARNESS_DB_MISSING_TABLE] Table harness.{t} missing in PostgreSQL DB.")
                            db_success = False
                            receipt["violations"].append(f"Missing table harness.{t}")
                    receipt["checks"]["required_tables"] = table_checks

                    # 2.1.1 Required Views (DOCTOR_MISSING_PROJECTION_VIEW_PREFLIGHT fix)
                    required_views = ["v_projection_status"]
                    view_checks = {}
                    for v in required_views:
                        cur.execute("SELECT EXISTS (SELECT 1 FROM pg_views WHERE schemaname = 'harness' AND viewname = %s);", (v,))
                        v_exists = cur.fetchone()[0]
                        view_checks[v] = v_exists
                        if not v_exists:
                            print(f"❌ [HARNESS_DB_MISSING_VIEW] View harness.{v} missing in PostgreSQL DB.")
                            db_success = False
                            receipt["violations"].append(f"Missing view harness.{v}")
                    receipt["checks"]["required_views"] = view_checks

                    # 2.2 Column & Type Inspection
                    if db_success:
                        cur.execute("SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_schema = 'harness' AND table_name = 'projection_outbox';")
                        cols = {r[0]: {"type": r[1], "nullable": r[2]} for r in cur.fetchall()}
                        receipt["checks"]["projection_outbox_columns"] = cols
                        for req_col in ["event_kind", "idempotency_key", "aggregate_type", "aggregate_id", "event_type", "payload"]:
                            if req_col not in cols:
                                print(f"❌ [HARNESS_DB_MISSING_COLUMN] Column harness.projection_outbox.{req_col} missing.")
                                db_success = False
                                receipt["violations"].append(f"Missing column harness.projection_outbox.{req_col}")

                    # 2.3 Check Constraint Inspection
                    if db_success:
                        cur.execute("""
                            SELECT check_clause FROM information_schema.check_constraints cc
                            JOIN information_schema.table_constraints tc ON cc.constraint_name = tc.constraint_name
                            WHERE tc.table_schema = 'harness' AND tc.table_name = 'projection_outbox';
                        """)
                        constraints = [r[0] for r in cur.fetchall()]
                        receipt["checks"]["check_constraints"] = constraints

                    # 2.4 Role Privilege Probe
                    if db_success:
                        cur.execute("SELECT current_user;")
                        current_role = cur.fetchone()[0]
                        receipt["checks"]["current_role"] = current_role

                        priv_checks = {}
                        for t in required_tables:
                            cur.execute("SELECT HAS_TABLE_PRIVILEGE(%s, %s, 'SELECT'), HAS_TABLE_PRIVILEGE(%s, %s, 'INSERT'), HAS_TABLE_PRIVILEGE(%s, %s, 'UPDATE');", (current_role, f"harness.{t}", current_role, f"harness.{t}", current_role, f"harness.{t}"))
                            s_ok, i_ok, u_ok = cur.fetchone()
                            priv_checks[t] = {"SELECT": s_ok, "INSERT": i_ok, "UPDATE": u_ok}
                            if not (s_ok and i_ok and u_ok):
                                print(f"❌ [HARNESS_DB_PRIVILEGE_DENIED] Role {current_role} missing SELECT/INSERT/UPDATE on harness.{t}")
                                db_success = False
                                receipt["violations"].append(f"Role {current_role} missing DML privilege on harness.{t}")
                        receipt["checks"]["role_privileges"] = priv_checks

                        # 2.4.1 Public Role Zero-Privilege Guard
                        cur.execute("""
                            SELECT COUNT(*) FROM information_schema.role_table_grants 
                            WHERE grantee = 'PUBLIC' AND table_schema = 'harness';
                        """)
                        pub_grants_cnt = cur.fetchone()[0]
                        receipt["checks"]["public_role_table_grants"] = pub_grants_cnt
                        if pub_grants_cnt > 0:
                            print(f"❌ [HARNESS_SECURITY_VIOLATION] PUBLIC role possesses {pub_grants_cnt} table grants in schema harness!")
                            db_success = False
                            receipt["violations"].append("PUBLIC role has privileges in schema harness.")

                    # 2.5 DML Probe with Atomic ROLLBACK (100% Read-Only Side Effect)
                    if db_success:
                        probe_task_id = f"probe-task-{uuid.uuid4().hex[:8]}"
                        probe_op_id = f"probe-op-{uuid.uuid4().hex[:8]}"
                        probe_idem_key = f"probe-idem-{uuid.uuid4().hex[:8]}"
                        try:
                            # Start explicit savepoint transaction for rollback
                            cur.execute("SAVEPOINT probe_sp;")
                            cur.execute("""
                                INSERT INTO harness.bootstrap_operations (
                                    operation_id, task_id, plan_path, plan_sha256, state, git_head, tree_hash
                                ) VALUES (%s, %s, 'probe.md', 'probe_sha', 'PENDING', 'head', 'tree');
                            """, (probe_op_id, probe_task_id))

                            cur.execute("""
                                INSERT INTO harness.projection_outbox (
                                    aggregate_type, aggregate_id, event_type, event_kind, payload, idempotency_key
                                ) VALUES (
                                    'STORY', %s, 'STORY_BOOTSTRAPPED', 'SNAPSHOT', '{"probe": true}', %s
                                );
                            """, (probe_task_id, probe_idem_key))
                            
                            cur.execute("ROLLBACK TO SAVEPOINT probe_sp;")
                            receipt["checks"]["dml_rollback_probe"] = "PASS"
                            print("✓ PostgreSQL DB DML rollback probe passed cleanly.")
                        except Exception as probe_err:
                            cur.execute("ROLLBACK TO SAVEPOINT probe_sp;")
                            print(f"❌ [HARNESS_DB_DML_PROBE_FAILED] DML probe failed: {probe_err}")
                            db_success = False
                            receipt["violations"].append(f"DML probe failed: {probe_err}")

            if db_success:
                receipt["status"] = "READY"
                print("✓ PostgreSQL DB schema, privileges, and DML probe checks passed successfully.")
            else:
                receipt["status"] = "BLOCKED"
        except Exception as ex:
            print(f"❌ [HARNESS_DB_CHECK_ERROR] Exception during PostgreSQL readiness probe: {ex}")
            db_success = False
            receipt["status"] = "BLOCKED"
            receipt["violations"].append(str(ex))
        finally:
            conn.close()

        self._write_db_receipt(receipt)
        return db_success

    def _write_db_receipt(self, receipt: dict) -> None:
        """Writes machine-readable db_readiness_receipt.json to build/ directory."""
        build_dir = self.root_dir / "build"
        build_dir.mkdir(parents=True, exist_ok=True)
        receipt_file = build_dir / "db_readiness_receipt.json"
        with open(receipt_file, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2)

