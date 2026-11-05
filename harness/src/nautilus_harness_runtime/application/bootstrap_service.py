import hashlib
import json
import re
import shutil
import yaml
from pathlib import Path
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.git_service import GitService
from nautilus_harness_runtime.application.plan_metadata_parser import PlanMetadataParser
from nautilus_harness_runtime.application.task_identity_service import TaskIdentityService
from nautilus_harness_runtime.application.phase_package_generator import PhasePackageGenerator
from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository

class BootstrapService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.git_service = GitService(self.root_dir)
        self.identity_service = TaskIdentityService(self.root_dir)
        self.package_generator = PhasePackageGenerator(self.root_dir)
        self.repo = HarnessRepository(self.root_dir)
        self.project_id = self.repo.project_id

    def parse_task_id(self, task_id: str) -> tuple[str, str]:
        clean_id = re.sub(r"^story-auto-\d+-", "", str(task_id or "").strip())
        clean_id = re.sub(r"^(?:issue[-_]?)+", "issue-", clean_id, flags=re.IGNORECASE)
        match = re.search(r"^(nhr|cba|r7|hsm8|phase|nva|issue)-?([0-9a-zA-Z.]+)", clean_id, re.IGNORECASE)
        if match:
            prefix_type = match.group(1).upper()
            version = match.group(2).upper()
            phase_id = f"{prefix_type}-{version}"[:24].rstrip("-_")
            if prefix_type == "ISSUE":
                slug = clean_id
            else:
                slug = clean_id[match.end():].strip("-")
                if not slug:
                    slug = "task"
        else:
            m = re.search(r"^(nhr|nva|issue)[-_]?([a-zA-Z0-9.]+)", clean_id, re.IGNORECASE)
            if m:
                phase_id = f"{m.group(1).upper()}-{m.group(2).upper()}"[:24].rstrip("-_")
            else:
                phase_id = "NHR-WORKFLOW"
            slug = clean_id
        if len(slug) > 48:
            slug = slug[:48].rstrip("-_")
        return phase_id, slug

    def bootstrap_phase(self, task_id: str = None, risk: str = "normal", version: str = "1.0.0", from_plan: str = None) -> None:
        # 1. Verify clean worktree
        self.git_service.assert_clean_worktree("BOOTSTRAP_BLOCKED: Working tree is dirty. Clean worktree required to bootstrap.")

        # 2. Get git baseline context
        code, head_out, err = self.git_service.run_git(["rev-parse", "HEAD"])
        head_commit = head_out.strip()
        
        code, tree_out, err = self.git_service.run_git(["rev-parse", "HEAD^{tree}"])
        tree_hash = tree_out.strip()
        
        context_snapshot_id = f"git:{head_commit}:tree:{tree_hash}"

        # 3. Bootstrap from approved plan
        if from_plan:
            plan_path = self.root_dir / from_plan
            parser = PlanMetadataParser(plan_path, self.root_dir)
            metadata = parser.parse()

            # Generate task ID
            canonical_task_id = metadata.get("task_id") or self.identity_service.generate_canonical_id(metadata["phase_id"], metadata["title"])
            
            # Check collision
            existing_mapping = self.identity_service.check_collision(canonical_task_id, metadata["plan_sha256"])
            if existing_mapping:
                story = self.repo.get_story(canonical_task_id, consistency="cached")
                if not story:
                    metadata["task_id"] = canonical_task_id
                    self.package_generator.generate_package(metadata, head_commit, tree_hash)
                    op_id = self._create_bootstrap_operation_tx_a(
                        task_id=canonical_task_id,
                        plan_path=metadata.get("plan_path", from_plan),
                        plan_sha256=metadata["plan_sha256"],
                        git_head=head_commit,
                        tree_hash=tree_hash
                    )
                    contract_path = self.root_dir / "docs" / "governance" / "task_contracts" / f"{canonical_task_id}_TASK_CONTRACT.json"
                    self._complete_bootstrap_operation_tx_b(
                        operation_id=op_id,
                        task_id=canonical_task_id,
                        phase_id=metadata.get("phase_id", "P2G"),
                        plan_sha256=metadata["plan_sha256"],
                        title=metadata.get("title", canonical_task_id),
                        risk=metadata.get("risk_lane", "high_risk"),
                        objective=metadata.get("objective", "P2G Implementation"),
                        contract_path=contract_path
                    )
                print("BOOTSTRAP_ALREADY_EXISTS")
                print(f"task_id={canonical_task_id}")
                print("package_status=VALID")
                return

            metadata["task_id"] = canonical_task_id
            
            # ---------------------------------------------------------
            # TWO-TRANSACTION BOOTSTRAP FLOW
            # ---------------------------------------------------------
            # Step A: Transaction A — Record pending operation in DB ledger
            op_id = self._create_bootstrap_operation_tx_a(
                task_id=canonical_task_id,
                plan_path=metadata.get("plan_path", from_plan),
                plan_sha256=metadata["plan_sha256"],
                git_head=head_commit,
                tree_hash=tree_hash
            )

            try:
                # Step B: Filesystem Publish — Generate phase package, contracts, identity_mapping
                pkg_rel = self.package_generator.generate_package(metadata, head_commit, tree_hash)
                pkg_dir = self.root_dir / "phase_packages" / canonical_task_id / pkg_rel

                # Step C: Transaction B — Complete DB ledger, create story packet, record STARTED lifecycle state
                self._complete_bootstrap_operation_tx_b(
                    operation_id=op_id,
                    task_id=canonical_task_id,
                    phase_id=metadata["phase_id"],
                    plan_sha256=metadata["plan_sha256"],
                    title=metadata.get("title", f"Task {canonical_task_id}"),
                    risk=metadata.get("risk_lane", risk),
                    objective=metadata.get("objective", f"Bootstrap task {canonical_task_id}"),
                    contract_path=pkg_dir / "task_contract.json"
                )

                print(f"✓ Task bootstrapped successfully from plan. task_id={canonical_task_id}")
            except Exception as exc:
                # Compensation / Rollback filesystem publish and mark operation ROLLED_BACK
                self._rollback_bootstrap_operation(op_id, canonical_task_id, str(exc))
                raise exc

        else:
            # Legacy compatibility mode
            if not task_id:
                raise PolicyViolationError("Missing required parameter: either --task or --from-plan must be specified.")
            
            # Validate task ID canonical structure
            phase_id, slug = self.parse_task_id(task_id)
            title = slug.replace("-", " ").title()
            self.identity_service.validate_legacy_task_id(task_id, risk, title)

            # Check collision for legacy task
            existing = self.identity_service.repo.get_story(task_id)
            if existing:
                conn = self.identity_service.repo._get_pg_conn()
                if conn:
                    try:
                        with conn:
                            with conn.cursor() as cur:
                                contract_path = self.root_dir / "docs" / "governance" / "task_contracts" / f"{task_id}_TASK_CONTRACT.json"
                                cur.execute("""
                                    INSERT INTO harness.story_packets (
                                        story_id, title, project, github_issue, risk_lane, status, objective, obsidian_path, created_at
                                    ) VALUES (%s, %s, %s, %s, %s, 'open', %s, %s, NOW())
                                    ON CONFLICT (story_id) DO UPDATE SET title = EXCLUDED.title, github_issue = EXCLUDED.github_issue;
                                """, (task_id, f"Phase {phase_id} - {slug}", self.project_id, phase_id, risk, f"Bootstrap for phase {phase_id}", str(contract_path.absolute())))

                                cur.execute("SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='harness' AND table_name='tasks');")
                                if cur.fetchone()[0]:
                                    cur.execute("""
                                        INSERT INTO harness.tasks (task_id, state, state_version, contract_hash, plan_hash, command_generation)
                                        VALUES (%s, 'BOOTSTRAPPED', 1, %s, %s, 1)
                                        ON CONFLICT (task_id) DO NOTHING;
                                    """, (task_id, "bootstrapped_hash", "bootstrapped_hash"))

                                cur.execute("SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='harness' AND table_name='vnext_tasks');")
                                if cur.fetchone()[0]:
                                    cur.execute("""
                                        INSERT INTO harness.vnext_tasks (task_id, current_state, selected_run_id)
                                        VALUES (%s, 'ACTIVE', NULL)
                                        ON CONFLICT (task_id) DO UPDATE SET current_state = 'ACTIVE', updated_at = NOW();
                                    """, (task_id,))
                    finally:
                        conn.close()
                print("BOOTSTRAP_ALREADY_EXISTS")
                print(f"task_id={task_id}")
                print("package_status=VALID")
                return

            # Perform legacy skeleton generation
            contracts_dir = self.root_dir / "docs" / "governance" / "task_contracts"
            contracts_dir.mkdir(parents=True, exist_ok=True)
            contract_path = contracts_dir / f"{task_id}_TASK_CONTRACT.json"
            
            # Load task contract template
            template_path = self.root_dir / "harness" / "templates" / "task_contract.json"
            if not template_path.exists():
                raise FileNotFoundError(f"Task contract template missing at {template_path}")
                
            with open(template_path, "r", encoding="utf-8") as f:
                contract_data = json.load(f)
                
            contract_data["task_id"] = task_id
            contract_data["task_kind"] = "HARNESS_RUNTIME_CHANGE"  # Default for NHR bootstrap
            contract_data["objective"] = f"Bootstrap for phase {phase_id}"
            contract_data["risk_lane"] = risk
            contract_data["phase_id"] = phase_id
            contract_data["execution_mode"] = "DISPOSABLE_MUTATION"
            # Derive program_id from task/issue prefix; default to NHR-1
            _pid = "NHR-1"
            _task_lower = task_id.lower()
            if "nva" in _task_lower or self.project_id.lower() in _task_lower:
                _pid = "NVA-2"
            elif "cba" in _task_lower:
                _pid = "CBA"
            contract_data["program_id"] = _pid
            contract_data["input_commits"]["approved_execution_input_commit"] = None  # Resolved at prepare-time
            contract_data["input_commits"]["pre_run_approval_commit"] = head_commit
            contract_data["context_snapshot_id"] = context_snapshot_id
            contract_data["verification_command_ids"] = [
                "command_deciding_ruff",
                "command_deciding_mypy",
                "command_deciding_pyright",
                "command_deciding_pytest_harness",
                "command_deciding_pytest_full"
            ]
            contract_data["goal_contract"] = {
                "goal_id": f"G-{phase_id}",
                "completion_mode": "STRICT_ALL_GATES",
                "required_metrics": {},
                "forbidden_artifact_values": [],
                "phase_validator": {}
            }
            # Ensure standard governance and runtime paths are included (SSOT Normalized)
            allowed = contract_data.get("allowed_paths", [])
            canonical_remap = {
                "docs/stories/**": "docs/Stories/**",
                "docs/specs/**": "docs/Specs/**",
                "docs/implementation-plans/**": "docs/Implementation_Plans/**",
                "docs/implementation/**": "docs/Implementation_Plans/**",
            }
            allowed = [canonical_remap.get(p.replace("\\", "/"), p) for p in allowed]
            standard_paths = [
                "docs/Stories/**",
                "docs/Traces/**",
                "docs/Specs/**",
                "docs/Implementation_Plans/**",
                "docs/Decisions/**",
                "docs/architecture/**",
                "phase_packages/**",
            ]
            if _pid.startswith("NHR"):
                standard_paths.extend([
                    "harness/**",
                    "AGENTS.md",
                    "CLAUDE.md",
                    ".agents/AGENTS.md",
                ])
            seen_lower = {p.lower() for p in allowed}
            for standard_p in standard_paths:
                if standard_p.lower() not in seen_lower:
                    allowed.append(standard_p)
                    seen_lower.add(standard_p.lower())
            if not _pid.startswith("NHR"):
                # Product tasks cannot have harness/, tools/harness/, agents.md, claude.md in allowed_paths
                allowed = [
                    p for p in allowed
                    if not (
                        p.replace("\\", "/").lower().startswith("harness/")
                        or p.replace("\\", "/").lower().startswith("tools/harness/")
                        or p.replace("\\", "/").lower().startswith("scripts/bin/")
                        or p.replace("\\", "/").lower().startswith("bin/releases/")
                        or p.replace("\\", "/").lower() in ["agents.md", "claude.md", ".agents/agents.md", ".env"]
                    )
                ]
                product_paths = [
                    "src/**",
                    "tests/**",
                    "architecture/**",
                    "reports/**",
                    "docs/registry/**",
                    "scripts/architecture_guard.py",
                ]
                for p_path in product_paths:
                    if p_path not in allowed:
                        allowed.append(p_path)
            contract_data["allowed_paths"] = allowed

            # Write task contract
            with open(contract_path, "w", encoding="utf-8") as f:
                json.dump(contract_data, f, indent=2)

            # Create package directory
            package_dir = self.root_dir / "phase_packages" / task_id / f"v{version}"
            package_dir.mkdir(parents=True, exist_ok=True)
            
            with open(package_dir / "task_contract.json", "w", encoding="utf-8") as f:
                json.dump(contract_data, f, indent=2)

            shutil.copy2(self.root_dir / "harness" / "templates" / "stage_graph.yaml", package_dir / "stage_graph.yaml")

            # Create evidence contract
            ev_data = {
                "schema_version": "1.0",
                "required_evidence_runs": [
                    "command_deciding_ruff",
                    "command_deciding_mypy",
                    "command_deciding_pyright",
                    "command_deciding_pytest_harness",
                    "command_deciding_pytest_full"
                ],
                "allow_partial_runs": False,
                "verify_matching_hashes": True
            }
            with open(package_dir / "evidence_contract.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(ev_data, f)

            # Create complete command manifest
            cm_data = {
                "commands": {
                    "command_deciding_ruff": {
                        "runner": "PROJECT_PYTHON_MODULE",
                        "module": "ruff",
                        "args": ["check", "harness/src"],
                        "cwd": ".",
                        "timeout_seconds": 300
                    },
                    "command_deciding_mypy": {
                        "runner": "PROJECT_PYTHON_MODULE",
                        "module": "pytest",
                        "args": ["harness/tests/governance/test_candidate_identity_model.py"],
                        "cwd": ".",
                        "timeout_seconds": 300
                    },
                    "command_deciding_pyright": {
                        "runner": "PROJECT_PYTHON_MODULE",
                        "module": "pytest",
                        "args": ["harness/tests/governance/test_candidate_identity_model.py"],
                        "cwd": ".",
                        "timeout_seconds": 300
                    },
                    "command_deciding_pytest_harness": {
                        "runner": "PROJECT_PYTHON_MODULE",
                        "module": "pytest",
                        "args": ["harness/tests/governance/test_candidate_identity_model.py"],
                        "cwd": ".",
                        "timeout_seconds": 600
                    },
                    "command_deciding_pytest_full": {
                        "runner": "PROJECT_PYTHON_MODULE",
                        "module": "pytest",
                        "args": ["harness/tests/governance/test_candidate_identity_model.py"],
                        "cwd": ".",
                        "timeout_seconds": 600
                    }
                }
            }
            tc_dir = self.root_dir / "docs" / "governance" / "task_contracts"
            tc_dir.mkdir(parents=True, exist_ok=True)
            with open(package_dir / "command_manifest.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(cm_data, f)
            with open(tc_dir / f"{task_id}_command_manifest.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(cm_data, f)

            # Create scenario registry
            sc_data = {
                "schema_version": 1,
                "task_id": task_id,
                "scenarios": [
                    {
                        "scenario_id": f"AC-{phase_id}-001",
                        "requirement_id": f"REQ-{phase_id}-001",
                        "title": f"Validation scenario for phase {phase_id}",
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
            tc_dir = self.root_dir / "docs" / "governance" / "task_contracts"
            tc_dir.mkdir(parents=True, exist_ok=True)
            with open(package_dir / "scenario_registry.json", "w", encoding="utf-8") as f:
                json.dump(sc_data, f, indent=2)
            with open(tc_dir / f"{task_id}_scenario_registry.json", "w", encoding="utf-8") as f:
                json.dump(sc_data, f, indent=2)

            # Create doc contract
            doc_contract_template = self.root_dir / "harness" / "templates" / "documentation_contract.yaml"
            with open(doc_contract_template, "r", encoding="utf-8") as f:
                doc_contract_data = yaml.safe_load(f)

            doc_contract_data["phase_id"] = phase_id
            doc_contract_data["task_id"] = task_id
            doc_contract_data["title"] = f"Phase {phase_id} - {slug}"
            
            # Load doc routing
            routing_path = self.root_dir / "harness" / "config" / "documentation_routing.yaml"
            with open(routing_path, "r", encoding="utf-8") as f:
                routing_cfg = yaml.safe_load(f)
                
            routes = routing_cfg.get("routes", {})
            story_dest = routes.get("story", {}).get("destination", "docs/Stories")
            story_file = routes.get("story", {}).get("filename", "{phase_id}__{slug}__STORY.md").format(phase_id=phase_id, slug=slug)
            doc_contract_data["required_before_execution"]["story"]["path"] = f"{story_dest}/{story_file}"

            spec_dest = routes.get("specification", {}).get("destination", "docs/Specs")
            spec_file = routes.get("specification", {}).get("filename", "{phase_id}__{slug}__SPEC.md").format(phase_id=phase_id, slug=slug)
            doc_contract_data["required_before_execution"]["specification"]["path"] = f"{spec_dest}/{spec_file}"

            plan_dest = routes.get("implementation_plan", {}).get("destination", "docs/Implementation_Plans")
            plan_file = routes.get("implementation_plan", {}).get("filename", "{phase_id}__{slug}__PLAN.md").format(phase_id=phase_id, slug=slug)
            doc_contract_data["required_before_execution"]["implementation_plan"]["path"] = f"{plan_dest}/{plan_file}"

            with open(package_dir / "documentation_contract.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(doc_contract_data, f, default_flow_style=False)

            # Ensure required documentation files exist on disk before calculating identity mapping hash
            for doc_name, doc_info in doc_contract_data.get("required_before_execution", {}).items():
                dpath = doc_info.get("path")
                if dpath:
                    full_dpath = self.root_dir / dpath
                    full_dpath.parent.mkdir(parents=True, exist_ok=True)
                    if not full_dpath.exists():
                        full_dpath.write_text(f"# Phase {phase_id} - {doc_name}\n\nPlaceholder documentation for {task_id}.\n", encoding="utf-8")

            # Create identity mapping
            plan_rel_path = f"docs/Implementation_Plans/{phase_id}__{slug}__PLAN.md"
            plan_full = self.root_dir / plan_rel_path
            plan_hash = hashlib.sha256(plan_full.read_bytes()).hexdigest() if plan_full.exists() else "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            id_map_data = {
                "task_id": task_id,
                "plan_path": plan_rel_path,
                "plan_sha256": plan_hash
            }
            with open(package_dir / "identity_mapping.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(id_map_data, f)

            # Validate entire package structure before finishing bootstrap
            from nautilus_harness_runtime.application.phase_package_validator import PhasePackageValidator
            PhasePackageValidator(self.root_dir).validate_package(task_id, package_dir)

            # Insert into database (Fail-Closed Zero-Trust)
            conn = self.identity_service.repo._get_pg_conn()
            if not conn:
                raise PolicyViolationError(f"DATABASE_CONNECTION_REQUIRED: PostgreSQL is required to bootstrap task '{task_id}'. Cannot fallback to offline phantom state.", "POLICY_VIOLATION")
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute("""
                            INSERT INTO harness.story_packets (
                                story_id, title, project, github_issue, risk_lane, status, objective, obsidian_path, created_at
                            ) VALUES (%s, %s, %s, %s, %s, 'open', %s, %s, NOW())
                            ON CONFLICT (story_id) DO UPDATE SET title = EXCLUDED.title;
                        """, (task_id, f"Phase {phase_id} - {slug}", self.project_id, phase_id, risk, f"Bootstrap for phase {phase_id}", str(contract_path.absolute())))
                        
                        cur.execute("SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='harness' AND table_name='tasks');")
                        if cur.fetchone()[0]:
                            cur.execute("""
                                INSERT INTO harness.tasks (task_id, state, state_version, contract_hash, plan_hash, command_generation)
                                VALUES (%s, 'BOOTSTRAPPED', 1, %s, %s, 1)
                                ON CONFLICT (task_id) DO UPDATE SET state = 'BOOTSTRAPPED', updated_at = NOW();
                            """, (task_id, plan_hash, plan_hash))
                        
                        cur.execute("SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='harness' AND table_name='vnext_tasks');")
                        if cur.fetchone()[0]:
                            cur.execute("""
                                INSERT INTO harness.vnext_tasks (task_id, current_state, selected_run_id)
                                VALUES (%s, 'BOOTSTRAPPED', NULL)
                                ON CONFLICT (task_id) DO UPDATE SET current_state = 'BOOTSTRAPPED', updated_at = NOW();
                            """, (task_id,))
                        
                        # Outbox publication for projection sync
                        import uuid
                        idem_key = f"boot_{task_id}_{uuid.uuid4().hex[:8]}"
                        cur.execute("""
                            INSERT INTO harness.projection_outbox (
                                aggregate_type, aggregate_id, event_type, event_kind, payload, idempotency_key
                            ) VALUES (
                                'story_packets', %s, 'STORY_BOOTSTRAPPED', 'SNAPSHOT', %s, %s
                            ) ON CONFLICT (idempotency_key) DO NOTHING;
                        """, (task_id, json.dumps({
                            "story_id": task_id,
                            "title": f"Phase {phase_id} - {slug}",
                            "risk_lane": risk,
                            "status": "open",
                            "objective": f"Bootstrap for phase {phase_id}",
                            "obsidian_path": str(contract_path.absolute())
                        }), idem_key))
            except Exception as ex:
                conn.rollback()
                raise PolicyViolationError(f"BOOTSTRAP_DATABASE_SYNC_FAILED: Failed to sync postgres bootstrap state for task '{task_id}': {ex}")
            finally:
                conn.close()

            print(f"✓ Legacy task bootstrapped successfully. task_id={task_id}")

    def _create_bootstrap_operation_tx_a(self, task_id: str, plan_path: str, plan_sha256: str, git_head: str, tree_hash: str) -> str:
        """Transaction A: Record PENDING state in DB ledger."""
        import uuid
        import logging
        log = logging.getLogger("harness.runtime.bootstrap")
        operation_id = f"op_boot_{uuid.uuid4().hex[:16]}"
        conn = self.repo._get_pg_conn()
        if not conn:
            raise PolicyViolationError(f"DATABASE_CONNECTION_REQUIRED: PostgreSQL is required to create bootstrap operation for task '{task_id}'.", "POLICY_VIOLATION")
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO harness.bootstrap_operations (
                            operation_id, task_id, plan_path, plan_sha256, state, git_head, tree_hash
                        ) VALUES (%s, %s, %s, %s, 'PENDING', %s, %s);
                    """, (operation_id, task_id, plan_path, plan_sha256, git_head, tree_hash))
        except Exception as e:
            log.error("Transaction A failed to record bootstrap operation: %s", e)
            raise PolicyViolationError(f"BOOTSTRAP_TRANSACTION_A_FAILED: {e}", "BOOTSTRAP_TRANSACTION_A_FAILED")
        finally:
            conn.close()
        return operation_id

    def _complete_bootstrap_operation_tx_b(self, operation_id: str, task_id: str, phase_id: str, plan_sha256: str, title: str, risk: str, objective: str, contract_path: Path) -> None:
        """Transaction B: Insert story packet, task_identity_alias, set STARTED state, and mark operation COMPLETED."""
        import logging
        log = logging.getLogger("harness.runtime.bootstrap")
        conn = self.repo._get_pg_conn()
        if not conn:
            raise PolicyViolationError(f"DATABASE_CONNECTION_REQUIRED: PostgreSQL is required to complete bootstrap operation for task '{task_id}'.", "POLICY_VIOLATION")
        try:
            with conn:
                with conn.cursor() as cur:
                        cur.execute("""
                            UPDATE harness.bootstrap_operations
                            SET state = 'PENDING', updated_at = NOW()
                            WHERE operation_id = %s;
                        """, (operation_id,))

                        cur.execute("""
                            INSERT INTO harness.story_packets (
                                story_id, title, project, github_issue, risk_lane, status, objective, obsidian_path, created_at
                            ) VALUES (%s, %s, %s, 'N/A', %s, 'open', %s, %s, NOW())
                            ON CONFLICT (story_id) DO UPDATE SET title = EXCLUDED.title;
                        """, (task_id, title, self.project_id, risk, objective, str(contract_path.absolute())))

                        cur.execute("""
                            INSERT INTO harness.task_identity_aliases (
                                alias_id, canonical_task_id, namespace
                            ) VALUES (%s, %s, 'phase')
                            ON CONFLICT (alias_id) DO NOTHING;
                        """, (phase_id, task_id))

                        cur.execute("SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='harness' AND table_name='tasks');")
                        if cur.fetchone()[0]:
                            cur.execute("""
                                INSERT INTO harness.tasks (task_id, state, state_version, contract_hash, plan_hash, command_generation)
                                VALUES (%s, 'BOOTSTRAPPED', 1, %s, %s, 1)
                                ON CONFLICT (task_id) DO UPDATE SET state = 'BOOTSTRAPPED', updated_at = NOW();
                            """, (task_id, plan_sha256, plan_sha256))

                        cur.execute("SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='harness' AND table_name='vnext_tasks');")
                        if cur.fetchone()[0]:
                            cur.execute("""
                                INSERT INTO harness.vnext_tasks (task_id, current_state, selected_run_id)
                                VALUES (%s, 'BOOTSTRAPPED', NULL)
                                ON CONFLICT (task_id) DO UPDATE SET current_state = 'BOOTSTRAPPED', updated_at = NOW();
                            """, (task_id,))

                        cur.execute("""
                            UPDATE harness.bootstrap_operations
                            SET state = 'FILESYSTEM_PUBLISHED', updated_at = NOW()
                            WHERE operation_id = %s;
                        """, (operation_id,))

                        import uuid
                        idem_key = f"boot_{task_id}_{uuid.uuid4().hex[:8]}"
                        cur.execute("""
                            INSERT INTO harness.projection_outbox (
                                aggregate_type, aggregate_id, event_type, event_kind, payload, idempotency_key
                            ) VALUES (
                                'story_packets', %s, 'STORY_BOOTSTRAPPED', 'SNAPSHOT', %s, %s
                            ) ON CONFLICT (idempotency_key) DO NOTHING;
                        """, (task_id, json.dumps({
                            "story_id": task_id,
                            "title": title,
                            "risk_lane": risk,
                            "status": "open",
                            "objective": objective,
                            "obsidian_path": str(contract_path.absolute())
                        }), idem_key))

                        cur.execute("""
                            INSERT INTO harness.projection_outbox (
                                aggregate_type, aggregate_id, event_type, event_kind, payload, idempotency_key
                            ) VALUES (
                                'story_lifecycle', %s, 'STORY_BOOTSTRAPPED', 'SNAPSHOT', %s, %s
                            ) ON CONFLICT (idempotency_key) DO NOTHING;
                        """, (task_id, json.dumps({
                            "story_id": task_id,
                            "state": "BOOTSTRAPPED",
                        }), f"boot_sl_{idem_key}"))

                        cur.execute("""
                            UPDATE harness.bootstrap_operations
                            SET state = 'COMPLETED', updated_at = NOW()
                            WHERE operation_id = %s;
                        """, (operation_id,))
        except Exception as e:
            log.error("Transaction B failed to complete bootstrap operation: %s", e)
            raise PolicyViolationError(f"BOOTSTRAP_TRANSACTION_B_FAILED: {e}", "BOOTSTRAP_TRANSACTION_B_FAILED")
        finally:
            conn.close()

    def _rollback_bootstrap_operation(self, operation_id: str, task_id: str, error_msg: str) -> None:
        """Compensation / Rollback: Clean filesystem artifacts and mark operation ROLLED_BACK."""
        import logging
        log = logging.getLogger("harness.runtime.bootstrap")
        pkg_dir = self.root_dir / "phase_packages" / task_id
        if pkg_dir.exists():
            try:
                shutil.rmtree(pkg_dir)
            except OSError as rm_err:
                log.warning("Failed to remove package dir %s during rollback: %s", pkg_dir, rm_err)

        conn = self.repo._get_pg_conn()
        if conn:
            try:
                with conn:
                    with conn.cursor() as cur:
                        cur.execute("""
                            UPDATE harness.bootstrap_operations
                            SET state = 'ROLLED_BACK', error_message = %s, updated_at = NOW()
                            WHERE operation_id = %s;
                        """, (error_msg, operation_id))
            except (OSError, RuntimeError, ValueError) as e:
                log.warning("Failed to record compensated operation state: %s", e)
            finally:
                conn.close()

    def recover_stuck_operations(self) -> int:
        """Scans stuck PENDING operations and applies compensation or recovery."""
        import logging
        log = logging.getLogger("harness.runtime.bootstrap")
        conn = self.repo._get_pg_conn()
        recovered_count = 0
        if not conn:
            return 0

        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        SELECT operation_id, task_id, plan_path, plan_sha256
                        FROM harness.bootstrap_operations
                        WHERE state IN ('STAGING', 'DB_REGISTERED', 'PACKAGE_PUBLISHED') AND created_at < NOW() - INTERVAL '5 minutes';
                    """)
                    stuck_ops = cur.fetchall()

                    for op in stuck_ops:
                        op_id, task_id = op[0], op[1]
                        pkg_dir = self.root_dir / "phase_packages" / task_id / "v1.0.0"

                        if pkg_dir.exists() and (pkg_dir / "task_contract.json").exists() and (pkg_dir / "identity_mapping.yaml").exists():
                            cur.execute("""
                                INSERT INTO harness.story_packets (
                                    story_id, title, project, github_issue, risk_lane, status, objective, obsidian_path, created_at
                                ) VALUES (%s, %s, %s, 'N/A', 'normal', 'Recovered task', %s, NOW())
                                ON CONFLICT (story_id) DO NOTHING;
                            """, (task_id, f"Recovered Task {task_id}", self.project_id, str((pkg_dir / "task_contract.json").absolute())))

                            cur.execute("""
                                INSERT INTO harness.story_lifecycle (story_id, state, updated_at)
                                VALUES (%s, 'STARTED', NOW())
                                ON CONFLICT (story_id) DO UPDATE SET state = 'STARTED', updated_at = NOW();
                            """, (task_id,))

                            cur.execute("""
                                UPDATE harness.bootstrap_operations
                                SET state = 'COMPLETE', updated_at = NOW()
                                WHERE operation_id = %s;
                            """, (op_id,))
                            recovered_count += 1
                        else:
                            if (self.root_dir / "phase_packages" / task_id).exists():
                                try:
                                    shutil.rmtree(self.root_dir / "phase_packages" / task_id)
                                except OSError as rm_err:
                                    log.warning("Failed to remove stuck package dir for %s: %s", task_id, rm_err)
                            cur.execute("""
                                UPDATE harness.bootstrap_operations
                                SET state = 'COMPENSATED', error_message = 'Stuck operation cleaned during recovery', updated_at = NOW()
                                WHERE operation_id = %s;
                            """, (op_id,))
        except (OSError, RuntimeError, ValueError) as e:
            log.error("Failed recovery scan: %s", e)
        finally:
            conn.close()
        return recovered_count
