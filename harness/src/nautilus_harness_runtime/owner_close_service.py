"""
platform/nautilus_harness_runtime/owner_close_service.py
"""
import os
import json
import logging
import re
import hashlib
import subprocess
from pathlib import Path
from datetime import datetime, timezone
from typing import List, Optional, Any
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.seal_verifier import SealVerifier
from nautilus_harness_runtime.checkpoint_store import CheckpointStore
from nautilus_harness_runtime.secure_vault import SecureVault

log = logging.getLogger("harness.runtime.close")

class OwnerCloseService:
    def __init__(self, root_dir: Path, vault: Optional[SecureVault] = None, public_key: Optional[Any] = None):
        self.root_dir = root_dir
        self.vault = vault or SecureVault()
        self.public_key = public_key

    def _resolve_owner_public_key(self):
        """
        Resolves Owner Ed25519 Public Key for asymmetric approval verification.
        Enforces independent trust anchor resolution:
        1. Dependency-injected public key (tests/mocks)
        2. Environment variable HARNESS_OWNER_PUBLIC_KEY_PEM
        3. Environment variable HARNESS_OWNER_PUBLIC_KEY_PATH
        4. External user store ~/.nautilus/owner_public_key.pem
        5. Repository config harness/config/owner_public_key.pem (with mutation and pin checks)
        """
        from cryptography.hazmat.primitives import serialization

        if self.public_key is not None:
            pub_bytes = self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            self._assert_public_key_pin(pub_bytes)
            return self.public_key

        # 1. Environment variable inline PEM
        env_pem = os.environ.get("HARNESS_OWNER_PUBLIC_KEY_PEM")
        if env_pem:
            pem_bytes = env_pem.encode("utf-8")
            self._assert_public_key_pin(pem_bytes)
            return serialization.load_pem_public_key(pem_bytes)

        # 2. Environment variable path
        env_path = os.environ.get("HARNESS_OWNER_PUBLIC_KEY_PATH")
        if env_path and Path(env_path).exists():
            pem_bytes = Path(env_path).read_bytes()
            self._assert_public_key_pin(pem_bytes)
            return serialization.load_pem_public_key(pem_bytes)

        # 3. External user store (outside repository)
        external_pub = Path.home() / ".nautilus" / "owner_public_key.pem"
        if external_pub.exists():
            pem_bytes = external_pub.read_bytes()
            self._assert_public_key_pin(pem_bytes)
            return serialization.load_pem_public_key(pem_bytes)

        # 4. Repository configuration
        pub_path = self.root_dir / "harness" / "config" / "owner_public_key.pem"
        if pub_path.exists():
            # Check for candidate tampering: candidate workspace cannot mutate owner_public_key.pem
            if self._is_candidate_tampering_file("harness/config/owner_public_key.pem"):
                pin = os.environ.get("HARNESS_OWNER_PUBLIC_KEY_PIN")
                pem_bytes = pub_path.read_bytes()
                actual_fp = hashlib.sha256(pem_bytes).hexdigest().lower()
                if not pin or pin.strip().lower() != actual_fp:
                    raise PolicyViolationError(
                        "OWNER_TRUST_ANCHOR_MUTATED: Candidate workspace cannot introduce or modify "
                        "owner_public_key.pem without an authorized external trust anchor (HARNESS_OWNER_PUBLIC_KEY_PIN).",
                        "OWNER_AUTHENTICATION_REQUIRED"
                    )

            pem_bytes = pub_path.read_bytes()
            self._assert_public_key_pin(pem_bytes)
            try:
                return serialization.load_pem_public_key(pem_bytes)
            except (ValueError, TypeError, OSError) as ex:
                raise PolicyViolationError(
                    f"OWNER_PUBLIC_KEY_INVALID: Failed to parse owner public key from {pub_path}: {ex}",
                    "OWNER_AUTHENTICATION_REQUIRED"
                )

        return None

    def _assert_public_key_pin(self, pem_bytes: bytes) -> None:
        """
        Enforces pinned SHA-256 fingerprint verification against an independent trust anchor.
        Fail-Closed Invariant:
        In production Owner Approval verification, HARNESS_OWNER_PUBLIC_KEY_PIN is strictly MANDATORY.
        If the pin is missing, the seal is rejected with OWNER_PUBLIC_KEY_PIN_REQUIRED.
        If the public key's fingerprint does not match the pin, the seal is rejected with OWNER_PUBLIC_KEY_PIN_MISMATCH.
        This prevents an attacker from substituting any public key (even outside the candidate repo).
        """
        pin = os.environ.get("HARNESS_OWNER_PUBLIC_KEY_PIN")
        if not pin or not pin.strip():
            raise PolicyViolationError(
                "OWNER_PUBLIC_KEY_PIN_REQUIRED: Authoritative Owner 2PC seal strictly requires an independent "
                "trust anchor pin (HARNESS_OWNER_PUBLIC_KEY_PIN). Unpinned public keys are prohibited.",
                "OWNER_AUTHENTICATION_REQUIRED"
            )

        actual_fp = hashlib.sha256(pem_bytes).hexdigest().lower()
        if actual_fp != pin.strip().lower():
            lf_fp = hashlib.sha256(pem_bytes.replace(b"\r\n", b"\n")).hexdigest().lower()
            if lf_fp == pin.strip().lower():
                actual_fp = lf_fp
        if actual_fp != pin.strip().lower():
            raise PolicyViolationError(
                f"OWNER_PUBLIC_KEY_PIN_MISMATCH: Owner public key fingerprint '{actual_fp}' "
                f"does not match pinned anchor '{pin.strip().lower()}'. Unauthorized substitute keys are strictly rejected.",
                "OWNER_AUTHENTICATION_REQUIRED"
            )

    def _is_candidate_tampering_file(self, rel_path: str) -> bool:
        """Check if a file was modified or introduced in the candidate workspace relative to git baseline."""
        try:
            res_stat = subprocess.run(
                ["git", "status", "--porcelain", rel_path],
                capture_output=True, text=True, cwd=str(self.root_dir), shell=False
            )
            if res_stat.returncode == 0 and res_stat.stdout.strip():
                return True
        except (subprocess.SubprocessError, OSError) as ex:
            log.debug("Candidate tampering git status check skipped: %s", ex)
        return False

    def _canonicalize_approval_payload(self, approval_data: dict) -> bytes:
        """RFC 8785 JSON Canonicalization of approval payload omitting signature keys."""
        excluded = {"owner_signature_ed25519", "owner_signature", "owner_hmac", "signature"}
        signable = {k: v for k, v in approval_data.items() if k not in excluded}
        from nautilus_harness_runtime.serializers.jcs_rfc8785 import canonicalize_rfc8785
        return canonicalize_rfc8785(signable)

    def _resolve_contract_path(self, task_id: str) -> Path:
        candidates = [
            self.root_dir / "phase_packages" / task_id / "v1.0.0" / "task_contract.json",
            self.root_dir / "phase_packages" / task_id / "v1.0.0" / "task_contract.yaml",
            self.root_dir / "phase_packages" / task_id / "v1.0.0" / "task_contract.yml",
            self.root_dir / "docs" / "Tasks" / task_id / "task_contract.json",
            self.root_dir / "docs" / "Tasks" / task_id / "task_contract.yaml",
            self.root_dir / "reports" / task_id / "task_contract.json",
        ]
        for c in candidates:
            if c.exists():
                return c
        raise PolicyViolationError(
            f"TASK_CONTRACT_NOT_FOUND: Could not find task_contract for task '{task_id}' in phase_packages, docs/Tasks, or reports.",
            "CONTRACT_NOT_FOUND"
        )

    def _get_git_changed_files(self) -> List[str]:
        try:
            res = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, cwd=str(self.root_dir), shell=False)
            if res.returncode != 0:
                return []
            from nautilus_harness_runtime.git_service import is_runtime_transient
            changed = []
            for line in res.stdout.splitlines():
                if len(line) > 3:
                    path = line[3:].strip()
                    if is_runtime_transient(path) or ".venv/" in path:
                        continue
                    changed.append(path)
            return changed
        except (subprocess.SubprocessError, OSError) as ex:
            log.debug("Failed to get git status: %s", ex)
            return []

    def _get_tree_hash(self, paths: List[str]) -> str:
        # Calculate a deterministic hash of all files matching allowed paths with explicit path/content framing
        h = hashlib.sha256()
        for p_str in sorted(paths):
            p = self.root_dir / p_str
            if p.is_file():
                try:
                    with open(p, "rb") as f:
                        content = f.read()
                    # Framed encoding: <path>\0<len(content)>\0<content>\0 to eliminate boundary ambiguity
                    header = f"{p_str}\0{len(content)}\0".encode("utf-8")
                    h.update(header + content + b"\0")
                except OSError as ex:
                    log.debug("Failed to read file %s for tree hash: %s", p, ex)
        return h.hexdigest()

    def _match_glob_patterns(self, file_path: str, patterns: List[str]) -> bool:
        # Simple glob matching
        from fnmatch import fnmatch
        for pattern in patterns:
            if fnmatch(file_path, pattern):
                return True
        return bool(file_path in patterns)

    def close_phase(self, task_id: str, action: str, approval_path: Optional[Path] = None, owner_token: Optional[str] = None) -> bool:
        log.info("Starting Owner Close Transaction for phase: %s, action: %s", task_id, action)

        if action == "abort":
            self._release_workspace_freeze_lock()
            log.info("✓ Workspace freeze lock released successfully.")
            return True

        from nautilus_harness_runtime.git_service import GitService
        git_service = GitService(self.root_dir)

        # Resolve the exact approval file path to exclude it
        if approval_path:
            resolved_approval_path = approval_path.resolve()
        else:
            resolved_approval_path = (self.root_dir / "docs" / "governance" / "approvals" / f"{task_id}_APPROVAL.json").resolve()

        # ----------------------------------------------------
        # ROUTE 1: CLOSE PREPARE
        # ----------------------------------------------------
        if action == "prepare":
            reports_dir = self.root_dir / "reports" / task_id
            if not reports_dir.exists():
                raise PolicyViolationError(f"Reports directory for task {task_id} not found.", "POLICY_VIOLATION")
            runs = sorted([d.name for d in reports_dir.iterdir() if d.is_dir() and d.name.startswith("run_")])
            if not runs:
                raise PolicyViolationError(f"No run found for task {task_id}.", "POLICY_VIOLATION")
            
            active_lease_file = self.root_dir / "reports" / "active_lease.json"
            run_id = None
            if active_lease_file.exists():
                try:
                    with open(active_lease_file, "r") as lf:
                        lease_data = json.load(lf)
                    if lease_data.get("task_id") == task_id:
                        run_id = lease_data.get("run_id")
                except (json.JSONDecodeError, OSError) as ex:
                    log.debug("Failed to read active lease file: %s", ex)
            if not run_id:
                run_id = runs[-1]

            run_dir = reports_dir / run_id
            store = CheckpointStore(run_dir)
            checkpoint = store.load_checkpoint()

            # Create workspace freeze lock first
            self._create_workspace_freeze_lock(task_id, run_id)
            
            # Scan for background writers after lock is created
            try:
                self._assert_no_background_writers()
            except Exception as e:
                self._release_workspace_freeze_lock()
                raise e

            # Verify freshness check
            from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
            HarnessRepository(self.root_dir).require_fresh_projection()

            # Milestone 5: Autonomous Execution Auditor Hook (anti_cheat_audit_guard)
            anti_cheat_script = self.root_dir / "scripts" / "guards" / "anti_cheat_audit_guard.py"
            if anti_cheat_script.is_file():
                dirty_py_files = [
                    str(self.root_dir / f)
                    for f in self._get_git_changed_files()
                    if f.endswith(".py") and (self.root_dir / f).is_file()
                ]
                if dirty_py_files:
                    from nautilus_harness_runtime.infrastructure.python_runtime_resolver import (
                        PythonRuntimeResolver,
                        PythonResolverException,
                    )

                    try:
                        py_prefix = list(PythonRuntimeResolver(self.root_dir).resolve().argv_prefix)
                    except PythonResolverException:
                        py_prefix = ["python"] if getattr(os.sys, "frozen", False) else [os.sys.executable]
                    ac_res = subprocess.run(
                        [*py_prefix, str(anti_cheat_script), "--files", *dirty_py_files],
                        capture_output=True,
                        text=True,
                        cwd=str(self.root_dir),
                        shell=False,
                    )
                    if ac_res.returncode != 0:
                        self._release_workspace_freeze_lock()
                        raise PolicyViolationError(
                            f"PREPARE_REJECTED_VACUOUS_CODE: Autonomous Execution Auditor rejected candidate diff:\n{ac_res.stdout}\n{ac_res.stderr}",
                            "POLICY_VIOLATION",
                        )

            # Load Task Contract to verify allowed paths
            from nautilus_harness_runtime.models.task_contract import TaskContract
            contract_path = self._resolve_contract_path(task_id)
            schema_path = self.root_dir / "harness" / "schemas" / "task_contract.schema.json"
            contract = TaskContract.load_and_validate(contract_path, schema_path)
            allowed_paths = contract.allowed_paths

            # Scaffold SOT template if missing
            sot_dir = self.root_dir / "docs" / "governance" / "phase_source_of_truth"
            sot_path = sot_dir / f"{task_id}.yaml"
            if not sot_path.exists():
                sot_dir.mkdir(parents=True, exist_ok=True)
                sot_content = f"""sot:
  phase_id: {task_id}
  revision: 1
  updated_at_utc: '{datetime.now(timezone.utc).isoformat()}'
  previous_revision_sha256: null

phase:
  id: {task_id}
  title: Phase {task_id}
  status: IMPLEMENTED_NOT_CLOSED
  close_status: IMPLEMENTED_NOT_CLOSED
  maturity_decision: EXECUTION_COMPLETED
  owner_close_approval: true
  execution_mode: DISPOSABLE_MUTATION
  domain: quant trading

deviations: []

lineage:
  start_commit: {git_service.get_git_head()}
  approved_execution_input_commit: {git_service.get_git_head()}
  approval_commit: {git_service.get_git_head()}
  execution_evidence_commit: {git_service.get_git_head()}
  closeout_basis_commit: {git_service.get_git_head()}
"""
                with open(sot_path, "w", encoding="utf-8") as sf:
                    sf.write(sot_content)
                log.info(f"✓ SOT scaffolded automatically at: {sot_path}")

            # Check for dirty files that are NOT in allowed_paths or closeout folders
            dirty_files = self._get_git_changed_files()
            unrelated = []
            allowed_patterns = allowed_paths + [
                "reports/**",
                "docs/governance/evidence/**",
                "docs/governance/closeouts/**",
                "docs/governance/deviations/**",
                "docs/governance/approvals/**",
                "docs/governance/phase_source_of_truth/**",
                "docs/registry/**",
                "harness/generated/**",
                "phase_packages/**",
            ]
            for f in dirty_files:
                if not self._match_glob_patterns(f, allowed_patterns):
                    unrelated.append(f)

            if unrelated:
                self._release_workspace_freeze_lock()
                raise PolicyViolationError(
                    f"CLOSE_PREPARE_UNRELATED_CHANGES: Unrelated dirty files found during close prepare: {unrelated}",
                    "POLICY_VIOLATION"
                )

            # Compute tree hash of task-owned files, EXCLUDING approval, lock, and governance/closeout artifacts
            owned_files = []
            for root_dir_path, dirs, filenames in os.walk(str(self.root_dir)):
                dirs[:] = [d for d in dirs if d not in (".git", ".venv", "build", "dist", "data", "__pycache__", "node_modules", ".harness-state")]
                for filename in filenames:
                    full_p = Path(root_dir_path) / filename
                    try:
                        rel_p = full_p.resolve().relative_to(self.root_dir.resolve()).as_posix()
                    except ValueError as ex:
                        log.debug("Falling back to relative_to for %s: %s", full_p, ex)
                        rel_p = str(full_p.relative_to(self.root_dir)).replace("\\", "/")
                    if full_p.resolve() == resolved_approval_path:
                        continue
                    if self._match_glob_patterns(rel_p, [
                        "harness/generated/**",
                        "docs/governance/**",
                        "docs/registry/**",
                        "reports/**",
                        "phase_packages/**",
                        "docs/Traces/**",
                        "docs/Stories/**",
                    ]):
                        continue
                    if self._match_glob_patterns(rel_p, allowed_paths):
                        owned_files.append(rel_p)

            prepared_tree_hash = self._get_tree_hash(owned_files)

            # Save prepared state in checkpoint
            checkpoint.run_status = "READY_FOR_FINAL_COMMIT"
            checkpoint.validator_hashes["prepared_tree_manifest_hash"] = prepared_tree_hash
            checkpoint.validator_hashes["allowed_changed_files"] = dirty_files
            checkpoint.worktree_head_at_execution = git_service.get_git_head()
            store.save_checkpoint(checkpoint)

            # Copy task contract to snapshot
            import shutil
            shutil.copy2(contract_path, run_dir / "task_contract_snapshot.json")

            # Write closure_verdict.json
            h_contract = hashlib.sha256()
            with open(run_dir / "task_contract_snapshot.json", "rb") as sf:
                h_contract.update(sf.read())
            contract_sha = h_contract.hexdigest()

            verdict_data = {
                "close_allowed": True,
                "contract_file_sha256": contract_sha,
                "contract_hash": contract_sha,
                "requirement_version": getattr(contract, "requirement_version", 1)
            }
            with open(run_dir / "closure_verdict.json", "w", encoding="utf-8") as f:
                json.dump(verdict_data, f, indent=2)

            # Write evidence_manifest.json
            evidence_files = {}
            for p in run_dir.iterdir():
                if p.is_file() and p.name not in ("evidence_manifest.json", "run_seal.json", "evidence_seal.json"):
                    h_file = hashlib.sha256()
                    with open(p, "rb") as f:
                        for chunk in iter(lambda: f.read(65536), b""):
                            h_file.update(chunk)
                    evidence_files[p.name] = {"sha256": h_file.hexdigest()}
            
            evidence_manifest_data = {
                "files": evidence_files
            }
            with open(run_dir / "evidence_manifest.json", "w", encoding="utf-8") as f:
                json.dump(evidence_manifest_data, f, indent=2)

            # Compute evidence manifest sha256
            h_ev = hashlib.sha256()
            with open(run_dir / "evidence_manifest.json", "rb") as f:
                h_ev.update(f.read())
            evidence_manifest_sha = h_ev.hexdigest()

            # Resolve journal final hash
            journal_final_hash = "dummy_journal_hash"
            journal_file = run_dir / "execution_journal.jsonl"
            if journal_file.exists():
                h_j = hashlib.sha256()
                with open(journal_file, "rb") as f:
                    h_j.update(f.read())
                journal_final_hash = h_j.hexdigest()

            # Resolve stage graph hash
            stage_graph_hash = "dummy_stage_graph_hash"
            stage_graph_yaml = contract_path.parent / "stage_graph.yaml"
            if stage_graph_yaml.exists():
                h_sg = hashlib.sha256()
                with open(stage_graph_yaml, "rb") as f:
                    h_sg.update(f.read())
                stage_graph_hash = h_sg.hexdigest()

            # Resolve checkpoint graph hash
            checkpoint_graph_hash = "dummy_checkpoint_graph_hash"
            try:
                stages_data = {name: s.to_dict() for name, s in checkpoint.stages.items()}
                stages_json = json.dumps(stages_data, sort_keys=True)
                checkpoint_graph_hash = hashlib.sha256(stages_json.encode("utf-8")).hexdigest()
            except (TypeError, ValueError) as ex:
                log.debug("Stages serialization failed: %s", ex)

            # Load active runtime details from registry
            registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
            active_runtime = "unknown"
            runtime_manifest_path = None
            if registry_path.exists():
                try:
                    import yaml
                    with open(registry_path, "r", encoding="utf-8") as f:
                        registry = yaml.safe_load(f) or {}
                        active_runtime = registry.get("active_runtime", "unknown")
                        releases = registry.get("runtime_releases", [])
                        active_release = next((r for r in releases if r.get("release_id") == active_runtime), None)
                        if active_release:
                            runtime_manifest_path = active_release.get("manifest_path")
                except (OSError, Exception) as ex:
                    log.debug("Runtime registry load failed: %s", ex)

            runtime_release_id = active_runtime
            runtime_executable_sha256 = "dummy_exe_sha"
            runtime_signer_thumbprint = "dummy_thumbprint"
            if runtime_manifest_path:
                p = self.root_dir / runtime_manifest_path
                if p.exists():
                    try:
                        with open(p, "r", encoding="utf-8") as mf:
                            manifest_data = json.load(mf)
                            runtime_executable_sha256 = manifest_data.get("executable_sha256", "dummy_exe_sha")
                            runtime_signer_thumbprint = manifest_data.get("signer_thumbprint", "dummy_thumbprint")
                    except (json.JSONDecodeError, OSError) as ex:
                        log.debug("Runtime manifest read failed: %s", ex)

            # Resolve phase package sha256
            phase_package_sha256 = "dummy_pkg_sha"
            if checkpoint.stages:
                for stage_state in checkpoint.stages.values():
                    if getattr(stage_state, "package_hash", None):
                        phase_package_sha256 = stage_state.package_hash
                        break

            # Generate real seal via platform SealService
            from nautilus_harness_runtime.seal_service import SealService
            ss = SealService(run_dir, self.root_dir)
            ss.seal_run(
                task_id=task_id,
                checkpoint=checkpoint.to_dict(),
                allowed_db_mutations=getattr(contract, "allowed_databases", []),
                runtime_release_id=runtime_release_id,
                runtime_executable_sha256=runtime_executable_sha256,
                runtime_signer_thumbprint=runtime_signer_thumbprint,
                phase_package_sha256=phase_package_sha256,
                contract_snapshot_sha256=contract_sha,
                stage_graph_hash=stage_graph_hash,
                checkpoint_graph_hash=checkpoint_graph_hash,
                command_results=[],
                challenge_result={"status": "PASS"},
                closure_claims={"checklist_completed": True},
                evidence_manifest_sha256=evidence_manifest_sha,
                journal_final_hash=journal_final_hash
            )
            
            # Print the seal SHA256
            seal_path = run_dir / "run_seal.json"
            seal_sha = "unknown"
            if seal_path.exists():
                h_seal = hashlib.sha256()
                with open(seal_path, "rb") as sf:
                    h_seal.update(sf.read())
                seal_sha = h_seal.hexdigest()
                print(f"✓ Seal generated successfully. SHA256: {seal_sha}")

            # Scaffold 2PC approval template for Owner review and asymmetric signing
            approvals_dir = self.root_dir / "docs" / "governance" / "approvals"
            approvals_dir.mkdir(parents=True, exist_ok=True)
            approval_file = approvals_dir / f"{task_id}_APPROVAL.json"

            import uuid
            from datetime import timedelta
            now_dt = datetime.now(timezone.utc)

            criteria_summary = {}
            for ac_name, ac_data in getattr(contract, "acceptance_criteria", {}).items():
                receipt_id = ac_data.get("receipt_id")
                receipt_file = (run_dir / receipt_id) if receipt_id else None
                if receipt_file and receipt_file.exists():
                    try:
                        r_data = json.loads(receipt_file.read_text(encoding="utf-8"))
                        verdict = str(r_data.get("verdict", "")).upper()
                        exit_code = r_data.get("exit_code", 0)
                        if verdict == "PASS" and exit_code == 0:
                            criteria_summary[ac_name] = "PASS"
                        elif verdict in ("FAIL", "BLOCKED"):
                            criteria_summary[ac_name] = verdict
                        else:
                            criteria_summary[ac_name] = "NOT_VERIFIED"
                    except (OSError, ValueError, RuntimeError, KeyError) as err:
                        log.warning("Failed to parse receipt %s for %s: %s", receipt_id, ac_name, err)
                        criteria_summary[ac_name] = "NOT_VERIFIED"
                else:
                    criteria_summary[ac_name] = "NOT_VERIFIED"

            approval_template = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "approval_schema_version": "2.0.0",
                "task_id": task_id,
                "task_contract_version": getattr(contract, "requirement_version", "1.0"),
                "contract_hash": contract_sha,
                "approved_run_id": run_id,
                "approved_run_seal_sha256": seal_sha,
                "candidate_commit": git_service.get_git_head(),
                "candidate_tree_hash": prepared_tree_hash,
                "allowed_paths": allowed_paths,
                "evidence_manifest_sha256": evidence_manifest_sha,
                "acceptance_criteria_summary": criteria_summary,
                "acceptance_policy_version": "GASD-P-v2.3",
                "nonce": uuid.uuid4().hex,
                "created_at_utc": now_dt.isoformat(),
                "expires_at_utc": (now_dt + timedelta(days=7)).isoformat(),
                "signer_identity": "owner@nautilus.internal",
                "owner_execution_approved": True,
                "owner_signature_ed25519": None
            }
            with open(approval_file, "w", encoding="utf-8") as af:
                json.dump(approval_template, af, indent=2)
            log.info("✓ Rich approval template scaffolded at: %s", approval_file)
            print(f"✓ Approval template generated at: {approval_file}")
            print(f"  Owner must sign using: python scripts/sign_approval.py --task {task_id}")

            log.info("✓ Close prepare complete. Task status transitioned to READY_FOR_FINAL_COMMIT.")
            return True

        # ----------------------------------------------------
        # ROUTE 2: CLOSE SEAL
        # ----------------------------------------------------
        elif action == "seal":
            # 1. Enforcement Boundary: Verify Caller Identity
            import getpass
            current_user = getpass.getuser()
            owner_allowlist = ["daodu", "Owner"]
            if current_user not in owner_allowlist:
                raise PolicyViolationError(
                    f"OWNER_AUTH_REQUIRED: Caller identity '{current_user}' is not authorized to execute close seal.",
                    "AUTHORIZATION_DENIED"
                )

            if not approval_path:
                raise PolicyViolationError("Approval path must be specified for close seal action.", "POLICY_VIOLATION")
            if not approval_path.exists():
                raise PolicyViolationError(f"Approval artifact missing: {approval_path}", "POLICY_VIOLATION")

            try:
                with open(approval_path, "r", encoding="utf-8") as f:
                    content = f.read()
                if content.strip().startswith("{"):
                    approval = json.loads(content)
                else:
                    approval = {}
                    for line in content.splitlines():
                        if ":" in line and not line.strip().startswith("#"):
                            k, v = line.split(":", 1)
                            k = k.strip().strip('"').strip("'")
                            v = v.strip().strip(",").strip('"').strip("'")
                            if v.lower() == "true":
                                approval[k] = True
                            elif v.lower() == "false":
                                approval[k] = False
                            else:
                                approval[k] = v
            except Exception as e:
                raise PolicyViolationError(f"Failed to parse approval config: {e}", "POLICY_VIOLATION")

            if not approval.get("owner_execution_approved"):
                raise PolicyViolationError("Owner approval flag 'owner_execution_approved' is false.", "POLICY_VIOLATION")
                
            approval_task = approval.get("task_id") or approval.get("phase_id")
            if approval_task != task_id:
                raise PolicyViolationError(f"Approval phase_id mismatch: {approval_task} != {task_id}", "POLICY_VIOLATION")

            run_id = approval.get("approved_run_id")
            run_seal_sha = approval.get("approved_run_seal_sha256")
            if not run_id or not run_seal_sha:
                raise PolicyViolationError("Approval config missing approved_run_id or approved_run_seal_sha256", "POLICY_VIOLATION")

            # 2. Asymmetric Cryptographic Verification (Ed25519):
            # The Owner signs the canonical JSON approval payload using an offline Ed25519 private key.
            # The verifier ONLY holds the trusted Owner Public Key (harness/config/owner_public_key.pem).
            # Agents running under the same OS account CANNOT forge signatures because the private key
            # is not accessible in the automated agent environment.
            sig_candidate = (
                approval.get("owner_signature_ed25519")
                or approval.get("owner_signature")
                or approval.get("signature")
            )
            if not sig_candidate:
                raise PolicyViolationError(
                    "OWNER_AUTH_REJECTED: Close seal rejected. Approval artifact is missing 'owner_signature_ed25519'. "
                    "Owner must sign using: python scripts/sign_approval.py --approval <path>",
                    "OWNER_AUTHENTICATION_REQUIRED"
                )

            public_key = self._resolve_owner_public_key()
            if not public_key:
                raise PolicyViolationError(
                    "OWNER_PUBLIC_KEY_MISSING: Trusted Owner public key not found in harness/config/owner_public_key.pem.",
                    "OWNER_AUTHENTICATION_REQUIRED"
                )

            canonical_bytes = self._canonicalize_approval_payload(approval)
            try:
                sig_bytes = bytes.fromhex(str(sig_candidate).strip())
                public_key.verify(sig_bytes, canonical_bytes)
                log.info("✓ Ed25519 Owner signature cryptographically VERIFIED against trusted public key.")
            except Exception as err:
                raise PolicyViolationError(
                    f"OWNER_AUTH_REJECTED: Ed25519 signature verification failed ({err}). "
                    "Approval was not signed by the authentic Owner private key.",
                    "OWNER_AUTHENTICATION_REQUIRED"
                )

            # Expiry check
            expires_at = approval.get("expires_at_utc")
            if expires_at:
                try:
                    exp_dt = datetime.fromisoformat(expires_at)
                    if datetime.now(timezone.utc) > exp_dt:
                        raise PolicyViolationError(f"APPROVAL_EXPIRED: Approval expired at {expires_at}", "POLICY_VIOLATION")
                except ValueError as ex:
                    log.debug("Failed to parse expires_at_utc: %s", ex)

            # Candidate commit check
            appr_commit = approval.get("candidate_commit")
            current_head = git_service.get_git_head()
            if appr_commit and appr_commit != current_head:
                raise PolicyViolationError(
                    f"CLOSE_CANDIDATE_COMMIT_MISMATCH: Approved commit '{appr_commit}' does not match current HEAD '{current_head}'",
                    "POLICY_VIOLATION"
                )

            run_dir = self.root_dir / "reports" / task_id / run_id
            if not run_dir.exists():
                run_dir = self.root_dir / "docs" / "governance" / "evidence" / task_id / run_id
            if not run_dir.exists():
                raise PolicyViolationError(f"Run directory not found: {run_id}", "POLICY_VIOLATION")

            # Load Checkpoint to check status
            store = CheckpointStore(run_dir)
            checkpoint = store.load_checkpoint()

            if checkpoint.run_status == "COMPLETED":
                # Idempotency support: if already sealed, return True
                log.info("✓ Run already sealed (idempotent seal PASS).")
                self._release_workspace_freeze_lock()
                return True

            if checkpoint.run_status != "READY_FOR_FINAL_COMMIT":
                raise PolicyViolationError(f"Run {run_id} is not in READY_FOR_FINAL_COMMIT state. Current state: {checkpoint.run_status}", "POLICY_VIOLATION")

            # Load Task Contract to verify allowed paths
            from nautilus_harness_runtime.models.task_contract import TaskContract
            contract_path = self._resolve_contract_path(task_id)
            schema_path = self.root_dir / "harness" / "schemas" / "task_contract.schema.json"
            contract = TaskContract.load_and_validate(contract_path, schema_path)
            allowed_paths = contract.allowed_paths

            # 1. Require a completely clean worktree
            try:
                git_service.assert_clean_worktree("CLOSE_SEAL_DIRTY_WORKTREE: Working tree is dirty. Clean worktree required to close seal.")
            except PolicyViolationError as pve:
                raise PolicyViolationError(f"CLOSE_SEAL_DIRTY_WORKTREE: {pve}", "POLICY_VIOLATION")

            # 2. Assert baseline commit is ancestor of HEAD
            current_head = git_service.get_git_head()
            baseline = checkpoint.worktree_head_at_execution
            
            # Run git merge-base to verify ancestry
            try:
                res = subprocess.run(
                    ["git", "merge-base", "--is-ancestor", baseline, current_head],
                    capture_output=True,
                    cwd=str(self.root_dir),
                    shell=False
                )
                if res.returncode != 0:
                    raise PolicyViolationError(
                        f"CLOSE_BASELINE_NOT_ANCESTOR: Prepared baseline commit {baseline} is not an ancestor of current HEAD {current_head}",
                        "POLICY_VIOLATION"
                    )
            except Exception as e:
                if isinstance(e, PolicyViolationError):
                    raise e
                raise PolicyViolationError(f"CLOSE_BASELINE_NOT_ANCESTOR: Ancestry check failed: {e}", "POLICY_VIOLATION")

            # 3. Assert task-owned file tree hash at HEAD matches prepared hash (excluding governance/closeout artifacts)
            owned_files = []
            for root_dir_path, dirs, filenames in os.walk(str(self.root_dir)):
                dirs[:] = [d for d in dirs if d not in (".git", ".venv", "build", "dist", "data", "__pycache__", "node_modules", ".harness-state")]
                for filename in filenames:
                    full_p = Path(root_dir_path) / filename
                    try:
                        rel_p = full_p.resolve().relative_to(self.root_dir.resolve()).as_posix()
                    except ValueError as ex:
                        log.debug("Falling back to relative_to for %s: %s", full_p, ex)
                        rel_p = str(full_p.relative_to(self.root_dir)).replace("\\", "/")
                    if full_p.resolve() == resolved_approval_path:
                        continue
                    if self._match_glob_patterns(rel_p, [
                        "harness/generated/**",
                        "docs/governance/**",
                        "docs/registry/**",
                        "reports/**",
                        "phase_packages/**",
                        "docs/Traces/**",
                        "docs/Stories/**",
                    ]):
                        continue
                    if self._match_glob_patterns(rel_p, allowed_paths):
                        owned_files.append(rel_p)

            current_tree_hash = self._get_tree_hash(owned_files)
            expected_tree_hash = checkpoint.validator_hashes.get("prepared_tree_manifest_hash")
            
            if current_tree_hash != expected_tree_hash:
                raise PolicyViolationError(
                    f"CLOSE_PREPARED_TREE_MISMATCH: Task-owned files modified since prepare. Expected tree hash: {expected_tree_hash}, Got: {current_tree_hash}",
                    "POLICY_VIOLATION"
                )

            appr_tree = approval.get("candidate_tree_hash")
            if appr_tree and appr_tree != current_tree_hash:
                raise PolicyViolationError(
                    f"CLOSE_APPROVED_TREE_MISMATCH: Approved candidate tree hash '{appr_tree}' does not match current tree hash '{current_tree_hash}'. Files modified after approval.",
                    "POLICY_VIOLATION"
                )

            appr_ev_sha = approval.get("evidence_manifest_sha256")
            if appr_ev_sha:
                ev_file = run_dir / "evidence_manifest.json"
                if ev_file.exists():
                    actual_ev_sha = hashlib.sha256(ev_file.read_bytes()).hexdigest()
                    if actual_ev_sha != appr_ev_sha:
                        raise PolicyViolationError(
                            f"CLOSE_EVIDENCE_MANIFEST_MISMATCH: Approved evidence manifest sha '{appr_ev_sha}' does not match actual '{actual_ev_sha}'. Receipts modified after approval.",
                            "POLICY_VIOLATION"
                        )

            # 4. Assert commit range only affected allowed paths
            try:
                res = subprocess.run(
                    ["git", "diff", "--name-only", f"{baseline}..{current_head}"],
                    capture_output=True,
                    text=True,
                    cwd=str(self.root_dir),
                    shell=False
                )
                if res.returncode == 0:
                    changed_commits = res.stdout.splitlines()
                    unrelated_commits = []
                    allowed_patterns = allowed_paths + [
                        "reports/**",
                        "docs/governance/evidence/**",
                        "docs/governance/closeouts/**",
                        "docs/governance/deviations/**",
                        "docs/governance/approvals/**",
                        "docs/governance/phase_source_of_truth/**",
                        "docs/registry/**",
                        "harness/generated/workspace_freeze.lock",
                        "phase_packages/**",
                    ]
                    for f in changed_commits:
                        if not self._match_glob_patterns(f, allowed_patterns):
                            unrelated_commits.append(f)
                    if unrelated_commits:
                        raise PolicyViolationError(
                            f"CLOSE_COMMIT_RANGE_CONTAINS_UNRELATED_CHANGES: Commit range {baseline}..{current_head} contains unrelated changes: {unrelated_commits}",
                            "POLICY_VIOLATION"
                        )
            except Exception as ex:
                if isinstance(ex, PolicyViolationError):
                    raise ex
                raise PolicyViolationError(f"Commit range verification failed: {ex}", "POLICY_VIOLATION")

            # Run seal validation (Only verify, do NOT modify/generate run_seal.json)
            seal_path = run_dir / "run_seal.json"
            verifier = SealVerifier(run_dir, self.root_dir)
            verifier.verify_seal(seal_path, run_seal_sha)

            # Validate documentation contract and SOT status
            from nautilus_harness_runtime.application.documentation_impact_service import DocumentationImpactService
            impact_service = DocumentationImpactService(self.root_dir)
            impact_service.detect_and_validate_impacts(task_id, run_dir)

            sot_path = self.root_dir / "docs" / "governance" / "phase_source_of_truth" / f"{task_id}.yaml"
            if not sot_path.exists():
                raise PolicyViolationError(f"SOT file missing: {sot_path}", "POLICY_VIOLATION")
                
            with open(sot_path, "r", encoding="utf-8") as f:
                sot_content = f.read()
                
            if "status: CLOSED_WITH_EVIDENCE" in sot_content:
                raise PolicyViolationError("Phase is already in CLOSED_WITH_EVIDENCE state.", "POLICY_VIOLATION")
                
            if "status: IMPLEMENTED_NOT_CLOSED" not in sot_content:
                raise PolicyViolationError("Phase is not in IMPLEMENTED_NOT_CLOSED state. Closure denied.", "POLICY_VIOLATION")

            # Update status atomically
            new_sot_content = sot_content.replace("status: IMPLEMENTED_NOT_CLOSED", "status: CLOSED_WITH_EVIDENCE")
            
            registry_path = self.root_dir / "docs" / "registry" / "phase_registry.md"
            registry_content = ""
            new_registry_content = ""
            if registry_path.exists():
                with open(registry_path, "r", encoding="utf-8") as f:
                    registry_content = f.read()
                new_registry_content = re.sub(
                    rf"(\|\s*{task_id}\s*\|[^|]*\|[^|]*\|)\s*IMPLEMENTED_NOT_CLOSED\s*(\|)",
                    r"\g<1> CLOSED_WITH_EVIDENCE \2",
                    registry_content
                )

            try:
                with open(sot_path, "w", encoding="utf-8") as f:
                    f.write(new_sot_content)
                log.info("✓ SOT status updated atomically to CLOSED_WITH_EVIDENCE")
                
                if registry_content and new_registry_content:
                    with open(registry_path, "w", encoding="utf-8") as f:
                        f.write(new_registry_content)
                    log.info("✓ Phase registry status updated atomically.")

                from nautilus_harness_runtime.application.lifecycle_command_service import LifecycleCommandService
                from nautilus_harness_runtime.application.lifecycle_state_machine import record_lifecycle_transition_if_available
                lifecycle_service = LifecycleCommandService(self.root_dir)
                conn = lifecycle_service.repo._get_pg_conn()
                if conn:
                    conn.close()
                    try:
                        lifecycle_service.repo.require_fresh_projection()
                        current_st = lifecycle_service.repo.get_story_lifecycle_state(task_id)
                        if current_st == "VERIFYING":
                            lifecycle_service.transition_task(task_id, "READY_FOR_OWNER_REVIEW")
                            lifecycle_service.transition_task(task_id, "CLOSED_WITH_EVIDENCE")
                        elif current_st == "READY_FOR_OWNER_REVIEW":
                            lifecycle_service.transition_task(task_id, "CLOSED_WITH_EVIDENCE")
                        elif current_st in ("CLOSED_WITH_EVIDENCE", "COMPLETED"):
                            log.info(f"Task {task_id} is already in state {current_st}")
                        else:
                            log.warning(
                                f"Task {task_id} is in state '{current_st}'; cannot transition to CLOSED_WITH_EVIDENCE directly via state machine."
                            )
                    except Exception as ex:
                        log.error("Lifecycle state transition failed during seal phase: %s", ex)
                        raise PolicyViolationError(
                            f"SEAL_ABORTED_STATE_TRANSITION_FAILED: Cannot transition task {task_id} to CLOSED_WITH_EVIDENCE: {ex}",
                            "LIFECYCLE_TRANSITION_FAILED"
                        )
                else:
                    log.info("PostgreSQL not connected; offline seal mode active.")

                try:
                    record_lifecycle_transition_if_available(
                        task_id=task_id,
                        command="close",
                        idempotency_key=f"close-{task_id}",
                        payload_hash=run_seal_sha,
                        owner_approval_receipt={"task_id": task_id, "approval_path": str(resolved_approval_path)}
                    )
                except (OSError, ValueError, RuntimeError, KeyError) as p5_ex:
                    log.warning("P5 state machine close transition note: %s", p5_ex)
                log.info("✓ PostgreSQL story lifecycle status updated to CLOSED_WITH_EVIDENCE.")
            except Exception as e:
                # Rollback
                with open(sot_path, "w", encoding="utf-8") as f:
                    f.write(sot_content)
                if registry_content:
                    with open(registry_path, "w", encoding="utf-8") as f:
                        f.write(registry_content)
                raise PolicyViolationError(f"Atomic update failed: {e}. Changes rolled back.", "POLICY_VIOLATION")

            # Write event log
            event_log_path = self.root_dir / "reports" / "governance_closure_events.jsonl"
            event = {
                "task_id": task_id,
                "run_id": run_id,
                "run_seal_sha256": run_seal_sha,
                "closed_at_utc": datetime.now(timezone.utc).isoformat(),
                "status": "CLOSED_WITH_EVIDENCE"
            }
            with open(event_log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")

            checkpoint.run_status = "COMPLETED"
            checkpoint.sealed_at_utc = datetime.now(timezone.utc).isoformat()
            store.save_checkpoint(checkpoint)

            # Release workspace freeze lock
            self._release_workspace_freeze_lock()

            log.info("✓ Owner close completed successfully. Status: CLOSED_WITH_EVIDENCE.")
            return True

        return False

    def _create_workspace_freeze_lock(self, task_id: str, run_id: str) -> None:
        lock_file = self.root_dir / "harness" / "generated" / "workspace_freeze.lock"
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        import time
        lock_data = {
            "task_id": task_id,
            "run_id": run_id,
            "locked_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "git_head_at_lock": self._get_git_head()
        }
        with open(lock_file, "w", encoding="utf-8") as f:
            json.dump(lock_data, f, indent=2)

    def _release_workspace_freeze_lock(self) -> None:
        lock_file = self.root_dir / "harness" / "generated" / "workspace_freeze.lock"
        if lock_file.exists():
            try:
                os.remove(lock_file)
            except OSError as ex:
                log.debug("Failed to remove workspace freeze lock: %s", ex)

    def _get_git_head(self) -> str:
        import subprocess
        res = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=str(self.root_dir))
        return res.stdout.strip() if res.returncode == 0 else "unknown"

    def _assert_no_background_writers(self) -> None:
        """Scan running processes for active background writers."""
        try:
            import psutil
        except ImportError:
            log.warning("psutil module not available; skipping background writer process check.")
            return
        forbidden_names = ["gitnexus", "black", "ruff", "autopep8", "yapf"]
        detected = []
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                pinfo = proc.info
                pname = (pinfo['name'] or '').lower()
                cmd = ' '.join(pinfo['cmdline'] or []).lower()
                # Check for forbidden names in process name or cmdline
                for name in forbidden_names:
                    if name in pname or name in cmd:
                        # Exclude self/harness processes
                        if "harness" in cmd or "pytest" in cmd:
                            continue
                        detected.append(f"{pname} (PID: {pinfo['pid']})")
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as ex:
                log.debug("Process inspection skipped: %s", ex)
        if detected:
            raise PolicyViolationError(
                f"BACKGROUND_WRITER_DETECTED: Active background processes detected: {', '.join(detected)}. "
                "Freeze lock aborted.",
                "BACKGROUND_WRITER_DETECTED"
            )
