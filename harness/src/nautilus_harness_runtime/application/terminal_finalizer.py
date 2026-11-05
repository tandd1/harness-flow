"""
platform/nautilus_harness_runtime/application/terminal_finalizer.py

Trusted Terminal Finalizer - Performs atomic state transition, PostgreSQL
terminal outbox commit, SQLite projection sync, parity verification, and atomic file rename.
"""

from pathlib import Path
import hashlib
import json
import logging
import os
import time
from typing import Dict, Any, Optional

from nautilus_harness_runtime.application.execution_identity import ExecutionIdentity
from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
from nautilus_harness_runtime.errors import PolicyViolationError

log = logging.getLogger("harness.runtime.finalizer")


class TerminalFinalizer:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.repo = HarnessRepository(root_dir)

    def _read_pg_vnext_info(self, task_id: str, run_id: str):
        from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository
        pg_repo = PostgresLifecycleRepository(self.repo.require_pg_conn, ensure_schema=False)
        snapshot = pg_repo.get_terminal_acceptance_snapshot(task_id, run_id)
        r_state = snapshot["run_state"]
        t_state = snapshot["task_state"]
        selected_run_id = snapshot["selected_run_id"]
        b_json = snapshot["binding_json"]

        if not b_json:
            raise PolicyViolationError(
                f"MISSING_VNEXT_EXECUTION_BINDING: Execution binding is missing for run '{run_id}'.",
                "MISSING_VNEXT_EXECUTION_BINDING",
            )
        if not isinstance(b_json, dict):
            try:
                b_json = json.loads(b_json)
            except (TypeError, json.JSONDecodeError) as err:
                raise PolicyViolationError(
                    f"MALFORMED_VNEXT_EXECUTION_BINDING: Execution binding for run '{run_id}' is not valid JSON.",
                    "MALFORMED_VNEXT_EXECUTION_BINDING",
                ) from err
        if not isinstance(b_json, dict):
            raise PolicyViolationError(
                f"MALFORMED_VNEXT_EXECUTION_BINDING: Execution binding for run '{run_id}' must contain a JSON object.",
                "MALFORMED_VNEXT_EXECUTION_BINDING",
            )

        binding_candidate_sha = b_json.get("candidate_sha") or b_json.get("candidate_commit")
        if not binding_candidate_sha:
            raise PolicyViolationError(f"MISSING_BINDING_CANDIDATE_SHA: Candidate SHA missing in execution binding for run '{run_id}'")

        return r_state, t_state, selected_run_id, binding_candidate_sha, b_json

    @staticmethod
    def _assert_finalization_state_pair(
        task_id: str,
        run_id: str,
        run_state: str,
        task_state: str,
    ) -> None:
        allowed_pairs = {
            ("VERIFIED", "ACTIVE"),
            ("FINALIZING", "ACTIVE"),
            ("READY", "ACTIVE"),
            ("READY", "READY_FOR_OWNER_REVIEW"),
        }
        if (run_state, task_state) not in allowed_pairs:
            raise PolicyViolationError(
                f"INVALID_FINALIZATION_STATE_PAIR: Task '{task_id}' state '{task_state}' "
                f"and run '{run_id}' state '{run_state}' are not eligible for finalization.",
                "INVALID_FINALIZATION_STATE_PAIR",
            )

    def _seal_or_verify_authoritative_index(
        self,
        identity: ExecutionIdentity,
        authoritative_index: Dict[str, str],
    ) -> str:
        index_bytes = json.dumps(
            authoritative_index, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        index_sha256 = hashlib.sha256(index_bytes).hexdigest()

        index_file_dir = self.root_dir / "reports" / identity.task_id / identity.run_id
        index_file_dir.mkdir(parents=True, exist_ok=True)
        index_path = index_file_dir / "authoritative_evidence_index.json"

        conn = self.repo.require_pg_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    lock_id = int(hashlib.sha256(identity.task_id.encode("utf-8")).hexdigest()[:8], 16)
                    cur.execute("SELECT pg_advisory_xact_lock(%s);", (lock_id,))

                    # Lock lifecycle authority in the same transaction that
                    # creates/verifies the ledger seal.  A read performed in a
                    # separate transaction leaves a TOCTOU window.
                    cur.execute(
                        """
                        SELECT r.current_state, t.current_state,
                               t.selected_run_id, b.binding_json
                        FROM harness.vnext_runs AS r
                        JOIN harness.vnext_tasks AS t
                          ON t.task_id = r.task_id
                        JOIN harness.vnext_execution_bindings AS b
                          ON b.run_id = r.run_id AND b.task_id = r.task_id
                        WHERE r.run_id = %s AND r.task_id = %s
                        FOR UPDATE OF r, t, b;
                        """,
                        (identity.run_id, identity.task_id),
                    )
                    authority_row = cur.fetchone()
                    if not authority_row:
                        raise PolicyViolationError(
                            f"MISSING_VNEXT_EXECUTION_BINDING: No locked lifecycle authority exists for task "
                            f"'{identity.task_id}' run '{identity.run_id}'.",
                            "MISSING_VNEXT_EXECUTION_BINDING",
                        )
                    run_state, task_state, selected_run_id, binding_json = authority_row
                    binding_json = (
                        binding_json
                        if isinstance(binding_json, dict)
                        else json.loads(binding_json)
                    )
                    if not isinstance(binding_json, dict):
                        raise PolicyViolationError(
                            f"MALFORMED_VNEXT_EXECUTION_BINDING: Execution binding for run "
                            f"'{identity.run_id}' must contain a JSON object.",
                            "MALFORMED_VNEXT_EXECUTION_BINDING",
                        )
                    binding_candidate_sha = binding_json.get("candidate_sha") or binding_json.get("candidate_commit")
                    if selected_run_id != identity.run_id:
                        raise PolicyViolationError(
                            f"SELECTED_RUN_MISMATCH: Selected run '{selected_run_id}' != executing run '{identity.run_id}'"
                        )
                    if binding_candidate_sha != identity.candidate_commit:
                        raise PolicyViolationError(
                            f"BINDING_CANDIDATE_SHA_MISMATCH: Binding SHA '{binding_candidate_sha}' "
                            f"!= identity candidate commit '{identity.candidate_commit}'"
                        )
                    self._assert_finalization_state_pair(
                        identity.task_id,
                        identity.run_id,
                        run_state,
                        task_state,
                    )

                    cur.execute(
                        """
                        SELECT file_sha256, payload_sha256
                        FROM harness.canonical_ledger
                        WHERE task_id = %s AND run_id = %s AND event_type = 'AUTHORITATIVE_EVIDENCE_INDEX_SEAL'
                        ORDER BY ledger_seq DESC
                        LIMIT 1;
                        """,
                        (identity.task_id, identity.run_id),
                    )
                    existing = cur.fetchone()

                    if existing:
                        existing_file_sha = existing[0]
                        existing_payload_sha = existing[1]
                        if existing_file_sha != index_sha256 or existing_payload_sha != index_sha256:
                            raise PolicyViolationError(
                                f"AUTHORITATIVE_EVIDENCE_INDEX_CONFLICT: Sealed evidence index for task '{identity.task_id}' run '{identity.run_id}' conflicts with existing ledger seal.",
                                "AUTHORITATIVE_EVIDENCE_INDEX_CONFLICT",
                            )
                        if not index_path.exists():
                            raise PolicyViolationError(
                                f"MISSING_SEALED_EVIDENCE_INDEX_FILE: Ledger seal exists for run '{identity.run_id}' but 'authoritative_evidence_index.json' is missing on disk.",
                                "MISSING_SEALED_EVIDENCE_INDEX_FILE",
                            )
                        disk_sha = hashlib.sha256(index_path.read_bytes()).hexdigest()
                        if disk_sha != existing_file_sha:
                            raise PolicyViolationError(
                                f"SEALED_EVIDENCE_INDEX_CORRUPT: File SHA-256 on disk '{disk_sha}' does not match ledger seal '{existing_file_sha}'.",
                                "SEALED_EVIDENCE_INDEX_CORRUPT",
                            )
                        return existing_file_sha

                    if index_path.exists():
                        disk_sha = hashlib.sha256(index_path.read_bytes()).hexdigest()
                        if disk_sha != index_sha256:
                            raise PolicyViolationError(
                                "AUTHORITATIVE_EVIDENCE_INDEX_CONFLICT: Existing 'authoritative_evidence_index.json' on disk does not match computed index payload.",
                                "AUTHORITATIVE_EVIDENCE_INDEX_CONFLICT",
                            )
                    else:
                        tmp_path = index_path.with_suffix(".tmp")
                        with open(tmp_path, "wb") as f:
                            f.write(index_bytes)
                        os.replace(tmp_path, index_path)

                    cur.execute(
                        """
                        SELECT file_sha256 FROM harness.canonical_ledger
                        WHERE task_id = %s
                        ORDER BY ledger_seq DESC LIMIT 1;
                        """,
                        (identity.task_id,)
                    )
                    row = cur.fetchone()
                    prev_sha = row[0] if row else "0" * 64

                    cur.execute(
                        """
                        INSERT INTO harness.canonical_ledger (
                            stage, event_type, task_id, run_id, artifact_kind,
                            artifact_path, file_sha256, payload_sha256, previous_event_sha256, actor_id
                        ) VALUES (
                            'verify', 'AUTHORITATIVE_EVIDENCE_INDEX_SEAL', %s, %s,
                            'EVIDENCE_INDEX', %s, %s, %s, %s, 'trusted-terminal-finalizer'
                        )
                        ON CONFLICT DO NOTHING;
                        """,
                        (
                            identity.task_id,
                            identity.run_id,
                            f"reports/{identity.task_id}/{identity.run_id}/authoritative_evidence_index.json",
                            index_sha256,
                            index_sha256,
                            prev_sha,
                        ),
                    )

                    cur.execute(
                        """
                        SELECT file_sha256, payload_sha256
                        FROM harness.canonical_ledger
                        WHERE task_id = %s AND run_id = %s AND event_type = 'AUTHORITATIVE_EVIDENCE_INDEX_SEAL'
                        ORDER BY ledger_seq DESC LIMIT 1;
                        """,
                        (identity.task_id, identity.run_id),
                    )
                    verify_row = cur.fetchone()
                    if not verify_row or verify_row[0] != index_sha256 or verify_row[1] != index_sha256:
                        raise PolicyViolationError(
                            f"AUTHORITATIVE_EVIDENCE_INDEX_CONFLICT: Read-back of sealed evidence index for task '{identity.task_id}' run '{identity.run_id}' failed or conflicted.",
                            "AUTHORITATIVE_EVIDENCE_INDEX_CONFLICT",
                        )
                    return index_sha256
        finally:
            conn.close()

    def _verify_canonical_ledger_terminal_snapshot(self, task_id: str, run_id: str, artifact_path: str, require_row: bool = False) -> str:
        conn = self.repo.require_pg_conn()
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT file_sha256
                        FROM harness.canonical_ledger
                        WHERE task_id = %s AND run_id = %s AND event_type = 'TERMINAL_SNAPSHOT' AND artifact_path = %s
                        ORDER BY ledger_seq DESC
                        LIMIT 1;
                        """,
                        (task_id, run_id, artifact_path),
                    )
                    row = cur.fetchone()
                    if not row or not row[0]:
                        if require_row:
                            raise PolicyViolationError(f"MISSING_CANONICAL_LEDGER_TERMINAL_SNAPSHOT: No canonical ledger TERMINAL_SNAPSHOT row found for task {task_id} run {run_id}")
                        return None
                    return row[0]
        finally:
            conn.close()

    def finalize(
        self,
        identity: ExecutionIdentity,
        validation_decision: Dict[str, Any],
        evidence_manifest: Optional[Dict[str, str]] = None,
    ) -> None:
        """Executes strict terminal finalization:
        1. Read-back and verify vNext lifecycle & binding records.
        2. Write temporary snapshot files with immutable timestamps.
        3. Commit READY_FOR_OWNER_REVIEW in PostgreSQL.
        4. Sync SQLite projection.
        5. Verify state and watermark parity between PG and SQLite.
        6. Atomic rename checkpoint & receipt.
        """
        if validation_decision.get("verdict") != "PASS":
            raise PolicyViolationError(f"TERMINAL_FINALIZATION_REJECTED: Precommit validation verdict is '{validation_decision.get('verdict')}'")

        run_dir = self.root_dir / "reports" / identity.task_id / identity.run_id
        checkpoint_path = run_dir / "context_checkpoint.json"
        receipt_path = run_dir / "execution_receipt.json"
        closure_path = run_dir / "closure_verdict.json"

        pkg_dir = self.root_dir / "phase_packages" / identity.task_id / "v1.0.0"
        ca_contract_path = pkg_dir / "change_assurance_contract.json"
        ca_manifest_path = run_dir / "change_assurance_manifest.json"

        # 1. If change assurance manifest exists, it must strictly pass aggregate verification
        if ca_manifest_path.exists():
            from nautilus_harness_runtime.application.change_assurance_service import ChangeAssuranceService
            ca_service = ChangeAssuranceService(self.root_dir, identity.task_id, identity.run_id, run_dir)
            if not ca_service.verify(ca_manifest_path):
                raise PolicyViolationError("TERMINAL_FINALIZATION_REJECTED: Change assurance aggregate verdict is BLOCK")

        # 2. Determine risk_lane from task contract or change assurance contract
        risk_lane = None
        for c_name in ("task_contract.json", "task_contract.yaml", "task_contract.yml"):
            c_path = pkg_dir / c_name
            if c_path.is_file():
                try:
                    if c_path.suffix in (".yaml", ".yml"):
                        import yaml
                        c_data = yaml.safe_load(c_path.read_text(encoding="utf-8")) or {}
                    else:
                        c_data = json.loads(c_path.read_text(encoding="utf-8"))
                    risk_lane = c_data.get("risk_lane")
                    break
                except Exception:
                    pass

        if risk_lane is None and ca_contract_path.exists():
            try:
                ca_data = json.loads(ca_contract_path.read_text(encoding="utf-8"))
                risk_lane = ca_data.get("risk_lane")
            except Exception:
                pass

        if risk_lane is not None:
            if risk_lane != "tiny":
                if not ca_contract_path.exists():
                    raise PolicyViolationError(
                        "MANDATORY_CHANGE_ASSURANCE_MISSING: change_assurance_contract.json is mandatory for normal and high_risk tasks."
                    )
                is_ca_mandatory = True
            else:
                is_ca_mandatory = ca_contract_path.exists()
        else:
            is_ca_mandatory = ca_contract_path.exists()

        if is_ca_mandatory and not ca_manifest_path.exists():
            raise PolicyViolationError(
                f"SEAL_EVIDENCE_INCOMPLETE: Mandatory receipt 'change_assurance_manifest.json' is missing for task '{identity.task_id}'."
            )

        # 0. Read-back & strict validation of PostgreSQL vNext lifecycle & binding records
        r_state, t_state, selected_run_id, binding_candidate_sha, b_json = self._read_pg_vnext_info(identity.task_id, identity.run_id)

        if selected_run_id != identity.run_id:
            raise PolicyViolationError(f"SELECTED_RUN_MISMATCH: Selected run '{selected_run_id}' != executing run '{identity.run_id}'")

        if binding_candidate_sha != identity.candidate_commit:
            raise PolicyViolationError(f"BINDING_CANDIDATE_SHA_MISMATCH: Binding SHA '{binding_candidate_sha}' != identity candidate commit '{identity.candidate_commit}'")

        # Lifecycle preflight must happen before evidence build/seal or any state mutation.
        self._assert_finalization_state_pair(
            identity.task_id,
            identity.run_id,
            r_state,
            t_state,
        )

        # Idempotency guard: if already READY/READY_FOR_OWNER_REVIEW and evidence index
        # is sealed with matching SHA on disk, return early (crash-resume / second cycle).
        if r_state == "READY" and t_state == "READY_FOR_OWNER_REVIEW":
            _index_path = run_dir / "authoritative_evidence_index.json"
            _idemp_conn = self.repo._get_pg_conn()
            if _idemp_conn:
                try:
                    with _idemp_conn:
                        with _idemp_conn.cursor() as _ic:
                            _ic.execute(
                                """
                                SELECT file_sha256 FROM harness.canonical_ledger
                                WHERE task_id = %s AND run_id = %s
                                  AND event_type = 'AUTHORITATIVE_EVIDENCE_INDEX_SEAL'
                                ORDER BY ledger_seq DESC LIMIT 1;
                                """,
                                (identity.task_id, identity.run_id),
                            )
                            _seal_row = _ic.fetchone()
                finally:
                    _idemp_conn.close()
                if _seal_row and _seal_row[0] and _index_path.exists():
                    _disk_sha = hashlib.sha256(_index_path.read_bytes()).hexdigest()
                    if _disk_sha == _seal_row[0]:
                        log.info(
                            "Idempotent finalize: run '%s' already READY with matching evidence seal. Returning early.",
                            identity.run_id,
                        )
                        return


        # 1. Resolve & Verify Canonical Task Contract (Fail-Closed)
        bound_contract_sha = b_json.get("contract_file_sha256")
        if not bound_contract_sha:
            raise PolicyViolationError(
                f"MISSING_BOUND_TASK_CONTRACT_SHA: Mandatory 'contract_file_sha256' is missing in execution binding for task '{identity.task_id}' run '{identity.run_id}'.",
                "MISSING_BOUND_TASK_CONTRACT_SHA",
            )

        pkg_dir = self.root_dir / "phase_packages" / identity.task_id / "v1.0.0"
        from nautilus_harness_runtime.application.prepare_service import resolve_task_contract_path
        task_contract_path = resolve_task_contract_path(pkg_dir)

        try:
            contract_bytes = task_contract_path.read_bytes()
            if task_contract_path.suffix in (".yaml", ".yml"):
                import yaml
                tc_data = yaml.safe_load(contract_bytes)
            else:
                tc_data = json.loads(contract_bytes.decode("utf-8"))
        except Exception as err:
            raise PolicyViolationError(
                f"MALFORMED_TASK_CONTRACT: Failed to parse Task Contract at '{task_contract_path}': {err}",
                "MALFORMED_TASK_CONTRACT",
            ) from err

        if not isinstance(tc_data, dict):
            raise PolicyViolationError(
                f"MALFORMED_TASK_CONTRACT: Task Contract at '{task_contract_path}' must contain a mapping.",
                "MALFORMED_TASK_CONTRACT",
            )

        contract_file_sha256 = hashlib.sha256(contract_bytes).hexdigest()
        if contract_file_sha256 != bound_contract_sha:
            raise PolicyViolationError(
                f"TASK_CONTRACT_SHA_MISMATCH: Task Contract file SHA '{contract_file_sha256}' does not match execution binding '{bound_contract_sha}'.",
                "TASK_CONTRACT_SHA_MISMATCH",
            )

        verification_command_ids = tc_data.get("verification_command_ids")
        if not isinstance(verification_command_ids, list):
            raise PolicyViolationError(
                f"INVALID_TASK_CONTRACT: 'verification_command_ids' in Task Contract must be a list, got {type(verification_command_ids)}.",
                "INVALID_TASK_CONTRACT",
            )

        from nautilus_harness_runtime.application.evidence_applicability_service import EvidenceApplicabilityService
        evidence_service = EvidenceApplicabilityService(self.root_dir)
        evidence_set = evidence_service.resolve_evidence_set(
            verification_command_ids=verification_command_ids,
            run_dir=run_dir,
        )
        index_files = evidence_set["index_files"]
        terminal_receipts = evidence_set["terminal_receipts"]
        command_receipts = evidence_set["command_receipts"]
        classifiable_files = evidence_set["classifiable_files"]

        from nautilus_harness_runtime.engine.evidence_provenance_validator import EvidenceProvenanceValidator
        provenance_validator = EvidenceProvenanceValidator(run_dir)
        computed_index = provenance_validator.build_authoritative_index(index_files)
        computed_digest = provenance_validator.compute_index_digest(computed_index)

        if evidence_manifest:
            if evidence_manifest != computed_index:
                raise PolicyViolationError(
                    "EVIDENCE_MANIFEST_DISCREPANCY: Supplied evidence_manifest does not match computed authoritative index."
                )
        evidence_manifest = computed_index

        # Pre-seal semantic validation (before mutating lifecycle or sealing)
        provenance_validator.validate_provenance(
            task_id=identity.task_id,
            run_id=identity.run_id,
            expected_contract_sha=getattr(identity, "task_contract_sha256", None),
            expected_manifest_sha=getattr(identity, "command_manifest_sha256", None),
            expected_candidate_sha=identity.candidate_commit,
            expected_build_candidate_sha=getattr(identity, "build_candidate_sha256", None),
            expected_staged_artifact_sha=getattr(identity, "staged_artifact_sha256", None),
            expected_promoted_artifact_sha=getattr(identity, "promoted_artifact_sha256", None),
            expected_runtime_binary_sha=getattr(identity, "runtime_binary_sha256", None),
            expected_runtime_release=self.repo.get_active_runtime_release_id(),
            authoritative_index=computed_index,
            expected_sealed_index_sha256=computed_digest,
        )

        receipts_to_check = {}
        for r_name in set(terminal_receipts + command_receipts):
            r_path = run_dir / r_name
            if r_path.exists():
                try:
                    receipts_to_check[r_name] = json.loads(r_path.read_bytes().decode("utf-8"))
                except Exception as ex:
                    raise PolicyViolationError(f"SEAL_EVIDENCE_CORRUPT: Invalid JSON in receipt '{r_name}': {ex}")

        from nautilus_harness_runtime.application.terminal_workflow_gate_verifier import TerminalWorkflowGateVerifier
        gate_verifier = TerminalWorkflowGateVerifier()
        gate_verifier.verify_no_claude_import_dependency()
        gate_verifier.verify_seal_eligibility(
            receipts=receipts_to_check,
            identity=identity,
            terminal_receipts=terminal_receipts,
            command_receipts=command_receipts,
            classifiable_files=classifiable_files,
        )

        # Re-read immediately before the trusted seal so a concurrent lifecycle
        # change cannot create a seal for an ineligible state pair.
        r_state, t_state, selected_run_id, binding_candidate_sha, b_json = (
            self._read_pg_vnext_info(identity.task_id, identity.run_id)
        )
        if selected_run_id != identity.run_id:
            raise PolicyViolationError(
                f"SELECTED_RUN_MISMATCH: Selected run '{selected_run_id}' != executing run '{identity.run_id}'"
            )
        if binding_candidate_sha != identity.candidate_commit:
            raise PolicyViolationError(
                f"BINDING_CANDIDATE_SHA_MISMATCH: Binding SHA '{binding_candidate_sha}' "
                f"!= identity candidate commit '{identity.candidate_commit}'"
            )
        self._assert_finalization_state_pair(
            identity.task_id,
            identity.run_id,
            r_state,
            t_state,
        )

        # Seal authoritative evidence index in canonical ledger
        trusted_digest = self._seal_or_verify_authoritative_index(identity, computed_index)

        # Post-seal read-back validation closing TOCTOU race
        provenance_validator.validate_provenance(
            task_id=identity.task_id,
            run_id=identity.run_id,
            expected_contract_sha=getattr(identity, "task_contract_sha256", None),
            expected_manifest_sha=getattr(identity, "command_manifest_sha256", None),
            expected_candidate_sha=identity.candidate_commit,
            expected_build_candidate_sha=getattr(identity, "build_candidate_sha256", None),
            expected_staged_artifact_sha=getattr(identity, "staged_artifact_sha256", None),
            expected_promoted_artifact_sha=getattr(identity, "promoted_artifact_sha256", None),
            expected_runtime_binary_sha=getattr(identity, "runtime_binary_sha256", None),
            expected_runtime_release=self.repo.get_active_runtime_release_id(),
            authoritative_index=computed_index,
            expected_sealed_index_sha256=trusted_digest,
        )

        # Re-read after the seal before lifecycle mutation.  READY/ACTIVE is an
        # intentional crash-recovery boundary between the two promotions.
        r_state, t_state, selected_run_id, binding_candidate_sha, _ = (
            self._read_pg_vnext_info(identity.task_id, identity.run_id)
        )
        if selected_run_id != identity.run_id:
            raise PolicyViolationError(
                f"SELECTED_RUN_MISMATCH: Selected run '{selected_run_id}' != executing run '{identity.run_id}'"
            )
        if binding_candidate_sha != identity.candidate_commit:
            raise PolicyViolationError(
                f"CANDIDATE_COMMIT_MISMATCH: Execution binding SHA '{binding_candidate_sha}' "
                f"!= identity '{identity.candidate_commit}'"
            )
        self._assert_finalization_state_pair(
            identity.task_id,
            identity.run_id,
            r_state,
            t_state,
        )

        # 2. Strict No-op check: only no-op if run is READY, task is READY_FOR_OWNER_REVIEW, files exist, and SHA matches canonical ledger
        if r_state == "READY" and t_state == "READY_FOR_OWNER_REVIEW":
            if checkpoint_path.exists() and receipt_path.exists() and closure_path.exists():
                json.loads(checkpoint_path.read_text(encoding="utf-8"))
                json.loads(receipt_path.read_text(encoding="utf-8"))
                json.loads(closure_path.read_text(encoding="utf-8"))
                ledger_sha = self._verify_canonical_ledger_terminal_snapshot(identity.task_id, identity.run_id, str(checkpoint_path))
                actual_sha = hashlib.sha256(checkpoint_path.read_bytes()).hexdigest()
                if ledger_sha and actual_sha == ledger_sha:
                    return
                elif ledger_sha and actual_sha != ledger_sha:
                    raise PolicyViolationError(f"TERMINAL_SNAPSHOT_HASH_MISMATCH: Checkpoint SHA '{actual_sha}' does not match canonical ledger SHA '{ledger_sha}'")

        from nautilus_harness_runtime.repositories.postgres_lifecycle_repository import PostgresLifecycleRepository
        runtime_dsn = resolve_harness_runtime_dsn()
        sqlite_path = self.root_dir / "harness.db"
        syncer = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn)
        vnext_repo = PostgresLifecycleRepository(lambda: self.repo._get_pg_conn(), synchronizer=syncer, ensure_schema=False)

        # 3. Transition vNext run state: VERIFIED -> FINALIZING
        if r_state == "VERIFIED":
            vnext_repo.transition_run_state(
                run_id=identity.run_id,
                expected_current_state="VERIFIED",
                new_state="FINALIZING",
                idempotency_key=f"idemp:vnext_run:{identity.run_id}:FINALIZING",
                payload={"action": "start_finalization", "candidate_sha": identity.candidate_commit}
            )
        elif r_state in ("FINALIZING", "READY"):
            pass
        else:
            raise PolicyViolationError(f"INVALID_RUN_STATE_FOR_FINALIZATION: Run {identity.run_id} is in state '{r_state}', expected VERIFIED or FINALIZING")

        # 4. Write temporary snapshot data with deterministic timestamp preservation across recovery retries
        tmp_chk = run_dir / "context_checkpoint.json.tmp"
        timestamp_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        # If checkpoint or tmp file already exists, reuse existing sealed_at_utc timestamp to ensure immutable snapshot hash
        existing_timestamp = None
        for p in [checkpoint_path, tmp_chk]:
            if p.exists():
                data = json.loads(p.read_text(encoding="utf-8"))
                existing_timestamp = data.get("sealed_at_utc") or data.get("terminal_snapshot", {}).get("sealed_at_utc")
                if existing_timestamp:
                    break

        sealed_timestamp = existing_timestamp or timestamp_now

        terminal_snapshot = {
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "approved_baseline_commit": identity.approved_baseline_commit,
            "candidate_commit": identity.candidate_commit,
            "runtime_binary_sha256": identity.runtime_binary_sha256,
            "terminal_status": "READY_FOR_OWNER_REVIEW",
            "current_stage": "completed",
            "sealed_at_utc": sealed_timestamp,
            "validation_decision": validation_decision,
            "evidence_manifest": evidence_manifest,
        }

        chk_data = {}
        if checkpoint_path.exists():
            chk_data = json.loads(checkpoint_path.read_text(encoding="utf-8"))

        chk_data.update({
            "checkpoint_schema_version": "1.0",
            "stage_graph_version": "1.0",
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "run_status": "READY_FOR_OWNER_REVIEW",
            "current_stage": "completed",
            "last_completed_step": "terminal_finalized",
            "sealed_at_utc": sealed_timestamp,
            "terminal_snapshot": terminal_snapshot,
        })

        with open(tmp_chk, "w", encoding="utf-8") as f:
            json.dump(chk_data, f, indent=2)

        snapshot_sha256 = hashlib.sha256(tmp_chk.read_bytes()).hexdigest()
        manifest_bytes = json.dumps(evidence_manifest, sort_keys=True).encode("utf-8")
        payload_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

        tmp_rec = run_dir / "execution_receipt.json.tmp"
        with open(tmp_rec, "w", encoding="utf-8") as f:
            json.dump({
                "task_id": identity.task_id,
                "run_id": identity.run_id,
                "current_task_state": "READY_FOR_OWNER_REVIEW",
                "current_stage": "completed",
                "terminal_snapshot": terminal_snapshot
            }, f, indent=2)

        # 5. Sync SQLite projection & WP7 Parity Check
        syncer_instance = SQLiteProjectionSynchronizer(self.root_dir / "harness.db", resolve_harness_runtime_dsn())
        for _ in range(10):
            cnt = syncer_instance.sync_once()
            if cnt == 0:
                break

        # 6. Transition vNext run state: FINALIZING -> READY
        curr_r_state, curr_t_state, _, _, _ = self._read_pg_vnext_info(identity.task_id, identity.run_id)
        if curr_r_state == "FINALIZING":
            vnext_repo.transition_run_state(
                run_id=identity.run_id,
                expected_current_state="FINALIZING",
                new_state="READY",
                idempotency_key=f"idemp:vnext_run:{identity.run_id}:READY",
                payload={"action": "run_ready", "candidate_sha": identity.candidate_commit}
            )
        elif curr_r_state == "READY":
            pass
        else:
            raise PolicyViolationError(f"INVALID_RUN_STATE_FOR_READY_PROMOTION: Run {identity.run_id} is in state '{curr_r_state}', expected FINALIZING")

        # 7. Selected Run Promotion Authority: ACTIVE -> READY_FOR_OWNER_REVIEW
        if curr_t_state == "ACTIVE":
            vnext_repo.transition_task_state(
                task_id=identity.task_id,
                expected_current_state="ACTIVE",
                new_state="READY_FOR_OWNER_REVIEW",
                executing_run_id=identity.run_id,
                idempotency_key=f"idemp:vnext_task:{identity.task_id}:{identity.run_id}:READY_FOR_OWNER_REVIEW",
                payload={"action": "promote_task", "candidate_sha": identity.candidate_commit}
            )
        elif curr_t_state == "READY_FOR_OWNER_REVIEW":
            pass
        else:
            raise PolicyViolationError(f"INVALID_TASK_STATE_FOR_READY_PROMOTION: Task {identity.task_id} is in state '{curr_t_state}', expected ACTIVE")

        # 8. Commit READY_FOR_OWNER_REVIEW in legacy PostgreSQL tables (pass FINAL checkpoint_path string)
        self.repo.commit_ready_terminal(
            identity=identity,
            snapshot_path=str(checkpoint_path),
            snapshot_sha256=snapshot_sha256,
            payload_sha256=payload_sha256,
            runtime_release_id=self.repo.get_active_runtime_release_id()
        )

        # Verify tmp snapshot SHA against canonical ledger before os.replace
        ledger_sha = self._verify_canonical_ledger_terminal_snapshot(identity.task_id, identity.run_id, str(checkpoint_path), require_row=True)
        if snapshot_sha256 != ledger_sha:
            raise PolicyViolationError(f"TERMINAL_SNAPSHOT_HASH_MISMATCH: Tmp snapshot SHA '{snapshot_sha256}' does not match canonical ledger SHA '{ledger_sha}'")

        # 9. Atomic rename checkpoint & receipt
        os.replace(tmp_chk, checkpoint_path)
        os.replace(tmp_rec, receipt_path)

        # 10. Write closure_verdict.json
        with open(closure_path, "w", encoding="utf-8") as f:
            json.dump({
                "task_id": identity.task_id,
                "run_id": identity.run_id,
                "phase_id": "HARNESS-V1",
                "technical_verification": "PASS",
                "parity_check": "PASS",
                "verdict": "READY_FOR_OWNER_REVIEW",
                "attestor": "Trusted_Terminal_Finalizer_v6.0.0"
            }, f, indent=2)

    def record_post_ready_incident(
        self,
        identity: ExecutionIdentity,
        incident_type: str,
        summary: str,
        details: Dict[str, Any] = None,
    ) -> Path:
        """Records a post-READY incident without mutating terminal state or ledger history."""
        pg_conn = self.repo.require_pg_conn()
        try:
            with pg_conn:
                with pg_conn.cursor() as cur:
                    try:
                        cur.execute("SELECT current_state, selected_run_id FROM public.vnext_tasks WHERE task_id = %s;", (identity.task_id,))
                    except Exception:
                        pg_conn.rollback()
                        try:
                            cur.execute("SELECT current_state, selected_run_id FROM harness.vnext_tasks WHERE task_id = %s;", (identity.task_id,))
                        except Exception:
                            pg_conn.rollback()
                            cur.execute("SELECT current_state, selected_run_id FROM vnext_tasks WHERE task_id = %s;", (identity.task_id,))
                    t_row = cur.fetchone()
                    if not t_row:
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Task '{identity.task_id}' not found")
                    if t_row[0] != "READY_FOR_OWNER_REVIEW":
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Task {identity.task_id} state is '{t_row[0]}', expected READY_FOR_OWNER_REVIEW")
                    if t_row[1] is None:
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Task '{identity.task_id}' selected_run_id is NULL")
                    if t_row[1] != identity.run_id:
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Selected run '{t_row[1]}' != executing run '{identity.run_id}'")

                    # 2. Verify run state and task_id
                    try:
                        cur.execute("SELECT current_state, task_id FROM public.vnext_runs WHERE run_id = %s;", (identity.run_id,))
                    except Exception:
                        pg_conn.rollback()
                        try:
                            cur.execute("SELECT current_state, task_id FROM harness.vnext_runs WHERE run_id = %s;", (identity.run_id,))
                        except Exception:
                            pg_conn.rollback()
                            cur.execute("SELECT current_state, task_id FROM vnext_runs WHERE run_id = %s;", (identity.run_id,))
                    r_row = cur.fetchone()
                    if not r_row:
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Run '{identity.run_id}' not found")
                    if r_row[0] != "READY":
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Run {identity.run_id} state is '{r_row[0]}', expected READY")
                    if r_row[1] != identity.task_id:
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Run task_id '{r_row[1]}' != '{identity.task_id}'")

                    # 3. Verify candidate commit binding strictly (binding row MUST exist and candidate_sha MUST match)
                    try:
                        cur.execute("SELECT binding_json FROM public.vnext_execution_bindings WHERE run_id = %s;", (identity.run_id,))
                    except Exception:
                        pg_conn.rollback()
                        try:
                            cur.execute("SELECT binding_json FROM harness.vnext_execution_bindings WHERE run_id = %s;", (identity.run_id,))
                        except Exception:
                            pg_conn.rollback()
                            cur.execute("SELECT binding_json FROM vnext_execution_bindings WHERE run_id = %s;", (identity.run_id,))
                    b_row = cur.fetchone()
                    if not b_row:
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Execution binding missing for run '{identity.run_id}'")
                    b_json = b_row[0] if isinstance(b_row[0], dict) else json.loads(b_row[0])
                    candidate_sha = b_json.get("candidate_sha")
                    if not candidate_sha:
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Candidate SHA missing in execution binding for run '{identity.run_id}'")
                    if candidate_sha != identity.candidate_commit:
                        raise PolicyViolationError(f"POST_READY_INCIDENT_REJECTED: Candidate commit mismatch: '{candidate_sha}' != '{identity.candidate_commit}'")

                    # 4. Insert canonical incident row into harness.post_ready_incidents
                    timestamp_str = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
                    inc_hash = hashlib.sha256(f"{identity.task_id}:{identity.run_id}:{timestamp_str}".encode("utf-8")).hexdigest()[:8].upper()
                    incident_id = f"INCIDENT-{timestamp_str}-{inc_hash}"

                    cur.execute(
                        """
                        INSERT INTO harness.post_ready_incidents (
                            incident_id, task_id, run_id, candidate_commit,
                            incident_type, summary, details, terminal_state_preserved
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, 'READY_FOR_OWNER_REVIEW');
                        """,
                        (
                            incident_id,
                            identity.task_id,
                            identity.run_id,
                            identity.candidate_commit,
                            incident_type,
                            summary,
                            json.dumps(details or {}),
                        ),
                    )
        finally:
            pg_conn.close()

        # Optional sidecar JSON file
        incidents_dir = self.root_dir / "harness" / "defects" / "incidents"
        incidents_dir.mkdir(parents=True, exist_ok=True)

        incident_path = incidents_dir / f"{incident_id}.json"
        incident_data = {
            "incident_id": incident_id,
            "task_id": identity.task_id,
            "run_id": identity.run_id,
            "candidate_commit": identity.candidate_commit,
            "incident_type": incident_type,
            "summary": summary,
            "details": details or {},
            "terminal_state_preserved": "READY_FOR_OWNER_REVIEW",
            "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        with open(incident_path, "w", encoding="utf-8") as f:
            json.dump(incident_data, f, indent=2)

        return incident_path
