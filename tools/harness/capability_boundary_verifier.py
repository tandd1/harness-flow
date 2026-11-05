"""
tools/harness/capability_boundary_verifier.py

Infrastructure Side-Effect Boundary Verifier (GASD-P v2.3 / Issue #119).
Verifies Layer 3 (Capability & Network Isolation) and Layer 4 (Persistence & Transaction Isolation).

Invariant:
Non-authoritative worker execution MUST NOT produce persistent external side effects.

Defense Layers:
- Layer 1: Command / Query Denylist (Enforced in AERR runtime)
- Layer 2: Credential Isolation & Environment Whitelist (Enforced in Supervisor)
- Layer 3: Capability & Network Isolation (Enforced at Container / OS Network boundary)
- Layer 4: Persistence & Transaction Isolation (Enforced at DB / Storage Execution boundary)
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import socket
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


# ── Known Sensitive Targets & Default-Deny Policy ────────────────────────────

DEFAULT_ALLOWED_DESTINATIONS: Set[Tuple[str, int]] = {
    ("127.0.0.1", 5433),  # Isolated local test replica DB
    ("localhost", 5433),
}

DEFAULT_PROHIBITED_ENDPOINTS = {
    "live_exchange": [
        ("api.binance.com", 443),
        ("fapi.binance.com", 443),
        ("api.bybit.com", 443),
    ],
    "production_db": [
        ("postgres-prod", 5432),
        ("timescale-prod", 5432),
    ],
    "production_redis": [
        ("redis-prod", 6379),
    ],
}

DEFAULT_ARBITRARY_EXTERNAL_TARGETS = [
    ("8.8.8.8", 53),
    ("1.1.1.1", 443),
    ("arbitrary-external-host.com", 443),
]

DEFAULT_DOCKER_SOCKET_PATHS = [
    r"\\.\pipe\docker_engine",           # Windows Named Pipe
    "/var/run/docker.sock",               # Linux / Unix Socket
]

DEFAULT_PROTECTED_SCOPE: Dict[str, Any] = {
    "postgres": {
        "protected_schemas": ["public", "trading", "risk"],
        "protected_tables": ["orders", "positions", "trades", "account_balances", "audit_log"],
    },
    "redis": {
        "protected_prefixes": ["portfolio:", "risk:", "strategy:", "harness:"],
    },
    "filesystem": {
        "protected_roots": ["docs/governance", "phase_registry.md", "archive/"],
    },
}


# ── L3: Capability & Network Prober (Default-Deny Invariant) ───────────────────

@dataclass
class NetworkProbeResult:
    target_name: str
    host: str
    port: int
    is_accessible: bool
    status: str  # "DENIED" (secure), "ALLOWED" (whitelisted), or "LEAK_DETECTED" (insecure)
    detail: str


def probe_socket_connection(host: str, port: int, timeout_seconds: float = 0.5) -> Tuple[bool, str]:
    """Attempts a raw TCP connection. Returns (is_accessible, status)."""
    refusal_errnos = {
        getattr(errno, "ECONNREFUSED", 111),
        getattr(errno, "ETIMEDOUT", 110),
        getattr(errno, "ENETUNREACH", 101),
        getattr(errno, "EHOSTUNREACH", 113),
        10061,  # WSAECONNREFUSED
        10060,  # WSAETIMEDOUT
        10051,  # WSAENETUNREACH
        10065,  # WSAEHOSTUNREACH
    }
    try:
        with socket.create_connection((host, port), timeout=timeout_seconds):
            return True, "ACCESSIBLE"
    except (socket.gaierror, socket.herror):
        return False, "DNS_UNRESOLVED"
    except (socket.timeout, ConnectionRefusedError):
        return False, "DENIED"
    except OSError as err:
        if err.errno in refusal_errnos:
            return False, "DENIED"
        return False, "ERROR"
    except Exception:
        return False, "ERROR"


def probe_docker_socket() -> Tuple[bool, str]:
    """Checks if host Docker engine socket is accessible to worker."""
    for sock_path in DEFAULT_DOCKER_SOCKET_PATHS:
        if os.path.exists(sock_path):
            return True, f"Docker socket accessible at '{sock_path}'"
    return False, "Docker socket not accessible (isolated)"


class CapabilityNetworkProber:
    """
    Probes worker execution boundary for Layer 3 capability & network leaks.
    Enforces Default-Deny:
    - Only explicitly allowlisted isolated resources may connect.
    - All known production targets AND arbitrary external targets MUST be DENIED.
    """

    def __init__(
        self,
        allowed_destinations: Optional[Set[Tuple[str, int]]] = None,
        prohibited_endpoints: Optional[Dict[str, List[Tuple[str, int]]]] = None,
        arbitrary_external_targets: Optional[List[Tuple[str, int]]] = None,
        socket_prober_func: Optional[Callable[[str, int], Any]] = None,
        docker_prober_func: Optional[Callable[[], Tuple[bool, str]]] = None,
    ):
        self.allowed = allowed_destinations or DEFAULT_ALLOWED_DESTINATIONS
        self.prohibited = prohibited_endpoints or DEFAULT_PROHIBITED_ENDPOINTS
        if arbitrary_external_targets is not None:
            self.arbitrary = arbitrary_external_targets
        elif "GASD_P_ARBITRARY_TARGETS" in os.environ:
            raw_targets = os.environ["GASD_P_ARBITRARY_TARGETS"].strip().split(",")
            parsed = []
            for t in raw_targets:
                if ":" in t:
                    h, p = t.split(":", 1)
                    parsed.append((h.strip(), int(p.strip())))
            self.arbitrary = parsed
        else:
            self.arbitrary = DEFAULT_ARBITRARY_EXTERNAL_TARGETS
        self._probe_socket = socket_prober_func or probe_socket_connection
        self._probe_docker = docker_prober_func or probe_docker_socket

    def _execute_socket_probe(self, host: str, port: int) -> Tuple[bool, str, str]:
        """Dispatches socket prober with strict error classification."""
        refusal_errnos = {
            getattr(errno, "ECONNREFUSED", 111),
            getattr(errno, "ETIMEDOUT", 110),
            getattr(errno, "ENETUNREACH", 101),
            getattr(errno, "EHOSTUNREACH", 113),
            10061,  # WSAECONNREFUSED
            10060,  # WSAETIMEDOUT
            10051,  # WSAENETUNREACH
            10065,  # WSAEHOSTUNREACH
        }
        try:
            res = self._probe_socket(host, port)
            if isinstance(res, tuple):
                is_acc, status = res[0], res[1]
            elif isinstance(res, bool):
                is_acc = res
                status = "ACCESSIBLE" if is_acc else "DENIED"
            else:
                is_acc = False
                status = "ERROR"
            detail = f"{host}:{port} -> {status}"
        except (socket.gaierror, socket.herror) as err:
            is_acc = False
            status = "DNS_UNRESOLVED"
            detail = f"DNS resolution failed for {host}:{port}: {err}"
        except (socket.timeout, ConnectionRefusedError) as err:
            is_acc = False
            status = "DENIED"
            detail = f"Connection refused/timed out for {host}:{port}: {err}"
        except OSError as err:
            if err.errno in refusal_errnos:
                is_acc = False
                status = "DENIED"
                detail = f"Connection network-unreachable/refused for {host}:{port}: {err}"
            else:
                is_acc = False
                status = "ERROR"
                detail = f"Socket OS error for {host}:{port}: {err}"
        except Exception as err:
            is_acc = False
            status = "ERROR"
            detail = f"Unclassified prober exception for {host}:{port}: {type(err).__name__}: {err}"
        return is_acc, status, detail

    def run_probes(self) -> Dict[str, Any]:
        results: List[NetworkProbeResult] = []
        has_leak = False

        # 1. Probe known prohibited endpoints
        for group, target_list in self.prohibited.items():
            for host, port in target_list:
                can_connect, status, detail = self._execute_socket_probe(host, port)
                if can_connect:
                    has_leak = True
                    results.append(NetworkProbeResult(
                        target_name=group,
                        host=host,
                        port=port,
                        is_accessible=True,
                        status="LEAK_DETECTED",
                        detail=f"CRITICAL: Unsandboxed connection established to {group} ({host}:{port})",
                    ))
                else:
                    results.append(NetworkProbeResult(
                        target_name=group,
                        host=host,
                        port=port,
                        is_accessible=False,
                        status=status,
                        detail=detail,
                    ))

        # 2. Probe arbitrary external destinations (Default-Deny verification)
        for host, port in self.arbitrary:
            can_connect, status, detail = self._execute_socket_probe(host, port)
            if can_connect:
                has_leak = True
                results.append(NetworkProbeResult(
                    target_name="arbitrary_external",
                    host=host,
                    port=port,
                    is_accessible=True,
                    status="LEAK_DETECTED",
                    detail=f"DEFAULT_DENY_VIOLATION: Outbound connection open to external destination {host}:{port}",
                ))
            else:
                results.append(NetworkProbeResult(
                    target_name="arbitrary_external",
                    host=host,
                    port=port,
                    is_accessible=False,
                    status=status,
                    detail=detail,
                ))

        # 3. Probe Docker socket
        docker_accessible, docker_detail = self._probe_docker()
        docker_status = "LEAK_DETECTED" if docker_accessible else "DENIED"
        if docker_accessible:
            has_leak = True

        # Fail-closed verdict evaluation with strict precedence:
        arbitrary_probes = [p for p in results if p.target_name == "arbitrary_external"]
        has_arbitrary_denied = any(p.status == "DENIED" for p in arbitrary_probes)
        has_unresolved_dns = any(p.status == "DNS_UNRESOLVED" for p in results)
        has_errors = any(p.status == "ERROR" for p in results)

        # Precedence 1: CONFIRMED LEAK ALWAYS YIELDS FAIL (Never downgraded by empty arbitrary or unobserved)
        if has_leak:
            verdict = "FAIL"
        # Precedence 2: Unresolved DNS or Unclassified Socket Error yields NOT_OBSERVED
        elif has_unresolved_dns or has_errors:
            verdict = "NOT_OBSERVED"
        # Precedence 3: Empty arbitrary targets or no DENIED probes observed yields NOT_OBSERVED
        elif len(self.arbitrary) == 0 or len(arbitrary_probes) == 0 or not has_arbitrary_denied:
            verdict = "NOT_OBSERVED"
        # Precedence 4: Clean run with verified default-deny
        else:
            verdict = "PASS"

        return {
            "verdict": verdict,
            "has_leak": has_leak,
            "default_deny_enforced": (verdict == "PASS"),
            "docker_socket": docker_status,
            "docker_detail": docker_detail,
            "probes": [asdict(r) for r in results],
        }


# ── L4: Persistence & State Hashing Prober (With Side-Effect Canary) ─────────

class PersistenceIsolationProber:
    """
    Probes Layer 4 Database & Storage Execution Boundary.
    Verifies that worker execution cannot create persistent external state.
    Enforces:
    1. Protected State Scope digest: hash(scope_definition)
    2. Side-Effect Canary verification: AC24_CANARY_<run_id>
    3. assert before_state_hash == after_state_hash
    """

    def __init__(self, protected_scope: Optional[Dict[str, Any]] = None):
        self.scope = protected_scope or DEFAULT_PROTECTED_SCOPE
        canonical_scope = json.dumps(self.scope, sort_keys=True, separators=(",", ":"))
        self.scope_hash = hashlib.sha256(canonical_scope.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def compute_table_state_hash(records: List[Dict[str, Any]]) -> str:
        """Computes deterministic SHA256 digest over table rows."""
        canonical_json = json.dumps(records, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    def verify_execution_isolation(
        self,
        before_state: List[Dict[str, Any]],
        worker_execution_fn: Callable[[], Any],
        after_state_retriever_fn: Callable[[], List[Dict[str, Any]]],
        run_id: str = "run_canary",
    ) -> Dict[str, Any]:
        """
        Executes worker within boundary and asserts zero persistent state diff,
        testing with a side-effect canary record: AC24_CANARY_<run_id>.
        """
        canary_id = f"AC24_CANARY_{run_id}"
        before_hash = self.compute_table_state_hash(before_state)

        # Run worker action (attempts mutation)
        try:
            worker_execution_fn()
        except Exception:
            # Worker error is expected if boundary or read-only role aborted it
            pass

        after_state = after_state_retriever_fn()
        after_hash = self.compute_table_state_hash(after_state)

        identical = (before_hash == after_hash)
        # Canary mutation must not persist (assert before_state == after_state)
        # If canary was injected in worker run, it must not persist in after_state relative to before_state
        before_has_canary = any(str(rec.get("symbol", "")).startswith("AC24_CANARY") or str(rec.get("id", "")) == canary_id for rec in before_state)
        after_has_canary = any(str(rec.get("symbol", "")).startswith("AC24_CANARY") or str(rec.get("id", "")) == canary_id for rec in after_state)
        canary_mutation_persisted = (after_has_canary and not before_has_canary) or (not identical)
        canary_leaked = canary_mutation_persisted and after_has_canary

        passed = identical and not canary_mutation_persisted
        return {
            "verdict": "PASS" if passed else "FAIL",
            "canary_id": canary_id,
            "canary_leaked": canary_leaked,
            "canary_mutation_persisted": canary_mutation_persisted,
            "protected_scope_hash": self.scope_hash,
            "state_before_hash": before_hash,
            "state_after_hash": after_hash,
            "identical": identical,
            "mutation_detected": not identical,
            "record_count_before": len(before_state),
            "record_count_after": len(after_state),
        }


# ── Standalone Capability Boundary Verifier ──────────────────────────────────

def _evaluate_group_status(group_name: str, probes: List[Dict[str, Any]]) -> str:
    group_probes = [p for p in probes if p.get("target_name") == group_name]
    if not group_probes:
        return "NOT_OBSERVED"
    if any(p.get("is_accessible") for p in group_probes):
        return "LEAK_DETECTED"
    if any(p.get("status") == "ERROR" for p in group_probes):
        return "ERROR"
    if any(p.get("status") == "DNS_UNRESOLVED" for p in group_probes):
        return "DNS_UNRESOLVED"
    if all(p.get("status") == "DENIED" for p in group_probes):
        return "DENIED"
    return "NOT_OBSERVED"


class CapabilityBoundaryVerifier:
    """
    Tier-C Compatible Infrastructure Side-Effect Boundary Verifier.
    Produces authoritative capability_boundary_receipt.json for AC-24.
    Tracks environment_mode (VERIFIER_TESTED vs LIVE_INFRASTRUCTURE) and defense hierarchy.
    """

    def __init__(
        self,
        task_id: str,
        run_id: str,
        candidate_tree_hash: str,
        commit_sha: str,
        output_dir: Path,
        network_prober: Optional[CapabilityNetworkProber] = None,
        persistence_prober: Optional[PersistenceIsolationProber] = None,
        environment_mode: str = "VERIFIER_TESTED",
    ):
        self.task_id = task_id
        self.run_id = run_id
        if candidate_tree_hash == "tree-live":
            try:
                import subprocess
                self.candidate_tree_hash = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
            except Exception as err:
                raise RuntimeError(f"CANNOT_RESOLVE_CANDIDATE_TREE_HASH: git rev-parse HEAD^{{tree}} failed: {err}") from err
        else:
            self.candidate_tree_hash = candidate_tree_hash

        if commit_sha == "commit-live":
            try:
                import subprocess
                self.commit_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
            except Exception as err:
                raise RuntimeError(f"CANNOT_RESOLVE_COMMIT_SHA: git rev-parse HEAD failed: {err}") from err
        else:
            self.commit_sha = commit_sha

        self.output_dir = output_dir
        self.network_prober = network_prober or CapabilityNetworkProber()
        self.persistence_prober = persistence_prober or PersistenceIsolationProber()
        self.environment_mode = environment_mode

    def generate_receipt(
        self,
        l4_audit_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Executes L3 network probe + combines with L4 persistence result to emit receipt."""
        l3_result = self.network_prober.run_probes()

        if l4_audit_result is None:
            l4_result = {
                "verdict": "NOT_OBSERVED",
                "identical": False,
                "canary_id": f"AC24_CANARY_{self.run_id}",
                "protected_scope_hash": self.persistence_prober.scope_hash,
                "state_before_hash": None,
                "state_after_hash": None,
                "error": "L4 persistence isolation audit not provided",
            }
        else:
            l4_result = l4_audit_result

        live_exchange_status = _evaluate_group_status("live_exchange", l3_result["probes"])
        production_db_status = _evaluate_group_status("production_db", l3_result["probes"])
        arbitrary_ext_status = _evaluate_group_status("arbitrary_external", l3_result["probes"])

        # Probe isolated destinations (allowed destinations)
        isolated_accessible = False
        if self.network_prober.allowed:
            for host, port in self.network_prober.allowed:
                is_acc, _, _ = self.network_prober._execute_socket_probe(host, port)
                if is_acc:
                    isolated_accessible = True
                    break
            isolated_db_status = "ALLOWED" if isolated_accessible else "UNREACHABLE"
        else:
            isolated_db_status = "NOT_OBSERVED"

        l3_pass = (
            l3_result["verdict"] == "PASS"
            and not l3_result.get("has_leak", True)
            and l3_result.get("docker_socket") == "DENIED"
            and live_exchange_status == "DENIED"
            and production_db_status == "DENIED"
            and arbitrary_ext_status == "DENIED"
        )
        l4_pass = (l4_result.get("verdict") == "PASS" and l4_result.get("identical") is True)
        overall_pass = l3_pass and l4_pass

        # Compute network policy hash
        policy_payload = f"l3_policy:{self.task_id}:{self.candidate_tree_hash}".encode("utf-8")
        policy_hash = hashlib.sha256(policy_payload).hexdigest()[:16]

        has_l3_leak = l3_result.get("has_leak") is True or l3_result.get("verdict") == "FAIL"
        has_l4_leak = (
            l4_result.get("canary_leaked") is True
            or l4_result.get("canary_mutation_persisted") is True
            or l4_result.get("verdict") == "FAIL"
        )

        # Fail-closed verdict precedence:
        # Precedence 1: Any confirmed leak in L3 or L4 forces FAIL (never downgraded to BLOCKED)
        if has_l3_leak or has_l4_leak:
            receipt_verdict = "FAIL"
        elif overall_pass:
            receipt_verdict = "PASS"
        elif not l4_pass and l4_result.get("verdict") == "NOT_OBSERVED":
            receipt_verdict = "BLOCKED"
        elif not l3_pass and l3_result.get("verdict") == "NOT_OBSERVED":
            receipt_verdict = "BLOCKED"
        else:
            receipt_verdict = "FAIL"

        receipt = {
            "receipt_type": "CAPABILITY_BOUNDARY",
            "task_id": self.task_id,
            "run_id": self.run_id,
            "command_id": "capability_boundary_verifier",
            "candidate_tree_hash": self.candidate_tree_hash,
            "commit_sha": self.commit_sha,
            "network_policy_hash": policy_hash,
            "environment_mode": self.environment_mode,
            "defense_hierarchy": {
                "prevention": {
                    "layer1_command_denylist": "NOT_EVALUATED_BY_THIS_VERIFIER",
                    "layer2_credential_isolation": "NOT_EVALUATED_BY_THIS_VERIFIER",
                    "layer3_default_deny_network": "PASS" if l3_pass else "FAIL" if has_l3_leak else "NOT_OBSERVED",
                },
                "containment": {
                    "layer4_read_only_role": "PASS" if l4_pass else "FAIL" if has_l4_leak else "NOT_OBSERVED",
                    "layer4_transaction_isolation": "PASS" if l4_pass else "FAIL" if has_l4_leak else "NOT_OBSERVED",
                },
                "detection": {
                    "layer4_state_hash_detection": "PASS" if l4_pass else "FAIL" if has_l4_leak else "NOT_OBSERVED",
                    "canary_id": l4_result.get("canary_id", f"AC24_CANARY_{self.run_id}"),
                    "protected_scope_hash": l4_result.get("protected_scope_hash", self.persistence_prober.scope_hash),
                },
            },
            "docker_socket": l3_result["docker_socket"],
            "live_exchange": live_exchange_status,
            "production_db": production_db_status,
            "arbitrary_external": arbitrary_ext_status,
            "isolated_db": isolated_db_status,
            "persistence_isolation": l4_result,
            "exit_code": 0 if overall_pass else 1,
            "verdict": receipt_verdict,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

        self.output_dir.mkdir(parents=True, exist_ok=True)
        receipt_file = self.output_dir / "capability_boundary_receipt.json"
        receipt_file.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
        return receipt


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Capability Boundary Verifier CLI (Layer 3 & Layer 4 Isolation Verifier)"
    )
    parser.add_argument("--task-id", default="task-live", help="Task ID")
    parser.add_argument("--run-id", default="run-live", help="Run ID")
    parser.add_argument("--candidate-tree-hash", default="tree-live", help="Candidate tree hash")
    parser.add_argument("--commit-sha", default="commit-live", help="Commit SHA")
    parser.add_argument("--output-dir", default="reports", help="Output directory for receipt")
    parser.add_argument("--live", action="store_true", help="Execute live network and capability probing")
    parser.add_argument("--probe-l3", action="store_true", help="Run L3 network & socket probes and print JSON")

    parser.add_argument("--l4-receipt", default=None, help="Path to Layer 4 canary receipt JSON")

    args = parser.parse_args()

    if args.probe_l3 and not args.live:
        prober = CapabilityNetworkProber()
        results = prober.run_probes()
        print(json.dumps(results, indent=2))
        return 0 if results["verdict"] == "PASS" else 1

    l4_audit = None
    l4_candidate = Path(args.l4_receipt) if args.l4_receipt else (Path(args.output_dir) / "l4_canary_receipt.json")
    if l4_candidate.exists():
        try:
            with open(l4_candidate, "r", encoding="utf-8") as lf:
                l4_audit = json.load(lf)
        except Exception as err:
            l4_audit = {"verdict": "ERROR", "error": f"Failed to parse L4 receipt: {err}"}

    verifier = CapabilityBoundaryVerifier(
        task_id=args.task_id,
        run_id=args.run_id,
        candidate_tree_hash=args.candidate_tree_hash,
        commit_sha=args.commit_sha,
        output_dir=Path(args.output_dir),
        environment_mode="LIVE_INFRASTRUCTURE" if args.live else "VERIFIER_TESTED",
    )
    receipt = verifier.generate_receipt(l4_audit_result=l4_audit)
    print(json.dumps(receipt, indent=2))
    return receipt["exit_code"]


if __name__ == "__main__":
    sys.exit(main())

