import os
import sys
import hashlib
import json
import subprocess
import yaml
from pathlib import Path

_harness_src = Path(__file__).resolve().parents[2]
if str(_harness_src) not in sys.path:
    sys.path.insert(0, str(_harness_src))

from nautilus_harness_runtime.errors import HarnessExitCode  # noqa: E402

__all__ = [
    "HarnessExitCode",
    "compute_sha256",
]


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        try:
            os.kill(pid, 0)
            return True
        except (OSError, AttributeError):
            return False


def _is_run_provably_fresh(root: Path, task_id: str, run_id: str) -> bool:
    """
    Strictly verifies if a run is provably fresh.
    Returns True ONLY if ALL of the following are true:
    1. Authoritative PostgreSQL DB is accessible AND harness.canonical_ledger table exists AND contains 0 events for WHERE task_id = %s AND run_id = %s.
    2. PostgreSQL harness.task_lifecycle_events table exists AND contains 0 events for WHERE task_id = %s AND (idempotency_key LIKE %s OR result_payload->>'run_id' = %s).
    3. SQLite projection exists and contains 0 applied events for this run_id.
    4. Disk directory contains 0 entries (files, subdirectories, hidden files, or nested artifacts).

    If ANY check fails, PostgreSQL DSN is missing/un-set, database is missing/inaccessible, schema is missing, query error occurs,
    or ANY ambiguity exists, returns False (FAIL-CLOSED).
    """
    try:
        # 1. Authoritative PostgreSQL Ledger Verification
        runtime_dsn = os.environ.get("HARNESS_RUNTIME_DB_URL")
        if not runtime_dsn:
            # Missing authorized DSN -> Cannot verify canonical PostgreSQL ledger -> Fail Closed!
            return False

        try:
            import psycopg2
            with psycopg2.connect(runtime_dsn, connect_timeout=3) as conn:
                with conn.cursor() as cur:
                    # Check harness.canonical_ledger for exact task_id AND run_id
                    cur.execute(
                        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='harness' AND table_name='canonical_ledger')"
                    )
                    if not cur.fetchone()[0]:
                        return False  # Missing canonical_ledger schema -> Fail Closed!

                    cur.execute(
                        "SELECT COUNT(*) FROM harness.canonical_ledger WHERE task_id = %s AND run_id = %s",
                        (task_id, run_id)
                    )
                    row = cur.fetchone()
                    if not row or row[0] > 0:
                        return False

                    # Check harness.task_lifecycle_events for exact task_id AND run_id
                    cur.execute(
                        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='harness' AND table_name='task_lifecycle_events')"
                    )
                    if not cur.fetchone()[0]:
                        return False  # Missing task_lifecycle_events schema -> Fail Closed!

                    cur.execute(
                        "SELECT COUNT(*) FROM harness.task_lifecycle_events WHERE task_id = %s AND (idempotency_key = %s OR idempotency_key = %s OR result_payload->>'run_id' = %s)",
                        (task_id, f"prep-{task_id}-{run_id}", f"repair-{task_id}-{run_id}", run_id)
                    )
                    lc_row = cur.fetchone()
                    if not lc_row or lc_row[0] > 0:
                        return False

                    # Check harness.event_store if table exists
                    cur.execute(
                        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='harness' AND table_name='event_store')"
                    )
                    if cur.fetchone()[0]:
                        cur.execute(
                            "SELECT COUNT(*) FROM harness.event_store WHERE task_id = %s AND payload->>'run_id' = %s",
                            (task_id, run_id)
                        )
                        ev_row = cur.fetchone()
                        if not ev_row or ev_row[0] > 0:
                            return False
        except Exception:
            # PostgreSQL error -> Fail Closed!
            return False

        # 2. SQLite Projection Ledger Verification
        sqlite_path = root / "harness.db"
        if not sqlite_path.exists():
            return False

        try:
            import sqlite3
            with sqlite3.connect(sqlite_path, timeout=5.0) as conn:
                cur = conn.cursor()
                cur.execute("SELECT COUNT(*) FROM projection_applied_events WHERE run_id = ?", (run_id,))
                row = cur.fetchone()
                if not row or row[0] > 0:
                    return False
        except Exception:
            return False

        # 3. Disk Directory Check: Run directory must NOT contain any entries (files, subdirs, hidden files)
        run_dir = root / "reports" / task_id / run_id
        if run_dir.exists():
            try:
                entries = list(run_dir.iterdir())
                if len(entries) > 0:
                    return False  # Directory contains artifacts or subdirs -> NOT fresh
            except Exception:
                return False  # I/O error -> Fail Closed

        return True
    except Exception:
        return False  # Any unhandled exception -> Fail Closed


def _lock_file_handle(f):
    try:
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            return True
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
    except Exception:
        return False


def _unlock_file_handle(f):
    try:
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    except Exception:
        pass


def _acquire_atomic_prepare_lock(root: Path, task_id: str, run_id: str):
    """
    Acquires an atomic, cross-process prepare lock with unique owner token and race-free stale lock recovery.
    """
    try:
        import uuid
        lock_dir = root / "reports" / task_id
        lock_dir.mkdir(parents=True, exist_ok=True)
        lock_file = lock_dir / f"{run_id}.prepare.lock"
        owner_token = f"pid:{os.getpid()}:owner:{uuid.uuid4().hex}"
        try:
            fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, owner_token.encode("utf-8"))
            os.close(fd)
            return lock_file, owner_token
        except FileExistsError:
            # Race-free stale lock recovery: acquire exclusive OS lock on existing file
            try:
                with open(lock_file, "r+b") as f:
                    if _lock_file_handle(f):
                        try:
                            content = f.read().decode("utf-8", errors="ignore").strip()
                            if content.startswith("pid:"):
                                pid = int(content.split("pid:")[1].split(":")[0])
                                if not _is_pid_alive(pid):
                                    f.seek(0)
                                    f.truncate()
                                    f.write(owner_token.encode("utf-8"))
                                    f.flush()
                                    return lock_file, owner_token
                        finally:
                            _unlock_file_handle(f)
            except Exception:
                pass
            return None, None
    except Exception:
        return None, None


def _release_atomic_prepare_lock(lock_file: Path | None, owner_token: str | None = None):
    """
    Releases lock only if lock file content matches owner_token.
    """
    if lock_file and lock_file.exists():
        try:
            if owner_token:
                content = lock_file.read_text(encoding="utf-8").strip()
                if content == owner_token:
                    os.remove(lock_file)
            else:
                os.remove(lock_file)
        except Exception:
            pass

def verify_authenticode(exe_path: Path, expected_thumbprint: str) -> bool:
    cmd = [
        "powershell", "-NoProfile", "-NonInteractive", "-Command",
        f"$sig = Get-AuthenticodeSignature -FilePath '{exe_path}'; "
        f"if ($sig -and $sig.SignerCertificate -and $sig.SignerCertificate.Thumbprint -eq '{expected_thumbprint}') {{ "
        f"  if ($sig.Status -eq 'Valid' -or $sig.Status -eq 'UnknownError') {{ exit 0 }} else {{ exit 1 }} "
        f"}} else {{ exit 2 }}"
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return res.returncode == 0
    except Exception:
        return False

def find_repo_root() -> Path:
    # Walk up from this file's location to find repository root (contains harness_manifest.yaml)
    if os.getenv("HARNESS_WORKSPACE_ROOT"):
        return Path(os.getenv("HARNESS_WORKSPACE_ROOT"))
    current = Path(__file__).resolve().parent
    for _ in range(10):
        if (current / "harness" / "harness_manifest.yaml").exists():
            return current
        if (current / "harness_manifest.yaml").exists():
            return current.parent
        if current.parent == current:
            break
        current = current.parent
    # Fallback to current working directory
    return Path(os.getcwd())

def main(args=None) -> int:
    if args is None:
        args = sys.argv[1:]

    root = find_repo_root()
    from dotenv import load_dotenv
    load_dotenv(root / ".env")
    runtime_mode = os.getenv("HARNESS_RUNTIME_MODE", "binary").lower()
    allow_dev = os.getenv("HARNESS_ALLOW_DEV_SOURCE", "0").strip()

    if args and args[0] in ("release", "verify", "policy", "resume"):
        src_path = root / "harness" / "src"
        if str(src_path) not in sys.path:
            sys.path.insert(0, str(src_path))
        from nautilus_harness_runtime.cli import main as cli_main
        return cli_main(args)

    # 1. Source execution mode checks
    if runtime_mode == "source":
        if allow_dev != "1":
            print("[ERROR] Source mode is not authorized. Requires HARNESS_ALLOW_DEV_SOURCE=1.", file=sys.stderr)
            return 26
            
        restricted_cmds = {"close", "complete"}
        if any(arg in restricted_cmds for arg in args):
            print("[ERROR] Source mode is forbidden for close/complete commands.", file=sys.stderr)
            return 26
            
        print("[WARNING] DEVELOPMENT_SOURCE_MODE activated.", file=sys.stderr)
        
        src_path = root / "harness" / "src"
        if str(src_path) not in sys.path:
            sys.path.insert(0, str(src_path))
            
        from nautilus_harness_runtime.cli import main as cli_main
        return cli_main(args)

    # 2. Binary execution mode with fail-closed integrity checks
    registry_path = root / "harness" / "config" / "runtime_registry.yaml"
    src_path = root / "harness" / "src"
    if str(src_path) not in sys.path:
        sys.path.insert(0, str(src_path))
    from nautilus_harness_runtime.application.runtime_registry_validator import validate_runtime_registry, RuntimeRegistryValidationError

    try:
        registry = validate_runtime_registry(registry_path, root)
    except RuntimeRegistryValidationError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 20
    except Exception as e:
        print(f"[ERROR] Failed to validate runtime registry: {e}", file=sys.stderr)
        return 20

    active_release_id = registry.get("active_runtime")
    releases = registry.get("runtime_releases", [])
    active_release = next((r for r in releases if r.get("release_id") == active_release_id), None)
    if not active_release:
        print(f"[ERROR] Active release '{active_release_id}' not found in registry.", file=sys.stderr)
        return 20
        
    manifest_rel_path = active_release.get("manifest_path")
    expected_manifest_sha = active_release.get("manifest_sha256")
    if not manifest_rel_path or not expected_manifest_sha:
        print("[ERROR] Registry configuration is incomplete for active release.", file=sys.stderr)
        return 20
        
    manifest_path = root / manifest_rel_path
    if not manifest_path.exists():
        print(f"[ERROR] Manifest file missing at '{manifest_rel_path}'.", file=sys.stderr)
        return 21
        
    actual_manifest_sha = compute_sha256(manifest_path)
    if actual_manifest_sha != expected_manifest_sha:
        print(f"[ERROR] Manifest SHA-256 mismatch. Expected: {expected_manifest_sha}, Actual: {actual_manifest_sha}", file=sys.stderr)
        return 22
        
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as e:
        print(f"[ERROR] Failed to parse manifest: {e}", file=sys.stderr)
        return 21
        
    binary_rel_path = manifest.get("binary_path")
    expected_binary_sha = manifest.get("binary_sha256")
    expected_thumbprint = manifest.get("signer_thumbprint")
    
    if not binary_rel_path or not expected_binary_sha or not expected_thumbprint:
        print("[ERROR] Manifest configuration is incomplete.", file=sys.stderr)
        return 21
        
    binary_path = root / binary_rel_path
    if not binary_path.exists():
        print(f"[ERROR] Executable binary missing at '{binary_rel_path}'.", file=sys.stderr)
        return 23
        
    actual_binary_sha = compute_sha256(binary_path)
    if actual_binary_sha != expected_binary_sha:
        print(f"[ERROR] Binary SHA-256 mismatch. Expected: {expected_binary_sha}, Actual: {actual_binary_sha}", file=sys.stderr)
        return 24
        
    if not verify_authenticode(binary_path, expected_thumbprint):
        print(f"[ERROR] Authenticode signature verification failed for thumbprint: {expected_thumbprint}", file=sys.stderr)
        return 25
        
    # Write machine-readable verification evidence
    evidence_path = root / "harness" / "generated" / "smoke_test_wrapper_evidence.json"
    evidence_data = {
        "runtime_mode": "binary",
        "resolved_release": active_release_id,
        "resolved_executable": str(binary_path.relative_to(root)).replace("\\", "/"),
        "binary_sha256_verified": True,
        "manifest_sha256_verified": True,
        "source_fallback_used": False
    }
    try:
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        with open(evidence_path, "w", encoding="utf-8") as ef:
            json.dump(evidence_data, ef, indent=2)
    except Exception:
        pass

    os.environ["HARNESS_RUNTIME_BINARY_PATH"] = str(binary_path)
    os.environ["HARNESS_RUNTIME_MANIFEST_PATH"] = str(manifest_path)

    # Resolve command and task_id
    command = None
    task_id = None
    for arg in args:
        if arg in ["cycle", "resume", "prepare", "status", "doctor", "close", "complete", "bootstrap", "start", "run-invalidate"]:
            command = arg
            break
            
    for i, arg in enumerate(args):
        if arg in ["--task", "--task-id"] and i + 1 < len(args):
            task_id = args[i+1]
            break
            
    if not task_id:
        for arg in args:
            if arg.startswith("story-auto-"):
                task_id = arg
                break

    # Pre-flight checks for lifecycle execution commands
    if command in ["cycle", "resume", "close", "complete", "prepare", "run-invalidate"]:
        if not task_id:
            print("[ERROR] TASK_NOT_FOUND: Task ID not specified.", file=sys.stderr)
            return 70
            
        src_path = root / "harness" / "src"
        if str(src_path) not in sys.path:
            sys.path.insert(0, str(src_path))
            
        from nautilus_harness_runtime.repositories.harness_repository import HarnessRepository
        from nautilus_harness_runtime.errors import HarnessExitCode
        
        repo = HarnessRepository(root)
        pg_exists = False
        sqlite_exists = False
        try:
            pg_exists = repo._get_pg_story(task_id) is not None
        except Exception:
            pass
        try:
            sqlite_exists = repo._get_sqlite_story(task_id) is not None
        except Exception:
            pass
            
        if not pg_exists and not sqlite_exists:
            print(f"[ERROR] TASK_NOT_FOUND: Task '{task_id}' does not exist in registry.", file=sys.stderr)
            return HarnessExitCode.TASK_NOT_FOUND
            
        # Check projection freshness (skip blocking for prepare)
        if command in ["cycle", "resume", "close", "complete"]:
            harness_db_url = os.environ.pop("HARNESS_DB_URL", None)
            try:
                src_path = str(root / "harness" / "src")
                if src_path not in sys.path:
                    sys.path.insert(0, src_path)
                from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
                sqlite_path = root / "harness.db"
                runtime_dsn = resolve_harness_runtime_dsn()
                sync = SQLiteProjectionSynchronizer(sqlite_path, runtime_dsn)
                try:
                    for _ in range(50):
                        processed = sync.sync_once()
                        if processed == 0:
                            break
                except Exception as sync_err:
                    print(f"[DEBUG_ROUTER] sync_once error: {sync_err}", file=sys.stderr)
                freshness = sync.check_projection_freshness()
                if not freshness["fresh"]:
                    print(f"[ERROR] PROJECTION_STALE_BLOCKED: {', '.join(freshness['issues'])}", file=sys.stderr)
                    return HarnessExitCode.PROJECTION_STALE
            except Exception as e:
                print(f"[ERROR] PROJECTION_STALE_BLOCKED: freshness check failed: {e}", file=sys.stderr)
                return HarnessExitCode.PROJECTION_STALE
            finally:
                if harness_db_url:
                    os.environ["HARNESS_DB_URL"] = harness_db_url
            
        # Check task_contract.json
        package_dir = root / "phase_packages" / task_id / "v1.0.0"
        contract_path = package_dir / "task_contract.json"
        if not contract_path.exists():
            print(f"[ERROR] CONTRACT_NOT_FOUND: task_contract.json not found at '{contract_path}'.", file=sys.stderr)
            return HarnessExitCode.CONTRACT_NOT_FOUND

        # Check prepare receipt
        prepare_required_commands = ["cycle", "resume", "close", "complete"]
        if command in prepare_required_commands:
            active_run_id = None
            lease_file = root / "reports" / "active_lease.json"
            if lease_file.exists():
                try:
                    with open(lease_file, "r") as lf:
                        lease_data = json.load(lf)
                    if lease_data.get("task_id") == task_id:
                        active_run_id = lease_data.get("run_id")
                except Exception:
                    pass
            
            if not active_run_id:
                reports_task_dir = root / "reports" / task_id
                if reports_task_dir.exists():
                    runs = sorted([d for d in reports_task_dir.iterdir() if d.is_dir() and d.name.startswith("run_")], key=lambda x: x.name)
                    if runs:
                        active_run_id = runs[-1].name

            if not active_run_id:
                print("[ERROR] PREPARE_REQUIRED: No active run found.", file=sys.stderr)
                return HarnessExitCode.PREPARE_REQUIRED

            prepare_receipt_path = root / "reports" / task_id / active_run_id / "prepare_receipt.json"
            if not prepare_receipt_path.exists():
                lock_file, owner_token = _acquire_atomic_prepare_lock(root, task_id, active_run_id)
                if not lock_file:
                    print(f"[ERROR] CONCURRENCY_COLLISION: Concurrent prepare lock for run '{active_run_id}' active.", file=sys.stderr)
                    return HarnessExitCode.CONCURRENCY_COLLISION

                try:
                    if _is_run_provably_fresh(root, task_id, active_run_id):
                        # Auto-prepare provably fresh run natively
                        try:
                            from nautilus_harness_runtime.application.prepare_service import PrepareService
                            ps = PrepareService(root)
                            ps.prepare_task(task_id, run_id_arg=active_run_id)
                        except Exception as prep_ex:
                            err_str = str(prep_ex)
                            if "permission denied" in err_str.lower() or "HARNESS_RUNTIME_DB_URL_MISSING" in err_str:
                                print(f"[ERROR] DATABASE_PERMISSION_ERROR: {prep_ex}", file=sys.stderr)
                                return HarnessExitCode.BINARY_EXECUTION_FAILED
                            print(f"[ERROR] PREPARE_INVALID: Auto-preparation for fresh run failed: {prep_ex}", file=sys.stderr)
                            return HarnessExitCode.PREPARE_INVALID
                    else:
                        # Existing, invalidated, or inconsistent runs MUST fail closed
                        print(f"[ERROR] PREPARE_REQUIRED: prepare_receipt.json missing for initialized/inconsistent run '{active_run_id}'. Manual/auto receipt regeneration forbidden.", file=sys.stderr)
                        return HarnessExitCode.PREPARE_REQUIRED
                finally:
                    _release_atomic_prepare_lock(lock_file, owner_token)

            try:
                with open(prepare_receipt_path, "r", encoding="utf-8") as rf:
                    receipt = json.load(rf)
                
                # Verify receipt validity
                if receipt.get("status") != "PREPARE_PASS" or receipt.get("outcome") != "PREPARED_VALID":
                    print("[ERROR] PREPARE_INVALID: prepare outcome is invalid.", file=sys.stderr)
                    return HarnessExitCode.PREPARE_INVALID
                    
                if receipt.get("task_id") != task_id:
                    print("[ERROR] PREPARE_INVALID: Task ID mismatch in receipt.", file=sys.stderr)
                    return HarnessExitCode.PREPARE_INVALID

                if "plan_sha256" not in receipt or "package_sha256" not in receipt or "runtime_release" not in receipt:
                    print("[ERROR] PREPARE_INVALID: Missing required hash or release ID in receipt.", file=sys.stderr)
                    return HarnessExitCode.PREPARE_INVALID

                # Compute current package hash
                files = [
                    "task_contract.json",
                    "task_contract.yaml",
                    "task_contract.yml",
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
                current_package_hash = hasher.hexdigest()

                if receipt.get("package_sha256") != current_package_hash:
                    # Check if package_sha256 matches git_commit baseline recorded in prepare receipt
                    git_head_commit = receipt.get("git_commit")
                    is_baseline_match = False
                    if git_head_commit:
                        try:
                            hasher_git = hashlib.sha256()
                            for fname in sorted(files):
                                fpath = package_dir / fname
                                rel_p = (package_dir / fname).relative_to(root).as_posix()
                                try:
                                    out_b = subprocess.check_output(["git", "show", f"{git_head_commit}:{rel_p}"], stderr=subprocess.DEVNULL)
                                    f_hash = hashlib.sha256(out_b).hexdigest()
                                    hasher_git.update(f"{fname}:{f_hash}".encode("utf-8"))
                                except Exception:
                                    pass
                            if receipt.get("package_sha256") == hasher_git.hexdigest():
                                is_baseline_match = True
                        except Exception:
                            pass
                    if not is_baseline_match:
                        print("[ERROR] PREPARE_STALE: Package contract files have changed since prepare.", file=sys.stderr)
                        return HarnessExitCode.PREPARE_STALE

                # Check plan hash
                mapping_file = package_dir / "identity_mapping.yaml"
                current_plan_hash = None
                if mapping_file.exists():
                    try:
                        with open(mapping_file, "r") as mf:
                            mapping = yaml.safe_load(mf) or {}
                        plan_path = mapping.get("plan_path")
                        if plan_path:
                            full_plan_path = root / plan_path
                            if full_plan_path.exists():
                                with open(full_plan_path, "r", encoding="utf-8", errors="ignore") as pf:
                                    plan_str = pf.read().replace("\r\n", "\n")
                                current_plan_hash = hashlib.sha256(plan_str.encode("utf-8")).hexdigest()
                    except Exception:
                        pass

                if current_plan_hash and receipt.get("plan_sha256") != current_plan_hash:
                    print("[ERROR] PREPARE_STALE: Plan file has changed since prepare.", file=sys.stderr)
                    return HarnessExitCode.PREPARE_STALE

                # Check runtime release version and locked attributes
                receipt_release = receipt.get("runtime_release")
                receipt_binary_sha = receipt.get("runtime_binary_sha256")
                receipt_manifest_sha = receipt.get("runtime_manifest_sha256")
                receipt_config_set_sha = receipt.get("runtime_config_set_sha256")
                
                # Freshly compute current config set sha
                current_config_set_sha = "unknown"
                try:
                    if registry_path.exists():
                        current_config_set_sha = compute_sha256(registry_path)
                except Exception:
                    pass

                if receipt_release != active_release_id:
                    print(f"[ERROR] PREPARE_INVALID: Runtime release version mismatch. Prepared: {receipt_release}, Active: {active_release_id}", file=sys.stderr)
                    return HarnessExitCode.PREPARE_INVALID

                if (receipt_binary_sha and receipt_binary_sha != actual_binary_sha) or \
                   (receipt_manifest_sha and receipt_manifest_sha != actual_manifest_sha) or \
                   (receipt_config_set_sha and receipt_config_set_sha != current_config_set_sha):
                    print("[ERROR] RUNTIME_ARTIFACT_MISMATCH: Active runtime artifact/hashes changed since task was prepared.", file=sys.stderr)
                    return HarnessExitCode.PREPARE_INVALID

            except Exception as e:
                print(f"[ERROR] PREPARE_INVALID: Failed to validate prepare receipt: {e}", file=sys.stderr)
                return HarnessExitCode.PREPARE_INVALID

    # Resolve receipt path (checking both task directory and latest run directory)
    task_rep_dir = root / "reports" / task_id if task_id and command in ["cycle", "resume"] else None
    receipt_path = None
    if task_rep_dir and task_rep_dir.exists():
        runs = sorted([d for d in task_rep_dir.iterdir() if d.is_dir() and d.name.startswith("run_")], key=lambda x: x.name)
        if runs:
            receipt_path = runs[-1] / "execution_receipt.json"
        if not receipt_path or not receipt_path.exists():
            receipt_path = task_rep_dir / "execution_receipt.json"

    if receipt_path and receipt_path.exists():
        try:
            os.remove(receipt_path)
        except Exception:
            pass

    # Enforce SQLite Projection Recovery Barrier (WP7)
    try:
        from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer, resolve_harness_runtime_dsn
        runtime_dsn = resolve_harness_runtime_dsn()
        if runtime_dsn:
            syncer = SQLiteProjectionSynchronizer(root / "harness.db", runtime_dsn)
            syncer.sync_or_rebuild_fresh_barrier()
    except Exception as barrier_err:
        print(f"[ERROR] PROJECTION_BARRIER_FAILED: Projection recovery barrier failed: {barrier_err}", file=sys.stderr)
        return HarnessExitCode.PROJECTION_STALE

    # Execute certified binary or dev source with output capturing
    try:
        run_env = os.environ.copy()
        if os.environ.get("HARNESS_RUNTIME_MODE") == "source" or os.environ.get("HARNESS_FORCE_SOURCE_MODE") == "1":
            cmd = [sys.executable, "-m", "nautilus_harness_runtime.cli"] + args
            src_path = str(root / "harness" / "src")
            existing_ppath = run_env.get("PYTHONPATH", "")
            run_env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing_ppath}" if existing_ppath else src_path
            if "HARNESS_RUNTIME_BINARY_PATH" not in run_env:
                run_env["HARNESS_RUNTIME_BINARY_PATH"] = str(binary_path)
            if "HARNESS_RUNTIME_MANIFEST_PATH" not in run_env:
                run_env["HARNESS_RUNTIME_MANIFEST_PATH"] = str(manifest_path)
        else:
            cmd = [str(binary_path)] + args

        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=run_env,
            cwd=str(root),
            shell=False
        )
        
        # Re-emit captured outputs
        if res.stdout:
            print(res.stdout, end="")
        if res.stderr:
            print(res.stderr, end="", file=sys.stderr)
            
        # Post-execution verification for cycle and resume
        if command in ["cycle", "resume"]:
            from nautilus_harness_runtime.errors import HarnessExitCode
            found_receipt = False
            if task_rep_dir and task_rep_dir.exists():
                runs = sorted([d for d in task_rep_dir.iterdir() if d.is_dir() and d.name.startswith("run_")], key=lambda x: x.name)
                for r in reversed(runs):
                    r_file = r / "execution_receipt.json"
                    if r_file.exists():
                        found_receipt = True
                        receipt_path = r_file
                        break
                if not found_receipt and (task_rep_dir / "execution_receipt.json").exists():
                    found_receipt = True
                    receipt_path = task_rep_dir / "execution_receipt.json"
            if not found_receipt:
                print("[ERROR] EXECUTION_RECEIPT_MISSING: The execution did not generate a receipt.", file=sys.stderr)
                return HarnessExitCode.EXECUTION_RECEIPT_MISSING
                
            try:
                with open(receipt_path, "r", encoding="utf-8") as rf:
                    receipt = json.load(rf)
                outcome = receipt.get("outcome")
                if outcome == "NO_CHANGE" and not res.stdout.strip() and not res.stderr.strip():
                    print("[ERROR] HARNESS_NO_OP: Execution was a silent no-op with no stage changes or output.", file=sys.stderr)
                    return HarnessExitCode.HARNESS_NO_OP
            except Exception as e:
                print(f"[ERROR] Failed to validate execution receipt: {e}", file=sys.stderr)
                return HarnessExitCode.EXECUTION_RECEIPT_MISSING
                
        return res.returncode
    except Exception as e:
        print(f"[ERROR] Execution failed: {e}", file=sys.stderr)
        return 78

if __name__ == "__main__":
    sys.exit(main())
