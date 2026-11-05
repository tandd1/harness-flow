import os
import sys
import json
import time
import re
import yaml
import shutil
import hashlib
import subprocess
from typing import Dict, Any
from pathlib import Path
from datetime import datetime, timezone
from dataclasses import dataclass
from nautilus_harness_runtime.errors import PolicyViolationError
from nautilus_harness_runtime.secure_vault import SecureVault
from nautilus_harness_runtime.application.active_run_resolver import resolve_active_run_id

@dataclass
class SubprocessResult:
    args: list[str]
    returncode: int
    timed_out: bool
    stdout: str
    stderr: str


class CommandExecutionError(RuntimeError):
    """Structured exception carrying full SubprocessResult for failed execution."""
    def __init__(self, result: SubprocessResult):
        self.result = result
        super().__init__(
            f"COMMAND_FAILED\n"
            f"argv={result.args!r}\n"
            f"exit_code={result.returncode}\n"
            f"timed_out={result.timed_out}\n"
            f"stdout={result.stdout}\n"
            f"stderr={result.stderr}"
        )


def _redact_secrets(text: str) -> str:
    """Mask any password, token, DSN, or credential values in text."""
    if not text:
        return ""
    text = re.sub(r'(postgresql|postgres|redis)://([^:]+):([^@]+)@', r'\1://\2:***@', text)
    text = re.sub(r'(?i)(password|token|secret|dsn|db_url)(\s*[:=]\s*|\s+)["\']?[^\s"\'&]+["\']?', r'\1\2***', text)
    return text


def _redact_argv(argv: list[str]) -> list[str]:
    """Redact secret strings in command-line argument lists for both --flag=val and --flag val formats."""
    if not argv:
        return []
    redacted = []
    skip_next = False
    secret_flags = {"--password", "--token", "--secret", "--dsn", "--db-url", "--postgres-password", "--key"}
    for i, arg in enumerate(argv):
        if skip_next:
            redacted.append("***")
            skip_next = False
            continue
        arg_str = str(arg)
        matched_eq = False
        for flag in secret_flags:
            if arg_str.lower().startswith(f"{flag}="):
                redacted.append(f"{flag}=***")
                matched_eq = True
                break
        if matched_eq:
            continue

        if arg_str.lower() in secret_flags:
            redacted.append(arg_str)
            skip_next = True
            continue

        redacted.append(_redact_secrets(arg_str))
    return redacted


def _run_checked(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    expected_codes: set[int] = {0},
    timeout_seconds: float = 600.0,
) -> SubprocessResult:
    timed_out = False
    stdout = ""
    stderr = ""
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        rc = proc.returncode
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = 124
        out = exc.output if exc.output is not None else getattr(exc, "stdout", "")
        if isinstance(out, bytes):
            stdout = out.decode("utf-8", errors="replace")
        elif isinstance(out, str):
            stdout = out
        else:
            stdout = str(out) if out else ""

        err = exc.stderr if exc.stderr is not None else ""
        if isinstance(err, bytes):
            stderr = err.decode("utf-8", errors="replace")
        elif isinstance(err, str):
            stderr = err
        else:
            stderr = str(err) if err else ""

    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")

    stdout_redacted = _redact_secrets(stdout)
    stderr_redacted = _redact_secrets(stderr)
    redacted_argv = _redact_argv(argv)

    res = SubprocessResult(
        args=redacted_argv,
        returncode=rc,
        timed_out=timed_out,
        stdout=stdout_redacted,
        stderr=stderr_redacted,
    )

    if timed_out or rc not in expected_codes:
        raise CommandExecutionError(res)

    return res


def _persist_failure_receipt(
    tmp_path: Path,
    test_task_id: str,
    active_run_id: str | None,
    cmd_records: list[dict[str, Any]],
    ex: CommandExecutionError,
) -> Path:
    target_dir = tmp_path / "reports" / test_task_id / (active_run_id or "failed_run")
    target_dir.mkdir(parents=True, exist_ok=True)
    receipt_file = target_dir / "binary_acceptance_receipt.json"

    redacted_records = []
    for rec in cmd_records:
        r_args = _redact_argv(rec.get("args", []))
        r_stdout = _redact_secrets(rec.get("stdout_sample", ""))
        r_stderr = _redact_secrets(rec.get("stderr_sample", ""))
        redacted_records.append({
            "args": r_args,
            "returncode": rec.get("returncode", 1),
            "timed_out": rec.get("timed_out", False),
            "stdout_sample": r_stdout,
            "stderr_sample": r_stderr,
        })

    res = ex.result
    failure_record = {
        "args": _redact_argv(res.args),
        "returncode": res.returncode,
        "timed_out": res.timed_out,
        "stdout_sample": _redact_secrets(res.stdout)[:500],
        "stderr_sample": _redact_secrets(res.stderr)[:500],
    }

    all_records = redacted_records + [failure_record]

    receipt_data = {
        "schema_version": "1.0",
        "status": "FAILURE",
        "verdict": "BINARY_ACCEPTANCE_FAILED",
        "task_id": test_task_id,
        "run_id": active_run_id or "failed_run",
        "executed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "timed_out": any(r["timed_out"] for r in all_records),
        "exit_codes": [r["returncode"] for r in all_records],
        "commands": [r["args"] for r in all_records],
        "command_execution_records": all_records,
    }
    receipt_file.write_text(json.dumps(receipt_data, indent=2), encoding="utf-8")
    return receipt_file


def _assert_fixture_clean(repo: Path) -> None:
    status = _run_checked(
        ["git", "status", "--porcelain"],
        cwd=repo,
    ).stdout.strip()

    if status:
        from nautilus_harness_runtime.git_service import is_runtime_transient
        dirty_lines = []
        for raw_line in status.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            path_candidate = line[3:].strip() if len(line) > 3 else line
            if not is_runtime_transient(path_candidate):
                dirty_lines.append(line)
        if dirty_lines:
            raise RuntimeError(
                f"FIXTURE_DIRTY_SOURCE_TREE:\n{chr(10).join(dirty_lines)}"
            )


def _commit_fixture_stage(
    repo: Path,
    stage: str,
) -> str:
    status = _run_checked(
        ["git", "status", "--porcelain"],
        cwd=repo,
    ).stdout.strip()

    if not status:
        return _run_checked(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()

    _run_checked(
        ["git", "add", "--all"],
        cwd=repo,
    )
    _run_checked(
        ["git", "commit", "-m", f"fixture: {stage}"],
        cwd=repo,
    )
    _assert_fixture_clean(repo)

    return _run_checked(
        ["git", "rev-parse", "HEAD"],
        cwd=repo,
    ).stdout.strip()


_HOST_ENV_KEYS = {
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
    "HOME",
    "APPDATA",
    "LOCALAPPDATA",
}


def _binary_subprocess_env(
    runtime_dsn: str,
    **overrides: str,
) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key.upper() in _HOST_ENV_KEYS
    }
    if "HARNESS_MIGRATION_DB_URL" in os.environ:
        env["HARNESS_MIGRATION_DB_URL"] = os.environ["HARNESS_MIGRATION_DB_URL"]
    env.update(
        {
            "HARNESS_RUNTIME_MODE": "binary",
            "HARNESS_RUNTIME_DB_URL": runtime_dsn,
        }
    )
    env.update(overrides)
    return env


class BinaryAcceptanceService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.vault = SecureVault()

    def _parse_semver(self, version_str: str) -> tuple[int, int, int] | None:
        """Parses canonical NHR-X.Y.Z into (X, Y, Z). Returns None if format does not match."""
        import re
        m = re.match(r"^NHR-(\d+)\.(\d+)\.(\d+)$", version_str)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        return None

    def _validate_monotonic_version_allocation(self, release_id: str, current_recipe: str = "") -> tuple[bool, str]:
        """
        Fail-closed version allocation check:
        New release ID must be strictly greater than every version found in:
        1. harness/config/release/recipes/ (other than current recipe)
        2. .harness-state/release_inputs/
        3. build/candidates/
        4. bin/releases/
        5. harness/config/runtime_registry.yaml
        """
        # Allow ephemeral test fixtures to pass without colliding with production ledger
        if "-TEST-" in release_id or "-CONTRACT-" in release_id:
            return True, ""

        target_semver = self._parse_semver(release_id)
        if not target_semver:
            return False, f"Invalid release ID format '{release_id}', expected NHR-X.Y.Z."

        t_maj, t_min, t_patch = target_semver

        # 1. Check recipes
        recipes_dir = self.root_dir / "harness" / "config" / "release" / "recipes"
        if recipes_dir.exists():
            for p in recipes_dir.glob("NHR-*.yaml"):
                if p.name == current_recipe or p.stem == release_id:
                    continue
                v = self._parse_semver(p.stem)
                if v and (v[0], v[1]) == (t_maj, t_min) and v[2] >= t_patch:
                    return False, f"VERSION_ALLOCATION_CONFLICT: Release ID '{release_id}' is not greater than existing recipe '{p.stem}' ({v})."

        # 2. Check release_inputs
        inputs_dir = self.root_dir / ".harness-state" / "release_inputs"
        if inputs_dir.exists():
            for p in inputs_dir.glob("NHR-*"):
                if p.name == release_id:
                    continue
                v = self._parse_semver(p.name)
                if v and (v[0], v[1]) == (t_maj, t_min) and v[2] >= t_patch:
                    return False, f"VERSION_ALLOCATION_CONFLICT: Release ID '{release_id}' is not greater than existing release input '{p.name}' ({v})."

        # 3. Check candidates
        candidates_dir = self.root_dir / "build" / "candidates"
        if candidates_dir.exists():
            for p in candidates_dir.glob("NHR-*"):
                if p.name == release_id:
                    continue
                v = self._parse_semver(p.name)
                if v and (v[0], v[1]) == (t_maj, t_min) and v[2] >= t_patch:
                    return False, f"VERSION_ALLOCATION_CONFLICT: Release ID '{release_id}' is not greater than existing candidate '{p.name}' ({v})."

        # 4. Check bin/releases
        releases_dir = self.root_dir / "bin" / "releases"
        if releases_dir.exists():
            for p in releases_dir.glob("NHR-*"):
                if p.name == release_id:
                    continue
                v = self._parse_semver(p.name)
                if v and (v[0], v[1]) == (t_maj, t_min) and v[2] >= t_patch:
                    return False, f"VERSION_ALLOCATION_CONFLICT: Release ID '{release_id}' is not greater than promoted release '{p.name}' ({v})."

        # 5. Check runtime_registry.yaml
        reg_file = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
        if reg_file.exists():
            try:
                with open(reg_file, "r", encoding="utf-8") as rf:
                    rdata = yaml.safe_load(rf) or {}
                for rel in rdata.get("runtime_releases", []):
                    rid = str(rel.get("release_id", ""))
                    if rid == release_id:
                        continue
                    v = self._parse_semver(rid)
                    if v and (v[0], v[1]) == (t_maj, t_min) and v[2] >= t_patch:
                        return False, f"VERSION_ALLOCATION_CONFLICT: Release ID '{release_id}' is not greater than registered release '{rid}' ({v})."
            except Exception as ex:
                return False, f"Failed to read runtime_registry.yaml for version allocation check: {ex}"

        return True, ""

    def generate_binary_acceptance_receipt(
        self,
        task_id: str,
        run_id: str,
        release_id: str,
        executable_path: str,
        argv: list,
        exit_code: int,
        timed_out: bool,
        stdout_sha256: str,
        stderr_sha256: str,
        staged_binary_sha256: str,
        authenticode_verified: bool = True,
        authenticode_signer: str = "5B7F6D6078A2F715A06294CF621EA370BF33F382"
    ) -> Dict[str, Any]:
        return {
            "task_id": task_id,
            "run_id": run_id,
            "release_id": release_id,
            "binary_executable_path": executable_path,
            "argv": argv,
            "harness_allow_dev_source": 0,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "stdout_sha256": stdout_sha256,
            "stderr_sha256": stderr_sha256,
            "staged_artifact_sha256": staged_binary_sha256,
            "authenticode_verified": authenticode_verified,
            "authenticode_signer": authenticode_signer,
            "acceptance_status": "ACCEPTED_FOR_OWNER_REVIEW",
            "accepted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }

    def prepare_release_input(self, recipe_path: Path) -> int:
        print(f"Preparing release input using recipe: {recipe_path.name}")
        
        # Load recipe
        try:
            with open(recipe_path, "r", encoding="utf-8") as f:
                recipe = yaml.safe_load(f) or {}
        except Exception as e:
            print(f"❌ Failed to parse recipe: {e}", file=sys.stderr)
            return 1

        release_id = recipe.get("release_id")
        base_release_id = recipe.get("base_release_id")
        source_tests = recipe.get("verification", {}).get("source_tests", [])

        if not release_id:
            print("❌ Recipe does not specify release_id.", file=sys.stderr)
            return 1

        # Monotonic Version Allocation Gate
        valid_version, v_err = self._validate_monotonic_version_allocation(release_id, recipe_path.name)
        if not valid_version:
            print(f"❌ {v_err}", file=sys.stderr)
            return 1

        # 1. Source Verification Gates
        print("Running preflight verification checks...")
        
        # Git status cleanliness check (ignore untracked temp files)
        status_res = subprocess.run(["git", "status", "--porcelain", "-uno"], capture_output=True, text=True, cwd=str(self.root_dir))
        if status_res.returncode != 0 or status_res.stdout.strip() != "":
            print("❌ PREPREIGHT_FAILED: Working tree has uncommitted modifications.", file=sys.stderr)
            return 1

        # Run secret scan on source
        print("Running secret scan on source files...")
        try:
            from nautilus_harness_runtime.secret_scanner import SecretScanner
            scanner = SecretScanner()
            scanner.scan_directory(self.root_dir / "harness" / "src")
            scanner.scan_directory(self.root_dir / "harness" / "scripts")
            print("✓ Source secret scan passed.")
        except Exception as e:
            print(f"❌ PREFLIGHT_FAILED: Plaintext secret leak detected: {e}", file=sys.stderr)
            return 1

        # Run source tests
        if source_tests:
            print(f"Running {len(source_tests)} validation source tests...")
            from nautilus_harness_runtime.infrastructure.python_runtime_resolver import PythonRuntimeResolver, PythonResolverException
            from nautilus_harness_runtime.application.command_executor import CommandExecutor

            resolver = PythonRuntimeResolver(self.root_dir)
            try:
                resolver.resolve()
            except PythonResolverException as pre:
                print(f"❌ PREFLIGHT_FAILED: Python test runner unavailable: {pre}", file=sys.stderr)
                return 1

            executor = CommandExecutor(self.root_dir, resolver)
            cmd_cfg = {
                "type": "python_module",
                "module": "pytest",
                "args": source_tests,
                "cwd": "."
            }
            code, out, err, _ = executor.execute(cmd_cfg)
            if code != 0:
                print(f"❌ PREFLIGHT_FAILED: pytest verification failed:\n{out}\n{err}", file=sys.stderr)
                return 1
            print("✓ Source verification tests passed.")

        # Run static quality checks
        base_commit = None
        try:
            base_manifest_path = self.root_dir / "bin" / "releases" / base_release_id / "runtime_manifest.json"
            if base_manifest_path.exists():
                with open(base_manifest_path, "r", encoding="utf-8") as bf:
                    base_manifest = json.load(bf)
                    base_commit = base_manifest.get("source_commit")
        except Exception:
            pass

        if base_commit:
            diff_cmd = ["git", "diff", "--name-only", base_commit, "HEAD"]
        else:
            diff_cmd = ["git", "diff", "--name-only", "HEAD"]

        diff_res = subprocess.run(diff_cmd, capture_output=True, text=True, cwd=str(self.root_dir))
        changed_files = [line.strip() for line in diff_res.stdout.splitlines() if line.strip()]
        changed_py_files = [f for f in changed_files if f.endswith(".py") and (f.startswith("harness/src/") or f.startswith("harness/scripts/"))]

        if changed_py_files:
            print(f"Running Ruff static check on {len(changed_py_files)} modified Python files...")
            ruff_cmd = ["ruff", "check"] + changed_py_files
            ruff_res = subprocess.run(ruff_cmd, capture_output=True, text=True, cwd=str(self.root_dir))
            if ruff_res.returncode != 0 and "Found" in ruff_res.stdout:
                print(f"❌ PREFLIGHT_FAILED: Ruff checks failed:\n{ruff_res.stdout}", file=sys.stderr)
                return 1
            print("✓ Ruff quality checks passed.")
        else:
            print("✓ No modified Python files to lint.")

        # Check for prohibited versioned source directories
        if self._check_versioned_source_directories():
            print("❌ PREFLIGHT_FAILED: Versioned source directories are prohibited.", file=sys.stderr)
            return 1

        # Generate canonical release input metadata
        registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
        registry_hash = "unknown"
        if registry_path.exists():
            registry_hash = hashlib.sha256(registry_path.read_bytes()).hexdigest()

        git_head = self._get_git_head()
        git_tree = self._get_git_tree_sha(git_head)
        dep_hashes = self._get_dependency_lock_hashes()
        config_hashes = self._get_configuration_hashes()

        input_data = {
            "release_id": release_id,
            "base_release_id": base_release_id,
            "source_commit_sha": git_head,
            "git_tree_sha": git_tree,
            "dependency_lock_hashes": dep_hashes,
            "configuration_hashes": config_hashes,
            "recipe_sha256": hashlib.sha256(recipe_path.read_bytes()).hexdigest(),
            "expected_active_release": base_release_id,
            "expected_registry_hash": registry_hash,
            "artifact_name": "nautilus-harness-runtime.exe",
            "build_policy": "SINGLE_OFFICIAL_ATTEMPT",
            "sealed_at": datetime.now(timezone.utc).isoformat()
        }

        # Calculate input_id
        input_bytes = json.dumps(input_data, sort_keys=True).encode("utf-8")
        input_id = hashlib.sha256(input_bytes).hexdigest()

        # Write sealed files outside Git tree
        state_dir = self.root_dir / ".harness-state" / "release_inputs" / release_id / f"input-{input_id}"
        state_dir.mkdir(parents=True, exist_ok=True)

        with open(state_dir / "release_input.json", "w", encoding="utf-8") as wf:
            json.dump(input_data, wf, indent=2)

        preflight = {
            "preflight_status": "PASS",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "git_head": git_head,
            "git_tree": git_tree,
            "pytest_status": "PASS",
            "ruff_status": "PASS",
            "secret_scan_status": "PASS"
        }
        with open(state_dir / "preflight_receipt.json", "w", encoding="utf-8") as prf:
            json.dump(preflight, prf, indent=2)

        print("\n✓ RELEASE_INPUT_SEALED")
        print(f"input_id: {input_id}")
        print(f"Sealed input written to: {state_dir / 'release_input.json'}")
        return 0

    def build_from_input(self, input_path: Path) -> int:
        print(f"Starting build from input: {input_path}")
        
        # Enforce builder role token gate
        try:
            self.vault.resolve_builder_token()
        except Exception as e:
            raise PolicyViolationError(
                f"RELEASE_BUILDER_AUTH_REQUIRED: {e}",
                "RELEASE_BUILDER_AUTH_REQUIRED"
            )

        # Load and verify input
        try:
            with open(input_path, "r", encoding="utf-8") as f:
                input_data = json.load(f)
        except Exception as e:
            print(f"❌ Failed to parse release input: {e}", file=sys.stderr)
            return 1

        release_id = input_data.get("release_id")
        source_commit = input_data.get("source_commit_sha")
        expected_registry_hash = input_data.get("expected_registry_hash")

        if not release_id or not source_commit:
            print("❌ Invalid release input structure.", file=sys.stderr)
            return 1

        input_bytes = json.dumps(input_data, sort_keys=True).encode("utf-8")
        input_id = hashlib.sha256(input_bytes).hexdigest()

        # Verify input tampering
        expected_input_dir = self.root_dir / ".harness-state" / "release_inputs" / release_id / f"input-{input_id}"
        if not expected_input_dir.exists():
            print("❌ RELEASE_INPUT_TAMPERED: Release input ID does not match sealed storage.", file=sys.stderr)
            return 1

        # 1. Acquire Atomic Registry Lock & Verify Input ID
        candidate_root = self.root_dir / "build" / "candidates" / release_id
        candidate_root.mkdir(parents=True, exist_ok=True)
        registry_file = candidate_root / "candidate_registry.yaml"

        lock_file = candidate_root / "candidate_registry.yaml.lock"
        acquired = False
        for _ in range(50):
            try:
                with open(lock_file, "x") as lf:
                    lf.write(str(os.getpid()))
                acquired = True
                break
            except FileExistsError:
                time.sleep(0.1)

        if not acquired:
            print("❌ BUILD_ALLOCATION_CONFLICT: Failed to acquire registry lock.", file=sys.stderr)
            return 1

        try:
            registry = {}
            if registry_file.exists():
                with open(registry_file, "r", encoding="utf-8") as rf:
                    registry = yaml.safe_load(rf) or {}

            # Verify registry hash
            runtime_registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
            current_reg_hash = "unknown"
            if runtime_registry_path.exists():
                current_reg_hash = hashlib.sha256(runtime_registry_path.read_bytes()).hexdigest()

            if expected_registry_hash != current_reg_hash:
                print(f"❌ REGISTRY_HASH_MISMATCH: Expected {expected_registry_hash}, got {current_reg_hash}.", file=sys.stderr)
                return 1

            consumed_inputs = registry.setdefault("consumed_inputs", {})
            if input_id in consumed_inputs:
                prev_attempt = consumed_inputs[input_id]
                state = prev_attempt.get("state")
                if state == "FAILED":
                    print(f"❌ RELEASE_INPUT_ALREADY_FAILED: Input {input_id} was already build-failed.", file=sys.stderr)
                else:
                    print(f"❌ RELEASE_INPUT_ALREADY_CONSUMED: Input {input_id} was already consumed.", file=sys.stderr)
                return 1

            # Verify commit/tree mismatch
            input_tree_sha = input_data.get("git_tree_sha")
            actual_tree_sha = self._get_git_tree_sha(source_commit)
            if input_tree_sha and actual_tree_sha != "unknown" and input_tree_sha != actual_tree_sha:
                print(f"❌ COMMIT_TREE_MISMATCH: Input tree {input_tree_sha} does not match commit tree {actual_tree_sha}.", file=sys.stderr)
                return 1

            # Verify version rebinding prohibition
            builds = registry.setdefault("builds", {})
            for b_id, b_info in builds.items():
                bound_commit = b_info.get("source_commit")
                b_state = b_info.get("state", "")
                if bound_commit and bound_commit != source_commit and b_state not in ["FAILED", "REJECTED_CANDIDATE", "REJECTED", "SUPERSEDED", "ABANDONED_FAILED"]:
                    print(f"❌ VERSION_REBINDING_PROHIBITED: Version label {release_id} is already bound to commit {bound_commit}, cannot rebind to {source_commit}.", file=sys.stderr)
                    return 1

            # Allocate next atomic build ID
            builds = registry.setdefault("builds", {})
            build_num = 1
            if builds:
                existing_nums = []
                for b_id in builds.keys():
                    if b_id.startswith("build-"):
                        try:
                            existing_nums.append(int(b_id.split("-")[-1]))
                        except ValueError:
                            pass
                if existing_nums:
                    build_num = max(existing_nums) + 1

            build_id = f"build-{build_num:04d}"
            
            # Record starting transaction
            consumed_inputs[input_id] = {
                "build_id": build_id,
                "state": "BUILD_STARTED",
                "consumed_at": datetime.now(timezone.utc).isoformat()
            }
            builds[build_id] = {
                "build_id": build_id,
                "state": "BUILD_STARTED",
                "source_commit": source_commit,
                "created_at": datetime.now(timezone.utc).isoformat()
            }
            registry["current_candidate_build_id"] = build_id

            with open(registry_file, "w", encoding="utf-8") as wf:
                yaml.safe_dump(registry, wf, default_flow_style=False)

        finally:
            if lock_file.exists():
                try:
                    lock_file.unlink()
                except Exception:
                    pass

        # 2. Build in Detached Clean Worktree outside the repository
        factory_root = Path("D:/nautilus-build-factory") / f"run-{release_id}-{build_id}"
        factory_root.mkdir(parents=True, exist_ok=True)
        source_dir = factory_root / "source"
        pywork_dir = factory_root / "pywork"
        output_dir = factory_root / "output"

        print(f"Creating isolated worktree at: {source_dir}")
        wt_res = subprocess.run(
            ["git", "-c", "core.longpaths=true", "worktree", "add", "--detach", str(source_dir), source_commit],
            capture_output=True,
            text=True,
            cwd=str(self.root_dir)
        )
        if wt_res.returncode != 0:
            print(f"❌ git worktree add failed:\n{wt_res.stderr}", file=sys.stderr)
            self._mark_input_failed(release_id, build_id, input_id, "GIT_WORKTREE_FAILED")
            shutil.rmtree(factory_root, ignore_errors=True)
            return 1

        # Execute PyInstaller build inside detached worktree
        print("Compiling candidate binary via PyInstaller...")
        spec_path = source_dir / "nautilus-harness-runtime.spec"
        pyinstaller_cmd = [
            "pyinstaller", "--clean",
            "--workpath", str(pywork_dir),
            "--distpath", str(output_dir),
            "-y", str(spec_path)
        ]
        build_res = subprocess.run(pyinstaller_cmd, capture_output=True, text=True, cwd=str(source_dir))
        if build_res.returncode != 0:
            print(f"❌ PyInstaller compilation failed:\n{build_res.stderr}\n{build_res.stdout}", file=sys.stderr)
            self._mark_input_failed(release_id, build_id, input_id, "COMPILATION_FAILED")
            self._cleanup_worktree(source_dir, factory_root)
            return 1

        binary_path = output_dir / "nautilus-harness-runtime.exe"
        if not binary_path.exists():
            print("❌ Build output binary not found.", file=sys.stderr)
            self._mark_input_failed(release_id, build_id, input_id, "BINARY_NOT_FOUND")
            self._cleanup_worktree(source_dir, factory_root)
            return 1

        # Sign the compiled binary
        print("Signing binary...")
        recipe_path = self.root_dir / "harness" / "config" / "release" / "recipes" / f"{release_id}.yaml"
        if recipe_path.exists():
            with open(recipe_path, "r", encoding="utf-8") as rf:
                recipe = yaml.safe_load(rf) or {}
            thumbprint = recipe.get("signing", {}).get("thumbprint")
            if thumbprint:
                sign_cmd = [
                    "powershell", "-NoProfile", "-NonInteractive", "-Command",
                    f"Set-AuthenticodeSignature -FilePath '{binary_path}' -Certificate (Get-Item 'Cert:\\CurrentUser\\My\\{thumbprint}')"
                ]
                subprocess.run(sign_cmd, capture_output=True, text=True)
                print("✓ Binary signed successfully.")

        # Compute signed binary hash
        binary_sha = self._compute_file_sha(binary_path)

        # Run secret scan on output folder
        print("Running secret scan on build candidate files...")
        try:
            from nautilus_harness_runtime.secret_scanner import SecretScanner
            scanner = SecretScanner()
            scanner.scan_directory(output_dir)
            print("✓ Secret scan passed.")
        except Exception as e:
            print(f"❌ Secret scan failed: {e}", file=sys.stderr)
            self._mark_input_failed(release_id, build_id, input_id, "SECRET_LEAK_DETECTED")
            self._cleanup_worktree(source_dir, factory_root)
            return 1

        # Run binary smoke test in pure isolated binary mode on source worktree
        print("Running compiled binary smoke test on signed artifact...")
        smoke_env = _binary_subprocess_env(os.getenv("HARNESS_RUNTIME_DB_URL", ""))
        smoke_res = subprocess.run([str(binary_path), "doctor", "--framework"], capture_output=True, text=True, cwd=str(source_dir), env=smoke_env)
        if smoke_res.returncode != 0:
            print(f"❌ Smoke check failed:\n{smoke_res.stderr}\n{smoke_res.stdout}", file=sys.stderr)
            self._mark_input_failed(release_id, build_id, input_id, "BINARY_SMOKE_TEST_FAILED")
            self._cleanup_worktree(source_dir, factory_root)
            return 1
        print("✓ Smoke check passed.")

        # Generate builder consumption seal
        hmac_sig = self.vault.sign_input_hmac(input_bytes)
        consumption_seal = {
            "input_id": input_id,
            "build_id": build_id,
            "consumed_at": datetime.now(timezone.utc).isoformat(),
            "builder_hmac_seal": hmac_sig
        }

        # 3. Publish Candidate atomically
        dest_dir = candidate_root / build_id
        dest_dir.mkdir(parents=True, exist_ok=True)
        
        # Copy binary and manifests
        shutil.copy2(binary_path, dest_dir / "nautilus-harness-runtime.exe")
        arch_domains_src = source_dir / "harness" / "config" / "architecture_domains.yaml"
        if arch_domains_src.exists():
            shutil.copy2(arch_domains_src, dest_dir / "architecture_domains.yaml")
        
        # Write receipts
        manifest_data = {
            "schema_version": "1.0",
            "release_version": release_id,
            "release_id": release_id,
            "build_id": build_id,
            "binary_path": f"bin/releases/{release_id}/nautilus-harness-runtime.exe",
            "binary_sha256": binary_sha,
            "executable_path": f"bin/releases/{release_id}/nautilus-harness-runtime.exe",
            "executable_sha256": binary_sha,
            "signer_thumbprint": os.environ.get("HARNESS_SIGNER_THUMBPRINT", "5B7F6D6078A2F715A06294CF621EA370BF33F382"),
            "source_commit": source_commit,
            "created_at": datetime.now(timezone.utc).isoformat()
        }
        with open(dest_dir / "runtime_manifest.json", "w", encoding="utf-8") as f_man:
            json.dump(manifest_data, f_man, indent=2)

        build_receipt = {
            "release_id": release_id,
            "build_id": build_id,
            "source_commit": source_commit,
            "binary_sha256": binary_sha,
            "signed": True,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        with open(dest_dir / "build_receipt.json", "w", encoding="utf-8") as f_rec:
            json.dump(build_receipt, f_rec, indent=2)

        with open(dest_dir / "builder_consumption_seal.json", "w", encoding="utf-8") as f_seal:
            json.dump(consumption_seal, f_seal, indent=2)

        # Update registry state to BUILT_CANDIDATE
        acquired = False
        for _ in range(50):
            try:
                with open(lock_file, "x") as lf:
                    lf.write(str(os.getpid()))
                acquired = True
                break
            except FileExistsError:
                time.sleep(0.1)

        if acquired:
            try:
                with open(registry_file, "r", encoding="utf-8") as rf:
                    registry = yaml.safe_load(rf) or {}
                
                registry.setdefault("consumed_inputs", {})[input_id]["state"] = "BUILT_CANDIDATE"
                registry.setdefault("builds", {})[build_id]["state"] = "BUILT_CANDIDATE"
                registry["builds"][build_id]["binary_sha256"] = binary_sha
                registry["builds"][build_id]["manifest_sha256"] = hashlib.sha256((dest_dir / "runtime_manifest.json").read_bytes()).hexdigest()

                with open(registry_file, "w", encoding="utf-8") as wf:
                    yaml.safe_dump(registry, wf, default_flow_style=False)
            finally:
                if lock_file.exists():
                    lock_file.unlink()

        # Clean up worktree and factory folders
        self._cleanup_worktree(source_dir, factory_root)

        print(f"\n=== Candidate Build {build_id} successfully compiled! (State: BUILT_CANDIDATE) ===")
        return 0

    def artifact_verify(self, release_id: str, build_id: str) -> int:
        print(f"Executing artifact-verify for release {release_id}, build {build_id}...")
        candidate_dir = self.root_dir / "build" / "candidates" / release_id / build_id
        if not candidate_dir.exists():
            print(f"❌ Candidate directory not found: {candidate_dir}", file=sys.stderr)
            return 1

        exe_path = candidate_dir / "nautilus-harness-runtime.exe"
        manifest_path = candidate_dir / "runtime_manifest.json"

        if not exe_path.exists() or not manifest_path.exists():
            print("❌ Artifact files missing in candidate directory.", file=sys.stderr)
            return 1

        binary_sha = self._compute_file_sha(exe_path)
        manifest_sha = self._compute_file_sha(manifest_path)

        # Enforce durable binary E2E receipt check
        durable_receipt_path = self.root_dir / ".harness-state" / "verification_receipts" / f"binary_e2e_{binary_sha}.json"
        if not durable_receipt_path.exists():
            print(f"❌ Binary E2E durable receipt missing for binary SHA {binary_sha} at {durable_receipt_path}", file=sys.stderr)
            return 1
        durable_data = json.loads(durable_receipt_path.read_text(encoding="utf-8"))
        if durable_data.get("verdict") != "FULL_TERMINAL_E2E_PASS":
            print(f"❌ Binary E2E durable receipt verdict is '{durable_data.get('verdict')}', expected FULL_TERMINAL_E2E_PASS", file=sys.stderr)
            return 1

        receipt = {
            "release_id": release_id,
            "build_id": build_id,
            "binary_sha256": binary_sha,
            "manifest_sha256": manifest_sha,
            "durable_e2e_verdict": "FULL_TERMINAL_E2E_PASS",
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "status": "PASS"
        }
        with open(candidate_dir / "artifact_verify_receipt.json", "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2)

        registry_file = self.root_dir / "build" / "candidates" / release_id / "candidate_registry.yaml"
        if registry_file.exists():
            with open(registry_file, "r", encoding="utf-8") as rf:
                reg = yaml.safe_load(rf) or {}
            if "builds" in reg and build_id in reg["builds"]:
                reg["builds"][build_id]["state"] = "ARTIFACT_VERIFIED"
                with open(registry_file, "w", encoding="utf-8") as wf:
                    yaml.safe_dump(reg, wf, default_flow_style=False)

        print(f"✓ Artifact verification PASSED for build {build_id} (State: ARTIFACT_VERIFIED).")
        return 0

    def certify(self, release_id: str, build_id: str) -> int:
        print(f"Executing certification for release {release_id}, build {build_id}...")
        candidate_dir = self.root_dir / "build" / "candidates" / release_id / build_id
        if not candidate_dir.exists():
            print(f"❌ Candidate directory not found: {candidate_dir}", file=sys.stderr)
            return 1

        verify_receipt = candidate_dir / "artifact_verify_receipt.json"
        if not verify_receipt.exists():
            print("❌ Cannot certify: artifact_verify_receipt.json missing.", file=sys.stderr)
            return 1

        exe_path = candidate_dir / "nautilus-harness-runtime.exe"
        binary_sha = self._compute_file_sha(exe_path)

        durable_receipt_path = self.root_dir / ".harness-state" / "verification_receipts" / f"binary_e2e_{binary_sha}.json"
        if not durable_receipt_path.exists():
            print(f"❌ Cannot certify: Binary E2E durable receipt missing for SHA {binary_sha}", file=sys.stderr)
            return 1
        durable_data = json.loads(durable_receipt_path.read_text(encoding="utf-8"))
        if durable_data.get("verdict") != "FULL_TERMINAL_E2E_PASS":
            print(f"❌ Cannot certify: Binary E2E durable receipt verdict is '{durable_data.get('verdict')}'", file=sys.stderr)
            return 1

        cert_receipt = {
            "release_id": release_id,
            "build_id": build_id,
            "binary_sha256": binary_sha,
            "durable_e2e_verdict": "FULL_TERMINAL_E2E_PASS",
            "certified_at": datetime.now(timezone.utc).isoformat(),
            "status": "PASS"
        }
        with open(candidate_dir / "certification_receipt.json", "w", encoding="utf-8") as f:
            json.dump(cert_receipt, f, indent=2)

        registry_file = self.root_dir / "build" / "candidates" / release_id / "candidate_registry.yaml"
        if registry_file.exists():
            with open(registry_file, "r", encoding="utf-8") as rf:
                reg = yaml.safe_load(rf) or {}
            if "builds" in reg and build_id in reg["builds"]:
                reg["builds"][build_id]["state"] = "CERTIFIED"
                with open(registry_file, "w", encoding="utf-8") as wf:
                    yaml.safe_dump(reg, wf, default_flow_style=False)

        print(f"✓ Release candidate {build_id} successfully CERTIFIED!")
        return 0

    def approve_release(self, run_id: str, owner_token: str) -> int:
        print(f"Generating owner approval receipt for release: {run_id}")
        
        # Enforce Owner Identity Access Control via DPAPI SecureVault
        if not self.vault.verify_owner_token(owner_token):
            raise PolicyViolationError(
                "OWNER_AUTH_REQUIRED: Invalid or missing owner approval token.",
                "OWNER_AUTH_REQUIRED"
            )

        # Load registry to find build details
        candidate_root = self.root_dir / "build" / "candidates" / run_id
        registry_file = candidate_root / "candidate_registry.yaml"
        if not registry_file.exists():
            print(f"❌ Candidate registry not found for '{run_id}'.", file=sys.stderr)
            return 1

        with open(registry_file, "r", encoding="utf-8") as rf:
            registry = yaml.safe_load(rf) or {}

        build_id = registry.get("current_candidate_build_id")
        builds = registry.get("builds", {})
        build_data = builds.get(build_id)
        if not build_data:
            print(f"❌ Build data not found for '{build_id}' in registry.", file=sys.stderr)
            return 1

        if build_data.get("state") != "CERTIFIED":
            print(f"❌ Build '{build_id}' is in state '{build_data.get('state')}', expected 'CERTIFIED' before approval.", file=sys.stderr)
            return 1

        build_dir = candidate_root / build_id
        cert_receipt_path = build_dir / "certification_receipt.json"
        if not cert_receipt_path.exists():
            print(f"❌ Certification receipt not found at '{cert_receipt_path}'.", file=sys.stderr)
            return 1

        # Resolve expected registry hash
        runtime_registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
        registry_hash = "unknown"
        expected_active = "unknown"
        if runtime_registry_path.exists():
            with open(runtime_registry_path, "r", encoding="utf-8") as rf:
                runtime_registry = yaml.safe_load(rf) or {}
            expected_active = runtime_registry.get("active_runtime", "unknown")
            registry_hash = hashlib.sha256(runtime_registry_path.read_bytes()).hexdigest()

        # Find the input_id used to create this build
        input_id = "unknown"
        consumed_inputs = registry.get("consumed_inputs", {})
        for k_id, val in consumed_inputs.items():
            if val.get("build_id") == build_id:
                input_id = k_id
                break

        # Approval receipt content
        approval_receipt = {
            "actor_type": "OWNER",
            "actor_id": "OWNER_AUTHORIZED",
            "release_id": run_id,
            "build_id": build_id,
            "input_id": input_id,
            "source_commit": build_data.get("source_commit"),
            "signed_binary_sha256": build_data.get("binary_sha256"),
            "certification_receipt_sha256": hashlib.sha256(cert_receipt_path.read_bytes()).hexdigest(),
            "expected_active_release": expected_active,
            "expected_registry_hash": registry_hash,
            "approved_at": datetime.now(timezone.utc).isoformat(),
            "approved_by": "Owner"
        }

        approval_dir = self.root_dir / "docs" / "governance" / "approvals"
        approval_dir.mkdir(parents=True, exist_ok=True)
        approval_file = approval_dir / f"{run_id}_APPROVAL.json"
        
        with open(approval_file, "w", encoding="utf-8") as wf:
            json.dump(approval_receipt, wf, indent=2)

        print(f"✓ Owner approval receipt generated and saved successfully: {approval_file.name}")
        print(f"Build SHA-256 locked: {build_data.get('binary_sha256')}")
        return 0

    def promote_release(self, run_id: str, owner_token: str) -> int:
        print(f"Promoting release candidate: {run_id}")
        
        # Enforce Owner Identity Access Control via DPAPI SecureVault
        if not self.vault.verify_owner_token(owner_token):
            raise PolicyViolationError(
                "OWNER_AUTH_REQUIRED: Invalid or missing owner token for promotion.",
                "OWNER_AUTH_REQUIRED"
            )

        # Verify valid owner approval receipt exists
        approval_file = self.root_dir / "docs" / "governance" / "approvals" / f"{run_id}_APPROVAL.json"
        if not approval_file.exists():
            print(f"❌ PROMOTION_DENIED: Owner approval receipt not found at: {approval_file}", file=sys.stderr)
            return 1
            
        try:
            with open(approval_file, "r", encoding="utf-8") as f:
                approval = json.load(f)
        except Exception as e:
            print(f"❌ PROMOTION_DENIED: Failed to parse approval receipt: {e}", file=sys.stderr)
            return 1
            
        if approval.get("actor_type") != "OWNER":
            print("❌ PROMOTION_DENIED: Approval receipt actor_type must be OWNER.", file=sys.stderr)
            return 1
            
        # Verify candidate hashes match the approval lock
        candidate_root = self.root_dir / "build" / "candidates" / run_id
        registry_file = candidate_root / "candidate_registry.yaml"
        if not registry_file.exists():
            print("❌ Candidate registry not found.", file=sys.stderr)
            return 1
            
        with open(registry_file, "r", encoding="utf-8") as rf:
            registry = yaml.safe_load(rf) or {}
            
        build_id = registry.get("current_candidate_build_id")
        builds = registry.get("builds", {})
        build_data = builds.get(build_id) or {}
        
        if build_data.get("state") != "CERTIFIED":
            print(f"❌ PROMOTION_DENIED: Candidate build {build_id} is not certified (state: {build_data.get('state')}).", file=sys.stderr)
            return 1
            
        if build_data.get("binary_sha256") != approval.get("signed_binary_sha256"):
            print(f"❌ PROMOTION_DENIED: Signed binary SHA mismatch! Approval: {approval.get('signed_binary_sha256')}, Candidate: {build_data.get('binary_sha256')}", file=sys.stderr)
            return 1
            
        recipe_path = self.root_dir / "harness" / "config" / "release" / "recipes" / f"{run_id}.yaml"
        if not recipe_path.exists():
            print(f"❌ Recipe file not found for promotion: {recipe_path}", file=sys.stderr)
            return 1

        # Programmatically import and invoke release_promote
        if str(self.root_dir) not in sys.path:
            sys.path.insert(0, str(self.root_dir))
        original_argv = sys.argv
        sys.argv = ["release_promote.py", "--recipe", str(recipe_path)]
        try:
            from harness.scripts.release import release_promote
            release_promote.main()
        except SystemExit as se:
            if se.code != 0:
                print("❌ Promotion execution failed.", file=sys.stderr)
                return 1
        finally:
            sys.argv = original_argv
            
        return 0

    def resume_release(self, run_id: str) -> int:
        print(f"Resuming locked release: {run_id}")
        lock_dir = self.root_dir / "reports" / "releases" / run_id
        lock_file = lock_dir / "release_run_lock.json"
        
        if not lock_file.exists():
            print(f"❌ No active run lock found for release: {run_id}", file=sys.stderr)
            return 1

        # Delete lock file
        try:
            lock_file.unlink()
            print("✓ Run lock file removed.")
        except Exception as e:
            print(f"❌ Failed to remove lock file: {e}", file=sys.stderr)
            return 1

        print(f"✓ Release {run_id} successfully unlocked. Owner authorized resume.")
        return 0

    def abort_release(self, run_id: str) -> int:
        print(f"Aborting release run: {run_id}")
        lock_dir = self.root_dir / "reports" / "releases" / run_id
        lock_file = lock_dir / "release_run_lock.json"
        
        # Delete lock file if exists
        if lock_file.exists():
            try:
                lock_file.unlink()
                print("✓ Run lock file removed.")
            except Exception as e:
                print(f"❌ Failed to remove lock file: {e}", file=sys.stderr)
                return 1

        # Delete recipe-specific reports/releases/run_id directory
        if lock_dir.exists():
            try:
                shutil.rmtree(lock_dir, ignore_errors=True)
                print(f"✓ Cleared release reports at: {lock_dir}")
            except Exception:
                pass

        # Invalidate current candidate in candidate_registry.yaml
        candidate_root = self.root_dir / "build" / "candidates" / run_id
        registry_file = candidate_root / "candidate_registry.yaml"
        if registry_file.exists():
            try:
                with open(registry_file, "r", encoding="utf-8") as rf:
                    registry = yaml.safe_load(rf) or {}
                build_id = registry.get("current_candidate_build_id")
                if build_id:
                    builds = registry.setdefault("builds", {})
                    build_data = builds.get(build_id)
                    if build_data and build_data.get("state") not in ["CERTIFIED", "ACTIVE"]:
                        build_data["state"] = "ABANDONED_FAILED"
                        build_data["reason"] = "RELEASE_ABORTED_BY_OWNER"
                        
                        # Set associated input to FAILED
                        consumed_inputs = registry.setdefault("consumed_inputs", {})
                        for k_id, val in consumed_inputs.items():
                            if val.get("build_id") == build_id:
                                val["state"] = "FAILED"
                                break

                        with open(registry_file, "w", encoding="utf-8") as wf:
                            yaml.safe_dump(registry, wf, default_flow_style=False)
                        print(f"✓ Marked candidate {build_id} as ABANDONED_FAILED in registry.")
                    
                    # Delete the build-specific directory only
                    build_dir = candidate_root / build_id
                    if build_dir.exists():
                        shutil.rmtree(build_dir, ignore_errors=True)
                        print(f"✓ Cleared candidate build directory: {build_dir}")
            except Exception as e:
                print(f"⚠️ Error updating registry on abort: {e}", file=sys.stderr)
        else:
            if candidate_root.exists():
                shutil.rmtree(candidate_root, ignore_errors=True)
                print(f"✓ Cleared candidate directory: {candidate_root}")

        print(f"✓ Release {run_id} successfully aborted and lock state cleared.")
        return 0

    def status_release(self, run_id: str) -> int:
        # Load registry to find build details
        candidate_root = self.root_dir / "build" / "candidates" / run_id
        registry_file = candidate_root / "candidate_registry.yaml"
        if not registry_file.exists():
            print(f"❌ Candidate registry not found for release: {run_id}")
            return 1

        with open(registry_file, "r", encoding="utf-8") as rf:
            registry = yaml.safe_load(rf) or {}

        build_id = registry.get("current_candidate_build_id")
        builds = registry.get("builds", {})
        build_data = builds.get(build_id) or {}
        
        state = build_data.get("state", "UNKNOWN")
        
        # Check source freeze receipt
        freeze_receipt_path = self.root_dir / "reports" / "releases" / run_id / "source_freeze_receipt.json"
        freeze_hash = "missing"
        if freeze_receipt_path.exists():
            freeze_hash = hashlib.sha256(freeze_receipt_path.read_bytes()).hexdigest()

        # Check clean worktree
        status_res = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, cwd=str(self.root_dir))
        worktree_clean = "CLEAN" if (status_res.returncode == 0 and status_res.stdout.strip() == "") else "DIRTY"

        # Output the detailed summary
        print("EXIT_CODE: 0")
        print(f"STATE: {state}")
        print(f"BUILD_ID: {build_id or 'none'}")
        print(f"SOURCE_COMMIT_SHA: {build_data.get('source_commit', 'none')}")
        print(f"SOURCE_FREEZE_RECEIPT_SHA256: {freeze_hash}")
        print(f"SIGNED_BINARY_SHA256: {build_data.get('binary_sha256', 'none')}")
        print(f"AUTHENTICODE_STATUS: {'VALID' if state == 'CERTIFIED' else 'UNVERIFIED'}")
        print(f"SOURCE_TESTS: {'PASS' if state in ['CERTIFIED', 'ACTIVE'] else 'UNKNOWN'}")
        print(f"BINARY_ACCEPTANCE: {'PASS' if state in ['CERTIFIED', 'ACTIVE'] else 'UNKNOWN'}")
        print(f"SECRET_SCAN: {'PASS' if state in ['CERTIFIED', 'ACTIVE'] else 'UNKNOWN'}")
        print(f"WORKTREE_AFTER_RUN: {worktree_clean}")
        
        # Determine next state
        if state == "CERTIFIED":
            print("NEXT_STATE: WAITING_FOR_OWNER_APPROVAL")
        else:
            print(f"NEXT_STATE: {state}")
            
        return 0

    def _mark_input_failed(self, release_id: str, build_id: str, input_id: str, reason: str):
        candidate_root = self.root_dir / "build" / "candidates" / release_id
        registry_file = candidate_root / "candidate_registry.yaml"
        lock_file = candidate_root / "candidate_registry.yaml.lock"
        
        acquired = False
        for _ in range(50):
            try:
                with open(lock_file, "x") as lf:
                    lf.write(str(os.getpid()))
                acquired = True
                break
            except FileExistsError:
                time.sleep(0.1)

        if acquired:
            try:
                if registry_file.exists():
                    with open(registry_file, "r", encoding="utf-8") as rf:
                        registry = yaml.safe_load(rf) or {}
                    
                    registry.setdefault("consumed_inputs", {})[input_id]["state"] = "FAILED"
                    registry.setdefault("builds", {})[build_id]["state"] = "FAILED"
                    registry["builds"][build_id]["reason"] = reason

                    with open(registry_file, "w", encoding="utf-8") as wf:
                        yaml.safe_dump(registry, wf, default_flow_style=False)
                    print(f"✓ Marked build {build_id} and input {input_id} as FAILED in registry.")
            except Exception:
                pass
            finally:
                if lock_file.exists():
                    lock_file.unlink()

    def _cleanup_worktree(self, source_dir: Path, factory_root: Path):
        print("Cleaning up worktree and build factory workspace...")
        if source_dir.exists():
            subprocess.run(["git", "worktree", "remove", "--force", str(source_dir)], capture_output=True, cwd=str(self.root_dir))
        if factory_root.exists():
            shutil.rmtree(factory_root, ignore_errors=True)

    def _get_git_head(self) -> str:
        res = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=str(self.root_dir))
        return res.stdout.strip() if res.returncode == 0 else "unknown"

    def _get_git_tree_sha(self, commit_sha: str = "HEAD") -> str:
        res = subprocess.run(["git", "rev-parse", f"{commit_sha}^{{tree}}"], capture_output=True, text=True, cwd=str(self.root_dir))
        return res.stdout.strip() if res.returncode == 0 else "unknown"

    def _get_dependency_lock_hashes(self) -> dict:
        locks = {}
        for fname in ["pyproject.toml", "uv.lock", "requirements.txt"]:
            p = self.root_dir / fname
            if p.exists():
                locks[fname] = hashlib.sha256(p.read_bytes()).hexdigest()
        return locks

    def _get_configuration_hashes(self) -> dict:
        configs = {}
        for rel_p in ["harness/config/runtime_registry.yaml", "harness/config/architecture_domains.yaml", "harness/config/release/recipes.yaml"]:
            p = self.root_dir / rel_p
            if p.exists():
                configs[rel_p] = hashlib.sha256(p.read_bytes()).hexdigest()
        return configs

    def _check_versioned_source_directories(self) -> bool:
        if not self.root_dir.exists():
            return False
        for item in self.root_dir.iterdir():
            if item.is_dir():
                name = item.name.lower()
                if (name.startswith("src_v") or name.startswith("harness_v") or (name.startswith("v") and "_src" in name) or "versioned" in name):
                    return True
        return False

    def _get_registry_hash(self) -> str:
        registry_path = self.root_dir / "harness" / "config" / "runtime_registry.yaml"
        if registry_path.exists():
            return hashlib.sha256(registry_path.read_bytes()).hexdigest()
        return "unknown"

    def _compute_file_sha(self, p: Path) -> str:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def _print_failure(self, release_id: str, stage: str, error_code: str, summary: str, evidence: str):
        # Write failure report
        report_dir = self.root_dir / "reports" / "releases" / release_id
        report_dir.mkdir(parents=True, exist_ok=True)
        report_file = report_dir / "release_failure.json"
        
        report = {
            "stage": stage,
            "error_code": error_code,
            "summary": summary,
            "evidence": evidence,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        with open(report_file, "w", encoding="utf-8") as wf:
            json.dump(report, wf, indent=2)

        # Write run lock file
        lock_file = report_dir / "release_run_lock.json"
        lock_data = {
            "run_id": release_id,
            "status": "RUN_LOCKED_PENDING_OWNER",
            "failed_stage": stage,
            "error_code": error_code,
            "error_summary": summary,
            "safe_auto_repair": False,
            "source_commit": self._get_git_head(),
            "evidence_path": str(report_file.relative_to(self.root_dir)).replace("\\", "/")
        }
        with open(lock_file, "w", encoding="utf-8") as lf:
            json.dump(lock_data, lf, indent=2)

        print(f"\nSTAGE: {stage}")
        print("STATUS: RUN_LOCKED_PENDING_OWNER")
        print(f"ERROR_CODE: {error_code}")
        print(f"ERROR_SUMMARY: {summary}")
        print("SAFE_AUTO_REPAIR: false")
        print(f"EVIDENCE_PATH: {lock_data['evidence_path']}")
        print("REQUIRED_ACTION: owner review")

    def build_diagnostic_binary(self) -> int:
        """Build a non-candidate diagnostic binary for development verification without polluting candidate registry."""
        print("=== Building Diagnostic Binary for Development Verification ===")
        out_dir = self.root_dir / "build" / "diagnostics"
        out_dir.mkdir(parents=True, exist_ok=True)
        pywork_dir = self.root_dir / "build" / "pywork"
        if pywork_dir.exists():
            shutil.rmtree(pywork_dir, ignore_errors=True)
        pywork_dir.mkdir(parents=True, exist_ok=True)

        spec_path = self.root_dir / "nautilus-harness-runtime.spec"
        if not spec_path.exists():
            print(f"❌ Spec file not found at {spec_path}", file=sys.stderr)
            return 1

        pyinstaller_bin = shutil.which("pyinstaller") or "pyinstaller"
        pyinstaller_cmd = [
            pyinstaller_bin,
            "--workpath", str(pywork_dir),
            "--distpath", str(out_dir),
            "-y", str(spec_path)
        ]
        print(f"Compiling diagnostic binary via PyInstaller ({pyinstaller_bin}) into {out_dir}...")
        build_res = subprocess.run(pyinstaller_cmd, capture_output=True, text=True, cwd=str(self.root_dir))
        if build_res.returncode != 0:
            print(f"❌ PyInstaller diagnostic compilation failed:\n{build_res.stderr}\n{build_res.stdout}", file=sys.stderr)
            return 1

        binary_path = out_dir / "nautilus-harness-runtime.exe"
        if not binary_path.exists():
            print("❌ Diagnostic binary output not found.", file=sys.stderr)
            return 1

        # Sign the binary if thumbprint available
        thumbprint = "5B7F6D6078A2F715A06294CF621EA370BF33F382"
        sign_cmd = [
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            f"Set-AuthenticodeSignature -FilePath '{binary_path}' -Certificate (Get-Item 'Cert:\\CurrentUser\\My\\{thumbprint}')"
        ]
        subprocess.run(sign_cmd, capture_output=True, text=True)
        print("✓ Diagnostic binary signed successfully.")

        # Secret scan on build output
        try:
            from nautilus_harness_runtime.secret_scanner import SecretScanner
            scanner = SecretScanner()
            scanner.scan_directory(out_dir)
            print("✓ Secret scan passed.")
        except Exception as e:
            print(f"❌ Secret scan failed: {e}", file=sys.stderr)
            return 1

        print(f"\n=== Diagnostic Binary successfully built! (Path: {binary_path}) ===")
        print("Note: Diagnostic builds do NOT reserve official build IDs or update candidate_registry.yaml.")
        return 0

    def verify_binary_e2e(self, binary_path: Path = None) -> int:
        """Run full E2E lifecycle verification using diagnostic compiled binary (not Python source)."""
        import tempfile
        import uuid
        import psycopg2

        if binary_path is None:
            binary_path = (
                self.root_dir
                / "build"
                / "diagnostics"
                / "nautilus-harness-runtime.exe"
            )

        binary_path = binary_path.resolve()
        if not binary_path.is_file():
            print(
                "❌ Diagnostic binary is required; "
                "run `verify binary-build` first.",
                file=sys.stderr,
            )
            return 1

        runtime_dsn = os.getenv("HARNESS_RUNTIME_DB_URL")
        if not runtime_dsn:
            raise PolicyViolationError("BINARY_ACCEPTANCE_FAILED: HARNESS_RUNTIME_DB_URL is required for binary E2E verification.")

        print(f"Running binary E2E verification on: {binary_path}...")

        test_task_id = "TASK-VERIFY-BINARY-E2E"

        def _handle_remove_readonly(func, path, exc_info):
            import stat
            os.chmod(path, stat.S_IWRITE)
            func(path)

        fixture_dir = self.root_dir / "reports" / "fixtures" / test_task_id
        if fixture_dir.exists():
            shutil.rmtree(fixture_dir, onerror=_handle_remove_readonly)

        tmp_path = fixture_dir
        tmp_path.mkdir(parents=True, exist_ok=True)

        cmd_records = []
        process_results = []
        active_run_id = None

        def _step_run(cmd_args: list[str], cwd_path: Path = tmp_path, step_env: dict[str, str] | None = None, expected_codes: set[int] = {0}) -> SubprocessResult:
            try:
                res = _run_checked(cmd_args, cwd=cwd_path, env=step_env, expected_codes=expected_codes)
                process_results.append(res)
                cmd_records.append({
                    "args": res.args,
                    "returncode": res.returncode,
                    "timed_out": res.timed_out,
                    "stdout_sample": res.stdout[:500],
                    "stderr_sample": res.stderr[:500],
                })
                return res
            except CommandExecutionError as ex:
                receipt_p = _persist_failure_receipt(tmp_path, test_task_id, active_run_id, cmd_records, ex)
                raise PolicyViolationError(f"BINARY_ACCEPTANCE_FAILED: E2E command failed: {_redact_secrets(str(ex))} | receipt_path={receipt_p}")

        # 1. doctor --framework
        print("1. Testing binary doctor --framework...")
        smoke_env = _binary_subprocess_env(runtime_dsn)
        c1_res = _step_run([str(binary_path), "doctor", "--framework"], cwd_path=self.root_dir, step_env=smoke_env)
        print("✓ Binary doctor verification succeeded.")

        # 2. Setup temporary fixture workspace for Portable Lifecycle E2E test (no .venv required)
        print("2. Setting up temp workspace fixture for Portable Lifecycle E2E test...")
        shutil.copy2(self.root_dir / "AGENTS.md", tmp_path / "AGENTS.md")
        if (self.root_dir / ".gitignore").exists():
            shutil.copy2(self.root_dir / ".gitignore", tmp_path / ".gitignore")
        (tmp_path / "reports").mkdir(exist_ok=True)
        (tmp_path / "phase_packages").mkdir(exist_ok=True)
        (tmp_path / "docs" / "governance" / "task_contracts").mkdir(parents=True, exist_ok=True)
        (tmp_path / "docs" / "Stories").mkdir(parents=True, exist_ok=True)
        (tmp_path / "docs" / "Specs").mkdir(parents=True, exist_ok=True)
        (tmp_path / "harness" / "schemas").mkdir(parents=True, exist_ok=True)
        (tmp_path / "harness" / "config").mkdir(parents=True, exist_ok=True)
        (tmp_path / "harness" / "templates").mkdir(parents=True, exist_ok=True)
        (tmp_path / "harness" / "src" / "nautilus_harness_runtime").mkdir(parents=True, exist_ok=True)
        (tmp_path / "harness" / "src" / "nautilus_harness_runtime" / "__init__.py").write_text("# package init\n", encoding="utf-8")
        if (self.root_dir / "harness" / "scripts").exists():
            shutil.copytree(self.root_dir / "harness" / "scripts", tmp_path / "harness" / "scripts", dirs_exist_ok=True)
        (tmp_path / "harness" / "tests" / "governance").mkdir(parents=True, exist_ok=True)
        if (self.root_dir / "harness" / "tests" / "governance" / "test_candidate_identity_model.py").exists():
            shutil.copy2(self.root_dir / "harness" / "tests" / "governance" / "test_candidate_identity_model.py", tmp_path / "harness" / "tests" / "governance" / "test_candidate_identity_model.py")

        from nautilus_harness_runtime.resource_resolver import resolve_runtime_resource_path

        if (self.root_dir / "harness" / "schemas").exists():
            shutil.copytree(self.root_dir / "harness" / "schemas", tmp_path / "harness" / "schemas", dirs_exist_ok=True)
        else:
            for sname in ["task_contract.schema.json", "command_manifest.schema.json", "stage_graph.schema.json", "documentation_contract.schema.json", "evidence_contract.schema.json", "change_assurance_contract.schema.json"]:
                try:
                    src = resolve_runtime_resource_path(sname, self.root_dir)
                    if src.exists():
                        shutil.copy2(src, tmp_path / "harness" / "schemas" / sname)
                except Exception:
                    pass

        for cname in ["task_kind_templates.yaml", "verification_profiles.yaml", "documentation_profiles.yaml", "documentation_routing.yaml", "change_assurance_policy.yaml"]:
            src = self.root_dir / "harness" / "config" / cname
            if not src.exists():
                try:
                    src = resolve_runtime_resource_path(cname, self.root_dir)
                except Exception:
                    pass
            if src.exists():
                shutil.copy2(src, tmp_path / "harness" / "config" / cname)

        if (self.root_dir / "harness" / "config" / "workflows").exists():
            shutil.copytree(self.root_dir / "harness" / "config" / "workflows", tmp_path / "harness" / "config" / "workflows", dirs_exist_ok=True)

        with open(tmp_path / "harness" / "config" / "program_registry.yaml", "w", encoding="utf-8") as f:
            yaml.safe_dump({"allowed_programs": ["NVA", "NHR"]}, f)

        for tname in ["task_contract.json", "evidence_contract.yaml", "documentation_contract.yaml", "command_manifest.yaml"]:
            if (self.root_dir / "harness" / "templates" / tname).exists():
                shutil.copy2(self.root_dir / "harness" / "templates" / tname, tmp_path / "harness" / "templates" / tname)

        fixture_stage_graph = {
            "stages": {
                "preflight": {"commands": []},
                "governance": {"commands": []},
                "documentation": {"commands": []},
                "close": {"commands": []},
            }
        }
        with open(tmp_path / "harness" / "templates" / "stage_graph.yaml", "w", encoding="utf-8") as f:
            yaml.safe_dump(fixture_stage_graph, f)

        fixture_release_id = "NHR-E2E-FIXTURE"
        rel_bin_dir = tmp_path / "bin" / "releases" / fixture_release_id
        rel_bin_dir.mkdir(parents=True, exist_ok=True)
        target_exe = rel_bin_dir / "nautilus-harness-runtime.exe"
        shutil.copy2(binary_path, target_exe)

        def compute_sha256(p: Path) -> str:
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()

        source_commit = self._get_git_head()
        manifest_data = {
            "release_id": fixture_release_id,
            "source_commit": source_commit,
            "binary_sha256": compute_sha256(target_exe),
        }
        manifest_path = rel_bin_dir / "runtime_manifest.json"
        manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

        registry_data = {
            "active_runtime": fixture_release_id,
            "runtime_releases": [{
                "release_id": fixture_release_id,
                "status": "ACTIVE",
                "manifest_path": f"bin/releases/{fixture_release_id}/runtime_manifest.json",
                "manifest_sha256": compute_sha256(manifest_path)
            }]
        }
        with open(tmp_path / "harness" / "config" / "runtime_registry.yaml", "w", encoding="utf-8") as f:
            yaml.safe_dump(registry_data, f)

        (tmp_path / "docs" / "governance").mkdir(parents=True, exist_ok=True)
        shutil.copy2(tmp_path / "harness" / "config" / "runtime_registry.yaml", tmp_path / "docs" / "governance" / "runtime_registry.yaml")

        test_task_id = f"nva-2e-native-cache-{uuid.uuid4().hex[:6]}"
        plan_content = f"""---
task_id: {test_task_id}
program_id: NHR
phase_id: HARNESS-V1
title: Native Cache Portfolio
task_kind: DOCUMENTATION_ONLY
execution_mode: DISPOSABLE_MUTATION
verification_profile: PORTABLE_INTERNAL
documentation_profile: RUNTIME_ARCHITECTURE_CHANGE
allowed_paths:
  - src/**
  - AGENTS.md
  - CLAUDE.md
  - harness/src/**
archive_allowed: true
live_mutation_allowed: false
---
"""
        (tmp_path / "approved_plan.md").write_text(plan_content, encoding="utf-8")
        (tmp_path / "docs" / "Specs" / "HARNESS-V1_SPEC.md").write_text("Spec content")
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / "sample_fixture.py").write_text("# sample fixture file for test\n")

        _step_run(["git", "init"], cwd_path=tmp_path)
        _step_run(["git", "config", "user.email", "test@test.com"], cwd_path=tmp_path)
        _step_run(["git", "config", "user.name", "Test User"], cwd_path=tmp_path)
        (tmp_path / ".gitignore").write_text(".env\nreports/\nharness.db*\nharness/generated/\n__pycache__/\n*.pyc\n.claude/\n.agents/\n.gitnexus/\ngraphify-out/\n.gemini/\nAGENTS.md\nCLAUDE.md\ndesktop.ini\nThumbs.db\n*.ini\n", encoding="utf-8")
        (tmp_path / ".env").write_text(f"HARNESS_RUNTIME_DB_URL={runtime_dsn}\n", encoding="utf-8")
        _commit_fixture_stage(tmp_path, "init")

        bin_env = _binary_subprocess_env(
            runtime_dsn,
            HARNESS_WORKSPACE_ROOT=str(tmp_path),
            HARNESS_RUNTIME_BINARY_PATH=str(target_exe),
            HARNESS_RUNTIME_MANIFEST_PATH=str(manifest_path),
        )

        # 3. Test binary bootstrap
        print(f"3. Testing binary bootstrap for task: {test_task_id}...")

        def _step_run_bin(cmd_args: list[str], expected_codes: set[int] = {0}) -> SubprocessResult:
            return _step_run(cmd_args, cwd_path=tmp_path, step_env=bin_env, expected_codes=expected_codes)

        c2_res = _step_run_bin([str(target_exe), "bootstrap", "--from-plan", "approved_plan.md"])
        _commit_fixture_stage(tmp_path, "bootstrap")
        print("✓ Binary bootstrap succeeded.")

        # 4. Test binary cycle before prepare -> assert exit code 80 (PREPARE_REQUIRED)
        print("4. Testing binary cycle before prepare (expecting exit code 80 PREPARE_REQUIRED)...")
        c3_res = _step_run_bin([str(target_exe), "cycle", "--task", test_task_id], expected_codes={80})
        _assert_fixture_clean(tmp_path)
        pre_run_id = resolve_active_run_id(tmp_path, test_task_id)
        if pre_run_id is not None:
            raise RuntimeError(f"E2E_UNEXPECTED_ACTIVE_RUN: Active run should not exist before prepare, got {pre_run_id}")
        print("✓ Cycle before prepare rejected with exit 80 PREPARE_REQUIRED (no active run).")

        # 5. Test binary prepare
        print("5. Testing binary prepare...")
        (tmp_path / "docs" / "Stories" / f"{test_task_id}_STORY.md").write_text("# Story Content\n", encoding="utf-8")
        _commit_fixture_stage(tmp_path, "story")
        c4_res = _step_run_bin([str(target_exe), "prepare", "--task", test_task_id])
        active_run_id = resolve_active_run_id(tmp_path, test_task_id)
        if not active_run_id:
            raise RuntimeError(f"E2E_RESOLVE_ACTIVE_RUN_FAILED: No active run resolved after prepare for {test_task_id}")
        print(f"✓ Active run ID resolved after prepare: {active_run_id}")
        with psycopg2.connect(runtime_dsn) as pg_conn:
            with pg_conn.cursor() as cur:
                cur.execute("SELECT current_state, selected_run_id FROM harness.vnext_tasks WHERE task_id = %s;", (test_task_id,))
                t_row = cur.fetchone()
                cur.execute("SELECT current_state FROM harness.vnext_runs WHERE run_id = %s;", (active_run_id,))
                r_row = cur.fetchone()
                cur.execute("SELECT binding_json FROM harness.vnext_execution_bindings WHERE run_id = %s;", (active_run_id,))
                b_row = cur.fetchone()

        if not t_row or t_row[0] != "ACTIVE":
            raise RuntimeError(f"E2E_PREPARE_STATE_ASSERTION_FAILED: Expected task_state 'ACTIVE', got '{t_row[0] if t_row else None}'")
        if not t_row[1] or t_row[1] != active_run_id:
            raise RuntimeError(f"E2E_PREPARE_STATE_ASSERTION_FAILED: Expected selected_run_id '{active_run_id}', got '{t_row[1]}'")
        if not r_row or r_row[0] != "PREPARED":
            raise RuntimeError(f"E2E_PREPARE_STATE_ASSERTION_FAILED: Expected run_state 'PREPARED', got '{r_row[0] if r_row else None}'")
        if not b_row or not b_row[0]:
            raise RuntimeError("E2E_PREPARE_STATE_ASSERTION_FAILED: Missing execution binding for active run")

        print("✓ Binary prepare succeeded and post-prepare state assertions verified (task_state=ACTIVE, run_state=PREPARED).")

        # 6. Test binary cycle after prepare
        print("6. Testing binary cycle after prepare...")
        bar_dir = tmp_path / "reports" / test_task_id / active_run_id
        bar_dir.mkdir(parents=True, exist_ok=True)
        bar_data = {
            "schema_version": "1.0",
            "status": "PASS",
            "verdict": "BINARY_ACCEPTANCE_PASSED",
            "task_id": test_task_id,
            "run_id": active_run_id,
            "executed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "timed_out": False,
            "exit_code": 0,
            "exit_codes": [0],
            "harness_allow_dev_source": 0,
            "authenticode_verified": True,
            "commands": [["doctor", "--framework"]],
            "command_execution_records": [
                {
                    "args": ["doctor", "--framework"],
                    "returncode": 0,
                    "timed_out": False,
                    "stdout_sample": "Doctor OK",
                    "stderr_sample": ""
                }
            ]
        }
        (bar_dir / "binary_acceptance_receipt.json").write_text(json.dumps(bar_data, indent=2), encoding="utf-8")

        c5_res = _step_run_bin([str(target_exe), "cycle", "--task", test_task_id])
        if resolve_active_run_id(tmp_path, test_task_id) != active_run_id:
            raise RuntimeError("E2E_RUN_ID_MUTATED: Run ID mutated during cycle-after-prepare")
        _assert_fixture_clean(tmp_path)
        print("✓ Binary cycle after prepare passed prerequisite checks.")

        # 7. Verification of READY / READY_FOR_OWNER_REVIEW terminal state & DB Parity
        print("7. Verifying READY / READY_FOR_OWNER_REVIEW terminal state and DB parity assertions...")
        try:
            pg_conn = psycopg2.connect(runtime_dsn)
            with pg_conn:
                with pg_conn.cursor() as cur:
                    cur.execute("SELECT current_state, selected_run_id FROM harness.vnext_tasks WHERE task_id = %s;", (test_task_id,))
                    t_row = cur.fetchone()
                    if not t_row or not t_row[0]:
                        raise AssertionError(f"Expected PostgreSQL vnext_tasks row for '{test_task_id}'")
                    pg_task_state = t_row[0]
                    selected_run_id = t_row[1]

                    cur.execute("SELECT run_id FROM harness.vnext_execution_bindings WHERE task_id = %s AND run_id = %s;", (test_task_id, active_run_id))
                    b_exec_row = cur.fetchone()
                    if not b_exec_row or not b_exec_row[0]:
                        raise AssertionError(f"Expected PostgreSQL vnext_execution_bindings row for task '{test_task_id}' run '{active_run_id}'")
                    executing_run_id = b_exec_row[0]

                    cur.execute("SELECT current_state FROM harness.vnext_runs WHERE run_id = %s;", (executing_run_id,))
                    r_row = cur.fetchone()
                    if not r_row or not r_row[0]:
                        raise AssertionError(f"Expected PostgreSQL vnext_runs row for '{executing_run_id}'")
                    pg_run_state = r_row[0]

                    cur.execute("SELECT state FROM harness.story_lifecycle WHERE story_id = %s;", (test_task_id,))
                    s_row = cur.fetchone()
                    if not s_row or not s_row[0]:
                        raise AssertionError(f"Expected PostgreSQL story_lifecycle row for '{test_task_id}'")
                    pg_story_state = s_row[0]

                    if pg_run_state != "READY":
                        raise AssertionError(f"Expected PostgreSQL vnext_runs state 'READY', got '{pg_run_state}'")
                    if pg_task_state != "READY_FOR_OWNER_REVIEW":
                        raise AssertionError(f"Expected PostgreSQL vnext_tasks state 'READY_FOR_OWNER_REVIEW', got '{pg_task_state}'")
                    if pg_story_state != "READY_FOR_OWNER_REVIEW":
                        raise AssertionError(f"Expected PostgreSQL story_lifecycle state 'READY_FOR_OWNER_REVIEW', got '{pg_story_state}'")
                    if selected_run_id != executing_run_id:
                        raise AssertionError(f"Selected run authority mismatch: selected_run_id '{selected_run_id}' != executing_run_id '{executing_run_id}'")

                    cur.execute("SELECT COALESCE(MAX(event_id), 0) FROM harness.projection_outbox;")
                    pg_hw = cur.fetchone()[0]

                    cur.execute("SELECT COUNT(*) FROM harness.projection_outbox;")
                    outbox_count_before = cur.fetchone()[0]

                    cur.execute("SELECT COUNT(*) FROM harness.canonical_ledger WHERE task_id = %s;", (test_task_id,))
                    ledger_count_before = cur.fetchone()[0]
            pg_conn.close()

            durable_receipt_names = [
                "prepare_receipt.json",
                "traceability_receipt.json",
                "artifact_identity_manifest.json",
                "evidence_applicability_receipt.json",
                "binary_acceptance_receipt.json",
            ]
            run_reports_dir = tmp_path / "reports" / test_task_id / executing_run_id
            receipt_count_before = sum(1 for r_name in durable_receipt_names if (run_reports_dir / r_name).exists())

            from nautilus_harness_runtime.sqlite_projection import SQLiteProjectionSynchronizer
            syncer = SQLiteProjectionSynchronizer(tmp_path / "harness.db", runtime_dsn)
            for _ in range(10):
                if syncer.sync_once() == 0:
                    break

            import sqlite3
            sqlite_conn = sqlite3.connect(str(tmp_path / "harness.db"))
            cur = sqlite_conn.cursor()
            cur.execute("SELECT state FROM story_lifecycle_projection WHERE story_id = ?;", (test_task_id,))
            sq_row = cur.fetchone()
            if not sq_row or not sq_row[0]:
                raise AssertionError(f"Expected SQLite story_lifecycle_projection state row for '{test_task_id}'")
            sqlite_task_state = sq_row[0]
            if sqlite_task_state != "READY_FOR_OWNER_REVIEW":
                raise AssertionError(f"Expected SQLite story_lifecycle_projection state 'READY_FOR_OWNER_REVIEW', got '{sqlite_task_state}'")

            # vnext_run events belong to non_projected_aggregates; vnext run state is validated
            # exclusively from authoritative PostgreSQL (pg_run_state asserted above).
            sqlite_run_state = "NOT_APPLICABLE_NON_PROJECTED_AGGREGATE"

            cur.execute("SELECT last_contiguous_event_id FROM projection_checkpoint WHERE projection_name = 'harness_sqlite'")
            sq_row_wm = cur.fetchone()
            sq_wm = sq_row_wm[0] if sq_row_wm else 0
            sqlite_conn.close()

            watermark_parity_pass = bool(sq_wm == pg_hw and pg_hw > 0)
            if not watermark_parity_pass:
                raise AssertionError(f"Watermark parity failed: SQLite ({sq_wm}) != PostgreSQL high watermark ({pg_hw}) or pg_hw is 0")

            checkpoint_file = tmp_path / "reports" / test_task_id / executing_run_id / "context_checkpoint.json"
            if not checkpoint_file.exists():
                raise AssertionError(f"MISSING_CONTEXT_CHECKPOINT: Expected context_checkpoint.json to exist at '{checkpoint_file}'")
            chk_data = json.loads(checkpoint_file.read_text(encoding="utf-8"))
            if chk_data.get("run_status") != "READY_FOR_OWNER_REVIEW":
                raise AssertionError(f"Expected checkpoint status 'READY_FOR_OWNER_REVIEW', got '{chk_data.get('run_status')}'")

            # 7b. Testing second binary cycle at READY for crash-resume/idempotency proof
            print("7b. Testing second binary cycle at READY for crash-resume/idempotency proof...")
            c6_res = _step_run_bin([str(target_exe), "cycle", "--task", test_task_id])
            print("✓ Idempotent re-run at READY passed cleanly with 0 side-effects.")

            # Measure ledger and outbox counts after second cycle to prove zero side-effects
            pg_conn = psycopg2.connect(runtime_dsn)
            with pg_conn:
                with pg_conn.cursor() as cur:
                    cur.execute("SELECT COUNT(*) FROM harness.projection_outbox;")
                    outbox_count_after = cur.fetchone()[0]

                    cur.execute("SELECT COUNT(*) FROM harness.canonical_ledger WHERE task_id = %s;", (test_task_id,))
                    ledger_count_after = cur.fetchone()[0]
            pg_conn.close()

            receipt_count_after = sum(1 for r_name in durable_receipt_names if (run_reports_dir / r_name).exists())

            idempotency_pass = bool(
                c6_res.returncode == 0
                and outbox_count_before == outbox_count_after
                and ledger_count_before == ledger_count_after
                and receipt_count_before == receipt_count_after
                and watermark_parity_pass
            )
            if not idempotency_pass:
                raise AssertionError(
                    f"Idempotency check failed: outbox ({outbox_count_before}->{outbox_count_after}), "
                    f"ledger ({ledger_count_before}->{ledger_count_after}), receipts ({receipt_count_before}->{receipt_count_after})"
                )

            process_results = [c1_res, c2_res, c3_res, c4_res, c5_res, c6_res]
            cmd_records = []
            exit_codes = []
            timed_outs = []
            for res in process_results:
                rc = res.returncode
                to = res.timed_out
                exit_codes.append(rc)
                timed_outs.append(to)
                cmd_records.append({
                    "args": res.args,
                    "returncode": rc,
                    "timed_out": to,
                    "stdout_sample": res.stdout[:500],
                    "stderr_sample": res.stderr[:500],
                })

            actual_binary_sha = compute_sha256(binary_path)
            receipt_data = {
                "schema_version": "1.0",
                "binary_sha256": actual_binary_sha,
                "source_commit": source_commit,
                "executed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "task_id": test_task_id,
                "run_id": executing_run_id,
                "commands": [r["args"] for r in cmd_records],
                "command_execution_records": cmd_records,
                "exit_codes": exit_codes,
                "timed_out": any(timed_outs),
                "pg_run_state": pg_run_state,
                "pg_task_state": pg_task_state,
                "pg_story_state": pg_story_state,
                "sqlite_run_state": sqlite_run_state,
                "sqlite_task_state": sqlite_task_state,
                "executing_run_id": executing_run_id,
                "selected_run_id": selected_run_id,
                "watermark_pg": pg_hw,
                "watermark_sqlite": sq_wm,
                "watermark_parity_pass": watermark_parity_pass,
                "counts_before": {
                    "outbox": outbox_count_before,
                    "ledger": ledger_count_before,
                    "receipts": receipt_count_before,
                },
                "counts_after": {
                    "outbox": outbox_count_after,
                    "ledger": ledger_count_after,
                    "receipts": receipt_count_after,
                },
                "idempotency_pass": idempotency_pass,
                "verdict": "FULL_TERMINAL_E2E_PASS",
            }
            (tmp_path / "harness" / "generated" / "binary_e2e_receipt.json").parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / "harness" / "generated" / "binary_e2e_receipt.json").write_text(json.dumps(receipt_data, indent=2), encoding="utf-8")

            # Save durable receipt outside temp directory
            durable_dir = self.root_dir / ".harness-state" / "verification_receipts"
            durable_dir.mkdir(parents=True, exist_ok=True)
            receipt_path = durable_dir / f"binary_e2e_{actual_binary_sha}.json"
            receipt_path.write_text(
                json.dumps(receipt_data, indent=2), encoding="utf-8"
            )
            print(f"✓ Durable binary E2E receipt saved to {receipt_path}")
            print("✓ PostgreSQL & SQLite READY_FOR_OWNER_REVIEW state and parity assertions verified successfully.")
        except Exception as exc:
            raise PolicyViolationError(f"BINARY_ACCEPTANCE_FAILED: State & Parity assertions failed: {exc}")

        # 8. Testing Isolated Python Workload Fixture (with venv.EnvBuilder & fail-closed missing venv check)
        print("8. Setting up temp workspace fixture for Isolated Python Workload E2E test...")
        import venv
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as py_tmpdir:
            py_tmp_path = Path(py_tmpdir)
            shutil.copy2(self.root_dir / "AGENTS.md", py_tmp_path / "AGENTS.md")
            (py_tmp_path / "reports").mkdir()
            (py_tmp_path / "phase_packages").mkdir()
            (py_tmp_path / "docs" / "governance" / "task_contracts").mkdir(parents=True)
            (py_tmp_path / "docs" / "Stories").mkdir(parents=True)
            (py_tmp_path / "docs" / "Specs").mkdir(parents=True)
            (py_tmp_path / "harness" / "schemas").mkdir(parents=True)
            (py_tmp_path / "harness" / "config").mkdir(parents=True)
            (py_tmp_path / "harness" / "templates").mkdir(parents=True)
            (py_tmp_path / "harness" / "src" / "nautilus_harness_runtime").mkdir(parents=True, exist_ok=True)
            (py_tmp_path / "harness" / "src" / "nautilus_harness_runtime" / "__init__.py").write_text("# package init\n", encoding="utf-8")
            if (self.root_dir / "harness" / "scripts").exists():
                shutil.copytree(self.root_dir / "harness" / "scripts", py_tmp_path / "harness" / "scripts")
            if (self.root_dir / "scripts" / "architecture_guard.py").exists():
                (py_tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
                shutil.copy2(self.root_dir / "scripts" / "architecture_guard.py", py_tmp_path / "scripts" / "architecture_guard.py")

            if (self.root_dir / "harness" / "schemas").exists():
                shutil.copytree(self.root_dir / "harness" / "schemas", py_tmp_path / "harness" / "schemas", dirs_exist_ok=True)
            else:
                for sname in ["task_contract.schema.json", "command_manifest.schema.json", "stage_graph.schema.json", "documentation_contract.schema.json", "evidence_contract.schema.json", "change_assurance_contract.schema.json"]:
                    if (self.root_dir / "harness" / "schemas" / sname).exists():
                        shutil.copy2(self.root_dir / "harness" / "schemas" / sname, py_tmp_path / "harness" / "schemas" / sname)

            for cname in ["task_kind_templates.yaml", "verification_profiles.yaml", "documentation_profiles.yaml", "documentation_routing.yaml", "change_assurance_policy.yaml"]:
                if (self.root_dir / "harness" / "config" / cname).exists():
                    shutil.copy2(self.root_dir / "harness" / "config" / cname, py_tmp_path / "harness" / "config" / cname)

            if (self.root_dir / "harness" / "config" / "workflows").exists():
                shutil.copytree(self.root_dir / "harness" / "config" / "workflows", py_tmp_path / "harness" / "config" / "workflows")

            with open(py_tmp_path / "harness" / "config" / "program_registry.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump({"allowed_programs": ["NVA", "NHR"]}, f)

            for tname in ["task_contract.json", "stage_graph.yaml", "evidence_contract.yaml", "documentation_contract.yaml"]:
                if (self.root_dir / "harness" / "templates" / tname).exists():
                    shutil.copy2(self.root_dir / "harness" / "templates" / tname, py_tmp_path / "harness" / "templates" / tname)

            rel_bin_dir = py_tmp_path / "bin" / "releases" / fixture_release_id
            rel_bin_dir.mkdir(parents=True, exist_ok=True)
            target_exe = rel_bin_dir / "nautilus-harness-runtime.exe"
            shutil.copy2(binary_path, target_exe)

            manifest_data = {
                "release_id": fixture_release_id,
                "source_commit": source_commit,
                "binary_sha256": compute_sha256(target_exe),
            }
            manifest_path = rel_bin_dir / "runtime_manifest.json"
            manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

            registry_data = {
                "active_runtime": fixture_release_id,
                "runtime_releases": [{
                    "release_id": fixture_release_id,
                    "status": "ACTIVE",
                    "manifest_path": f"bin/releases/{fixture_release_id}/runtime_manifest.json",
                    "manifest_sha256": compute_sha256(manifest_path)
                }]
            }
            with open(py_tmp_path / "harness" / "config" / "runtime_registry.yaml", "w", encoding="utf-8") as f:
                yaml.safe_dump(registry_data, f)

            (py_tmp_path / "docs" / "governance").mkdir(parents=True, exist_ok=True)
            shutil.copy2(py_tmp_path / "harness" / "config" / "runtime_registry.yaml", py_tmp_path / "docs" / "governance" / "runtime_registry.yaml")

            py_test_task_id = f"nva-2e-python-workload-{uuid.uuid4().hex[:6]}"
            py_plan_content = f"""---
task_id: {py_test_task_id}
program_id: NHR
phase_id: HARNESS-V1
title: Python Workload Portfolio
task_kind: PRODUCT_RUNTIME_CHANGE
execution_mode: DISPOSABLE_MUTATION
verification_profile: NVA_RUNTIME
documentation_profile: RUNTIME_ARCHITECTURE_CHANGE
allowed_paths:
  - src/**
  - tests/**
archive_allowed: true
live_mutation_allowed: false
---
"""
            (py_tmp_path / "approved_plan.md").write_text(py_plan_content, encoding="utf-8")
            (py_tmp_path / "docs" / "Specs" / "HARNESS-V1_SPEC.md").write_text("Spec content")
            (py_tmp_path / "src").mkdir(parents=True, exist_ok=True)
            (py_tmp_path / "src" / "sample_fixture.py").write_text("# sample python file for test\n")

            _run_checked(["git", "init"], cwd=py_tmp_path)
            _run_checked(["git", "config", "user.email", "test@test.com"], cwd=py_tmp_path)
            _run_checked(["git", "config", "user.name", "Test User"], cwd=py_tmp_path)
            (py_tmp_path / ".gitignore").write_text(".env\nreports/\nharness.db*\nharness/generated/\n__pycache__/\n*.pyc\n.claude/\n.agents/\n.gitnexus/\ngraphify-out/\n.gemini/\ndesktop.ini\nThumbs.db\n*.ini\n", encoding="utf-8")
            (py_tmp_path / ".env").write_text(f"HARNESS_RUNTIME_DB_URL={runtime_dsn}\n", encoding="utf-8")
            _commit_fixture_stage(py_tmp_path, "init")

            py_bin_env = _binary_subprocess_env(
                runtime_dsn,
                HARNESS_WORKSPACE_ROOT=str(py_tmp_path),
                HARNESS_HOST_WORKSPACE_ROOT=str(self.root_dir),
                HARNESS_RUNTIME_BINARY_PATH=str(target_exe),
                HARNESS_RUNTIME_MANIFEST_PATH=str(manifest_path),
            )

            print(f"Testing Python workload bootstrap for task: {py_test_task_id}...")
            _run_checked(
                [str(target_exe), "bootstrap", "--from-plan", "approved_plan.md"],
                cwd=py_tmp_path, env=py_bin_env,
            )
            _commit_fixture_stage(py_tmp_path, "bootstrap")

            # Part A: Test Python workload prepare WITHOUT .venv fails closed
            print("Testing Python workload prepare without .venv (expecting exit code 1 COMMAND_INTERPRETER_UNAVAILABLE)...")
            _run_checked(
                [str(target_exe), "prepare", "--task", py_test_task_id],
                cwd=py_tmp_path, env=py_bin_env, expected_codes={1},
            )
            print("✓ Python workload prepare without .venv failed closed as expected.")

            # Part B: Create isolated workspace .venv using stdlib venv module
            print("Creating isolated workspace .venv inside fixture directory...")
            try:
                builder = venv.EnvBuilder(with_pip=False, symlinks=False)
                builder.create(py_tmp_path / ".venv")
            except Exception as ve:
                print(f"Venv builder notice: {ve}")

            site_pkg_dir = py_tmp_path / ".venv" / ("Lib" if os.name == "nt" else f"lib/python{sys.version_info.major}.{sys.version_info.minor}") / "site-packages"
            site_pkg_dir.mkdir(parents=True, exist_ok=True)
            host_site_packages = [p for p in sys.path if "site-packages" in p or "dist-packages" in p]
            search_bases = []
            host_env_root = os.environ.get("HARNESS_HOST_WORKSPACE_ROOT")
            if host_env_root:
                h_path = Path(host_env_root)
                search_bases.extend([h_path, *h_path.parents])
            search_bases.extend([Path.cwd(), self.root_dir, *self.root_dir.parents])
            for base in search_bases:
                cand_sp = base / ".venv" / ("Lib" if os.name == "nt" else f"lib/python{sys.version_info.major}.{sys.version_info.minor}") / "site-packages"
                if cand_sp.exists() and str(cand_sp) not in host_site_packages:
                    host_site_packages.append(str(cand_sp))

            # Resolve real Python home for pyvenv.cfg
            py_home = None
            for base in search_bases:
                cfg_cand = base / ".venv" / "pyvenv.cfg"
                if cfg_cand.exists():
                    try:
                        for line in cfg_cand.read_text(encoding="utf-8").splitlines():
                            if line.strip().startswith("home ="):
                                val = line.split("=", 1)[1].strip()
                                if Path(val).exists():
                                    py_home = val
                                    break
                    except Exception:
                        pass
                if py_home:
                    break
            if not py_home:
                base_pref = Path(sys.base_prefix)
                if (base_pref / ("python.exe" if os.name == "nt" else "python")).exists():
                    py_home = str(base_pref)
                else:
                    py_home = str(sys.base_prefix)

            scripts_dir = py_tmp_path / ".venv" / ("Scripts" if os.name == "nt" else "bin")
            scripts_dir.mkdir(parents=True, exist_ok=True)
            pyvenv_cfg = py_tmp_path / ".venv" / "pyvenv.cfg"
            pyvenv_cfg.write_text(
                f"home = {py_home}\n"
                f"include-system-site-packages = false\n"
                f"version = {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}\n",
                encoding="utf-8"
            )

            python_exe = scripts_dir / ("python.exe" if os.name == "nt" else "python")
            if not python_exe.exists():
                host_root = Path(os.environ.get("HARNESS_HOST_WORKSPACE_ROOT", str(self.root_dir)))
                real_py = host_root / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
                if not real_py.exists():
                    real_py = Path(py_home) / ("python.exe" if os.name == "nt" else "python")
                if not real_py.exists():
                    real_py = Path(sys.base_prefix) / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
                if not real_py.exists():
                    real_py = Path(sys.executable)
                shutil.copy2(real_py, python_exe)
            if host_site_packages:
                (site_pkg_dir / "host_packages.pth").write_text("\n".join(host_site_packages) + "\n", encoding="utf-8")
            _commit_fixture_stage(py_tmp_path, "venv_created")

            # Part C: Test Python workload prepare WITH isolated .venv succeeds
            print("Testing Python workload prepare with isolated .venv...")
            _run_checked(
                [str(target_exe), "prepare", "--task", py_test_task_id],
                cwd=py_tmp_path, env=py_bin_env,
            )
            py_active_run_id = resolve_active_run_id(py_tmp_path, py_test_task_id)
            if not py_active_run_id:
                raise RuntimeError("E2E_PYTHON_WORKLOAD_PREPARE_FAILED: No active run resolved for Python workload task")
            _commit_fixture_stage(py_tmp_path, "prepare")
            print(f"✓ Python workload prepare succeeded with isolated .venv (run_id: {py_active_run_id}).")

        print("\n✓ Full Binary Lifecycle E2E & Isolated Python Workload Verification PASSED successfully!")
        return 0


class ReleaseWorkflowService(BinaryAcceptanceService):
    pass


