"""
platform/nautilus_harness_runtime/application/release_service.py
"""
import os
import json
import hashlib
import time
import shutil
import subprocess
import logging
from pathlib import Path
from nautilus_harness_runtime.infrastructure.file_lock import FileLock

log = logging.getLogger("harness.runtime.release_service")

class ReleaseService:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir
        self.registry_path = root_dir / "harness" / "config" / "runtime_registry.yaml"
        self.journal_path = root_dir / "harness" / "config" / "active_publication_journal.json"

    def _compute_sha256(self, file_path: Path) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def check_and_recover_interrupted_activation(self):
        if not self.journal_path.exists():
            return

        try:
            with open(self.journal_path, "r", encoding="utf-8") as f:
                journal = json.load(f)
        except Exception as e:
            log.error(f"Failed to load release journal: {e}")
            return

        state = journal.get("state")
        release_id = journal.get("release_id")
        prev_release = journal.get("previous_active_release")

        if state == "ACTIVATING":
            # Reconcile activation state
            # Read active registry pointer
            if self.registry_path.exists():
                try:
                    import yaml
                    with open(self.registry_path, "r", encoding="utf-8") as f:
                        registry = yaml.safe_load(f) or {}
                    active_ptr = registry.get("active_runtime")
                    if active_ptr == release_id:
                        log.info(f"Reconciliation: Release {release_id} was successfully activated before crash.")
                    else:
                        # Revert activation to previous release
                        log.warning(f"Reconciliation: Crash occurred during activation. Reverting active runtime to {prev_release}")
                        registry["active_runtime"] = prev_release
                        with open(self.registry_path, "w", encoding="utf-8") as f:
                            yaml.dump(registry, f, default_flow_style=False)
                except Exception as ex:
                    log.error(f"Reconciliation recovery failed: {ex}")

        # Clean up journal post-recovery
        try:
            self.journal_path.unlink(missing_ok=True)
        except Exception:
            pass

    def publish_release(self, release_id: str) -> bool:
        lock_path = self.root_dir / "harness" / "config" / "harness_release_publisher.lock"
        lock = FileLock(lock_path, release_id, "release_publish", timeout_secs=120)
        
        log.info(f"Acquiring publication lock for release {release_id}...")
        lock.acquire()
        try:
            # 1. Recover any prior crash
            self.check_and_recover_interrupted_activation()

            release_dir = self.root_dir / "bin" / "releases" / release_id
            build_dir = self.root_dir / "build"
            dist_dir = self.root_dir / "dist"

            # 2. BUILDING state: clean workspaces
            log.info("BUILDING: Cleaning build workspaces...")
            if build_dir.exists():
                shutil.rmtree(build_dir)
            if dist_dir.exists():
                shutil.rmtree(dist_dir)
            if release_dir.exists():
                shutil.rmtree(release_dir)

            release_dir.mkdir(parents=True, exist_ok=True)

            # 3. Compile frozen candidate binary using PyInstaller spec configuration
            log.info("BUILDING: Running PyInstaller compilation...")
            pyi_cmd = [
                "pyinstaller", "--clean",
                "--distpath", str(release_dir),
                "--workpath", str(build_dir),
                "nautilus-harness-runtime.spec"
            ]
            res = subprocess.run(pyi_cmd, capture_output=True, text=True, cwd=str(self.root_dir), shell=False)
            if res.returncode != 0:
                log.error(f"BUILDING FAILED: PyInstaller output:\n{res.stderr}\n{res.stdout}")
                return False

            # Verify binary exists
            binary_path = release_dir / "nautilus-harness-runtime.exe"
            if not binary_path.exists():
                # Attempt unix resolution fallback path
                binary_path = release_dir / "nautilus-harness-runtime"
            if not binary_path.exists():
                log.error("CANDIDATE FAILED: Binary executable missing from build outputs.")
                return False

            # 4. CANDIDATE state: verification checks
            log.info("CANDIDATE: Verifying PyInstaller bundle integrity...")
            
            # TOC exclusion check: parse PyInstaller TOC files to guarantee no legacy file references
            toc_files = list(build_dir.rglob("*.toc"))
            for toc in toc_files:
                try:
                    with open(toc, "r", encoding="utf-8", errors="ignore") as tf:
                        content = tf.read()
                    if "archive/harness_legacy" in content:
                        log.error(f"CANDIDATE REJECTED: Legacy archive trace detected in PyInstaller TOC file: {toc.name}")
                        return False
                except Exception:
                    pass

            # Calculate SHA-256
            binary_sha = self._compute_sha256(binary_path)

            # Generate manifest
            manifest = {
                "schema_version": "1.0",
                "release_id": release_id,
                "binary_path": f"bin/releases/{release_id}/{binary_path.name}",
                "binary_sha256": binary_sha,
                "executable_path": f"bin/releases/{release_id}/{binary_path.name}",
                "executable_sha256": binary_sha,
                "signer_thumbprint": "5B7F6D6078A2F715A06294CF621EA370BF33F382",
                "status": "CANDIDATE",
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            }

            manifest_path = release_dir / "runtime_manifest.json"
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(manifest, f, indent=2)

            # 5. VERIFIED state: self-tests & CLI capabilities verification
            log.info("VERIFIED: Running executable self-tests...")
            
            # Execute active self-test or prepare lifecycle run to verify binary is functional
            test_res = subprocess.run([str(binary_path), "doctor", "--framework"], capture_output=True, text=True, shell=False)
            if test_res.returncode != 0:
                log.error(f"VERIFIED FAILED: Candidate self-test doctor check failed: {test_res.stderr} {test_res.stdout}")
                return False

            # Change manifest status to VERIFIED
            manifest["status"] = "VERIFIED"
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(manifest, f, indent=2)

            # Enforce read-only immutable permissions on release dir where supported
            try:
                for file_p in release_dir.iterdir():
                    if file_p.is_file():
                        os.chmod(str(file_p), 0o444)
            except Exception:
                pass

            # 6. ACTIVATING state: atomic pointer shift
            log.info("ACTIVATING: Loading current registry...")
            import yaml
            if self.registry_path.exists():
                with open(self.registry_path, "r", encoding="utf-8") as f:
                    registry = yaml.safe_load(f) or {}
            else:
                registry = {"active_runtime": "", "runtime_releases": []}

            prev_release = registry.get("active_runtime", "")

            # Write journal log
            journal_data = {
                "release_id": release_id,
                "previous_active_release": prev_release,
                "state": "ACTIVATING",
                "candidate_manifest_hash": self._compute_sha256(manifest_path),
                "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            }
            with open(self.journal_path, "w", encoding="utf-8") as f:
                json.dump(journal_data, f, indent=2)

            # Update registry releases mapping
            releases_list = registry.get("runtime_releases", [])
            
            # De-activate previous releases
            for r in releases_list:
                if r.get("release_id") == prev_release:
                    r["status"] = "SUPERSEDED"

            # Check if release_id already exists in list
            exists = False
            for r in releases_list:
                if r.get("release_id") == release_id:
                    r["manifest_sha256"] = self._compute_sha256(manifest_path)
                    r["status"] = "ACTIVE"
                    exists = True
                    break

            if not exists:
                releases_list.append({
                    "manifest_path": f"bin/releases/{release_id}/runtime_manifest.json",
                    "manifest_sha256": self._compute_sha256(manifest_path),
                    "release_id": release_id,
                    "status": "ACTIVE"
                })

            registry["active_runtime"] = release_id
            registry["runtime_releases"] = releases_list

            # Write registry
            with open(self.registry_path, "w", encoding="utf-8") as f:
                yaml.dump(registry, f, default_flow_style=False)

            # Update manifest status to ACTIVE
            try:
                # Remove read-only temporarily to write status update
                os.chmod(str(manifest_path), 0o666)
                manifest["status"] = "ACTIVE"
                with open(manifest_path, "w", encoding="utf-8") as f:
                    json.dump(manifest, f, indent=2)
                os.chmod(str(manifest_path), 0o444)
            except Exception:
                pass

            # 7. ACTIVE state complete: clear journal
            self.journal_path.unlink(missing_ok=True)
            log.info(f"ACTIVE: Release {release_id} successfully activated.")
            return True

        except Exception as e:
            log.error(f"FAILED: Publication sequence crashed: {e}")
            # Run crash recovery check
            self.check_and_recover_interrupted_activation()
            return False
        finally:
            lock.release()
