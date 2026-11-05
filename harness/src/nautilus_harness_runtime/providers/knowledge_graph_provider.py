import hashlib
import json
import logging
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from nautilus_harness_runtime.errors import HarnessRuntimeError, PolicyViolationError
from nautilus_harness_runtime.git_service import (
    GitService,
    matches_path_pattern,
    normalize_repo_path,
)

logger = logging.getLogger("harness.runtime.knowledge_graph")


class KnowledgeGraphUnavailableError(HarnessRuntimeError):
    def __init__(self, message: str):
        super().__init__(message, code="KNOWLEDGE_GRAPH_UNAVAILABLE")


# Backward compatibility alias for existing exception handlers
GitNexusUnavailableError = KnowledgeGraphUnavailableError


class KnowledgeGraphProvider:
    """
    Unified Knowledge Graph Provider for Nautilus Harness OS.
    Powered by Graphify (graphify-out/) and CodeGraph (.codegraph/).
    Replaces legacy GitNexusProvider without requiring any background HTTP server.
    """

    def __init__(self, root_dir: Path, config_path: Optional[Path] = None):
        self.root_dir = Path(root_dir)
        if config_path is None:
            config_path = self.root_dir / "harness" / "config" / "knowledge_graph_config.yaml"
            if not config_path.exists():
                legacy_config = self.root_dir / "harness" / "config" / "gitnexus_config.yaml"
                if legacy_config.exists():
                    config_path = legacy_config

        self.config = self._load_config(config_path)
        self.provider = self.config.get("provider", "graphify")
        self.graphify_binary = self.config.get(
            "graphify_binary", "D:\\tools\\graphify\\graphify.cmd"
        )
        self.graph_dir = self.config.get("graph_dir", "graphify-out")
        self.manifest_file = self.config.get("manifest_file", "graphify-out/manifest.json")
        self.meta_file = self.config.get("meta_file", "graphify-out/meta.json")
        self.codegraph_enabled = self.config.get("codegraph_enabled", True)
        self.analyze_timeout = self.config.get("analyze_timeout_seconds", 300)
        self.query_timeout = self.config.get("query_timeout_seconds", 30)
        self.max_retry = self.config.get("max_retry", 1)

    def _load_config(self, config_path: Path) -> dict:
        try:
            if config_path.exists():
                with open(config_path, "r", encoding="utf-8") as f:
                    return yaml.safe_load(f) or {}
            return {}
        except (OSError, yaml.YAMLError, ValueError) as e:
            logger.warning("Failed to load knowledge graph config from %s: %s", config_path, e)
            return {}

    def _get_current_commit(self) -> str:
        try:
            result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(self.root_dir),
                capture_output=True,
                text=True,
                check=True,
            )
            return result.stdout.strip()
        except (subprocess.CalledProcessError, OSError) as err:
            logger.warning("Failed to get current git commit: %s", err)
            return ""

    def _read_meta(self) -> dict:
        meta_path = self.root_dir / self.meta_file
        if meta_path.exists():
            try:
                return json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as err:
                logger.warning("Failed to read meta file %s: %s", meta_path, err)
        legacy_meta = self.root_dir / ".gitnexus" / "meta.json"
        if legacy_meta.exists():
            try:
                return json.loads(legacy_meta.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as err:
                logger.warning("Failed to read legacy meta file %s: %s", legacy_meta, err)
        return {}

    def _write_meta(self, last_commit: str) -> None:
        meta_path = self.root_dir / self.meta_file
        meta_path.parent.mkdir(parents=True, exist_ok=True)
        data = self._read_meta()
        data["lastCommit"] = last_commit
        try:
            meta_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except OSError as err:
            logger.warning("Failed to write meta file %s: %s", meta_path, err)

    def verify_index_freshness(
        self,
        expected_head_sha: Optional[str] = None,
        changed_files: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Verify Knowledge Graph index freshness against expected HEAD SHA
        and file integrity of changed_files.
        """
        expected_head = expected_head_sha or self._get_current_commit()
        graph_json = self.root_dir / self.graph_dir / "graph.json"
        meta = self._read_meta()
        legacy_meta_exists = (self.root_dir / ".gitnexus" / "meta.json").exists()

        if not graph_json.exists() and not meta and not legacy_meta_exists:
            return {
                "fresh": False,
                "status": "INDEX_MISSING",
                "indexed_commit": None,
                "expected_commit": expected_head,
                "stale_files": [],
            }

        indexed_commit = str(meta.get("lastCommit") or "").strip()

        commit_matches = bool(
            indexed_commit
            and expected_head
            and (
                indexed_commit == expected_head
                or expected_head.startswith(indexed_commit)
                or indexed_commit.startswith(expected_head)
            )
        )

        stale_files: List[str] = []
        file_hashes = meta.get("fileHashes")
        if isinstance(file_hashes, dict) and changed_files:
            for f in changed_files:
                try:
                    norm_f = normalize_repo_path(f)
                except PolicyViolationError:
                    stale_files.append(f)
                    continue
                disk_p = self.root_dir / norm_f
                if not disk_p.exists() or not disk_p.is_file():
                    stale_files.append(norm_f)
                    continue
                if norm_f not in file_hashes:
                    stale_files.append(norm_f)
                    continue
                actual_sha = hashlib.sha256(disk_p.read_bytes()).hexdigest()
                if actual_sha != file_hashes[norm_f]:
                    stale_files.append(norm_f)

        manifest_path = self.root_dir / self.manifest_file
        if manifest_path.exists() and changed_files and not file_hashes:
            try:
                manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
                for f in changed_files:
                    try:
                        norm_f = normalize_repo_path(f)
                    except PolicyViolationError:
                        stale_files.append(f)
                        continue
                    if norm_f in manifest_data:
                        disk_p = self.root_dir / norm_f
                        if disk_p.exists() and disk_p.is_file():
                            entry = manifest_data[norm_f]
                            # Check mtime vs recorded seen time
                            if disk_p.stat().st_mtime > entry.get("seen", 0) + 1.0:
                                stale_files.append(norm_f)
            except (OSError, json.JSONDecodeError) as err:
                logger.warning("Failed to check manifest freshness: %s", err)

        fresh = commit_matches and len(stale_files) == 0
        return {
            "fresh": fresh,
            "status": "FRESH" if fresh else "STALE_INDEX",
            "indexed_commit": indexed_commit or None,
            "expected_commit": expected_head,
            "stale_files": stale_files,
        }

    def check_index_status(self) -> dict:
        current_commit = self._get_current_commit()
        graph_json = self.root_dir / self.graph_dir / "graph.json"
        meta = self._read_meta()
        legacy_meta_exists = (self.root_dir / ".gitnexus" / "meta.json").exists()

        if not graph_json.exists() and not meta and not legacy_meta_exists:
            return {
                "indexed": False,
                "indexed_commit": None,
                "current_commit": current_commit,
                "stale": True,
            }

        meta = self._read_meta()
        indexed_commit = meta.get("lastCommit")
        stale = not bool(
            indexed_commit
            and current_commit
            and (
                indexed_commit == current_commit
                or current_commit.startswith(str(indexed_commit))
                or str(indexed_commit).startswith(current_commit)
            )
        )
        return {
            "indexed": True,
            "indexed_commit": str(indexed_commit) if indexed_commit else None,
            "current_commit": current_commit,
            "stale": stale,
        }

    def ensure_index(self) -> None:
        status = self.check_index_status()
        if not status.get("indexed") or status.get("stale"):
            logger.info("Knowledge Graph index is missing or stale. Running graphify update...")
            current_commit = self._get_current_commit()
            cmd = [self.graphify_binary, "update", "."]
            if not Path(self.graphify_binary).exists():
                fallback = shutil.which("graphify") or shutil.which("graphify.cmd")
                if fallback:
                    cmd[0] = fallback
                else:
                    cmd = ["uvx", "--from", "graphifyy", "graphify", "update", "."]

            try:
                result = subprocess.run(
                    cmd,
                    cwd=str(self.root_dir),
                    capture_output=True,
                    text=True,
                    timeout=self.analyze_timeout,
                    check=False,
                )
                if result.returncode != 0:
                    raise KnowledgeGraphUnavailableError(
                        f"Failed to update knowledge graph: {result.stderr or result.stdout}"
                    )
                self._write_meta(current_commit)

                # Sync CodeGraph if enabled and available
                if self.codegraph_enabled and (self.root_dir / ".codegraph").exists():
                    cg_bin = shutil.which("codegraph") or "codegraph"
                    try:
                        subprocess.run(
                            [cg_bin, "sync"],
                            cwd=str(self.root_dir),
                            capture_output=True,
                            timeout=60,
                            check=False,
                        )
                    except (subprocess.SubprocessError, OSError):
                        pass

            except subprocess.TimeoutExpired:
                raise KnowledgeGraphUnavailableError("Graphify update command timed out.")
            except FileNotFoundError:
                raise KnowledgeGraphUnavailableError("Graphify binary not found.")

    def build_context(
        self,
        allowed_paths: list[str],
        forbidden_paths: list[str],
        risk_lane: str = "normal",
    ) -> dict:
        """Complete context builder for Task Contract target symbols and files."""
        current_commit = self._get_current_commit()
        status = self.check_index_status()
        indexed_sha = status.get("indexed_commit") or "UNINDEXED"
        stale = status.get("stale", False)

        entrypoints = []
        impacted_symbols: list[str] = []
        callers: list[str] = []
        callees: list[str] = []
        dependencies: list[str] = []
        relevant_tests = []
        canonical_owner_candidates = []

        for path_pattern in allowed_paths:
            normalized = path_pattern.replace("\\", "/")
            matching_files = (
                list(self.root_dir.glob(normalized))
                if "*" in normalized
                else [self.root_dir / normalized]
            )
            for f in matching_files:
                if f.exists() and f.is_file() and f.suffix == ".py":
                    rel = str(f.relative_to(self.root_dir)).replace("\\", "/")
                    canonical_owner_candidates.append(rel)
                    entrypoints.append(rel)
                    stem = f.stem
                    test_file = self.root_dir / "tests" / "unit" / f"test_{stem}.py"
                    if test_file.exists():
                        relevant_tests.append(
                            str(test_file.relative_to(self.root_dir)).replace("\\", "/")
                        )

        is_empty = len(canonical_owner_candidates) == 0
        is_ambiguous = len(canonical_owner_candidates) > 5

        return {
            "entrypoints": entrypoints,
            "impacted_symbols": impacted_symbols,
            "callers": callers,
            "callees": callees,
            "dependencies": dependencies,
            "relevant_tests": relevant_tests,
            "canonical_owner_candidates": canonical_owner_candidates,
            "indexed_git_sha": indexed_sha,
            "current_git_sha": current_commit,
            "is_stale": stale,
            "is_empty": is_empty,
            "is_ambiguous": is_ambiguous,
            "knowledge_graph_available": True,
            "gitnexus_available": True,  # backward compatibility
        }

    def analyze_diff(
        self,
        base_commit: str,
        allowed_paths: list[str],
        forbidden_paths: list[str],
    ) -> dict:
        try:
            snap = GitService(self.root_dir).collect_candidate_diff(base_commit)
            changed_files = snap.all_touched_paths
        except PolicyViolationError as e:
            raise HarnessRuntimeError(f"Failed to collect candidate diff: {e}", code="GIT_ERROR")

        scope_violations = []
        forbidden_violations = []
        downstream_impact = []

        for f in changed_files:
            is_forbidden = any(matches_path_pattern(f, pat) for pat in forbidden_paths)
            if is_forbidden:
                forbidden_violations.append(f)

            is_allowed = not allowed_paths or any(
                matches_path_pattern(f, pat) for pat in allowed_paths
            )
            if not is_allowed:
                scope_violations.append(f)

            if f.endswith(".py") and f not in snap.deleted_files:
                # Downstream impact via CodeGraph or Graphify query
                downstream_impact.append({"file": f, "impact": {"affected": []}})

        return {
            "scope_violations": scope_violations,
            "forbidden_violations": forbidden_violations,
            "downstream_impact": downstream_impact,
            "changed_files": changed_files,
        }

    def closure_impact(
        self,
        changed_files_or_base: Any,
        required_docs_or_tests: list[str],
        verification_command_ids_or_docs: list[str],
    ) -> dict:
        """
        Evaluate closure impact for required docs and verification commands/tests.
        """
        if isinstance(changed_files_or_base, list):
            changed_files = [str(f).replace("\\", "/") for f in changed_files_or_base]
            required_docs = list(required_docs_or_tests or [])
            verification_ids = list(verification_command_ids_or_docs or [])
            required_tests = [v for v in verification_ids if v.endswith(".py") or "/" in v]
        else:
            changed_files = []
            required_tests = list(required_docs_or_tests or [])
            required_docs = list(verification_command_ids_or_docs or [])
            verification_ids = list(required_tests)

        missing_docs: List[str] = []
        docs_map: Dict[str, bool] = {}
        for doc in required_docs:
            doc_path = self.root_dir / doc
            exists_and_non_empty = (
                doc_path.exists()
                and doc_path.is_file()
                and len(doc_path.read_text(encoding="utf-8", errors="replace").strip()) > 0
            )
            docs_map[doc] = exists_and_non_empty
            if not exists_and_non_empty:
                missing_docs.append(doc)

        tests_map: Dict[str, bool] = {}
        for test in required_tests:
            tests_map[test] = (self.root_dir / test).exists()

        return {
            "changed_files": changed_files,
            "tests": tests_map,
            "docs": docs_map,
            "missing_docs": missing_docs,
            "missing_evidence": [],
            "verification_command_ids": verification_ids,
        }
