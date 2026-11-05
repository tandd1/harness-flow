"""
platform/nautilus_harness_runtime/package_service.py
"""
import json
import hashlib
import jsonschema
from pathlib import Path
from nautilus_harness_runtime.errors import PackageValidationError

class PackageService:
    def __init__(self, root_dir: Path, schema_path: Path):
        self.root_dir = root_dir
        self.schema_path = schema_path
        with open(schema_path, "r", encoding="utf-8") as f:
            self.schema = json.load(f)

    def _compute_sha256(self, path: Path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def validate_package(self, package_dir: Path, git_service=None) -> dict:
        manifest_path = package_dir / "package_manifest.json"
        if not manifest_path.exists():
            raise PackageValidationError(f"Package manifest missing: {manifest_path}", "PACKAGE_FILE_MISSING")

        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)
        except Exception as e:
            raise PackageValidationError(f"Failed to load package manifest: {e}", "PACKAGE_FILE_MISSING")

        # Strict JSON Schema validation
        try:
            jsonschema.validate(instance=manifest, schema=self.schema)
        except jsonschema.ValidationError as e:
            raise PackageValidationError(f"Package manifest schema validation failed: {e.message}", "PACKAGE_FILE_MISSING")

        declared_files = manifest.get("files", {})
        
        # Check that validators and scripts are explicitly declared in the manifest
        # We walk package_dir to detect any undeclared validators or executables
        for path in package_dir.rglob("*"):
            if path.is_dir() or path == manifest_path:
                continue
            
            rel_p = str(path.relative_to(package_dir)).replace("\\", "/")
            if rel_p not in declared_files:
                if "validators/" in rel_p:
                    raise PackageValidationError(f"Undeclared validator detected: {rel_p}", "UNDECLARED_VALIDATOR")
                else:
                    raise PackageValidationError(f"Undeclared executable or file detected: {rel_p}", "UNDECLARED_EXECUTABLE")

        # Validate git status of package files if git_service is provided
        if git_service:
            for rel_p in declared_files:
                file_path = package_dir / rel_p
                # Check untracked/ignored status
                if git_service.is_ignored(file_path):
                    raise PackageValidationError(f"Package file is git-ignored: {rel_p}", "IGNORED_EXECUTABLE")
                if git_service.is_untracked(file_path):
                    raise PackageValidationError(f"Package file is untracked: {rel_p}", "UNTRACKED_EXECUTABLE")

        # Check declared files metadata
        for rel_p, meta in declared_files.items():
            file_path = package_dir / rel_p
            if not file_path.exists():
                raise PackageValidationError(f"Declared package file missing: {rel_p}", "PACKAGE_FILE_MISSING")
            
            # Check size
            expected_size = meta.get("size_bytes")
            actual_size = file_path.stat().st_size
            if expected_size != actual_size:
                raise PackageValidationError(f"Package file size mismatch: {rel_p} (expected {expected_size}, got {actual_size})", "PACKAGE_HASH_MISMATCH")

            # Check sha256
            expected_hash = meta.get("sha256")
            actual_hash = self._compute_sha256(file_path)
            if expected_hash != actual_hash:
                raise PackageValidationError(f"Package file hash mismatch: {rel_p} (expected {expected_hash}, got {actual_hash})", "PACKAGE_HASH_MISMATCH")

        return manifest
