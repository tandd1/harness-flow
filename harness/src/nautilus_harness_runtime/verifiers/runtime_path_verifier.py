from pathlib import Path
from typing import List
from nautilus_harness_runtime.models.change_assurance import GateFinding


class RuntimePathVerifier:
    """Verifier ensuring active runtime paths are used and legacy archive paths remain isolated (WP9A.1)."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir

    def verify(self, changed_files: List[str]) -> GateFinding:
        archive_violations = []
        for rel_file in changed_files:
            norm_file = rel_file.replace("\\", "/")
            if norm_file.startswith("archive/harness_legacy/") or "/archive/harness_legacy/" in norm_file:
                archive_violations.append(rel_file)

        if archive_violations:
            return GateFinding(
                gate_id="RUNTIME_PATH_ISOLATION",
                verdict="BLOCK",
                reason=f"Found {len(archive_violations)} modification(s) targeting quarantined legacy archive paths",
                details={"archive_violations": archive_violations}
            )

        return GateFinding(
            gate_id="RUNTIME_PATH_ISOLATION",
            verdict="PASS",
            reason="All modified paths observe absolute legacy archive isolation"
        )
