"""
nautilus_harness_runtime.application.speckit_service
────────────────────────────────────────────────────
Spec Kit, Ponytail Invariant & pstack Shift-Left Integration Service.
Governed by SPEC-2026-11-03-SPEC-SPECKIT-PONYTAIL-PSTACK-HARNESS-INTEGRATION.

Enforces:
  1. Invariant 1 (Zero External Directories): Eliminates .specify/ and enforces 7 SSOT dirs.
  2. Invariant 2 (Single-Bridge Compiler): Extracts task checklist paths into task_contract.json.
  3. Invariant 3 (Draft-First Reflection Loop): Rejects execution when Spec is in Status: DRAFT.
  4. Invariant 4 (Ponytail YAGNI Pruning): Asserts intentional scope pruning declarations.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
import re
from typing import List, Set

import yaml

from nautilus_harness_runtime.errors import PolicyViolationError

log = logging.getLogger("harness.runtime.speckit")

# Task checklist pattern: - [ ] **T001**: Description | Path: `src/...`
TASK_PATH_PATTERN = re.compile(
    r"(?im)^\s*-\s*\[[ xX]\]\s*\*\*T\d+\*\*:.*?\|\s*Path:\s*`?([a-zA-Z0-9_./\\*-]+)`?"
)

FORBIDDEN_DIR_NAMES = (".specify", ".speckit")


class SpecKitInvariantVerifier:
    """Verifies that engineering workflows adhere to Spec Kit & Ponytail invariants."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir.resolve()

    def validate_zero_external_directories(self) -> None:
        """Enforces Invariant 1: Triệt tiêu hoàn toàn .specify/ hoặc thư mục metadata ngoài 7 thư mục SSOT."""
        for forbidden in FORBIDDEN_DIR_NAMES:
            target = self.root_dir / forbidden
            if target.exists():
                raise PolicyViolationError(
                    f"FORBIDDEN_EXTERNAL_DIRECTORY: Detected unauthorized external directory '{forbidden}/'. "
                    "Spec Kit artifacts must strictly reside within the 7 canonical SSOT directories.",
                    "FORBIDDEN_EXTERNAL_DIRECTORY",
                )

    def validate_spec_status(self, spec_path: Path) -> str:
        """Enforces Invariant 3: Cấm prepare/cycle khi Spec ở trạng thái DRAFT."""
        if not spec_path.is_file():
            raise PolicyViolationError(
                f"SPECIFICATION_NOT_FOUND: Spec file does not exist at '{spec_path}'.",
                "SPECIFICATION_NOT_FOUND",
            )

        content = spec_path.read_text(encoding="utf-8", errors="replace")

        # Detect Draft vs Approved
        is_draft = bool(
            re.search(r"(?im)^\s*-\s*\*\*Status\*\*\s*:\s*`?DRAFT\b", content)
            or re.search(r"(?im)^\s*Status\s*:\s*`?DRAFT\b", content)
        )
        is_approved = bool(re.search(r"(?i)\bAPPROVED_FOR_EXECUTION\b", content))

        if is_draft and not is_approved:
            raise PolicyViolationError(
                f"SPEC_STATUS_DRAFT_BLOCKED: Specification '{spec_path.name}' is in 'Status: DRAFT'. "
                "Pha Soi Chiếu (Clarify Gate) and Spec Audit Card must pass to promote to 'APPROVED_FOR_EXECUTION' before prepare.",
                "SPEC_STATUS_DRAFT_BLOCKED",
            )

        return "APPROVED_FOR_EXECUTION" if is_approved else "UNKNOWN"

    def validate_ponytail_yagni(self, spec_path: Path) -> bool:
        """Enforces Invariant 4: Mọi Spec phải có mục Intentional YAGNI Cuts hoặc Reuse-First / Scope Pruning chuẩn WT-17."""
        if not spec_path.is_file():
            return False

        content = spec_path.read_text(encoding="utf-8", errors="replace")
        has_yagni = bool(
            re.search(
                r"(?i)(?:intentional\s+yagni\s+cuts|cắt\s+giảm\s+yagni|ponytail.*pruning|reuse-first|tái\s+sử\s+dụng|không\s+đẻ\s+thêm|non-goals|architecture\s+impact\s+map)",
                content,
            )
        )
        if not has_yagni:
            raise PolicyViolationError(
                f"PONYTAIL_YAGNI_SECTION_MISSING: Spec '{spec_path.name}' lacks mandatory 'Intentional YAGNI Cuts' / 'Reuse-First' section.",
                "PONYTAIL_YAGNI_SECTION_MISSING",
            )
        return True


class SingleBridgeCompiler:
    """Compiles and synchronizes tasks declared in Specs/Stories directly into task_contract.json."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir.resolve()

    def extract_task_paths(self, source_path: Path) -> List[str]:
        """Extracts unique declared file paths from markdown task checklist items."""
        if not source_path.is_file():
            return []

        paths: Set[str] = set()
        content = source_path.read_text(encoding="utf-8", errors="replace")
        for match in TASK_PATH_PATTERN.finditer(content):
            p = match.group(1).strip().replace("\\", "/")
            if p:
                paths.add(p)
        return sorted(list(paths))

    def sync_task_contract(self, task_id: str, package_dir: Path) -> List[str]:
        """
        Scans specification/story documents for task_id, extracts declared paths,
        and unifies them idempotently into task_contract.json.
        """
        contract_path = package_dir / "task_contract.json"
        if not contract_path.is_file():
            return []

        try:
            contract_data = json.loads(contract_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as read_err:
            log.warning("Could not load task contract at %s: %s", contract_path, read_err)
            return []

        allowed_paths: List[str] = list(contract_data.get("allowed_paths", []))
        existing_set: Set[str] = set(allowed_paths)

        # Discover candidate sources
        candidate_sources: List[Path] = []
        doc_contract_path = package_dir / "documentation_contract.yaml"
        if doc_contract_path.is_file():
            try:
                doc_contract = yaml.safe_load(doc_contract_path.read_text(encoding="utf-8")) or {}
                req = doc_contract.get("required_before_execution", {})
                for d_info in req.values():
                    d_p = d_info.get("path") if isinstance(d_info, dict) else d_info
                    if d_p:
                        cand = self.root_dir / d_p
                        if cand.is_file():
                            candidate_sources.append(cand)
            except (yaml.YAMLError, OSError) as doc_err:
                log.warning("Error reading documentation_contract.yaml: %s", doc_err)

        for sub in ("Stories", "Specs"):
            sub_dir = self.root_dir / "docs" / sub
            if sub_dir.is_dir():
                for pf in sub_dir.glob(f"*{task_id}*"):
                    if pf.is_file() and pf not in candidate_sources:
                        candidate_sources.append(pf)

        newly_added: List[str] = []
        for src in candidate_sources:
            extracted = self.extract_task_paths(src)
            for p in extracted:
                if p not in existing_set:
                    allowed_paths.append(p)
                    existing_set.add(p)
                    newly_added.append(p)

        if newly_added:
            log.info("SingleBridgeCompiler: Synced %d new path(s) into task contract: %s", len(newly_added), newly_added)
            contract_data["allowed_paths"] = allowed_paths
            contract_path.write_text(json.dumps(contract_data, indent=2), encoding="utf-8")

            # Update mirror task contract in docs/governance/task_contracts if present
            mirror_path = self.root_dir / "docs" / "governance" / "task_contracts" / f"{task_id}_TASK_CONTRACT.json"
            if mirror_path.is_file():
                mirror_path.write_text(json.dumps(contract_data, indent=2), encoding="utf-8")

        return newly_added
