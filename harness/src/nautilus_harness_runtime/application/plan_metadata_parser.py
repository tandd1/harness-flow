import re
import hashlib
import yaml
from pathlib import Path
from typing import Any, Dict
from nautilus_harness_runtime.errors import PolicyViolationError

CANONICAL_TASK_ID_REGEX = re.compile(r"^[a-zA-Z0-9_-]+$")
MAX_TASK_ID_LENGTH = 96

class PlanMetadataParser:
    def __init__(self, plan_path: Path, root_dir: Path = None):
        self.plan_path = plan_path
        self.root_dir = root_dir or Path.cwd()

    def parse(self) -> Dict[str, Any]:
        """
        Parses approved implementation plan markdown.
        Extracts frontmatter, validates mandatory task_id and fields,
        resolves defaults from task_kind_templates.yaml, computes plan_sha256.
        """
        if not self.plan_path.exists():
            raise PolicyViolationError(
                "BOOTSTRAP_PLAN_METADATA_INVALID: Plan file not found.",
                "BOOTSTRAP_PLAN_METADATA_INVALID"
            )

        try:
            content = self.plan_path.read_text(encoding="utf-8")
        except Exception as e:
            raise PolicyViolationError(
                f"BOOTSTRAP_PLAN_METADATA_INVALID: Failed to read plan file: {e}",
                "BOOTSTRAP_PLAN_METADATA_INVALID"
            )

        match = re.match(r"^---\s*\n(.*?)\n---\s*\n", content, re.DOTALL)
        if not match:
            raise PolicyViolationError(
                "BOOTSTRAP_PLAN_METADATA_INVALID: Frontmatter missing or invalid format.",
                "BOOTSTRAP_PLAN_METADATA_INVALID"
            )

        frontmatter_text = match.group(1)
        try:
            metadata = yaml.safe_load(frontmatter_text)
        except Exception as e:
            raise PolicyViolationError(
                f"BOOTSTRAP_PLAN_METADATA_INVALID: YAML syntax error in frontmatter: {e}",
                "BOOTSTRAP_PLAN_METADATA_INVALID"
            )

        if not isinstance(metadata, dict):
            raise PolicyViolationError(
                "BOOTSTRAP_PLAN_METADATA_INVALID: Frontmatter is not a dictionary.",
                "BOOTSTRAP_PLAN_METADATA_INVALID"
            )

        # 1. Require task_id
        task_id = metadata.get("task_id")
        if not task_id or not str(task_id).strip():
            raise PolicyViolationError(
                "BOOTSTRAP_TASK_ID_REQUIRED: Approved plan frontmatter must specify task_id.",
                "BOOTSTRAP_TASK_ID_REQUIRED"
            )

        task_id_str = str(task_id).strip()
        if len(task_id_str) > MAX_TASK_ID_LENGTH:
            raise PolicyViolationError(
                f"BOOTSTRAP_PLAN_METADATA_INVALID: task_id '{task_id_str}' exceeds max length of {MAX_TASK_ID_LENGTH} characters.",
                "BOOTSTRAP_PLAN_METADATA_INVALID"
            )

        if not CANONICAL_TASK_ID_REGEX.match(task_id_str):
            raise PolicyViolationError(
                f"BOOTSTRAP_PLAN_METADATA_INVALID: task_id '{task_id_str}' does not match canonical regex.",
                "BOOTSTRAP_PLAN_METADATA_INVALID"
            )
        metadata["task_id"] = task_id_str

        # 2. Mandatory frontmatter fields
        mandatory_fields = ["program_id", "phase_id", "title", "task_kind"]
        for field in mandatory_fields:
            val = metadata.get(field)
            if not val or not str(val).strip():
                raise PolicyViolationError(
                    f"BOOTSTRAP_PLAN_METADATA_INVALID: Missing required frontmatter field '{field}'.",
                    "BOOTSTRAP_PLAN_METADATA_INVALID"
                )

        # 3. Resolve defaults from task_kind_templates.yaml
        task_kind = metadata["task_kind"]
        templates_path = self.root_dir / "harness" / "config" / "task_kind_templates.yaml"
        templates = {}
        if templates_path.exists():
            try:
                with open(templates_path, "r", encoding="utf-8") as f:
                    templates = yaml.safe_load(f) or {}
            except Exception:
                pass

        kind_template = templates.get(task_kind, {})
        for key in ["execution_mode", "archive_allowed", "live_mutation_allowed", "auto_repair_allowed", "max_repair_iterations"]:
            if key not in metadata and key in kind_template:
                metadata[key] = kind_template[key]

        # Set default empty allowed_paths if omitted
        if "allowed_paths" not in metadata:
            metadata["allowed_paths"] = kind_template.get("default_allowed_roots", [])

        if "risk_lane" not in metadata:
            metadata["risk_lane"] = "high_risk" if task_kind in ("PRODUCT_RUNTIME_CHANGE", "HARNESS_RUNTIME_CHANGE", "DATABASE_MIGRATION") else "normal"

        try:
            rel_plan = self.plan_path.resolve().relative_to(self.root_dir.resolve()).as_posix()
        except ValueError:
            p_abs = self.plan_path.resolve().as_posix()
            r_abs = self.root_dir.resolve().as_posix()
            if p_abs.lower().startswith(r_abs.lower()):
                rel_plan = p_abs[len(r_abs):].lstrip("/")
            else:
                rel_plan = self.plan_path.as_posix().lstrip("/")

        metadata["plan_path"] = rel_plan

        # Calculate plan file hash
        h = hashlib.sha256()
        h.update(content.encode("utf-8"))
        metadata["plan_sha256"] = h.hexdigest()

        return metadata
