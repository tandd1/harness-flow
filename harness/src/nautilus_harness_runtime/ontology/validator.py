"""
nautilus_harness_runtime.ontology.validator
==========================================
Validation logic for Harness OS typed actions and proposals.
"""

from __future__ import annotations

from pathlib import PurePath
from typing import Any, Mapping, Sequence

from .actions import (
    AlphaSignalRecommendation,
    CommandManifestProposalAction,
    TaskContractProposalAction,
)

VALID_RISK_LANES = {"tiny", "normal", "high_risk"}
VALID_COMMAND_ROLES = {
    "PREFLIGHT",
    "PREPARE",
    "ANALYZE",
    "SPECIFY",
    "CYCLE",
    "STATUS",
    "VERIFY",
    "CLOSE",
    "COMPLETE",
}
VALID_COMMAND_TYPES = {
    "PYTHON_MODULE",
    "PYTHON_SCRIPT",
    "SHELL_CMD",
    "BINARY",
}
VALID_SIGNAL_DIRECTIONS = {"LONG", "SHORT", "FLAT"}


class OntologyValidator:
    """Validator for Harness OS ontology models and proposals."""

    @staticmethod
    def _to_dict(obj: Any) -> dict[str, Any] | None:
        if hasattr(obj, "to_dict") and callable(obj.to_dict):
            return obj.to_dict()
        if isinstance(obj, dict):
            return obj
        return None

    @classmethod
    def validate_task_contract_proposal(
        cls, proposal: TaskContractProposalAction | Mapping[str, Any]
    ) -> list[str]:
        """Validate TaskContractProposal. Returns list of error messages (empty if valid)."""
        data = cls._to_dict(proposal)
        if data is None:
            return ["Proposal must be a dict or TaskContractProposalAction instance."]

        errors: list[str] = []

        # task_id
        task_id = data.get("task_id")
        if not task_id or not isinstance(task_id, str) or not task_id.strip():
            errors.append("task_id is required and must be a non-empty string.")

        # risk_lane
        risk_lane = data.get("risk_lane")
        if not risk_lane or risk_lane not in VALID_RISK_LANES:
            errors.append(
                f"risk_lane must be one of {sorted(VALID_RISK_LANES)}, got: {risk_lane!r}"
            )

        # allowed_paths
        allowed_paths = data.get("allowed_paths")
        if not isinstance(allowed_paths, (list, tuple)) or len(allowed_paths) == 0:
            errors.append("allowed_paths must be a non-empty list of paths.")
        else:
            for idx, p in enumerate(allowed_paths):
                if not isinstance(p, str) or not p.strip():
                    errors.append(f"allowed_paths[{idx}] must be a non-empty string.")

        # forbidden_paths
        forbidden_paths = data.get("forbidden_paths")
        if forbidden_paths is not None and not isinstance(forbidden_paths, (list, tuple)):
            errors.append("forbidden_paths must be a list of paths if specified.")

        # verification_command_ids
        verification_command_ids = data.get("verification_command_ids")
        if (
            not isinstance(verification_command_ids, (list, tuple))
            or len(verification_command_ids) == 0
        ):
            errors.append(
                "verification_command_ids must be a non-empty list of command IDs."
            )
        else:
            for idx, cmd_id in enumerate(verification_command_ids):
                if not isinstance(cmd_id, str) or not cmd_id.strip():
                    errors.append(
                        f"verification_command_ids[{idx}] must be a non-empty string."
                    )

        return errors

    @classmethod
    def validate_command_manifest_proposal(
        cls, command: CommandManifestProposalAction | Mapping[str, Any]
    ) -> list[str]:
        """Validate CommandManifestProposal. Returns list of error messages (empty if valid)."""
        data = cls._to_dict(command)
        if data is None:
            return ["Command must be a dict or CommandManifestProposalAction instance."]

        errors: list[str] = []

        # command_id
        command_id = data.get("command_id")
        if not command_id or not isinstance(command_id, str) or not command_id.strip():
            errors.append("command_id is required and must be a non-empty string.")

        # command_role
        command_role = data.get("command_role")
        if not command_role or command_role not in VALID_COMMAND_ROLES:
            errors.append(
                f"command_role must be one of {sorted(VALID_COMMAND_ROLES)}, got: {command_role!r}"
            )

        # command_type
        command_type = data.get("command_type")
        if not command_type or command_type not in VALID_COMMAND_TYPES:
            errors.append(
                f"command_type must be one of {sorted(VALID_COMMAND_TYPES)}, got: {command_type!r}"
            )

        # timeout_seconds
        timeout_seconds = data.get("timeout_seconds")
        if (
            timeout_seconds is None
            or not isinstance(timeout_seconds, (int, float))
            or timeout_seconds <= 0
        ):
            errors.append("timeout_seconds must be a positive number (> 0).")

        # cwd - path traversal rejection
        cwd = data.get("cwd")
        if cwd is None or not isinstance(cwd, str):
            errors.append("cwd is required and must be a string.")
        else:
            # Check for path traversal '..' in parts
            norm_parts = PurePath(cwd.replace("\\", "/")).parts
            if ".." in norm_parts or ".." in cwd.replace("\\", "/").split("/"):
                errors.append(f"cwd contains forbidden path traversal ('..'): {cwd!r}")

        # argv
        argv = data.get("argv")
        if not isinstance(argv, (list, tuple)) or len(argv) == 0:
            errors.append("argv must be a non-empty list of arguments.")
        else:
            for idx, arg in enumerate(argv):
                if not isinstance(arg, str):
                    errors.append(f"argv[{idx}] must be a string.")

        return errors

    @classmethod
    def validate_alignment(
        cls,
        contract_proposal: TaskContractProposalAction | Mapping[str, Any],
        commands: Sequence[CommandManifestProposalAction | Mapping[str, Any]],
    ) -> list[str]:
        """Ensure 100% of verification_command_ids in contract exist in commands."""
        contract_data = cls._to_dict(contract_proposal)
        if contract_data is None:
            return ["contract_proposal must be a dict or TaskContractProposalAction."]

        verification_command_ids = contract_data.get("verification_command_ids") or []
        if not isinstance(verification_command_ids, (list, tuple)):
            return ["verification_command_ids in contract must be a list."]

        available_command_ids: set[str] = set()
        for cmd in commands:
            cmd_data = cls._to_dict(cmd)
            if cmd_data and "command_id" in cmd_data:
                available_command_ids.add(str(cmd_data["command_id"]))

        errors: list[str] = []
        for cmd_id in verification_command_ids:
            if str(cmd_id) not in available_command_ids:
                errors.append(
                    f"Verification command ID '{cmd_id}' in contract is not defined in command manifests."
                )

        return errors

    @classmethod
    def validate_alpha_signal(
        cls, signal: AlphaSignalRecommendation | Mapping[str, Any]
    ) -> list[str]:
        """Validate AlphaSignalRecommendation. Returns list of error messages (empty if valid)."""
        data = cls._to_dict(signal)
        if data is None:
            return ["Signal must be a dict or AlphaSignalRecommendation instance."]

        errors: list[str] = []

        # signal_id
        signal_id = data.get("signal_id")
        if not signal_id or not isinstance(signal_id, str) or not signal_id.strip():
            errors.append("signal_id is required and must be a non-empty string.")

        # symbol
        symbol = data.get("symbol")
        if not symbol or not isinstance(symbol, str) or not symbol.strip():
            errors.append("symbol is required and must be a non-empty string.")

        # direction
        direction = data.get("direction")
        if not direction or direction not in VALID_SIGNAL_DIRECTIONS:
            errors.append(
                f"direction must be one of {sorted(VALID_SIGNAL_DIRECTIONS)}, got: {direction!r}"
            )

        # confidence_score
        confidence_score = data.get("confidence_score")
        if (
            confidence_score is None
            or not isinstance(confidence_score, (int, float))
            or not (0.0 <= float(confidence_score) <= 1.0)
        ):
            errors.append(
                f"confidence_score must be a float between 0.0 and 1.0, got: {confidence_score!r}"
            )

        # target_horizon_seconds
        target_horizon_seconds = data.get("target_horizon_seconds")
        if (
            target_horizon_seconds is None
            or not isinstance(target_horizon_seconds, int)
            or target_horizon_seconds <= 0
        ):
            errors.append(
                f"target_horizon_seconds must be a positive integer (> 0), got: {target_horizon_seconds!r}"
            )

        # reasoning_tags
        reasoning_tags = data.get("reasoning_tags")
        if reasoning_tags is not None and not isinstance(reasoning_tags, (list, tuple)):
            errors.append("reasoning_tags must be a list of strings if specified.")

        return errors
