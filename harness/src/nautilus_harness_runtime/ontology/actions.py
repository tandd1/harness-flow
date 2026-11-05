"""
nautilus_harness_runtime.ontology.actions
========================================
Defines strongly-typed action and recommendation models for Harness OS ontology.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping


@dataclass
class TaskContractProposalAction:
    """Action payload proposing a task contract freeze."""

    task_id: str
    program_id: str
    phase_id: str
    risk_lane: str
    objective: str
    allowed_paths: list[str]
    forbidden_paths: list[str] = field(default_factory=list)
    verification_command_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TaskContractProposalAction:
        return cls(
            task_id=str(data.get("task_id", "")),
            program_id=str(data.get("program_id", "")),
            phase_id=str(data.get("phase_id", "")),
            risk_lane=str(data.get("risk_lane", "")),
            objective=str(data.get("objective", "")),
            allowed_paths=list(data.get("allowed_paths") or []),
            forbidden_paths=list(data.get("forbidden_paths") or []),
            verification_command_ids=list(data.get("verification_command_ids") or []),
        )


@dataclass
class CommandManifestProposalAction:
    """Action payload proposing a command manifest definition."""

    command_id: str
    command_role: str
    command_type: str
    argv: list[str]
    cwd: str
    timeout_seconds: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CommandManifestProposalAction:
        return cls(
            command_id=str(data.get("command_id", "")),
            command_role=str(data.get("command_role", "")),
            command_type=str(data.get("command_type", "")),
            argv=list(data.get("argv") or []),
            cwd=str(data.get("cwd", ".")),
            timeout_seconds=int(data.get("timeout_seconds", 0)),
        )


@dataclass
class AlphaSignalRecommendation:
    """Recommendation payload for quant execution firewall."""

    signal_id: str
    symbol: str
    direction: str  # "LONG" | "SHORT" | "FLAT"
    confidence_score: float  # 0.0 - 1.0
    target_horizon_seconds: int
    reasoning_tags: list[str] = field(default_factory=list)
    timestamp_ns: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AlphaSignalRecommendation:
        return cls(
            signal_id=str(data.get("signal_id", "")),
            symbol=str(data.get("symbol", "")),
            direction=str(data.get("direction", "")),
            confidence_score=float(data.get("confidence_score", 0.0)),
            target_horizon_seconds=int(data.get("target_horizon_seconds", 0)),
            reasoning_tags=list(data.get("reasoning_tags") or []),
            timestamp_ns=int(data.get("timestamp_ns", 0)),
        )
