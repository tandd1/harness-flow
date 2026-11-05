from enum import Enum
from typing import List, Dict, Any
from dataclasses import dataclass, field

class OverallResult(str, Enum):
    CONTAMINATED = "CONTAMINATED"
    FAIL = "FAIL"
    UNVERIFIABLE = "UNVERIFIABLE"
    PASS = "PASS"

    @classmethod
    def compute_overall_result(cls, rule_results: List["RuleResult"]) -> "OverallResult":
        """
        Computes overall result enforcing strict precedence:
        CONTAMINATED > FAIL > UNVERIFIABLE > PASS
        """
        statuses = {r.status for r in rule_results}

        if cls.CONTAMINATED in statuses:
            return cls.CONTAMINATED
        if cls.FAIL in statuses:
            return cls.FAIL
        if cls.UNVERIFIABLE in statuses:
            return cls.UNVERIFIABLE
        if all(s == cls.PASS for s in statuses) and len(statuses) > 0:
            return cls.PASS
        return cls.UNVERIFIABLE

@dataclass
class RuleResult:
    rule_id: str
    rule_name: str
    status: OverallResult
    message: str
    evidence_ref: str | None = None

@dataclass
class EvaluationReport:
    task_id: str
    candidate_sha: str
    baseline_sha: str
    overall_result: OverallResult
    rule_results: List[RuleResult] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def ready_for_owner_review(self) -> bool:
        """Derived state invariant: ready_for_owner_review is derived strictly when overall_result == PASS."""
        return self.overall_result == OverallResult.PASS
