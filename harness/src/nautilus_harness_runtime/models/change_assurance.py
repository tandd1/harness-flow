from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional


@dataclass
class TaskImpactProfile:
    task_id: str
    intent: str  # MODIFY_EXISTING | NEW_FEATURE | BUG_FIX | DOCS_ONLY | REFACTOR | MIGRATION
    facts: Dict[str, Any] = field(default_factory=dict)
    # facts keys: languages, architecture_domains, db_impact (NONE|POSTGRES|TIMESCALE|SQLSERVER|BOTH),
    # security_impact, external_system_impact, release_impact, documentation_impact
    confidence: float = 1.0
    evidence: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "intent": self.intent,
            "facts": self.facts,
            "confidence": self.confidence,
            "evidence": self.evidence,
        }


@dataclass
class SourceContextReceipt:
    task_id: str
    run_id: str
    impact_profile: TaskImpactProfile
    searched_queries: List[str] = field(default_factory=list)
    inspected_assets: List[str] = field(default_factory=list)
    reused_assets: List[str] = field(default_factory=list)
    new_asset_justifications: Dict[str, str] = field(default_factory=dict)  # path -> justification
    declared_write_set: List[str] = field(default_factory=list)
    ssot_impacts: List[str] = field(default_factory=list)
    generated_at: str = ""
    receipt_sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "task_id": self.task_id,
            "run_id": self.run_id,
            "impact_profile": self.impact_profile.to_dict(),
            "searched_queries": sorted(self.searched_queries),
            "inspected_assets": sorted(self.inspected_assets),
            "reused_assets": sorted(self.reused_assets),
            "new_asset_justifications": self.new_asset_justifications,
            "declared_write_set": sorted(self.declared_write_set),
            "ssot_impacts": sorted(self.ssot_impacts),
            "generated_at": self.generated_at,
        }
        if not self.receipt_sha256:
            import hashlib
            import json
            raw_bytes = json.dumps(d, sort_keys=True).encode("utf-8")
            self.receipt_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        d["receipt_sha256"] = self.receipt_sha256
        return d


@dataclass
class TargetLockReceipt:
    task_id: str
    run_id: str
    risk_lane: str
    baseline_git_sha: str
    gitnexus_index_sha: str
    policy_sha256: str
    contract_sha256: str
    knowledge_graph_index_sha: str = ""
    allowed_files: List[str] = field(default_factory=list)
    allowed_symbols: List[str] = field(default_factory=list)
    forbidden_paths: List[str] = field(default_factory=list)
    canonical_owners: List[str] = field(default_factory=list)
    db_impact: str = "NONE"  # NONE | POSTGRES | TIMESCALE | SQLSERVER | BOTH
    declared_write_set: List[str] = field(default_factory=list)
    ssot_impacts: List[str] = field(default_factory=list)
    generated_at: str = ""
    receipt_sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "task_id": self.task_id,
            "run_id": self.run_id,
            "risk_lane": self.risk_lane,
            "baseline_git_sha": self.baseline_git_sha,
            "gitnexus_index_sha": self.gitnexus_index_sha,
            "knowledge_graph_index_sha": self.knowledge_graph_index_sha or self.gitnexus_index_sha,
            "policy_sha256": self.policy_sha256,
            "contract_sha256": self.contract_sha256,
            "allowed_files": sorted(self.allowed_files),
            "allowed_symbols": sorted(self.allowed_symbols),
            "forbidden_paths": sorted(self.forbidden_paths),
            "canonical_owners": sorted(self.canonical_owners),
            "db_impact": self.db_impact,
            "declared_write_set": sorted(self.declared_write_set),
            "ssot_impacts": sorted(self.ssot_impacts),
            "generated_at": self.generated_at,
        }
        if not self.receipt_sha256:
            import hashlib
            import json
            raw_bytes = json.dumps(d, sort_keys=True).encode("utf-8")
            self.receipt_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        d["receipt_sha256"] = self.receipt_sha256
        return d


@dataclass
class GateFinding:
    gate_id: str = ""
    verdict: str = "PASS"  # PASS | BLOCK | WARNING
    reason: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    rule_id: Optional[str] = None

    def __post_init__(self):
        if self.rule_id and not self.gate_id:
            self.gate_id = self.rule_id
        elif self.gate_id and not self.rule_id:
            self.rule_id = self.gate_id

    def to_dict(self) -> Dict[str, Any]:
        return {
            "gate_id": self.gate_id,
            "verdict": self.verdict,
            "reason": self.reason,
            "details": self.details,
            "rule_id": self.rule_id,
        }


@dataclass
class AssuranceManifest:
    task_id: str
    run_id: str
    risk_lane: str
    aggregate_verdict: str  # PASS | BLOCK
    policy_sha256: str
    contract_sha256: str
    candidate_git_oid: str
    findings: List[GateFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "run_id": self.run_id,
            "risk_lane": self.risk_lane,
            "aggregate_verdict": self.aggregate_verdict,
            "policy_sha256": self.policy_sha256,
            "contract_sha256": self.contract_sha256,
            "candidate_git_oid": self.candidate_git_oid,
            "findings": [
                {
                    "gate_id": f.gate_id,
                    "rule_id": f.rule_id or f.gate_id,
                    "verdict": f.verdict,
                    "reason": f.reason,
                    "details": f.details,
                }
                for f in self.findings
            ],
        }

