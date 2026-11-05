"""
platform/nautilus_harness_runtime/challenge_engine.py
"""
import yaml
import logging
from pathlib import Path
from .errors import ChallengeFailureError

log = logging.getLogger("harness.runtime.challenge")

class ChallengeEngine:
    def __init__(self, rules_path: Path):
        self.rules_path = rules_path

    def load_rules(self) -> list:
        if not self.rules_path.exists():
            log.warning("Challenge rules config not found: %s", self.rules_path)
            return []
        try:
            with open(self.rules_path, "r", encoding="utf-8") as f:
                rules = yaml.safe_load(f)
                return rules.get("rules", []) if isinstance(rules, dict) else []
        except Exception as e:
            raise ChallengeFailureError(f"CHALLENGE_INFRASTRUCTURE_ERROR: Failed to load challenge rules: {e}")

    def evaluate_challenge(self, evidence_dir: Path) -> dict:
        rules = self.load_rules()
        results = []
        all_passed = True

        for rule in rules:
            rule_id = rule.get("id")
            desc = rule.get("description")
            log.info("Evaluating challenge rule: %s - %s", rule_id, desc)
            
            # Simple checks as defined by policy rules config
            passed = True
            err_msg = ""
            
            # Target evaluation path validation
            req_evidence = rule.get("required_evidence", [])
            for req in req_evidence:
                ev_path = evidence_dir / req
                if not ev_path.exists():
                    passed = False
                    err_msg = f"Missing required evidence: {req}"
                    break
                    
            if not passed:
                all_passed = False
                
            results.append({
                "rule_id": rule_id,
                "passed": passed,
                "detail": err_msg if not passed else "PASSED"
            })

        if not all_passed:
            raise ChallengeFailureError("One or more challenge constraints failed.")

        return {
            "status": "PASS" if all_passed else "FAIL",
            "results": results
        }
