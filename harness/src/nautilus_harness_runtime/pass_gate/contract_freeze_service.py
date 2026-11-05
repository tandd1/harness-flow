import json
import hashlib
from typing import Dict, Any

class ContractFreezeService:
    """Service for computing canonical JCS hashes and verifying contract immutability post-freeze."""

    @classmethod
    def compute_jcs_hash(cls, config: Dict[str, Any]) -> str:
        """
        Computes deterministic canonical JSON SHA-256 hash.
        Sorts all dictionary keys recursively.
        """
        canonical_json = json.dumps(config, sort_keys=True, separators=(',', ':'))
        return hashlib.sha256(canonical_json.encode('utf-8')).hexdigest()

    @classmethod
    def verify_frozen_contract_integrity(cls, current_config: Dict[str, Any], frozen_hash: str) -> bool:
        """Verifies current contract matches authoritative frozen hash."""
        current_hash = cls.compute_jcs_hash(current_config)
        return current_hash == frozen_hash
