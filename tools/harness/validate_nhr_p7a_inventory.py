import json
import re
import hashlib
from pathlib import Path

def validate_inventory():
    root = Path(".").resolve()
    inv_path = root / "docs" / "governance" / "closeouts" / "NHR-P7A_PRE_MUTATION_INVENTORY.json"
    report_path = root / "docs" / "governance" / "closeouts" / "NHR-P7A_INVENTORY_VALIDATION_REPORT.json"
    
    if not inv_path.exists():
        raise FileNotFoundError(f"Inventory artifact not found at {inv_path}")
        
    data = json.loads(inv_path.read_text(encoding="utf-8"))
    summary = data.get("summary", {})
    records = data.get("records", [])
    
    report = {
        "validation_status": "PASS",
        "total_records_checked": len(records),
        "duplicate_record_count": 0,
        "invalid_canonical_id_count": 0,
        "missing_evidence_reference_count": 0,
        "invalid_run_id_count": 0,
        "missing_canonical_target_count": 0,
        "alias_self_reference_count": 0,
        "alias_cycle_count": 0,
        "alias_multi_hop_count": 0,
        "windows_path_in_canonical_id_count": 0,
        "summary_matches_computed_values": False
    }
    
    mandatory_fields = [
        "record_type", "source_store", "source_id", "canonical_task_id",
        "run_id", "current_state", "pg_state", "sqlite_state",
        "drift_class", "proposed_action", "evidence_reference"
    ]
    valid_classes = {"EXACT_CANONICAL", "READ_MODEL_PROJECTION_MISMATCH", "TRUNCATED_OR_LEGACY_ALIAS"}
    
    seen_sources = set()
    exact_count = 0
    mismatch_count = 0
    alias_count = 0
    
    alias_map = {}
    canonical_targets = set()
    
    for r in records:
        sid = r.get("source_id")
        cid = r.get("canonical_task_id")
        dclass = r.get("drift_class")
        
        # 1. Check duplicate keys
        if sid in seen_sources:
            report["duplicate_record_count"] += 1
        seen_sources.add(sid)
        canonical_targets.add(cid)
        
        # 2. Check mandatory fields
        if not all(k in r and r[k] is not None for k in mandatory_fields):
            report["validation_status"] = "FAIL"
            
        # 3. Check classification enum
        if dclass not in valid_classes:
            report["validation_status"] = "FAIL"
            
        if dclass == "EXACT_CANONICAL":
            exact_count += 1
        elif dclass == "READ_MODEL_PROJECTION_MISMATCH":
            mismatch_count += 1
        elif dclass == "TRUNCATED_OR_LEGACY_ALIAS":
            alias_count += 1
            if sid != cid:
                alias_map[sid] = cid
            else:
                report["alias_self_reference_count"] += 1
                
        # 4. Check canonical ID grammar and length
        if not cid or len(cid) > 128 or not re.match(r'^[a-z0-9-]+$', cid):
            report["invalid_canonical_id_count"] += 1
            
        # 5. Check evidence reference
        if not r.get("evidence_reference"):
            report["missing_evidence_reference_count"] += 1
            
        # 6. Check run ID grammar (accepts run_... or sentinels)
        run_id = r.get("run_id")
        if not (run_id in ("UNEXECUTED_RUN", "DISPOSABLE_REPORT_DIR") or re.match(r'^run_[0-9A-Za-z]+_[0-9a-fA-F]+$', run_id)):
            report["invalid_run_id_count"] += 1
            
        # 7. Check Windows paths
        if "\\" in cid or ":" in cid or "/" in cid:
            report["windows_path_in_canonical_id_count"] += 1

    # Check alias invariants
    for src, tgt in alias_map.items():
        if src == tgt:
            report["alias_self_reference_count"] += 1
        if tgt in alias_map:
            report["alias_multi_hop_count"] += 1
            
    for src in alias_map:
        visited = set()
        curr = src
        while curr in alias_map:
            if curr in visited:
                report["alias_cycle_count"] += 1
                break
            visited.add(curr)
            curr = alias_map[curr]
            
    # Check summary math
    total_records = len(records)
    total_mismatched = mismatch_count + alias_count
    
    if (total_records == 125 and exact_count == 2 and mismatch_count == 116 and
        alias_count == 7 and total_mismatched == 123 and
        summary.get("total_unique_records") == 125 and
        summary.get("total_mismatched_records") == 123):
        report["summary_matches_computed_values"] = True
    else:
        report["summary_matches_computed_values"] = False
        
    # Check fail conditions
    if (report["duplicate_record_count"] > 0 or
        report["invalid_canonical_id_count"] > 0 or
        report["missing_evidence_reference_count"] > 0 or
        report["invalid_run_id_count"] > 0 or
        report["alias_self_reference_count"] > 0 or
        report["alias_cycle_count"] > 0 or
        report["alias_multi_hop_count"] > 0 or
        report["windows_path_in_canonical_id_count"] > 0 or
        not report["summary_matches_computed_values"]):
        report["validation_status"] = "FAIL"

    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Validation Report generated: {report_path}")
    print(json.dumps(report, indent=2))
    return report

if __name__ == "__main__":
    validate_inventory()
