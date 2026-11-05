import sys
from pathlib import Path
import pytest

# Thêm ROOT của dự án vào sys.path để import script
ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.append(str(ROOT))

from scripts.check_phase_closure import validate_closeout, update_phase_registry  # noqa: E402


def test_missing_evidence_matrix(tmp_path):
    """FAIL: Báo cáo thiếu Evidence Matrix."""
    file_content = """# Phase Closeout Report — R7A

## 1. Final Status
- **Phase ID**: R7A
- **Close Status**: CLOSED_WITH_EVIDENCE
- **Promotion Allowed**: true
- **Maturity Decision**: APPROVED_TO_CLOSE
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 8. Final Verdict
CLOSED_WITH_EVIDENCE
"""
    closeout_file = tmp_path / "R7A_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert any("missing a valid 'Evidence Matrix'" in err for err in errors)


def test_missing_semantic_audit(tmp_path):
    """FAIL: Báo cáo thiếu Semantic Audit."""
    file_content = """# Phase Closeout Report — R7A

## 1. Final Status
- **Phase ID**: R7A
- **Close Status**: CLOSED_WITH_EVIDENCE
- **Promotion Allowed**: true
- **Maturity Decision**: APPROVED_TO_CLOSE
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| UT-1 | Pass tests | UNIT_TEST | MOCK_ONLY | pytest | | | PASS | YES | |

---
## 8. Final Verdict
CLOSED_WITH_EVIDENCE
"""
    closeout_file = tmp_path / "R7A_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert any("missing section '## 5. Semantic Audit'" in err for err in errors)


def test_closed_with_evidence_blocking_fail(tmp_path):
    """FAIL: Trạng thái CLOSED_WITH_EVIDENCE nhưng có blocker không pass (Status != PASS)."""
    file_content = """# Phase Closeout Report — R7A

## 1. Final Status
- **Phase ID**: R7A
- **Close Status**: CLOSED_WITH_EVIDENCE
- **Promotion Allowed**: true
- **Maturity Decision**: APPROVED_TO_CLOSE
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| UT-1 | Pass tests | UNIT_TEST | MOCK_ONLY | pytest | | | FAIL | YES | DEBT-001 |

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 8. Final Verdict
CLOSED_WITH_EVIDENCE
"""
    closeout_file = tmp_path / "R7A_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert any("must be PASS to close phase" in err for err in errors)


def test_implemented_with_mock_evidence_absolute_claims(tmp_path):
    """FAIL: Trạng thái IMPLEMENTED_WITH_MOCK_EVIDENCE nhưng có chứa tuyên bố tuyệt đối."""
    file_content = """# Phase Closeout Report — R7A

## 1. Final Status
- **Phase ID**: R7A
- **Close Status**: IMPLEMENTED_WITH_MOCK_EVIDENCE
- **Promotion Allowed**: false
- **Maturity Decision**: GOVERNANCE_BLOCKED
- **R7 Decision**: TELEMETRY_INCOMPLETE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| UT-1 | Pass tests | UNIT_TEST | MOCK_ONLY | pytest | | | PASS | YES | |

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 7. Limitations & Technical Debt
- **Blockers**: None
- **Conclusion**: This implementation is production safe and perfect.

---
## 8. Final Verdict
IMPLEMENTED_WITH_MOCK_EVIDENCE
"""
    closeout_file = tmp_path / "R7A_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert any("is partial/mock" in err and "perfect" in err for err in errors)


def test_local_path_not_exist(tmp_path):
    """FAIL: File path trong matrix được định nghĩa là cục bộ nhưng không tồn tại."""
    file_content = """# Phase Closeout Report — R7A

## 1. Final Status
- **Phase ID**: R7A
- **Close Status**: CLOSED_WITH_EVIDENCE
- **Promotion Allowed**: true
- **Maturity Decision**: APPROVED_TO_CLOSE
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| UT-1 | Pass tests | UNIT_TEST | MOCK_ONLY | pytest | ./docs/governance/closeouts/missing_report.json | | PASS | YES | |

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 8. Final Verdict
CLOSED_WITH_EVIDENCE
"""
    closeout_file = tmp_path / "R7A_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert any("does not exist" in err and "missing_report.json" in err for err in errors)


def test_non_path_targets(tmp_path):
    """PASS/WARN: Đối với DB table hoặc SQL query, không thực hiện kiểm tra tồn tại file."""
    file_content = """# Phase Closeout Report — R7A

## 1. Final Status
- **Phase ID**: R7A
- **Close Status**: CLOSED_WITH_EVIDENCE
- **Promotion Allowed**: true
- **Maturity Decision**: APPROVED_TO_CLOSE
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| DB-1 | Table write | DB_RECONCILIATION | LIVE_FULL | `SELECT * FROM trades` | public.v7_trades (table) | | PASS | YES | |

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 8. Final Verdict
CLOSED_WITH_EVIDENCE
"""
    closeout_file = tmp_path / "R7A_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert not any("does not exist" in err for err in errors)


def test_closed_blocked_with_debt(tmp_path):
    """PASS: Trạng thái CLOSED_BLOCKED có blocker (FAIL/MISSING) kèm theo Debt ID."""
    file_content = """# Phase Closeout Report — R7A

## 1. Final Status
- **Phase ID**: R7A
- **Close Status**: CLOSED_BLOCKED
- **Promotion Allowed**: false
- **Maturity Decision**: GOVERNANCE_BLOCKED
- **R7 Decision**: TELEMETRY_INCOMPLETE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| UT-1 | Pass tests | UNIT_TEST | MOCK_ONLY | pytest | | | FAIL | YES | DEBT-999 |

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 8. Final Verdict
CLOSED_BLOCKED
"""
    closeout_file = tmp_path / "R7A_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert not errors


def test_fully_compliant(tmp_path):
    """PASS: Báo cáo đầy đủ bằng chứng, pass sạch các điều kiện."""
    local_report = tmp_path / "soak_report.json"
    local_report.write_text("{}", encoding="utf-8")
    
    file_content = f"""# Phase Closeout Report — R7A

## 1. Final Status
- **Phase ID**: R7A
- **Close Status**: CLOSED_WITH_EVIDENCE
- **Promotion Allowed**: true
- **Maturity Decision**: APPROVED_TO_CLOSE
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| UT-1 | Pass tests | UNIT_TEST | MOCK_ONLY | pytest | {local_report.as_posix()} | | PASS | YES | |

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 8. Final Verdict
CLOSED_WITH_EVIDENCE
"""
    closeout_file = tmp_path / "R7A_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert not errors


# ================== REGISTRY AUTO-SYNC TESTS ==================

@pytest.fixture
def mock_registry(tmp_path):
    """Tạo registry mock sạch để test."""
    registry_content = """# Phase Registry

| Phase ID | Name | Domain | Status | Main Manifest | Main Walkthrough | Notes |
|---|---|---|---|---|---|---|
| R0H.1 | Closeout Enforcement Rules | project governance | IMPLEMENTED_WITH_MOCK_EVIDENCE | [manifest.md](file:///d:/nautilus-v2) | [walk.md](file:///d:/nautilus-v2) | update |
| OF1 | Collector Foundation | microstructure | CLOSED_WITH_EVIDENCE | [manifest.md](file:///d:/nautilus-v2) | [walk.md](file:///d:/nautilus-v2) | soak pass |
"""
    reg_file = tmp_path / "phase_registry.md"
    reg_file.write_text(registry_content, encoding="utf-8")
    return reg_file


def test_registry_missing_phase_id(mock_registry):
    """FAIL: Phase ID không có trong registry."""
    success, msg = update_phase_registry("R999", "CLOSED_WITH_EVIDENCE", mock_registry, dry_run=False, allow_downgrade=False, allow_non_final=False)
    assert not success
    assert "not found in registry" in msg


def test_registry_duplicate_phase_id(tmp_path):
    """FAIL: Registry chứa Phase ID bị trùng lặp."""
    registry_content = """# Phase Registry
| Phase ID | Name | Domain | Status | Main Manifest | Main Walkthrough | Notes |
|---|---|---|---|---|---|---|
| R0H.1 | Duplicate 1 | test | RUNNING | | | |
| R0H.1 | Duplicate 2 | test | RUNNING | | | |
"""
    reg_file = tmp_path / "phase_registry.md"
    reg_file.write_text(registry_content, encoding="utf-8")
    
    success, msg = update_phase_registry("R0H.1", "CLOSED_WITH_EVIDENCE", reg_file, dry_run=False, allow_downgrade=False, allow_non_final=False)
    assert not success
    assert "Duplicate Phase ID" in msg


def test_registry_missing_status_column(tmp_path):
    """FAIL: Registry bị thiếu cột Status."""
    registry_content = """# Phase Registry
| Phase ID | Name | Domain | Main Manifest | Main Walkthrough | Notes |
|---|---|---|---|---|---|
| R0H.1 | Duplicate 1 | test | | | |
"""
    reg_file = tmp_path / "phase_registry.md"
    reg_file.write_text(registry_content, encoding="utf-8")
    
    success, msg = update_phase_registry("R0H.1", "CLOSED_WITH_EVIDENCE", reg_file, dry_run=False, allow_downgrade=False, allow_non_final=False)
    assert not success
    assert "Missing 'Phase ID' or 'Status' column" in msg


def test_registry_downgrade_blocked(mock_registry):
    """FAIL: Hạ cấp trạng thái registry mà không có cờ --allow-downgrade."""
    success, msg = update_phase_registry("OF1", "IMPLEMENTED_NOT_CLOSED", mock_registry, dry_run=False, allow_downgrade=False, allow_non_final=True)
    assert not success
    assert "Status downgrade" in msg


def test_registry_downgrade_allowed(mock_registry):
    """PASS: Hạ cấp trạng thái registry khi có cờ --allow-downgrade."""
    success, msg = update_phase_registry("OF1", "IMPLEMENTED_NOT_CLOSED", mock_registry, dry_run=False, allow_downgrade=True, allow_non_final=True)
    assert success
    assert "updated successfully" in msg
    assert "IMPLEMENTED_NOT_CLOSED" in mock_registry.read_text(encoding="utf-8")


def test_registry_non_final_blocked(mock_registry):
    """FAIL: Đồng bộ trạng thái trung gian (non-final) mà không có cờ --allow-non-final."""
    success, msg = update_phase_registry("R0H.1", "IMPLEMENTED_WITH_LIVE_PARTIAL_EVIDENCE", mock_registry, dry_run=False, allow_downgrade=False, allow_non_final=False)
    assert not success
    assert "non-final status" in msg


def test_registry_non_final_allowed(mock_registry):
    """PASS: Đồng bộ trạng thái trung gian khi có cờ --allow-non-final."""
    success, msg = update_phase_registry("R0H.1", "IMPLEMENTED_WITH_LIVE_PARTIAL_EVIDENCE", mock_registry, dry_run=False, allow_downgrade=False, allow_non_final=True)
    assert success
    assert "updated successfully" in msg
    assert "IMPLEMENTED_WITH_LIVE_PARTIAL_EVIDENCE" in mock_registry.read_text(encoding="utf-8")


def test_registry_dry_run(mock_registry):
    """PASS: Cờ dry-run chạy thử và in preview, không ghi bất kỳ byte nào lên đĩa."""
    before_bytes = mock_registry.read_bytes()
    success, msg = update_phase_registry("R0H.1", "CLOSED_WITH_EVIDENCE", mock_registry, dry_run=True, allow_downgrade=False, allow_non_final=False)
    
    assert success
    assert "Dry-run" in msg
    assert mock_registry.read_bytes() == before_bytes  # Tuyệt đối không thay đổi byte nào


def test_registry_malformed_table(tmp_path):
    """FAIL: Bảng markdown registry bị malformed (không tìm thấy header)."""
    reg_file = tmp_path / "phase_registry.md"
    reg_file.write_text("Malformed content here, no markdown tables.", encoding="utf-8")
    
    success, msg = update_phase_registry("R0H.1", "CLOSED_WITH_EVIDENCE", reg_file, dry_run=False, allow_downgrade=False, allow_non_final=False)
    assert not success
    assert "Malformed registry table" in msg


def test_registry_atomic_success(mock_registry):
    """PASS: Cập nhật registry đúng 1 dòng thành công (ghi file atomic)."""
    success, msg = update_phase_registry("R0H.1", "CLOSED_WITH_EVIDENCE", mock_registry, dry_run=False, allow_downgrade=False, allow_non_final=False)
    
    assert success
    assert "updated successfully" in msg
    
    content = mock_registry.read_text(encoding="utf-8")
    assert "CLOSED_WITH_EVIDENCE" in content
    # Dòng OF1 không bị thay đổi
    assert "OF1 | Collector Foundation | microstructure | CLOSED_WITH_EVIDENCE" in content


def test_registry_fail_no_bytes_changed(mock_registry):
    """PASS: Nếu có lỗi validation hoặc update registry lỗi, file giữ nguyên không đổi byte nào."""
    before_bytes = mock_registry.read_bytes()
    
    # Gây ra lỗi bằng việc truyền Phase ID không tồn tại
    success, msg = update_phase_registry("R999", "CLOSED_WITH_EVIDENCE", mock_registry, dry_run=False, allow_downgrade=False, allow_non_final=False)
    
    assert not success
    assert mock_registry.read_bytes() == before_bytes


def test_missing_r7_hsm8_participation_section(tmp_path):
    """FAIL: Phase nhạy cảm (ID bắt đầu bằng R0H) thiếu section ## 8. R7/HSM8 Participation."""
    file_content = """# Phase Closeout Report — R0H.1

## 1. Final Status
- **Phase ID**: R0H.1
- **Close Status**: CLOSED_WITH_EVIDENCE
- **Promotion Allowed**: true
- **Maturity Decision**: APPROVED_TO_CLOSE
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| UT-1 | Pass tests | UNIT_TEST | MOCK_ONLY | pytest | | | PASS | YES | |
| HSM8-LESSON-REGISTRY | HSM8 registry | MANUAL_REVIEW | STATIC_ONLY | | | | PASS | YES | |
| R7-CONTRACT-MAPPING | R7 mapping | STATIC_SCHEMA_CHECK | STATIC_ONLY | | | | PASS | YES | |
| TRACEABILITY-CHECK | Trace check | TRACE_INVARIANCE | STATIC_ONLY | | | | PASS | YES | |

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 8. Final Verdict
CLOSED_WITH_EVIDENCE
"""
    closeout_file = tmp_path / "R0H.1_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert any("missing mandatory section '## 8. R7/HSM8 Participation'" in err for err in errors)


def test_missing_r7_hsm8_matrix_rows(tmp_path):
    """FAIL: Phase nhạy cảm thiếu các dòng R7/HSM8 trong Evidence Matrix."""
    file_content = """# Phase Closeout Report — R0H.1

## 1. Final Status
- **Phase ID**: R0H.1
- **Close Status**: CLOSED_WITH_EVIDENCE
- **Promotion Allowed**: true
- **Maturity Decision**: APPROVED_TO_CLOSE
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| UT-1 | Pass tests | UNIT_TEST | MOCK_ONLY | pytest | | | PASS | YES | |

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 8. R7/HSM8 Participation
- **HSM8 Lesson Check**: HSM8-L101 created
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Maturity Decision**: APPROVED_TO_CLOSE
- **Traceability Evidence**: check_traceability.py passed

---
## 9. Final Verdict
CLOSED_WITH_EVIDENCE
"""
    closeout_file = tmp_path / "R0H.1_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert any("missing mandatory R7/HSM8 Gate row" in err for err in errors)


def test_r7_hsm8_fully_compliant(tmp_path):
    """PASS: Phase nhạy cảm đầy đủ các điều kiện cổng R7/HSM8."""
    file_content = """# Phase Closeout Report — R0H.1

## 1. Final Status
- **Phase ID**: R0H.1
- **Close Status**: CLOSED_WITH_EVIDENCE
- **Promotion Allowed**: true
- **Maturity Decision**: APPROVED_TO_CLOSE
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Risk Lane**: tiny
- **Git Commit SHA**: abc123def
- **Closed at UTC**: 2026-07-06T12:00:00Z

---
## 2. Embedded Change Manifest
| File | Change Type | Summary | Risk Lane | Verification |
|---|---|---|---|---|

---
## 3. Walkthrough Summary
### Implementation Summary
- Done

---
## 4. Evidence Matrix
| Criterion ID | Close Criterion | Evidence Type | Evidence Strength | Command / Query | Artifact / Location | Excerpt | Status | Blocks Close? | Debt ID |
|---|---|---|---|---|---|---|---|---|---|
| UT-1 | Pass tests | UNIT_TEST | MOCK_ONLY | pytest | | | PASS | YES | |
| HSM8-LESSON-REGISTRY | HSM8 registry | MANUAL_REVIEW | STATIC_ONLY | | | | PASS | YES | |
| R7-CONTRACT-MAPPING | R7 mapping | STATIC_SCHEMA_CHECK | STATIC_ONLY | | | | PASS | YES | |
| TRACEABILITY-CHECK | Trace check | TRACE_INVARIANCE | STATIC_ONLY | | | | PASS | YES | |

---
## 5. Semantic Audit
- [x] Check metrics consistency

---
## 8. R7/HSM8 Participation
- **HSM8 Lesson Check**: HSM8-L101 created
- **R7 Decision**: PASS_TRACE_COVERAGE
- **Maturity Decision**: APPROVED_TO_CLOSE
- **Traceability Evidence**: check_traceability.py passed

---
## 9. Final Verdict
CLOSED_WITH_EVIDENCE
"""
    closeout_file = tmp_path / "R0H.1_closeout.md"
    closeout_file.write_text(file_content, encoding="utf-8")
    
    errors = validate_closeout(closeout_file)
    assert not errors

