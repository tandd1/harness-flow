#![allow(clippy::panic_in_result_fn)]
use anyhow::Result;
use nautilus_rust_harness::escalation_gate::*;
use serde_json::json as j;

#[test]
fn test_wt80b_k1_esc_pure_killers() -> Result<()> {
    for (s, x) in [
        (EscalationState::Open, "OPEN"),
        (EscalationState::AssignedToWt, "ASSIGNED_TO_WT"),
        (EscalationState::VerifiedInSeal, "VERIFIED_IN_SEAL"),
        (EscalationState::ReleasedResolved, "RELEASED_RESOLVED"),
    ] {
        assert_eq!(s.as_str(), x);
    }
    assert_eq!(EscalationSeverity::P0.as_str(), "P0");
    assert_eq!(EscalationSeverity::P1.as_str(), "P1");
    assert_eq!(EscalationSeverity::P2.as_str(), "P2");
    assert!(is_valid_escalation_wt_id("WT-80_B-1") && !is_valid_escalation_wt_id("WT-"));
    let c = j!({"resolves_escalations":["ESC-001","ESC-001","ESC-002"]});
    let ids = extract_contract_resolves_escalations(&c).expect("d");
    assert_eq!(ids, vec!["ESC-001", "ESC-002"]);
    let p = canonical_defer_escalation_payload(" ESC-001 ", " WT-80B ", " r ");
    assert_eq!(p, "DEFER_ESCALATION|ESC-001|WT-80B|r");
    assert!(parse_exact_one_updated_row(" 1\n", "ESC-001", "T").is_ok());
    for bad in ["0", "2", "x"] {
        assert!(parse_exact_one_updated_row(bad, "ESC-001", "T").is_err());
    }
    assert_eq!(
        verify_sealed_escalation_ids("WT-80B", &ids, "ESC-001,ESC-002")?,
        2
    );
    assert!(verify_sealed_escalation_ids("WT-80B", &ids, "ESC-001").is_err());
    Ok(())
}
