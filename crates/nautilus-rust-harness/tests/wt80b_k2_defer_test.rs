#![allow(clippy::panic_in_result_fn)]
mod common;
use anyhow::Result;
use common::card::mk_rec as mk;
use ed25519_dalek::SigningKey;
use nautilus_rust_harness::escalation_gate::*;
use serde_json::json as j;

#[test]
fn test_wt80b_k2_defer_and_release_killers() -> Result<()> {
    let p1 = mk("ESC-001", EscalationSeverity::P1, EscalationState::Open);
    let vk = SigningKey::from_bytes(&[11u8; 32]).verifying_key();
    let f = evaluate_preflight_open_escalations;
    for (id, r, ok) in [
        ("BAD", "ok", true),
        ("ESC-001", "", true),
        ("ESC-001", "ok", false),
    ] {
        let x = j!({"deferred_escalations":[{"esc_id":id,"reason":r,"approved_by_owner":ok,"owner_signature_hex":"00"}]});
        assert!(f(&[p1.clone()], &x, "WT-80B", Some(&vk)).expect_err("b")[0].contains("INVALID"));
    }
    let p2a = mk("ESC-002", EscalationSeverity::P2, EscalationState::Open);
    let p2b = mk(
        "ESC-005",
        EscalationSeverity::P2,
        EscalationState::AssignedToWt,
    );
    assert!(
        evaluate_release_escalation_gate(&[p2a, p2b], |_| Ok(true))
            .expect("p")
            .is_empty()
    );
    let vr = verify_and_render_bound_escalations;
    assert!(vr(&["ESC-001".into()], &[p1.clone()])?.contains("ESC-001"));
    assert!(vr(&["ESC-001".into(), "ESC-999".into()], &[p1]).is_err());
    Ok(())
}
