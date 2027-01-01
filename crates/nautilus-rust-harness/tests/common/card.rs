#![allow(dead_code)]
use anyhow::Result;
pub use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
pub use nautilus_rust_harness::domain::WorktreeHarnessCardState as Card;
use nautilus_rust_harness::{
    domain::*, escalation_gate::*, git_worktree::commit_tree_digest, vault_crypto::encode_hex,
};
use std::path::Path;

pub fn mk_rec(id: &str, sv: EscalationSeverity, st: EscalationState) -> EscalationRecord {
    EscalationRecord {
        esc_id: id.into(),
        project_id: "harness-flow".into(),
        source_wt: "WT-80B".into(),
        severity: sv,
        title: id.into(),
        details: id.into(),
        state: st,
        assigned_wt: None,
        verified_wt: None,
        verified_commit_sha: None,
        released_in: None,
        deferred_reason: None,
    }
}

pub fn mk_card(r: &Path, sk: &SigningKey, w: &str, br: &str, sl: &str) -> Result<Card> {
    let tr = commit_tree_digest(r, sl)?;
    let p = canonical_owner_sign_payload(w, br, &tr);
    Ok(Card {
        wt_id: w.into(),
        branch_name: br.into(),
        project_id: "harness-flow".into(),
        lifecycle_state: LifecycleState::ClosedWithEvidence.as_str().into(),
        sealed_head_sha: Some(CommitSha::parse(sl).map_err(anyhow::Error::msg)?),
        owner_signed_tree_hash: Some(tr),
        owner_signature_hash: encode_hex(&sk.sign(p.as_bytes()).to_bytes()),
        ..Default::default()
    })
}
