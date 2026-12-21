//! @module: NAUTILUS_RUST_NODE
//! @pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES
//! @icd_layers: L1_AST, L4_JSON_WIRE, L5_FAIL_CLOSED
//! @python_origin: (Pure-Rust)
//! @q1_owner: Pure zero-I/O functional core defining LifecycleState, CiVerdict, TreeDigest, CommitSha, AttestationProof, WorktreeHarnessCardState, and fail-closed gate evaluators
//! @q2_coupling: Upstream(lifecycle.rs, runtime_gates.rs, pg_store.rs) -> Downstream(Pure deterministic state transitions and proof verification; zero filesystem or network I/O)
//! @q3_bounds: TreeDigest & CommitSha strictly 40 lowercase hex chars; LifecycleState rank monotonic 0..=4; bare booleans are read-only derived wire projections never consulted as gate truth
//! @q4_test: crates/nautilus-rust-harness/src/domain.rs::test_domain_lifecycle_state_and_proof_invariants

pub use harness_core_pure::domain::*;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tree(ch: char) -> TreeDigest {
        let raw: String = std::iter::repeat_n(ch, 40).collect();
        TreeDigest::parse(&raw).unwrap_or_else(|_| unreachable!())
    }

    fn sample_sha(ch: char) -> CommitSha {
        let raw: String = std::iter::repeat_n(ch, 40).collect();
        CommitSha::parse(&raw).unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn test_domain_lifecycle_state_and_proof_invariants() {
        // 1. Monotonic LifecycleState ranking
        assert_eq!(LifecycleState::Uninitialized.rank(), 0);
        assert_eq!(LifecycleState::PreparedLessonsInjected.rank(), 1);
        assert_eq!(LifecycleState::ReadyForOwnerSign.rank(), 2);
        assert_eq!(LifecycleState::OwnerSigned.rank(), 3);
        assert_eq!(LifecycleState::ClosedWithEvidence.rank(), 4);
        assert!(
            LifecycleState::PreparedLessonsInjected
                .can_transition_to(LifecycleState::ReadyForOwnerSign)
        );
        assert!(
            !LifecycleState::PreparedLessonsInjected.can_transition_to(LifecycleState::OwnerSigned)
        );
        assert!(LifecycleState::parse("BOGUS").is_err());
        assert!(matches!(TreeDigest::parse("bad"), Err(e) if !e.is_empty()));

        // 2. CiVerdict semantics
        assert!(CiVerdict::RemoteCiPassed.is_seal_eligible());
        assert!(!CiVerdict::RemoteCiPassed.is_hard_failure());
        assert!(!CiVerdict::LocalGatesPassedAwaitingRemoteCi.is_seal_eligible());
        assert!(!CiVerdict::LocalGatesPassedAwaitingRemoteCi.is_hard_failure());
        assert!(!CiVerdict::Fail.is_seal_eligible());
        assert!(CiVerdict::Fail.is_hard_failure());
        assert_eq!(CiVerdict::parse("UNKNOWN_STATUS"), CiVerdict::Fail);

        // 3. Strict TreeDigest & CommitSha validation
        assert!(TreeDigest::parse("abc").is_err());
        assert!(TreeDigest::parse(&"A".repeat(40)).is_err());
        assert!(TreeDigest::parse(&"a".repeat(40)).is_ok());
        assert!(CommitSha::parse(&"z".repeat(40)).is_err());
        assert!(CommitSha::parse(&"0".repeat(40)).is_ok());

        // 4. Bare booleans CANNOT bypass proof-backed gates (T1 TOCTOU invariant)
        let tree_a = sample_tree('a');
        let tree_b = sample_tree('b');
        let sha_a = sample_sha('1');
        let fake_sig = "f".repeat(128);

        let mut card = WorktreeHarnessCardState {
            wt_id: "WT-39".to_string(),
            branch_name: "feat/wt39-test".to_string(),
            requires_db_test: true,
            lifecycle_state: LifecycleState::OwnerSigned.as_str().to_string(),
            // Bare booleans forced true, but NO proofs!
            dbtest_verified: true,
            cicd_verified: true,
            owner_signature_hash: fake_sig.clone(),
            ..Default::default()
        };
        assert!(!card.is_dbtest_valid_for(&tree_a));
        assert!(!card.is_owner_signed_for(&tree_a));
        assert!(!card.is_cicd_valid_for(&tree_a));
        assert!(evaluate_pre_sign(&card, &tree_a).is_err());
        assert!(evaluate_owner_sign(&card, &tree_a).is_err());
        assert!(evaluate_seal(&card, &tree_a, true).is_err());

        // 5. Populate valid proofs for tree_a -> passes for tree_a, fails immediately on 1-byte tree change (tree_b)
        card.dbtest_proof = Some(AttestationProof {
            tree_digest: tree_a.clone(),
            head_sha: sha_a.clone(),
            verified_at: "1700000000".to_string(),
        });
        card.ci_proof = Some(AttestationProof {
            tree_digest: tree_a.clone(),
            head_sha: sha_a,
            verified_at: "1700000001".to_string(),
        });
        card.ci_verdict = Some(CiVerdict::RemoteCiPassed);
        // Before `--close-prepare` writes `pre_sign_tree_hash`, pre-sign itself is allowed to run,
        // while `--owner-sign` and `--complete-seal` MUST still fail closed (`PRE_SIGN_TREE_DRIFT`).
        assert!(evaluate_pre_sign(&card, &tree_a).is_ok());
        assert!(evaluate_owner_sign(&card, &tree_a).is_err());
        assert!(evaluate_seal(&card, &tree_a, true).is_err());

        card.pre_sign_tree_hash = Some(tree_a.clone());
        card.owner_signed_tree_hash = Some(tree_a.clone());
        card.refresh_derived_booleans(Some(&tree_a));

        assert!(card.dbtest_verified);
        assert!(card.cicd_verified);
        assert!(evaluate_pre_sign(&card, &tree_a).is_ok());
        assert!(evaluate_owner_sign(&card, &tree_a).is_ok());
        assert!(evaluate_owner_sign(&card, &tree_b).is_err());
        assert!(evaluate_seal(&card, &tree_a, true).is_ok());
        assert!(evaluate_seal(&card, &tree_a, false).is_err());

        // 1-byte tree change invalidates every proof and projects false derived booleans!
        assert!(!card.is_dbtest_valid_for(&tree_b));
        assert!(!card.is_owner_signed_for(&tree_b));
        assert!(!card.is_cicd_valid_for(&tree_b));
        assert!(evaluate_seal(&card, &tree_b, true).is_err());

        card.refresh_derived_booleans(Some(&tree_b));
        assert!(!card.dbtest_verified);
        assert!(!card.cicd_verified);

        // 6. Sentinel merged SHA detection
        assert!(is_placeholder_merged_sha(""));
        assert!(is_placeholder_merged_sha("SEALED_AND_READY_FOR_FF_MERGE"));
        assert!(is_placeholder_merged_sha("PENDING_MERGE"));
        assert!(!is_placeholder_merged_sha(&"2".repeat(40)));
    }
}
