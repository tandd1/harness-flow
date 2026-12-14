# PLAN_WT46 — Fix Circular `PRE_SIGN_TREE_DRIFT` Check (`NRH-1.5.5`)

1. Remove the circular `is_pre_sign_valid_for` check from `evaluate_pre_sign` in `crates/nautilus-rust-harness/src/domain.rs`, preserving it in `evaluate_owner_sign` and `evaluate_seal`.
2. Add unit test coverage in `domain.rs::test_domain_lifecycle_state_and_proof_invariants`.
3. Verify `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, merge to `main`, and package `NRH-1.5.5`.
