---
wt_id: WT-46
status: APPROVED_FOR_EXECUTION
target_files:
  - crates/nautilus-rust-harness/src/domain.rs
---

# SPEC_WT46 — Fix Circular `PRE_SIGN_TREE_DRIFT` Check in `evaluate_pre_sign` (`NRH-1.5.5`)

## Problem
`domain::evaluate_pre_sign` checks `!card.is_pre_sign_valid_for(current_tree)` at the start of `--close-prepare` (`lifecycle::run_pre_sign_audit`), BEFORE `run_pre_sign_audit` sets `card.pre_sign_tree_hash = Some(tree_digest)`. On any worktree where `pre_sign_tree_hash` is `None` or from an earlier commit, `--close-prepare` deadlocks telling the user to "re-run `--close-prepare`".

## Requirement
1. Remove the circular `is_pre_sign_valid_for(current_tree)` check from `evaluate_pre_sign` (`--close-prepare` is the producer of `pre_sign_tree_hash`).
2. Keep `is_pre_sign_valid_for(current_tree)` strictly enforced in `evaluate_owner_sign` (`--owner-sign`) and `evaluate_seal` (`--complete-seal`).
3. Add a unit test assertion in `domain.rs` confirming `evaluate_pre_sign` passes when `pre_sign_tree_hash` is `None` (given valid DBTest proof) while `evaluate_owner_sign` and `evaluate_seal` still fail closed until `pre_sign_tree_hash == Some(current_tree)`.
