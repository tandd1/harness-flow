# TRACE_WT46 — Fix Circular `PRE_SIGN_TREE_DRIFT` in `evaluate_pre_sign` (`NRH-1.5.5`)

## [DECISIONS]
- D-01: Remove `is_pre_sign_valid_for` from `domain::evaluate_pre_sign` because `--close-prepare` is the stage that verifies and writes `pre_sign_tree_hash`; preserve strict `PRE_SIGN_TREE_DRIFT` enforcement in `evaluate_owner_sign` and `evaluate_seal`.

## [DEFECTS_AND_BUGS_FIXED]
- Fixed impossible deadlock where `--close-prepare` failed with `[PRE_SIGN_TREE_DRIFT] ... does not match verified pre-sign tree None; re-run --close-prepare`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Single-function surgical fix in `domain.rs` + unit test verifying pre-sign (`None` allowed when DBTest valid) vs owner-sign/seal (`None` strictly blocked).

## [FRICTION_TAGS]
- `NRH_CIRCULAR_PRE_SIGN_DEADLOCK`

## [LESSON_CANDIDATES]
- A lifecycle stage's precondition evaluator (`evaluate_pre_sign`) must never require its own postcondition (`pre_sign_tree_hash`); downstream consumers (`evaluate_owner_sign`, `evaluate_seal`) enforce the postcondition.

## [ACCOUNTABILITY_FOOTER]
- SKIPPED: None
- UNCHECKED: None
- RISKS: None; TOCTOU protection between `--close-prepare`, `--owner-sign`, and `--complete-seal` remains 100% intact.
