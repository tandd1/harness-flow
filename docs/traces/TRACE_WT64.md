# TRACE_WT64 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **R1 (`universal_gates.rs`)**: Added pure `is_untracked_ephemeral_harness_artifact(rel, is_untracked)` and filtered untracked `.harness/**` inside `collect_git_changed_paths_since_base`, eliminating 648 false `UNTRACKED_FILE_OUTSIDE_SCOPE` findings and false `ATOMIC_SCOPE_CAP_EXCEEDED` inflation on downstream repos while keeping tracked `.harness/` files fail-closed.
- **R2 (`git_worktree.rs`)**: Added `is_permitted_attestation_commit_file(rel, expected_attestation_rel)` permitting the 5 pre-commit auto-generated Living Doct metadata artifacts alongside the mandatory C3 attestation receipt in a delta-1 attestation commit, while rejecting any code/config/SQL/contract edits or missing receipt (`REVIEWER_ATTESTATION_STALE_HEAD`).
- **R3 (`semantic_gates.rs`)**: Reused existing `find_touched_line_matching` inside `audit_scattered_literal_call_sites` so diff-scoped runs block only when at least one scattered bare-literal call site (`>= 3`) lies on an added line or untracked `.rs` file (preserving whole-repo scan when `added_lines` and `untracked_rs` are empty).
- **R4 (`runtime_soak_gate.rs`)**: Normalized non-loopback Docker DB/Redis hostnames (`POSTGRES_HOST`, `TIMESCALE_HOST`, `REDIS_HOST`) to `127.0.0.1` in `build_soak_child_env`, injected `NAUTILUS_REPO_ROOT = wt_dir` in `LiveSoakRunner::execute_soak`, and added `format_redacted_soak_log_tail` / `redact_soak_log_secrets` so `RUNTIME_SOAK_PREMATURE_EXIT` includes bounded (`<= 320` chars) secret-redacted child log diagnostics.
- **R5 (`sql/06_harness_v2_escape_telemetry.sql` & `telemetry_soak_gate.rs`)**: Added `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()` to `CREATE TABLE harness.known_tech_debt` + idempotent `ALTER TABLE ... ADD COLUMN IF NOT EXISTS updated_at` + Rust<->SQL schema parity unit test.

## [DEFECTS_AND_BUGS_FIXED]
- Logged 5 root-cause `NRH-2.0.1` cross-repo defects discovered during `D:\nautilus-rust-v2` `WT-69` closeout (`UNTRACKED_FILE_OUTSIDE_SCOPE` on `.harness/mutants_out/**`, `REVIEWER_ATTESTATION_STALE_HEAD` vs `.githooks/pre-commit`, non-diff-line-scoped `SCATTERED_LITERAL_CALL_SITES`, missing loopback host / `NAUTILUS_REPO_ROOT` / redacted exit tail in `runtime_soak_gate`, and missing `harness.known_tech_debt.updated_at` DDL column).

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- All 6 target files (`5` `.rs` + `1` `.sql`, `<= 10` atomic cap) edited in a single parallel batch (`File Churn = 1x`).
- Full verification (`cargo fmt`, `clippy --all-targets -- -D warnings`, `cargo doc -D warnings`, `cargo deny check`, `cargo nextest run --workspace`, `--verify-lint-ssot`, `--verify-halt-gates`, `--dbtest-verify WT-64`) executed in a single batched command.

## [FRICTION_TAGS]
- `NRH_2_0_1_CROSS_REPO_PARITY`: All 5 frictions surfaced during real downstream `D:\nautilus-rust-v2` `WT-69` audit and resolved cleanly in `WT-64` (`NRH-2.0.2`).

## [LESSON_CANDIDATES]
- **HL-WT64-01**: Never include `.harness/` untracked scratch files in downstream scope/atomic-cap counting; Harness OS writes `.harness/mutants_out/**` during Layer 3 before Layer 4 runs scope containment.
- **HL-WT64-02**: Every Rust SQL `UPDATE ... SET <col>=NOW()` column in `telemetry_soak_gate.rs` must have a matching schema-parity unit test asserting the column exists in `sql/*.sql` both in `CREATE TABLE` and idempotent `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-64
- Lifecycle: IMPLEMENTED_VERIFYING
- SKIPPED: None.
- UNCHECKED: Release binary packaging (`NRH-2.0.2`) is Owner-only post-seal (`Red Line #1`).
- RISKS: Low (`6 <= 10` governed files, 0 new external crates, 100% pre-existing tests invariant).
