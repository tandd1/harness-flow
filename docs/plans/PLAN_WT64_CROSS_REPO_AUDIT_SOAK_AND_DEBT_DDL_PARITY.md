---
id: PLAN_WT64_CROSS_REPO_AUDIT_SOAK_AND_DEBT_DDL_PARITY
module: nautilus_rust_harness
pillar: P1_DATABASE_SCHEMA_AND_STORAGE, P4_API_CONTRACTS_AND_REDIS_EVENTS, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES, P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: WT-64
status: READY_FOR_WT64
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/runtime_soak_gate.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - sql/06_harness_v2_escape_telemetry.sql
  - docs/specs/SPEC_WT64_CROSS_REPO_AUDIT_SOAK_AND_DEBT_DDL_PARITY.md
  - docs/plans/PLAN_WT64_CROSS_REPO_AUDIT_SOAK_AND_DEBT_DDL_PARITY.md
created_at: 2026-12-21
updated_at: 2026-12-21
commit_binding: 60633b8
---

# PLAN_WT64 — Cross-Repo Audit Parity, Pre-Commit Attestation Compatibility, Diff-Scoped AST, Host Soak Env & `known_tech_debt.updated_at` DDL

- **1:1 Spec**: [`SPEC_WT64_CROSS_REPO_AUDIT_SOAK_AND_DEBT_DDL_PARITY.md`](../specs/SPEC_WT64_CROSS_REPO_AUDIT_SOAK_AND_DEBT_DDL_PARITY.md)
- **Worktree**: `D:\harness-flow\.worktrees\wt64-cross-repo-audit-soak-and-debt-ddl-parity` (`feat/wt64-cross-repo-audit-soak-and-debt-ddl-parity`, `high_risk`).
- **Atomic Scope**: `5` `.rs` files + `1` `.sql` file (`6 <= 10` governed files, `0` waivers, `0` new deps).

---

## 1. Execution Checkpoints

### Checkpoint 1: Scope & Pre-Commit Attestation Parity (`R1` & `R2`)
- [x] (`universal_gates.rs`) Add pure helper `is_untracked_ephemeral_harness_artifact(rel, is_untracked)` and filter untracked `.harness/**` inside `collect_git_changed_paths_since_base`; add unit tests for untracked `.harness/` vs tracked `.harness/` vs untracked `stray.rs`.
- [x] (`git_worktree.rs`) Add pure helper `is_permitted_attestation_commit_file(rel, expected_norm)` allowing `expected_norm` plus the exact 5 pre-commit Living Doct metadata files while requiring `expected_norm` to be present and rejecting any code/config/SQL/contract path; add unit tests.

### Checkpoint 2: Diff-Scoped AST, Host Soak Env & DDL Parity (`R3`, `R4`, `R5`)
- [x] (`semantic_gates.rs`) Track `(rel, line)` with `find_touched_line_matching` in `audit_scattered_literal_call_sites` so diff-scoped runs only block when at least one scattered literal call site is on an added line or untracked `.rs` file (preserving empty-diff whole-repo scans); add regression unit tests.
- [x] (`runtime_soak_gate.rs`) Normalize Docker DB/Redis hostnames to `127.0.0.1` in `build_soak_child_env`, pass `NAUTILUS_REPO_ROOT` in `LiveSoakRunner::execute_soak`, and append bounded secret-redacted `proc_logs` tail on `RUNTIME_SOAK_PREMATURE_EXIT`; add unit tests.
- [x] (`sql/06_harness_v2_escape_telemetry.sql` & `telemetry_soak_gate.rs`) Add `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()` + idempotent `ALTER TABLE ... ADD COLUMN IF NOT EXISTS updated_at` to DDL and add schema-parity unit test in `telemetry_soak_gate.rs`.

### Checkpoint 3: Verification, DBTest, C3 & Seal (`WT-64`)
- [x] Populate 6-block `docs/traces/TRACE_WT64.md`, log the 5 `NRH-2.0.1` defects via `--log-defect WT-64`, pass `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo doc -D warnings`, `cargo deny check`, `cargo nextest run --workspace`, `--verify-lint-ssot`, `--verify-halt-gates`, `--dbtest-verify WT-64`, C3 Arbiter, `--close-prepare WT-64`, Remote CI, Owner `\vault\sign WT-64`, and `--complete-seal WT-64`.
