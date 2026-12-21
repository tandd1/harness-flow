---
id: SPEC_WT64_CROSS_REPO_AUDIT_SOAK_AND_DEBT_DDL_PARITY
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

# SPEC_WT64 — Cross-Repo Audit Parity, Pre-Commit Attestation Compatibility, Diff-Scoped AST, Host Soak Env & `known_tech_debt.updated_at` DDL (`NRH-2.0.2`)

- **1:1 Implementation Plan**: [`PLAN_WT64_CROSS_REPO_AUDIT_SOAK_AND_DEBT_DDL_PARITY.md`](../plans/PLAN_WT64_CROSS_REPO_AUDIT_SOAK_AND_DEBT_DDL_PARITY.md)
- **Baseline**: `D:\harness-flow` `main` (`60633b8`, `NRH-2.0.1`).
- **Atomic Scope**: `5` Rust source files + `1` SQL migration file (`6 <= 10` governed files, `0` waivers, `0` new external crates).

---

## 1. Requirements (`EARS`, `R1 .. R5`)

### R1 — Exclude Untracked Ephemeral `.harness/**` Scratch Files From Scope & Atomic Cap (`universal_gates.rs`)
- **WHEN** `collect_git_changed_paths_since_base(repo_root)` collects git status/diff paths on any target repository (even if that repository's `.gitignore` does not yet ignore `.harness/`):
  - Any **untracked** (`is_untracked == true`) path equal to `.harness` or starting with `.harness/` (such as `.harness/mutants_out/**`, `.harness/wt_diff.patch`, `.harness/session_verify_state.json`, `.harness/c3_*`) **MUST** be excluded so Harness OS's own ephemeral scratch output never triggers false `UNTRACKED_FILE_OUTSIDE_SCOPE` or false `ATOMIC_SCOPE_CAP_EXCEEDED` violations.
  - **IF** a file inside `.harness/` is explicitly tracked in Git (`is_untracked == false`), it **MUST** remain subject to `allowed_paths` validation (fail-closed).

### R2 — Permit Auto-Generated Living Doct Metadata JSONs in Top C3 Attestation Commit (`git_worktree.rs`)
- **WHEN** `verify_reviewer_head_binding(git_dir, reviewed_head_sha, expected_attestation_rel)` inspects a single delta-1 commit above `reviewed_head_sha`:
  - The commit **MUST** include `expected_attestation_rel` (`docs/reports/reviewer_attestation_<wt>.json`).
  - Any additional files modified in that single commit are permitted **ONLY IF** every such file is strictly one of the known pre-commit auto-generated Living Doct metadata artifacts (`docs/architecture/living_atlas_status.json`, `docs/architecture/migration_ssot_registry.json`, `docs/reports/migration_audit_summary.json`, `docs/reports/living_architecture_interactive.html`, `docs/reports/living_architecture_snapshot_prev.json`).
  - **IF** that commit modifies any `.rs`, `.toml`, `.sql`, `.yml`, `configs/`, `Dockerfile`, `task_contract.json`, or any non-allowlisted file (or omits `expected_attestation_rel`), `verify_reviewer_head_binding` **MUST** fail-closed with `[REVIEWER_ATTESTATION_STALE_HEAD]`.

### R3 — Diff-Line Scoping for `SCATTERED_LITERAL_CALL_SITES` (`semantic_gates.rs`)
- **WHEN** `audit_scattered_literal_call_sites(repo_root, added_lines, untracked_rs, findings)` runs with non-empty `added_lines` or `untracked_rs`:
  - It **MUST** record `(rel_path, start_line)` for each bare-literal choke-point call site (`persist_*`, `evaluate_*gate*`, `submit_*order*`).
  - It **MUST** emit `SCATTERED_LITERAL_CALL_SITES` (`>= 3` call sites) **ONLY** when at least one of those call sites lies on an added line in `added_lines` or inside an `untracked_rs` file (never blocking an unrelated worktree for pre-existing untouched lines in the same file).
  - **WHEN** both `added_lines` and `untracked_rs` are empty (whole-repo scan), it **MUST** preserve existing whole-repo detection behavior (zero regression on pre-existing tests).

### R4 — Host Loopback Soak Overrides, `NAUTILUS_REPO_ROOT` & Redacted Exit Tail (`runtime_soak_gate.rs`)
- **WHEN** `build_soak_child_env(cfg, vault_envs)` prepares environment variables for the host-local `nautilus-rust-node` soak child process:
  - It **MUST** normalize `POSTGRES_HOST`, `TIMESCALE_HOST`, and `REDIS_HOST` to `"127.0.0.1"` whenever absent, blank, or set to a Docker container hostname (not loopback `127.0.0.1` / `localhost` / `::1`), while preserving all existing safety overrides (`NAUTILUS_NODE_ROLE=RESEARCH_SHADOW_WORKER`, `NAUTILUS_LIVE_ORDERS_ENABLED=false`, etc.).
  - `LiveSoakRunner::execute_soak` **MUST** also set `NAUTILUS_REPO_ROOT` to `self.wt_dir` so the child loads configs directly from the audited worktree.
- **WHEN** `evaluate_soak_with_runner` detects `child_exited_early == Some(exit_code)`:
  - It **MUST** keep `blocked_code = Some("RUNTIME_SOAK_PREMATURE_EXIT")` and append a bounded (`<= 320` chars), secret-redacted tail of `cap.proc_logs` (when non-empty) so operators immediately see the exact boot failure reason.

### R5 — `harness.known_tech_debt.updated_at` DDL Parity (`sql/06_harness_v2_escape_telemetry.sql` & `telemetry_soak_gate.rs`)
- **UBIQUITOUS**: Add `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()` to `CREATE TABLE IF NOT EXISTS harness.known_tech_debt` and append idempotent `ALTER TABLE harness.known_tech_debt ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();` in [`sql/06_harness_v2_escape_telemetry.sql`](../../sql/06_harness_v2_escape_telemetry.sql) so fresh and upgraded `:5442` databases match `sync_known_tech_debt_sql` (`telemetry_soak_gate.rs:404`) 1:1.
- **UBIQUITOUS**: Add a unit test in [`crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`](../../crates/nautilus-rust-harness/src/telemetry_soak_gate.rs) verifying `sql/06_harness_v2_escape_telemetry.sql` defines and idempotently migrates `updated_at` on `harness.known_tech_debt`.

---

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]

| Axis | Locked Specification | Status |
| :--- | :--- | :---: |
| **1. Origin** | Live `NRH-2.0.1` `--close-prepare WT-69` & C3 Round #2 execution telemetry on `D:\nautilus-rust-v2` (`2026-12-21`) + Owner Option 1 approval (`WT-64 -> NRH-2.0.2 -> seal WT-69`). | `RESOLVED` |
| **2. Units & Bounds** | Redacted soak log tail bounded to `<= 320` Unicode scalar chars; `6 <= 10` governed files; `0` new external crates; `100%` pre-existing tests invariant. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Tracked files under `.harness/`, any non-allowlisted file in a delta-1 attestation commit, any newly added scattered literal call site (`>= 3`), or any early-exiting soak child STILL fail-closed (`BLOCKED`). | `RESOLVED` |
| **4. Auth / Risk Boundary** | No weakening of `AK_VAULT_ENFORCE_STAGE0`, `NAUTILUS_LIVE_ORDERS_ENABLED=false`, `SOAK_NODE_ROLE=RESEARCH_SHADOW_WORKER`, C3 HMAC verification, or Ed25519 merge-seal enforcement. | `RESOLVED` |
| **5. Cross-Domain Impact** | Confined to `D:\harness-flow` (`5` `.rs` files + `1` `.sql` file); enables clean `WT-69`, `WT-70`, `WT-71` closeout on `D:\nautilus-rust-v2` without touching `D:\nautilus-v2`. | `RESOLVED` |

---

## 2. Acceptance Criteria
1. **AC-WT64-01**: Unit test in `universal_gates.rs` proves untracked `.harness/mutants_out/outcomes.json` is excluded from scope/atomic cap while tracked `.harness/tracked.rs` and untracked `stray.rs` remain `BLOCKED`.
2. **AC-WT64-02**: Unit test in `git_worktree.rs` proves a delta-1 commit modifying `reviewer_attestation_wt69.json` + `docs/architecture/living_atlas_status.json` + `docs/reports/migration_audit_summary.json` passes, while modifying `crates/a.rs` or omitting the receipt fails with `REVIEWER_ATTESTATION_STALE_HEAD`.
3. **AC-WT64-03**: Unit test in `semantic_gates.rs` proves `SCATTERED_LITERAL_CALL_SITES` ignores untouched legacy call sites when `added_lines` only edits unrelated lines, yet blocks when a new bare-literal call site is added on a diff line (and preserves whole-repo scan when `added_lines` is empty).
4. **AC-WT64-04**: Unit test in `runtime_soak_gate.rs` proves Docker hostnames (`nautilus-rust-v2-postgres`) normalize to `127.0.0.1`, loopback hosts stay preserved, and premature exit summaries include bounded redacted `proc_logs` without leaking credentials.
5. **AC-WT64-05**: `sql/06_harness_v2_escape_telemetry.sql` passes `--dbtest-verify WT-64`, `telemetry_soak_gate.rs` verifies DDL parity, and full workspace `fmt` / `clippy -D warnings` / `doc -D warnings` / `cargo deny` / `nextest` / `--verify-lint-ssot` / `--verify-halt-gates` / C3 / `--close-prepare WT-64` pass 100%.
