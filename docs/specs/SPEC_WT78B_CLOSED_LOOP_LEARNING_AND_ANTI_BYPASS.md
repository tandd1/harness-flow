---
id: SPEC_WT78B_CLOSED_LOOP_LEARNING_AND_ANTI_BYPASS
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-78B
status: IN_PROGRESS
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/ast_policy_gate.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/mutation_offload_gate.rs
  - docs/specs/SPEC_WT78B_CLOSED_LOOP_LEARNING_AND_ANTI_BYPASS.md
  - docs/plans/PLAN_WT78B_CLOSED_LOOP_LEARNING_AND_ANTI_BYPASS.md
  - docs/traces/TRACE_WT78B.md
created_at: 2026-12-30
updated_at: 2026-12-30
commit_binding: 8717610
---

# SPEC_WT78B — Closed-Loop Learning (`GAP-LL-01..04`), Anti-Bypass (`GAP-BYPASS-01/04`) & Empirical Frictions (`F9..F11`)

Plan: [`PLAN_WT78B`](../plans/PLAN_WT78B_CLOSED_LOOP_LEARNING_AND_ANTI_BYPASS.md) | Base: `8717610` | `7` `.rs` files (`0` new deps, `0` `unsafe`, every `.rs` `<= 2,500` prod LOC).

## Requirements (EARS)
- **REQ-WT78B-01 (`GAP-LL-01` — PG Defect Sync & Stage Backfill)**:
  - WHEN `quality_audit::sync_audit_defects_to_registry` runs for `wt_id`, IT SHALL backfill missing `detected_stage` and `root_cause_bucket` on ALL entries of `wt_id` whose `symptom` carries a valid bracketed `[TAG]` via `telemetry_soak_gate::stamp_audit_defect_stage_and_bucket` (inferring gate vs quality scope from `root_cause` and tag from `symptom`); entries lacking a valid `[TAG]` SHALL preserve `None` and emit a stderr diagnostic (zero synthetic `"AUDIT_FAIL"` tag fabrication).
  - WHEN `changed == true` and `StateBackend::Postgres` is active, IT SHALL execute `build_sync_defect_registry_sql(&cfg.repo.project_id, &wt_defects)` fail-closed (`?`) so PostgreSQL `harness.defect_registry` stays 100% synchronized with `defect_and_bug_registry.json`.
- **REQ-WT78B-02 (`GAP-LL-02` — Policy Promotion Deduplication & Auto-Eviction)**:
  - WHEN `ast_policy_gate::handle_promote_policy_cli` promotes a rule (from candidate or `--rule-file`), IT SHALL scan existing `.agents/ast_rules/*.yml` and fail closed with `[PROMOTE_POLICY_DUPLICATE_RULE]` if any existing rule already has the same `id` or identical trimmed `pattern`.
  - WHEN `!dry_run` and the promoted candidate lists non-empty `linked_lesson_ids` (and `StateBackend::Postgres` is active), IT SHALL atomically stage and publish the rule file first, then graduate ALL linked lessons in ONE atomic PostgreSQL transaction (`build_atomic_graduate_lessons_sql` with strict updated-row-count assertion so any PG error rolls back all lessons), and immediately remove the published rule file if the PG transaction fails — ensuring any publish or PG failure leaves both the rule file and every lesson state unchanged.
- **REQ-WT78B-03 (`GAP-LL-03/04` — On-Demand Module-Scoped `--jit-lessons <path>`)**:
  - WHEN `--jit-lessons <path> [--limit N]` is invoked via `lifecycle::try_handle_fast_cli_command` (called by `main.rs:91,153`), IT SHALL delegate to `ast_policy_gate::handle_jit_lessons_for_path_cli` with strict input validation (`[JIT_LESSONS_INVALID_PATH]` on empty/control/`..` traversal; `[JIT_LESSONS_INVALID_LIMIT]` outside `1..=5`, default `5`).
  - IT SHALL return ONLY `validity_state = 'VALID'` lessons (zero `SUPERSEDED`/graduated lessons) that have a qualifying module-path anchor, ranked strictly by the 3 anchor tiers (`exact path/basename > crate match > directory prefix`) followed by effectiveness order (excluding any zero-score/text-only unrelated lessons), outputting `<= 5` compact entries without inflating Always-On rules.
- **REQ-WT78B-04 (`GAP-BYPASS-01` — Zero `contains("mock")` Production Bypass)**:
  - THE HARNESS SHALL remove `path_str.contains("mock")` and `rel.contains("mock")` exclusions from ALL 9 production gate scanners (`runtime_gates.rs:1172`, `quality_audit.rs:1944`, `semantic_gates.rs:258,335,960,1141,1442,1540,1844`), retaining ONLY `/tests/` directory and `#[cfg(test)]` AST exclusions.
- **REQ-WT78B-05 (`GAP-BYPASS-04` + `F11` — Widened Stage 1 Fail-Open Safety & Subprocess AST Scanner)**:
  - IN `semantic_gates::audit_ast_fail_open_on_safety_domain`, THE HARNESS SHALL flag on diff-touched production code outside `#[cfg(test)]`:
    1. `.unwrap_or_else(...)` on `SAFETY_KEYWORDS` expressions (widened with `run_git`, `git_diff`, `git_status`, `attestation`, `precheck`, `worktree`, `diff_chunk`, `porcelain`, `staged`).
    2. `.ok().unwrap_or(...)` and `.ok().unwrap_or_else(...)` chains swallowing `Result::Err` (`AST_SILENT_OK_UNWRAP_OR_DEFAULT`).
    3. `Command::new(...)` chains calling `.output().ok()` or `.status().ok()` (`AST_FAIL_OPEN_SUBPROCESS`), catching fail-open subprocess/git calls at Stage 1 (`< 1s`) before C3 Round #1.
- **REQ-WT78B-06 (`F9` — Permit `defect_and_bug_registry.json` in C3 Attestation Commit)**:
  - IN `git_worktree::is_permitted_attestation_commit_file`, THE HARNESS SHALL allow `"docs/reports/defect_and_bug_registry.json"` alongside the active WT's `reviewer_attestation_<wt>.json` and the 5 Living Doct metadata artifacts so `--run-c3-review`'s automatic `RESOLVED_ON_C3_APPROVED` transition commits cleanly in the `delta=1` attestation commit.
- **REQ-WT78B-07 (`F10` — Fail-Closed Unset `HARNESS_MUTATION_OFFLOAD` & Cancelled GHA Run Filter)**:
  - IN `mutation_offload_gate::try_run_github_actions_mutation_offload_with_runner`, WHEN `mode_raw` is `None`/empty AND `.github/workflows/harness_flow_mutation_offload.yml` exists in `repo_root` AND `!ctx.touched_rs.is_empty()`, IT SHALL fail closed with `[MUTATION_OFFLOAD_MODE_UNSET]` requiring explicit `HARNESS_MUTATION_OFFLOAD=github_actions` or `HARNESS_MUTATION_OFFLOAD=local`.
  - IN `mutation_offload_gate::parse_matching_gh_run`, WHEN multiple runs match `target_sha`, IT SHALL prefer a completed `success` run (or latest non-`cancelled` run) over a `cancelled` duplicate run for the exact same commit SHA.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-approved `NRH-2.0.13` Phase 1 (`WT-78B`) covering `GAP-LL-01..04`, `GAP-BYPASS-01/04`, and empirical frictions `F9..F11`. | `RESOLVED` |
| 2. Units & Bounds | `7` `.rs` files (`<= 7` blast radius); every module `<= 2,500` prod LOC; `--jit-lessons` `limit` in `[1, 5]`; `0` new deps. | `RESOLVED` |
| 3. Failure Behavior (IF) | Duplicate AST rule -> `[PROMOTE_POLICY_DUPLICATE_RULE]`; bad JIT path/limit -> `Err`; unset offload mode with workflow present -> `[MUTATION_OFFLOAD_MODE_UNSET]`; `Command::new().output().ok()` -> `AST_FAIL_OPEN_SUBPROCESS`. | `RESOLVED` |
| 4. Auth / Risk Boundary | Zero weakening of existing tests, Vault signing, Red Line #1/#2, or MakerChecker gates; `contains("mock")` prod bypass closed permanently. | `RESOLVED` |
| 5. Cross-Domain Impact | Pure `D:\harness-flow` changes (`+0` LOC in `D:\nautilus-rust-v2`); ships in single consolidated `NRH-2.0.13` release after `WT-80`. | `RESOLVED` |

## Acceptance Criteria
- **AC-WT78B-01**: Unit tests cover positive + negative cases for `REQ-WT78B-01`..`REQ-WT78B-07` (`mock` prod file caught by scanners, `Command::new().output().ok()` caught, duplicate AST rule rejected, `--jit-lessons` path ranking & invalid path/limit fail-closed, `defect_and_bug_registry.json` allowed in attestation commit, unset offload mode blocked when workflow present, `success` GHA run preferred over `cancelled`).
- **AC-BEHAVIOR-WT78B**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `harness-rust.cmd --sync --verify` exit `0`.
