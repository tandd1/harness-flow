---
id: SPEC_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-77B
status: READY_FOR_WT77B
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/architecture_db_sync.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - sql/08_unified_living_architecture_ssot.sql
  - .agents/hooks/pre_tool_guard.ps1
  - .agents/hooks/post_tool_lint.ps1
  - .agents/rules/anti-patchwork-and-symmetry.md
  - .agents/rules/credential-safety.md
  - .agents/rules/graphify.md
  - .agents/rules/living-architecture-doct.md
  - .agents/rules/maker_checker_policy.md
  - .agents/rules/ssot-and-atlas-governance.md
  - .agents/rules/token-efficiency.md
  - docs/specs/SPEC_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md
  - docs/plans/PLAN_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md
  - docs/traces/TRACE_WT77B.md
created_at: 2026-12-29
updated_at: 2026-12-29
commit_binding: c517ae8
---

# SPEC_WT77B — Shift-Left Stage 1 Gates, Pre-Mutation Fast C3, HSM8 View Fix & Fail-Closed Hooks

- **Plan**: [`PLAN_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md`](../plans/PLAN_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md) | **Base**: `c517ae8`.
- **Scope**: `7` `.rs` (`<= 7`), `1` `.sql`, `2` hooks, `7` `.agents/rules/*.md`, `0` new crates, `0` `unsafe`, `0` breaking public signatures.

## 1. Problem Statement
Measured `WT-70..WT-77A` telemetry (`left_catch_ratio <= 1.7%`, `mean_detection_stage >= 3.84`) and hook/rule audit surfaced 7 gaps: late `C3 120KB` & `task_contract.json > 6KB` failures, late `harness_invariants.json` checks, slow CI 6-shard mutation before fast C3 review, broken `harness.v_hsm8_stale_lesson_candidates` `project_id` query, fail-open hook exceptions / greedy `git commit -n` regex / downstream Stop `timeout = 2`, missing YAML frontmatter on `7/7` `.agents/rules/*.md`, and no Stage 1 Silent-Drop gate.

## 2. Requirements (Fail-Closed & Backward-Compatible)

- **REQ-WT77B-01 (Stage 1 C3 120KB & Contract `<= 6144 B`)**: Inside `verify_candidate_diff_and_halt_gates`, fail closed if `task_contract.json > 6144` bytes (`STAGE1_CONTRACT_SIZE_EXCEEDED`), reject malformed `WT-*` IDs (`STAGE1_INVALID_WT_ID`), and in Git workspaces (`.git` dir or `.git` worktree file) run `build_clean_c3_context_bundle` + `verify_c3_bundle_not_prod_truncated` + live `git diff <merge_base>` prod cap (`C3_BUNDLE_PROD_TRUNCATED`).
- **REQ-WT77B-02 (Stage 1 `harness_invariants.json`)**: Load & evaluate `configs/gates/harness_invariants.json` in Stage 1 (`verify_candidate_diff_and_halt_gates`) and halt immediately on any `Blocked` finding without binary recompilation.
- **REQ-WT77B-03 (Pre-C3 Fast Mode `--pre-c3-fast`)**: Add `--audit-quality <WT-ID> --pre-c3-fast` via single core `execute_quality_audit_with_mode(..., pre_c3_fast)` (preserving `execute_quality_audit_detailed`). Runs Layers 1..4, skips only `run_diff_mutation_gate`, emits `MUTATION_DEFERRED_FOR_PRE_C3_FAST` and `"PRE_C3_FAST_PASSED"` (when `blocked == 0 && unverified == 0 && verified > 0`), NEVER emits `"ACCEPTED"`, NEVER persists `verified_audit_reuse`. `verify_c3_preconditions_before_invocation` accepts `"PRE_C3_FAST_PASSED"` (with `verified > 0`, `blocked == 0`, `unverified == 0`, matching `HEAD^{tree}`), while `--close-prepare`/`--complete-seal` strictly require full mutation `ACCEPTED`.
- **REQ-WT77B-04 (HSM8 View `project_id`)**: Append trailing `n.project_id AS project_id` to `harness.v_hsm8_stale_lesson_candidates` (`sql/08_unified_living_architecture_ssot.sql`), filter `WHERE node_project_id = {proj_sql} AND lesson_project_id IN ({proj_sql}, 'shared')` in `build_hsm8_tombstone_stale_query_sql`, and execute both the generated query and `project_id` select inside live Postgres `:5442` `BEGIN ... ROLLBACK` canary.
- **REQ-WT77B-05 (Fail-Closed Hooks & Stop Timeout `10`s)**: Wrap `pre_tool_guard.ps1` in outer `try/catch` calling secret-sanitized bounded `Exit-GuardDeny -Code "GUARD_INTERNAL_ERROR"`; scope `git commit -n` regex to `[^;\r\n|&]*`; wrap `post_tool_lint.ps1` in sanitized outer `try/catch`; normalize downstream `.agents/hooks.json` `Stop` `timeout >= 10` during `sync_governance_to_all_projects`.
- **REQ-WT77B-06 (Rule Frontmatter `7/7`)**: Add canonical YAML frontmatter (`---`, `trigger: always_on|model_decision`) to all `7/7` `.agents/rules/*.md` (`Always-On <= 3500` tokens; Owner edits 2 immutable files).
- **REQ-WT77B-07 (Stage 1 Silent-Drop Gate `< 100ms`)**: Implement `validate_rule_frontmatter` (`--- ... ---`, `trigger` in `always_on|model_decision|glob|manual`, non-empty `description` for `model_decision`, non-empty `globs` for `glob`) and `audit_rules_frontmatter_silent_drop` (fail closed with `RULE_SILENT_DROP_SCAN_ERROR` when governed `.agents` exists without readable `.agents/rules`), wired into both `--verify` and `--verify-halt-gates`.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner-authorized (`2026-12-29`) 4-step unified `NRH-2.0.12` roadmap. | `RESOLVED` |
| **2. Bounds** | `7 <= 7` `.rs`; contract `<= 6144 B`; C3 `<= 120 KB`; Always-On `<= 3500` tok; Stop `timeout = 10s`. | `RESOLVED` |
| **3. Failure (`IF`)** | Hook catch -> sanitized `GUARD_INTERNAL_ERROR`; bad/missing governed rules -> `RULE_SILENT_DROP_*`; `PRE_C3_FAST_PASSED` never persists `audit_reuse` or unlocks `--close-prepare`. | `RESOLVED` |
| **4. Auth Boundary** | Zero weakening of MakerChecker, full CI mutation before seal, Red Line #1/#2, Vault signing, or Remote CI. | `RESOLVED` |
| **5. Cross-Domain** | Bundled into `NRH-2.0.12` auto-syncing binary, hooks, `maker_checker_policy.md`, and Stop `timeout = 10` to `D:\nautilus-rust-v2`. | `RESOLVED` |

## 4. Acceptance Criteria
1. **AC-WT77B-01**: Stage 1 tests fail closed on contract `> 6144 B`, C3 prod truncation (both `.git` dir and linked `.git` file), `harness_invariants.json` violations, and missing/invalid governed `.agents/rules/*.md`.
2. **AC-WT77B-02**: `c3_evaluator` + `quality_audit` tests prove `--pre-c3-fast` emits `PRE_C3_FAST_PASSED`, rejects `verified_count == 0`, never persists `audit_reuse`, and `--close-prepare` enforces full mutation.
3. **AC-WT77B-03**: `architecture_db_sync` live Postgres `:5442` canary executes `build_hsm8_tombstone_stale_query_sql` and selects `project_id` inside `BEGIN ... ROLLBACK`.
4. **AC-WT77B-04**: `doct_scanner` + `git_worktree` + `learning_release` tests verify `validate_rule_frontmatter`, governed missing `.agents/rules` fail-closed on `--verify` & Stage 1, fail-closed sanitized hooks, scoped `git commit -n` regex, and downstream Stop `timeout = 10` sync.
5. **AC-BEHAVIOR-WT77B**: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `--sync --verify` all exit `0`.
