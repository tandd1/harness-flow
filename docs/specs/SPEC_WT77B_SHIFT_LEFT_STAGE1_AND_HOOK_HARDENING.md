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

# SPEC_WT77B — Shift-Left Stage 1, Pre-C3 Fast, HSM8 View & Fail-Closed Hooks
Plan: [`PLAN_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md`](../plans/PLAN_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md) | Base: `c517ae8` | Scope: `7` `.rs`, `1` `.sql`, `2` hooks, `7` rules (`0` deps, `0` `unsafe`).

## 1. Problem & Requirements
Telemetry (`left_catch_ratio <= 1.7%`) and hook/rule audits surfaced 7 gaps addressed fail-closed:
- **REQ-WT77B-01**: Stage 1 (`verify_candidate_diff_and_halt_gates`) halts on `task_contract.json > 6144 B` (`STAGE1_CONTRACT_SIZE_EXCEEDED`), missing/blank/invalid `WT-*` (`STAGE1_INVALID_WT_ID`), and in Git repos (`.git` dir/file) enforces `build_clean_c3_context_bundle` + `verify_c3_bundle_not_prod_truncated` + fail-closed live `git diff <merge_base>` prod cap (`C3_BUNDLE_PROD_TRUNCATED` / `STAGE1_GIT_DIFF_FAILED`).
- **REQ-WT77B-02**: Stage 1 evaluates `configs/gates/harness_invariants.json` and halts on any `Blocked` finding without recompiling.
- **REQ-WT77B-03**: `--audit-quality <WT-ID> --pre-c3-fast` (`execute_quality_audit_with_mode`, keeping `execute_quality_audit_detailed`) skips only `run_diff_mutation_gate` (`MUTATION_DEFERRED_FOR_PRE_C3_FAST`), emits `PRE_C3_FAST_PASSED` (`blocked==0 && unverified==0 && verified>0`), never emits `ACCEPTED` or `verified_audit_reuse`. C3 accepts `PRE_C3_FAST_PASSED` (`verified>0`, tree match); `--close-prepare`/`--complete-seal` require full mutation `ACCEPTED`.
- **REQ-WT77B-04**: Append `n.project_id AS project_id` to `harness.v_hsm8_stale_lesson_candidates` (keeping `lesson_project_id`, `node_project_id`), filter `node_project_id`/`lesson_project_id` in `build_hsm8_tombstone_stale_query_sql`, verify both in live PG `:5442` `BEGIN..ROLLBACK`.
- **REQ-WT77B-05**: Outer `try/catch` in `pre_tool_guard.ps1` -> sanitized bounded `Exit-GuardDeny -Code "GUARD_INTERNAL_ERROR"`; scope `git commit -n` to `[^;\r\n|&]*`; sanitized `try/catch` in `post_tool_lint.ps1`; sync downstream `.agents/hooks.json` `Stop` `timeout >= 10`.
- **REQ-WT77B-06**: Canonical YAML frontmatter (`---`, `trigger: always_on|model_decision`) on `7/7` `.agents/rules/*.md` (`Always-On <= 3500` tok).
- **REQ-WT77B-07**: `validate_rule_frontmatter` + `audit_rules_frontmatter_silent_drop` (fail closed `RULE_SILENT_DROP_SCAN_ERROR` when `.agents` lacks readable `.agents/rules`) wired into `--verify` and `--verify-halt-gates`.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1. Origin | Owner-authorized `NRH-2.0.12` roadmap. | `RESOLVED` |
| 2. Bounds | `7` `.rs`; contract `<= 6144 B`; C3 `<= 120 KB`; Always-On `<= 3500` tok; Stop `10s`. | `RESOLVED` |
| 3. Failure | Hook catch -> `GUARD_INTERNAL_ERROR`; rule errors -> `RULE_SILENT_DROP_*`; `PRE_C3_FAST_PASSED` never unlocks close/seal. | `RESOLVED` |
| 4. Auth | Zero weakening of MakerChecker, full CI mutation, Red Lines, Vault, Remote CI. | `RESOLVED` |
| 5. Sync | `NRH-2.0.12` syncs binary, hooks, `maker_checker_policy.md`, Stop `10s` to `D:\nautilus-rust-v2`. | `RESOLVED` |

## 4. Acceptance Criteria
1. **AC-WT77B-01**: Stage 1 fails closed on contract `> 6144 B`, missing/blank/bad `WT-*`, C3 truncation (`.git` dir/file + git diff error), `harness_invariants.json`, governed `.agents/rules`.
2. **AC-WT77B-02**: `--pre-c3-fast` emits `PRE_C3_FAST_PASSED`, rejects `verified==0`, skips `audit_reuse`; `--close-prepare` enforces full mutation.
3. **AC-WT77B-03**: Live PG `:5442` canary executes `build_hsm8_tombstone_stale_query_sql` + `project_id` in `BEGIN..ROLLBACK`.
4. **AC-WT77B-04**: Tests verify `validate_rule_frontmatter`, governed missing `.agents/rules`, sanitized hooks, scoped `git commit -n`, Stop `10s` sync.
5. **AC-BEHAVIOR-WT77B**: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo nextest run --workspace`, `--sync --verify` exit `0`.
