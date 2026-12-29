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

# SPEC_WT77B — Shift-Left Stage 1, Pre-C3 Fast, HSM8 & Hooks
Plan: [`PLAN_WT77B`](../plans/PLAN_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md) | Base: `c517ae8` | `7` `.rs`, `1` `.sql`, `2` hooks, `7` rules (`0` deps/`unsafe`).

## Requirements
- **REQ-WT77B-01**: Stage 1 halts on contract `>6144B` (`STAGE1_CONTRACT_SIZE_EXCEEDED`), blank/bad `WT-*` (`STAGE1_INVALID_WT_ID`), C3 120KB cap + fail-closed `git diff` (`.git` dir/file).
- **REQ-WT77B-02**: Stage 1 enforces `harness_invariants.json` (`Blocked`->halt).
- **REQ-WT77B-03**: `--audit-quality <WT-ID> --pre-c3-fast` skips mutation (`MUTATION_DEFERRED_FOR_PRE_C3_FAST`), emits `PRE_C3_FAST_PASSED` (`verified>0`), never `ACCEPTED`/`audit_reuse`; close/seal require full `ACCEPTED`.
- **REQ-WT77B-04**: Append `n.project_id AS project_id` to `v_hsm8_stale_lesson_candidates` (keeping `lesson_project_id`/`node_project_id`), filter both in `build_hsm8_tombstone_stale_query_sql`, verify in PG `:5442` rollback.
- **REQ-WT77B-05**: Fail-closed `try/catch` in `pre_tool_guard.ps1` (`GUARD_INTERNAL_ERROR`) & `post_tool_lint.ps1`; scope `git commit -n` (`[^;\r\n|&]*`); sync Stop `timeout>=10` (fail closed on missing/invalid `timeout` or Stop schema).
- **REQ-WT77B-06/07**: Frontmatter on `7/7` rules (`Always-On<=3500` tok) + strict zero-dep YAML frontmatter subset `validate_rule_frontmatter` (whitelisted keys, quoted/plain scalars, inline `#` comments, flow/block `globs`, no tabs/unsupported YAML) & `audit_rules_frontmatter_silent_drop` in `--verify` & Stage 1.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]
| Axis | Declaration | Status |
| :--- | :--- | :---: |
| 1.Origin | Owner `NRH-2.0.12`. | `RESOLVED` |
| 2.Bounds | `7` `.rs`; `<=6144B`; `<=120KB`; `<=3500` tok; Stop `10s`. | `RESOLVED` |
| 3.Fail | Hooks->`GUARD_INTERNAL_ERROR`; rules->`RULE_SILENT_DROP_*`; fast!=seal. | `RESOLVED` |
| 4.Auth | Zero weakening of MakerChecker/mutation/Red Lines/Vault/CI. | `RESOLVED` |
| 5.Sync | `NRH-2.0.12` syncs binary, hooks, `maker_checker_policy.md`, Stop `10s`. | `RESOLVED` |

## ACs
- **AC-WT77B-01..04**: Stage 1, `--pre-c3-fast`, PG `:5442`, strict zero-dep YAML frontmatter subset, hooks, fail-closed Stop `10s`.
- **AC-BEHAVIOR-WT77B**: `fmt`, `clippy -D warnings`, `nextest`, `--sync --verify` exit `0`.
