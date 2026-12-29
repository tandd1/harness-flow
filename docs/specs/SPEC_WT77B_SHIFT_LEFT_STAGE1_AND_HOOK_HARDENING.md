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

- **Plan**: [`PLAN_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md`](../plans/PLAN_WT77B_SHIFT_LEFT_STAGE1_AND_HOOK_HARDENING.md) | **Base**: `c517ae8` (post-`WT-77A`).
- **Scope**: `7` Rust files (`<= 7` blast radius), `1` SQL view, `2` PowerShell hooks, `7` `.agents/rules/*.md` (`8 <= 15` governed `.rs/.sql/.json/.toml` files), `0` new crates, `0` `unsafe`, `0` breaking public signatures.

## 1. Problem Statement (Empirical Telemetry)

Measured `WT-70..WT-77A` telemetry (`docs/reports/rule_graduation_candidates.json`: `237–241` defects, `left_catch_ratio = 0.0%–1.7%`, `mean_detection_stage = 3.84–4.0`) and the hook/rule governance audit surfaced 7 gaps:
1. **Late Stage 2/3 budget failures**: `C3_BUNDLE_PROD_TRUNCATED` (`120KB`) and `task_contract.json > 6KB` truncation are caught only after commit/push/CI instead of Stage 1 (`< 2s`).
2. **Late hot-policy enforcement**: `configs/gates/harness_invariants.json` runs only in Stage 2 Layer 3 (after clippy, tests, and CI mutation) instead of Stage 1 pre-commit.
3. **Expensive CI mutation before C3**: `--run-c3-review` requires `--audit-quality` first, forcing an 8–10 min CI 6-shard mutation cycle BEFORE fast (`~1 min`) C3 logic review catches P1 defects.
4. **Broken HSM8 view query**: `--reconcile-main` fails on `harness.v_hsm8_stale_lesson_candidates` because `architecture_db_sync.rs` filters `WHERE project_id IN (...)` while `sql/08_unified_living_architecture_ssot.sql` exposes only `lesson_project_id` and `node_project_id`.
5. **Fail-open hook edge cases & Stop timeout drift**: `pre_tool_guard.ps1` and `post_tool_lint.ps1` lack outer `try/catch` guards; `pre_tool_guard.ps1` `git commit -n` regex matches across `;` (`git commit -m "ok"; rg -n ...`); downstream `.agents/hooks.json` still carries Stop `timeout = 2` instead of `10`.
6. **Silent-Drop on `7/7` `.agents/rules/*.md`**: All 7 rule files in `D:\harness-flow\.agents\rules\*.md` lack YAML frontmatter `---` (`trigger: always_on` / `model_decision`).
7. **No Stage 1 Silent-Drop gate**: `--verify` and `--verify-halt-gates` do not reject `.agents/rules/*.md` missing valid YAML frontmatter or using invalid `trigger:` values.

## 2. Requirements (Fail-Closed & Backward-Compatible)

### REQ-WT77B-01: Stage 1 C3 120KB Bundle & `task_contract.json <= 6KB` Guard (`< 2s`)
- **WHEN** `quality_audit::verify_candidate_diff_and_halt_gates` runs in a repo with `task_contract.json`, **THE SYSTEM SHALL** fail closed if `task_contract.json` exceeds `6144` bytes (`STAGE 1 - CONTRACT SIZE EXCEEDED`).
- **WHEN** `task_contract.json` declares a valid `WT-*` `task_id` and a git diff exists, **THE SYSTEM SHALL** invoke `c3_evaluator::build_clean_c3_context_bundle` + `telemetry_soak_gate::verify_c3_bundle_not_prod_truncated` in Stage 1 and fail closed (`STAGE 1 - C3 BUNDLE PROD TRUNCATED`) if any production diff is clipped.

### REQ-WT77B-02: Stage 1 `harness_invariants.json` Hot-Policy Gate (`< 1s`)
- **WHEN** `configs/gates/harness_invariants.json` exists, **THE SYSTEM SHALL** load and evaluate it inside `quality_audit::verify_candidate_diff_and_halt_gates` (Stage 1) and halt immediately on any `FindingSeverity::Blocked` violation without requiring binary recompilation for new hot-policy rules.

### REQ-WT77B-03: Fast Pre-C3 Audit Mode (`--pre-c3-fast`) Before CI 6-Shard Mutation
- **THE SYSTEM SHALL** support `--audit-quality <WT-ID> --pre-c3-fast` delegating through `quality_audit::execute_quality_audit_with_mode(..., pre_c3_fast: true)` (preserving `execute_quality_audit_detailed` with `pre_c3_fast = false`) and `git_worktree::run_layer3_rust_checks_dedup(..., skip_mutation_for_pre_c3: bool)`.
- **WHEN** `pre_c3_fast == true`, **THE SYSTEM SHALL** run all Layer 1..4 checks (safety, ACs, frozen-test hash integrity, clippy, tests, invariants, AST, C3 bundle, graph, rules, scope/blast), skip ONLY `run_diff_mutation_gate`, emit `MUTATION_DEFERRED_FOR_PRE_C3_FAST`, emit terminal verdict `"PRE_C3_FAST_PASSED"` (when `blocked == 0 && unverified == 0 && verified > 0`), NEVER emit `"ACCEPTED"`, and NEVER persist `verified_audit_reuse_<wt>.json`.
- **THE SYSTEM SHALL** allow `c3_evaluator::verify_c3_preconditions_before_invocation` to accept `"PRE_C3_FAST_PASSED"` (with `blocked == 0`, `unverified == 0`, `verified > 0`, and matching `HEAD^{tree}`) while keeping `--close-prepare` and `--complete-seal` strictly full-mutation fail-closed (`pre_c3_fast = false`).

### REQ-WT77B-04: Fix `harness.v_hsm8_stale_lesson_candidates` Missing `project_id`
- **THE SYSTEM SHALL** append `n.project_id AS project_id` as the trailing column of `CREATE OR REPLACE VIEW harness.v_hsm8_stale_lesson_candidates` in `sql/08_unified_living_architecture_ssot.sql` (preserving column order for idempotent `CREATE OR REPLACE VIEW`).
- **THE SYSTEM SHALL** update `architecture_db_sync::build_hsm8_tombstone_stale_query_sql` to filter `WHERE node_project_id = {proj_sql} AND lesson_project_id IN ({proj_sql}, 'shared')` and verify execution of both `project_id` and the query inside the live PostgreSQL `:5442` transactional canary (`BEGIN ... ROLLBACK`).

### REQ-WT77B-05: Fail-Closed Hooks, Scoped `git commit -n` Regex & Stop Timeout `10`s Sync
- **THE SYSTEM SHALL** wrap `.agents/hooks/pre_tool_guard.ps1` main execution in an outer `try { ... } catch { Exit-GuardDeny -Code "GUARD_INTERNAL_ERROR" ... }` preserving JSON fail-closed denial.
- **THE SYSTEM SHALL** restrict `git commit -n` / `--no-verify` detection in `pre_tool_guard.ps1` to single shell segments (`[^;\r\n|&]*`) so `git commit -m "ok"; rg -n foo` passes while `git commit -n` and `git commit -m "x" -n; echo y` remain denied.
- **THE SYSTEM SHALL** wrap `.agents/hooks/post_tool_lint.ps1` main execution in an outer `try { ... } catch { ... }` emitting sanitized fail-safe output via `Sanitize-HookMessage`.
- **THE SYSTEM SHALL** update `learning_release::sync_governance_to_all_projects` to normalize existing downstream `.agents/hooks.json` `Stop` hook `timeout` to `10` seconds (`>= 10`).

### REQ-WT77B-06: Fix Silent-Drop on `7/7` `D:\harness-flow\.agents\rules\*.md`
- **THE SYSTEM SHALL** add valid YAML frontmatter (`---`, `trigger: always_on` / `model_decision`, `description:`) to all 7 rule files in `.agents/rules/*.md` while keeping Always-On estimated tokens `<= 3,500`. (Owner applies frontmatter directly to the 2 immutable files `credential-safety.md` and `ssot-and-atlas-governance.md` inside the worktree.)

### REQ-WT77B-07: Stage 1 Silent-Drop Rule Gate (`< 100ms`) in `--verify` & `--verify-halt-gates`
- **THE SYSTEM SHALL** implement deterministic `doct_scanner::validate_rule_frontmatter(rel_path, content)` requiring leading `--- ... ---` YAML frontmatter, strict `trigger:` allowlist (`always_on`, `model_decision`, `glob`, `manual`), non-empty `description:` for `model_decision`, and non-empty `globs:` for `glob`.
- **THE SYSTEM SHALL** enforce `validate_rule_frontmatter` over all `.agents/rules/*.md` in BOTH `doct_scanner::audit_context_and_skill_taxonomy` (`--verify`) AND `quality_audit::verify_candidate_diff_and_halt_gates` (`--verify-halt-gates` / pre-commit), failing closed with `[RULE_SILENT_DROP_FRONTMATTER_INVALID]`.

## [ASSUMPTIONS_AND_OPEN_QUESTIONS]

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner-authorized (`2026-12-29`) 4-step unified `NRH-2.0.12` roadmap combining Shift-Left `WT-77B` with 3 hook/rule hardening items. | `RESOLVED` |
| **2. Units & Bounds** | `7 <= 7` `.rs` files; `8 <= 15` governed `.rs/.sql/.json/.toml` files; `task_contract.json <= 6144 B`; C3 bundle `<= 120 KB`; Always-On `<= 3500` target (`4000` hard); Stop `timeout = 10s`. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Unhandled hook exceptions fail closed (`GUARD_INTERNAL_ERROR`); missing/invalid rule frontmatter fails closed (`RULE_SILENT_DROP_FRONTMATTER_INVALID`); `PRE_C3_FAST_PASSED` never persists `audit_reuse` and never satisfies `--close-prepare`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | Zero weakening of MakerChecker, full CI mutation before seal, Red Line #1/#2, Owner Ed25519 Vault signing, or Remote CI. Owner directly edits the 2 immutable `.agents/rules/*.md` files. | `RESOLVED` |
| **5. Cross-Domain Impact** | Bundled into single `NRH-2.0.12` release auto-syncing binary, fail-closed hooks, `maker_checker_policy.md` frontmatter, and Stop `timeout = 10` to `D:\nautilus-rust-v2`. | `RESOLVED` |

## 4. Acceptance Criteria

1. **AC-WT77B-01**: `quality_audit` tests verify Stage 1 fails closed on `task_contract.json > 6144 B`, C3 prod truncation, `harness_invariants.json` violations, and missing/invalid `.agents/rules/*.md` frontmatter.
2. **AC-WT77B-02**: `c3_evaluator` + `quality_audit` tests verify `--pre-c3-fast` emits `PRE_C3_FAST_PASSED` (never `ACCEPTED`, never persists `audit_reuse`), unlocks `verify_c3_preconditions_before_invocation`, and full `--close-prepare` still enforces mutation.
3. **AC-WT77B-03**: `architecture_db_sync` live Postgres `:5442` canary executes `build_hsm8_tombstone_stale_query_sql` and selects `project_id` from `harness.v_hsm8_stale_lesson_candidates` inside `BEGIN ... ROLLBACK`.
4. **AC-WT77B-04**: `doct_scanner` + `lifecycle` + `learning_release` tests verify `validate_rule_frontmatter` (all 4 valid triggers + missing/bad trigger/missing description/missing globs), `pre_tool_guard.ps1` outer fail-closed catch & scoped `git commit -n` regex, `post_tool_lint.ps1` outer catch, and downstream `.agents/hooks.json` Stop `timeout = 10` sync.
5. **AC-BEHAVIOR-WT77B**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, and `--sync --verify` all exit `0`.
