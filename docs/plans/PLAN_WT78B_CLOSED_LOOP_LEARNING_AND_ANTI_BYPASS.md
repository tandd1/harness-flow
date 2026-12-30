---
id: PLAN_WT78B_CLOSED_LOOP_LEARNING_AND_ANTI_BYPASS
spec: SPEC_WT78B_CLOSED_LOOP_LEARNING_AND_ANTI_BYPASS
milestone: WT-78B
status: IN_PROGRESS
created_at: 2026-12-30
updated_at: 2026-12-30
---

# PLAN_WT78B — Closed-Loop Learning (`GAP-LL-01..04`), Anti-Bypass (`GAP-BYPASS-01/04`) & Frictions (`F9..F11`)

Spec: [`SPEC_WT78B`](../specs/SPEC_WT78B_CLOSED_LOOP_LEARNING_AND_ANTI_BYPASS.md)

## Execution Steps
1. **Provision & Pre-Flight**: Run `--prepare-wt WT-78B --no-db-test --risk-lane high_risk` and `--preflight-wt WT-78B` on `wt78B-closed-loop-learning-and-anti-bypass` (`8717610`).
2. **Closed-Loop Learning (`REQ-WT78B-01..03`)**:
   - `quality_audit.rs`: Backfill `detected_stage`/`root_cause_bucket` across all `wt_id` entries in `sync_audit_defects_to_registry` and sync rows to PostgreSQL via `build_sync_defect_registry_sql`.
   - `ast_policy_gate.rs`: Add duplicate `id`/normalized `pattern` rejection (`[PROMOTE_POLICY_DUPLICATE_RULE]`) and atomic publish-then-single-TX PG linked-lesson graduation with rollback (`build_atomic_graduate_lessons_sql` + `publish_promoted_rule_with_evictor`) in `handle_promote_policy_cli`; implement `select_module_scoped_jit_lessons` & `handle_jit_lessons_for_path_cli` (`1..=5`, `VALID`-only, strict 3-tier anchor filter).
   - `lifecycle.rs`: Wire `--jit-lessons <path> [--limit N]` CLI flag into `try_handle_fast_cli_command` (`main.rs:91,153`).
3. **Anti-Bypass & Stage 1 Fail-Open Hardening (`REQ-WT78B-04..05`)**:
   - `runtime_gates.rs`, `quality_audit.rs`, `semantic_gates.rs`: Remove `contains("mock")` from all 9 production file skip checks.
   - `semantic_gates.rs`: Extend `audit_ast_fail_open_on_safety_domain` to detect `.unwrap_or_else(...)` on widened `SAFETY_KEYWORDS`, `.ok().unwrap_or*` chains, and `Command::new(...).output().ok()` / `.status().ok()` (`AST_FAIL_OPEN_SUBPROCESS`).
4. **Empirical Frictions `F9` & `F10` (`REQ-WT78B-06..07`)**:
   - `git_worktree.rs`: Add `"docs/reports/defect_and_bug_registry.json"` to `is_permitted_attestation_commit_file`.
   - `mutation_offload_gate.rs`: Fail closed (`[MUTATION_OFFLOAD_MODE_UNSET]`) when workflow file exists and `HARNESS_MUTATION_OFFLOAD` is unset on non-empty `touched_rs`; prefer completed `success` / non-`cancelled` run in `parse_matching_gh_run`.
5. **Comprehensive Negative + Positive Unit Tests & Self-Audit**:
   - Add targeted unit tests for all 7 REQs; verify every modified `.rs` stays `<= 2,500` prod LOC (`test_t7_structural_anti_debt_line_ceilings_and_workspace_lints`).
   - Run mandatory pre-C3 fail-closed diff audit (`git diff | rg "\.ok\(\)|unwrap_or|if let Ok|from_utf8_lossy"`) so C3 passes in Round #1.
6. **Verify, C3, GHA Offload & Seal**:
   - Run `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, rebuild `graphify-out`, `--audit-quality WT-78B --pre-c3-fast`.
   - Run `--run-c3-review WT-78B --provider codex` -> commit attestation + `defect_and_bug_registry.json` -> push branch for GHA mutation offload -> `--audit-quality WT-78B` (`HARNESS_MUTATION_OFFLOAD=github_actions`) -> `--close-prepare WT-78B` -> present `\vault\sign WT-78B`.
