# TRACE_WT48 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Scoped `WT-48` strictly to Wave 1 (pure internal SSOT normalization and `L3_DB_SCHEMA` / `L5_FAIL_CLOSED` hardening), deferring `vault_crypto.rs` cryptographic migration to `WT-49` and legacy Python + CI Job 2/3 removal to `WT-50` per Owner authorization.
- Aligned `sql/01_harness_os_services_live_schema.sql` and `sql/02_harness_master_schema.sql` idempotently (`CREATE TABLE IF NOT EXISTS` + `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`) so `learning_attribution_ledger_lesson_id_fkey` remains intact on fresh DB replay while guaranteeing canonical `harness.lessons_learned` columns.
- Hardened `pg_store::build_sync_worktree_card_sql` to explicitly strip cleared (`None`) JSONB proof keys (`- 'key'`) before `||` merge, filtered `export_ledger_to_markdown` with `AND validity_state = 'VALID'`, unified `risk_lane` to `'standard'`, and upgraded `runtime_gates` DBTest live table canary to PL/pgSQL `COUNT(*) >= expected` inside rollback transaction.
- Eliminated silent error swallowing in `lifecycle.rs` (`--audit-quality`, `run_prepare_wt`, `run_pipeline`, `audit_trace_honesty_for_worktree`, `run_complete_seal`, `handle_log_defect`), switched `learning_release::sync_lessons_and_handover_from_trace` to additive-only union using `HARNESS_OS_LESSONS_LEDGER.md` on `harness-flow`, and stripped Windows verbatim `\\?\` prefix in `config::normalize_path_key`.
- Removed stale duplicate SSOT files (`configs/runtime/runtime_registry.json`, `harness/config/repository_harness_core.yaml`, `scripts/sync_harness_to_target.py`), hardened `harness-rust.cmd` fail-closed lookup, excluded frozen `nautilus-v2` from `pre_tool_guard.ps1` `$ManagedRoots`, unified Always-On ceiling (`6,500`) and compaction ceiling (`200K`), and enforced `/` boundary matching in `quality_audit::matches_allowed_path_boundary`.

## [DEFECTS_AND_BUGS_FIXED]
- Fixed `L3_DB_SCHEMA` conflict where `sql/01` legacy `harness.lessons_learned` shadowed `sql/02` canonical DDL and `task_execution_ledger.risk_lane` defaulted to `'normal'` instead of `'standard'`.
- Fixed stale JSONB proof retention in `pg_store.rs:836` (`||` merge never clearing `None` fields) and `SUPERSEDED` lesson leakage in `export_ledger_to_markdown`.
- Fixed 0-row false pass in `runtime_gates.rs` DBTest canary and silent stderr swallowing in `PgExecutor::exec_rollback_batch`.
- Fixed silent fail-open fallbacks in `lifecycle.rs` (`load_cards().unwrap_or_default()`, corrupt `lifecycle_state` -> `Uninitialized`, skipped `audit_trace_honesty`, non-atomic `run_complete_seal`, asymmetric defect registry path) and corrupt-JSON defect wipe in `load_defect_registry`.
- Fixed worktree-overwrites-main ledger clobber in `learning_release.rs` and Windows `\\?\` path key mismatch in `config.rs`.
- Fixed `pre_tool_guard.ps1` allowing `nautilus-v2` into `$ManagedRoots`, `quality_audit.rs` prefix collision in `allowed_paths`, `harness-rust.cmd` stale `NRH-1.2.1` fallback, and typo/stale `@q2_coupling` in `archify_html_compiler.rs`.
- Resolved `GRAPH_INDEX_STALE`, `BLAST_RADIUS_EXCEEDED_NO_IMPACT_ANALYSIS` (added `## Impact Analysis` to `PLAN_WT48`), and `ACCOUNTABILITY_FOOTER_INCOMPLETE` (`SKIPPED` / `UNCHECKED` / `RISKS`) raised during quality & pre-sign audits.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Refreshed CodeGraph (`0494b61`) and Graphify (`0494b616`) before `G-4 IMPLEMENT` (`--preflight-wt WT-48` PASS).
- Delegated broad 6-Pillar × 5-ICD × 4-Question forensic scans to 2 parallel `research(Model="flash")` subagents; batched targeted edits and verification commands.

## [FRICTION_TAGS]
- `PREFLIGHT_GRAPH_STALE`: Resolved immediately by running `codegraph sync` + `graphify update .` after upstream rule-cleanup commits (`2754354`, `0494b61`).

## [LESSON_CANDIDATES]
- **Rule (`HL-048`) [HARNESS_OS]**: Never merge optional JSONB proof fields with shallow `||` alone (`COALESCE(col, '{}') || EXCLUDED.col`); always strip managed keys (`- 'key'`) before `||` so revoked/`None` proofs cannot linger in PostgreSQL SSOT.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-48
- Lifecycle: READY_FOR_OWNER_SIGN
- SKIPPED: `vault_crypto.rs` cryptographic key/MAC migration (deferred to Wave 2 `WT-49`); legacy Python directory deletion & CI Jobs 2/3 removal (deferred to Wave 3 `WT-50`) per Owner authorization.
- UNCHECKED: Remote GitHub Actions push/PR CI run (awaiting Owner signoff and merge/push to trigger remote CI parity in Pass 2).
- RISKS: `NRH-1.5.5` binary on disk remains unchanged until Owner explicitly authorizes release binary packaging (`--build-release-binary`) in a separate step; `handle_log_defect` falls back to `repo_root` if `load_cards()` fails while `run_complete_seal` merges defects from both worktree and `main_root`.
