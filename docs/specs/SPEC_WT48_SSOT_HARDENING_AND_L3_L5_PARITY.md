---
wt_id: WT-48
status: APPROVED_FOR_EXECUTION
risk_lane: high_risk
target_files:
  - .agents/hooks/pre_tool_guard.ps1
  - .agents/rules/living-architecture-doct.md
  - .agents/rules/token-efficiency.md
  - harness-rust.cmd
  - configs/runtime/runtime_registry.json
  - harness/config/repository_harness_core.yaml
  - scripts/sync_harness_to_target.py
  - sql/01_harness_os_services_live_schema.sql
  - sql/02_harness_master_schema.sql
  - crates/nautilus-rust-harness/**
  - docs/**
---

# SPEC_WT48 — Pure Internal SSOT Normalization & L3/L5 Fail-Closed Hardening

## 1. Context & Problem Statement
A forensic 6-Pillar × 5-ICD × 4-Question audit on `D:\harness-flow` (`NRH-1.5.5` @ `0494b61`) identified internal SSOT splits, silent error swallowing (`L5_FAIL_CLOSED`), and SQL/Wire drift (`L3_DB_SCHEMA` / `L4_JSON_WIRE`) independent of `repository-harness`:
1. **`L3_DB_SCHEMA` Drift**:
   - `sql/01_harness_os_services_live_schema.sql` defines a legacy `harness.lessons_learned` schema that shadows `CREATE TABLE IF NOT EXISTS harness.lessons_learned` in `sql/02_harness_master_schema.sql`.
   - `pg_store::build_sync_worktree_card_sql` merges JSONB with `||` while omitting `None` fields, so cleared/revoked proofs (`pre_sign_tree_hash`, `preflight_spec_hash`, `owner_signed_tree_hash`, `sealed_head_sha`, `dbtest_proof`, `ci_proof`) remain permanently in PostgreSQL.
   - `pg_store::export_ledger_to_markdown` omits `AND validity_state = 'VALID'`, leaking `SUPERSEDED`/`DEPRECATED` lessons.
   - `pg_store::exec_rollback_batch` swallows stderr/missing `PGPASSWORD` and accepts 0-row `information_schema.tables` probes as long as `ROLLBACK` appears; `runtime_gates.rs` skips bidirectional SQL checks on `harness-flow`.
   - `task_execution_ledger.risk_lane` defaults/writes `"normal"` while `semantic_gates.rs` enforces `"standard"` / `"high_risk"`.
2. **`L5_FAIL_CLOSED` & State Atomicity Defects**:
   - `lifecycle.rs` (`--audit-quality`) swallows DB/state load errors via `store.load_cards().unwrap_or_default()`.
   - `lifecycle.rs` (`run_prepare_wt`, `run_pipeline`) silently downgrades corrupted `lifecycle_state` strings to `LifecycleState::Uninitialized`.
   - `lifecycle.rs` (`audit_trace_honesty_for_worktree`) silently skips trace honesty verification if `audit_findings_<wt>.json` or `TRACE_WT*.md` fails to read/parse.
   - `pg_store::load_defect_registry` silently returns `Vec::new()` on corrupt JSON, allowing `--log-defect` to wipe prior defects; `run_complete_seal` reads defects from `target_git_dir` while `--log-defect` writes under `repo_root`.
   - `run_complete_seal` marks `CLOSED_WITH_EVIDENCE` in DB before writing `settled_state_card_<wt>.json` and swallows ledger sync errors.
   - `learning_release::sync_lessons_and_handover_from_trace` overwrites `main_root` ledgers from stale worktrees and hardcodes `ENGINEERING_LESSONS_LEDGER.md` even for `harness-flow`.
   - `config.rs` (`normalize_path_key`) leaks Windows `\\?\` verbatim prefixes causing `is_worktree` mismatches.
3. **SSOT Constants, Hooks & Stale Duplicate Files**:
   - Stale duplicate files (`configs/runtime/runtime_registry.json` @ `NRH-1.2.1`, `harness/config/repository_harness_core.yaml` @ `harness-cli-v0.1.0`, `scripts/sync_harness_to_target.py`) contradict `harness/config/rust_runtime_registry.json` (`NRH-1.5.5`).
   - `harness-rust.cmd` silently falls back to `NRH-1.2.1` instead of failing closed when `rust_runtime_registry.json` is missing.
   - `.agents/hooks/pre_tool_guard.ps1` includes frozen read-only `D:/nautilus-v2` in `$ManagedRoots` and omits `configs/` from Pre-Flight receipt enforcement; `quality_audit.rs` `allowed_paths` glob matching lacks `/` boundary checks.
   - Always-On token ceiling (`6,500` vs `8,000`) and compaction threshold (`200K` vs `150K`) disagree across rules and Rust scanners; `archify_html_compiler.rs:7` contains a typo (`समय`) and stale `@q2_coupling`.

## 2. Requirements

### R1 — `L3_DB_SCHEMA` & `pg_store` SSOT Parity
- **R1.1**: Align `sql/01_harness_os_services_live_schema.sql` and `sql/02_harness_master_schema.sql` so `harness.lessons_learned` carries all canonical SSOT columns (`domain`, `project_id`, `summary`, `rule_text`, `lesson_tier`, `superseded_by`, `deprecation_reason`, `effectiveness_score`, `hit_count`) idempotently without breaking `learning_attribution_ledger_lesson_id_fkey`. Change `task_execution_ledger.risk_lane` default from `'normal'` to `'standard'` in `sql/02_harness_master_schema.sql` and `pg_store.rs`.
- **R1.2**: Update `pg_store::build_sync_worktree_card_sql` to explicitly strip cleared (`None`) keys from `settled_state_card`, `dbtest_canary_card`, and `ci_attestation_card` JSONB (`- 'key'`) before applying `||`, eliminating stale proof retention.
- **R1.3**: Filter `export_ledger_to_markdown` query with `AND validity_state = 'VALID'`.
- **R1.4**: Harden `PgExecutor::exec_rollback_batch` & `runtime_gates.rs` DBTest table verification so missing `PGPASSWORD` / `psql` errors are surfaced and `information_schema.tables` verification asserts actual table presence (`COUNT(*)`) rather than passing on 0 rows.

### R2 — `L5_FAIL_CLOSED` & Lifecycle Atomicity
- **R2.1**: Replace `store.load_cards().unwrap_or_default()` in `lifecycle.rs` (`--audit-quality`) with `?` propagation; fail closed when `parsed_lifecycle_state()` fails in `run_prepare_wt` and `run_pipeline`.
- **R2.2**: Record explicit audit errors in `audit_trace_honesty_for_worktree` when `audit_findings_<wt>.json` fails to parse or `TRACE_WT*.md` cannot be read.
- **R2.3**: Add fail-closed `try_load_defect_registry` (propagating parse/read errors on existing corrupt files) for `--log-defect` and unify defect registry path resolution so `run_complete_seal` and `--log-defect` read/write the same canonical location.
- **R2.4**: In `run_complete_seal`, write `settled_state_card_<wt>.json` before upserting `CLOSED_WITH_EVIDENCE` and avoid silently swallowing critical ledger sync errors on Postgres backend.
- **R2.5**: In `learning_release::sync_lessons_and_handover_from_trace`, select `HARNESS_OS_LESSONS_LEDGER.md` when `repo.is_harness_flow` (matching `pg_store.rs`), and perform additive-only row union across targets so an older worktree never clobbers newer lessons on `main_root`.
- **R2.6**: Strip Windows `\\?\` / `//?/` verbatim prefixes in `config::normalize_path_key` consistently.

### R3 — SSOT Constants, Hooks & Stale File Cleanup
- **R3.1**: Remove obsolete duplicate files: `configs/runtime/runtime_registry.json`, `harness/config/repository_harness_core.yaml`, and `scripts/sync_harness_to_target.py`.
- **R3.2**: Harden `harness-rust.cmd` to fail closed if `rust_runtime_registry.json` is missing or `latest_active_runtime` cannot be parsed (no `NRH-1.2.1` fallback).
- **R3.3**: Update `.agents/hooks/pre_tool_guard.ps1` to exclude frozen read-only `nautilus-v2` from `$ManagedRoots` (always hard-block writes) and include `configs/` in Pre-Flight receipt enforcement; harden `quality_audit.rs` `allowed_paths` `/**` boundary matching (`/` separator required).
- **R3.4**: Unify Always-On token ceiling (`6,500` tokens across `AGENTS.md` + `.agents/rules/*.md` in `doct_scanner.rs`, `learning_release.rs`, and `living-architecture-doct.md`), unify compaction threshold (`200K` in `token-efficiency.md` and `quality_audit.rs`), and fix the typo (`समय`) + `@q2_coupling` in `archify_html_compiler.rs`.

## 3. Non-Goals (Deferred to Wave 2 & Wave 3)
- `vault_crypto.rs` cryptographic key/MAC migration (`WT-49`).
- Physical deletion of legacy Python directories (`harness/src/`, `harness/tests/`, `tools/harness/`, `scripts/guards/`, `scripts/bin/`) and CI Jobs 2 & 3 (`WT-50`).
- Integration of `repository-harness` features (kept independent per Owner instruction).

## 4. Acceptance Criteria
1. `cargo fmt --all -- --check` exits `0`.
2. `cargo clippy --workspace --all-targets -- -D warnings` exits `0`.
3. `cargo test --workspace` exits `0` with new unit/regression tests covering R1.2, R1.3, R2.1–R2.6, R3.3, R3.4.
4. `D:\harness-flow\harness-rust.cmd --sync --verify` and `--audit-rules-entropy` pass with `0` violations and `0` legacy Python hits.
5. `D:\harness-flow\harness-rust.cmd --dbtest-verify WT-48` passes on PostgreSQL `:5442`.
6. `D:\harness-flow\harness-rust.cmd --audit-quality WT-48` and `--close-prepare WT-48` reach `🛑 [AWAITING_OWNER_APPROVAL]` cleanly.
