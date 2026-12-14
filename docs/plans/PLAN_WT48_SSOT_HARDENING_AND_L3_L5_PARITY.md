# PLAN_WT48 — Pure Internal SSOT Normalization & L3/L5 Fail-Closed Hardening

- **Worktree**: `WT-48` (`wt48-ssot-hardening-and-l3-l5-parity`)
- **Branch**: `feat/wt48-ssot-hardening-and-l3-l5-parity`
- **Risk Lane**: `high_risk` (modifies `crates/nautilus-rust-harness/**`, `sql/**`, `.agents/hooks/**`, `.agents/rules/**`)
- **Spec**: `docs/specs/SPEC_WT48_SSOT_HARDENING_AND_L3_L5_PARITY.md`

## Execution Phases

### Phase 1 — Worktree Provisioning & Pre-Flight (`G-1`)
1. Run `D:\harness-flow\harness-rust.cmd --prepare-wt WT-48 --risk-lane high_risk --repo-root D:\harness-flow`.
2. Sync `SPEC_WT48` and `PLAN_WT48` into `.worktrees/wt48-ssot-hardening-and-l3-l5-parity/docs/{specs,plans}/`.
3. Run `D:\harness-flow\harness-rust.cmd --preflight-wt WT-48 --repo-root D:\harness-flow\.worktrees\wt48-ssot-hardening-and-l3-l5-parity` to seal `preflight_receipt_wt48.json`.

### Phase 2 — `L3_DB_SCHEMA` & `pg_store` SSOT Parity (`R1`)
1. Align `sql/01_harness_os_services_live_schema.sql` and `sql/02_harness_master_schema.sql` (`harness.lessons_learned` canonical columns + `ADD COLUMN IF NOT EXISTS` guard + `task_execution_ledger.risk_lane` default `'standard'`).
2. Update `pg_store.rs`:
   - `build_sync_worktree_card_sql`: explicitly remove cleared `None` JSONB keys (`- 'key'`) before `||`.
   - `export_ledger_to_markdown`: add `AND validity_state = 'VALID'`.
   - `build_sync_task_execution_ledger_sql`: use `"standard"` instead of `"normal"`.
   - `exec_rollback_batch` & `runtime_gates.rs`: verify actual `information_schema.tables` row presence and propagate errors cleanly.

### Phase 3 — `L5_FAIL_CLOSED` & Lifecycle Atomicity (`R2`)
1. `lifecycle.rs`: remove `load_cards().unwrap_or_default()`, fail closed on corrupt `lifecycle_state`, fail closed in `audit_trace_honesty_for_worktree`, write `settled_state_card_<wt>.json` before DB seal upsert, unify defect registry path resolution.
2. `pg_store.rs`: add fail-closed `try_load_defect_registry` used by `--log-defect` so corrupt JSON never wipes prior defects.
3. `learning_release.rs`: fix ledger filename selection (`HARNESS_OS_LESSONS_LEDGER.md` vs `ENGINEERING_LESSONS_LEDGER.md`) and use additive-only row union in `sync_lessons_and_handover_from_trace`.
4. `config.rs`: strip Windows verbatim prefix (`\\?\` / `//?/`) in `normalize_path_key`.

### Phase 4 — SSOT Constants, Hooks & Stale Deletions (`R3`)
1. Delete `configs/runtime/runtime_registry.json`, `harness/config/repository_harness_core.yaml`, `scripts/sync_harness_to_target.py` inside the worktree.
2. Harden `harness-rust.cmd` (fail closed when `rust_runtime_registry.json` missing/invalid).
3. Harden `.agents/hooks/pre_tool_guard.ps1` (hard-block `nautilus-v2`, enforce Pre-Flight on `configs/`) and `quality_audit.rs` (`allowed_paths` `/` boundary + `200K` compaction ceiling).
4. Unify Always-On token ceiling (`6,500`) across `doct_scanner.rs`, `learning_release.rs`, and `.agents/rules/living-architecture-doct.md`; update `.agents/rules/token-efficiency.md` (`200K`); fix typo & `@q2_coupling` in `archify_html_compiler.rs`.

### Phase 5 — Verification, C3 Arbiter & Close-Prepare (`G-5..G-6`)
1. Add unit/regression tests covering every R1–R3 fix without mutating any pre-existing test assertions.
2. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
3. Run `harness-rust.cmd --sync --verify`, `--audit-rules-entropy`, `--dbtest-verify WT-48`.
4. Update `docs/traces/TRACE_WT48.md`, commit cleanly inside `WT-48`, run independent C3 Arbiter (`Model: "pro"`, `<= 3` turns) to generate `reviewer_attestation_wt48.json`.
5. Run `harness-rust.cmd --audit-quality WT-48` and `--close-prepare WT-48`, halt at `🛑 [AWAITING_OWNER_APPROVAL]`, and present `\vault\sign WT-48`.

## Impact Analysis
- **Blast Radius (`8` Rust source files under `crates/nautilus-rust-harness/src/`)**:
  1. `pg_store.rs`: Strips cleared `None` JSONB proof keys (`- 'key'`) before `||` merge, adds `AND validity_state = 'VALID'` to `export_ledger_to_markdown`, aligns `risk_lane` to `'standard'`, surfaces `exec_rollback_batch` errors, and introduces fail-closed `try_load_defect_registry`. Zero breaking signature changes to existing callers.
  2. `runtime_gates.rs`: Upgrades live `information_schema.tables` rollback canary to PL/pgSQL `COUNT(*) >= expected_table_cnt`. Downstream callers unaffected.
  3. `lifecycle.rs`: Propagates `load_cards()?` in `--audit-quality`, fails closed on corrupt `lifecycle_state` / `audit_findings` / `TRACE_WT*.md`, writes `settled_state_card_<wt>.json` before DB seal upsert, and unifies defect registry path resolution between `handle_log_defect` and `run_complete_seal`.
  4. `learning_release.rs`: Selects `HARNESS_OS_LESSONS_LEDGER.md` for `harness-flow`, extracts `HL-` and `L-` lesson codes, and switches intra-project ledger/handover sync to additive-only union (preserving newer rows on `main_root`).
  5. `config.rs`: Strips Windows verbatim `\\?\` / `//?/UNC/` prefixes in `normalize_path_key`.
  6. `quality_audit.rs`: Replaces prefix `starts_with` with boundary-safe `matches_allowed_path_boundary` and aligns watchdog compaction ceiling to `200_000` tokens (`140_000` recommendation threshold).
  7. `doct_scanner.rs`: Aligns `MAX_ALWAYS_ON_TOKENS` to `6500` matching `learning_release.rs`.
  8. `archify_html_compiler.rs`: Fixes `@q2_coupling` upstream (`doct_scanner.rs::run_doct_sync_and_verify`) and `@q3_bounds` typo (`thời gian biên dịch < 30ms`).
- **Verification**: All `89` workspace unit + E2E tests (`77` lib + `1` bin + `11` E2E), `cargo clippy --all-targets -- -D warnings`, `--verify`, `--audit-rules-entropy`, and `--dbtest-verify WT-48` pass with zero regressions and zero pre-existing test mutations.

