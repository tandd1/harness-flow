---
id: SPEC_WT70_CLOSED_LOOP_FACTORY_LEARNING_ENGINE
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-70
status: READY_FOR_WT70
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/learning_loop_engine.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - docs/specs/SPEC_WT70_CLOSED_LOOP_FACTORY_LEARNING_ENGINE.md
  - docs/plans/PLAN_WT70_CLOSED_LOOP_FACTORY_LEARNING_ENGINE.md
created_at: 2026-12-23
updated_at: 2026-12-23
commit_binding: c67f71f
---

# SPEC_WT70 — Closed-Loop Factory Learning Engine (`NRH-2.0.7`)

- **1:1 Implementation Plan**: [`PLAN_WT70_CLOSED_LOOP_FACTORY_LEARNING_ENGINE.md`](../plans/PLAN_WT70_CLOSED_LOOP_FACTORY_LEARNING_ENGINE.md)
- **Baseline**: `D:\harness-flow` `main` (`NRH-2.0.6`, commit `c67f71f`), targeting patch release **`NRH-2.0.7`**.
- **Atomic Scope**: `3` Rust source files (`learning_loop_engine.rs`, `lifecycle.rs`, `telemetry_soak_gate.rs`) + `2` SPEC/PLAN docs (`5 <= 10` governed files, `0` waivers, `0` new external crates, `0` pre-existing test assertion mutations, `0` schema migrations).

---

## 1. Empirical Root Cause

An end-to-end audit of `learning_loop_engine.rs`, `lifecycle.rs`, and live PostgreSQL `:5442` (`harness.*`) identified **5 open breaks** preventing the Factory Learning Loop from operating as a true closed-loop system:

1. **Silent Handover Skip**: `plan_merge_rows` (`learning_loop_engine.rs`) executes `if !p.exists() { continue; }`, so when `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md` does not yet exist on disk (as on `D:\harness-flow`), handover sync writes nothing and `--close-prepare` item 6 reports `MISSING`.
2. **Dead-End Rule Graduation**: `analyze_rule_graduation_candidates` writes `docs/reports/rule_graduation_candidates.json`, but `run_post_audit_learning_loop` discards `_cands`, neither `--prepare-wt` nor `--close-prepare` alerts on open candidates, and `linked_lesson_ids` remains `[]` when defect text does not literally repeat `HL-*`/`L-*` IDs already present in the canonical ledger for those WTs.
3. **Empty `affected_crates`, Unbackfilled `source_anchors`, and Manual-Only Stale Pruning**: `build_upsert_trace_lessons_sql` hardcodes `affected_crates = ARRAY[]::text[]` (neutralizing JIT crate-boost in `build_jit_lessons_query_sql`), legacy PG rows lack persisted `source_anchors`, and `--reconcile-main` never surfaces stale-lesson telemetry.
4. **C3 Adversarial Rejections Lost to Learning Loop**: When `--run-c3-review` rejects a worktree (`REJECTED_P0_P1` or receipt validation failure), `p0_p1_findings` are never persisted into `defect_and_bug_registry.json` or `harness.defect_registry`.
5. **Blind `escaped_defects_10wt` Metric**: `handle_log_defect` ignores `--stage` and `--bucket` (hardcoding `None, None`) and targets deleted `.worktrees/<dir>` paths for already-closed WTs, preventing operators from logging `POST_SEAL_ESCAPE` / `LIVE_RUNTIME` defects that drive `harness.v_defect_escape_scorecard.escape_rate_pct`.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT70-01` — Atomic Handover Brief Bootstrap (`crates/nautilus-rust-harness/src/learning_loop_engine.rs`)**:
   - Update `plan_merge_rows` (single canonical function, `RC-0A`) with `bootstrap_header: Option<&str>`.
   - When `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md` does not exist on disk and `bootstrap_header` is `Some(header)`, stage a new file (`orig = None` so `rollback_staged_files` removes it cleanly on downstream PG/escalation failure) containing the canonical 5-column Markdown header plus the upserted `WT-*` handover row.
   - When the file already exists on disk, preserve existing content and apply normal row upsert with zero header overwrite.
2. **`REQ-WT70-02` — Closed-Loop Rule Graduation Alerts & Ledger Lesson Linking (`crates/nautilus-rust-harness/src/learning_loop_engine.rs`, `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`, `crates/nautilus-rust-harness/src/lifecycle.rs`)**:
   - In `analyze_rule_graduation_candidates`, enrich `linked_lesson_ids` by also scanning the repo's canonical local ledger (`canonical_ledger_filename`: `HARNESS_OS_LESSONS_LEDGER.md` or `ENGINEERING_LESSONS_LEDGER.md`): treat `ErrorKind::NotFound` as absent and fail closed (`[GRADUATION_LEDGER_READ_ERR]`) on any unreadable existing ledger; link real `HL-*`/`L-*`/`LC-*` IDs (`len >= 4`, canonical prefix) whose ledger row either (a) matches any `wt_id` in `distinct_wt_ids` on token boundaries (`!is_ascii_alphanumeric() && c != '-'`) and matches a non-stopword defect-class token (`len >= 6`) on alphanumeric boundaries (`!is_ascii_alphanumeric()`), or (b) matches the exact normalized `defect_class` key (`len >= 8`) on identifier boundaries (`!is_ascii_alphanumeric() && c != '_'`, enabling linkage to historical lessons predating `defect_and_bug_registry.json`), stored in a sorted deduplicated `BTreeSet` with zero synthetic IDs.
   - Add a concise summary printer `print_rule_graduation_candidates_summary(main_root: &Path, max_items: usize)` (backed by `format_rule_graduation_candidates_summary` in `telemetry_soak_gate.rs`, re-exported from `learning_loop_engine.rs`) called from both `--prepare-wt` (`print_prepare_wt_learning_summary`) and `--close-prepare` (`run_pre_sign_audit`) whenever `docs/reports/rule_graduation_candidates.json` exists and its `candidates` array is non-empty (logging explicit stderr warnings on read/JSON/schema errors and returning `0`, without mutating the exact 6 lines of `format_user_monitor_evidence_lines`).
3. **`REQ-WT70-03` — Real `affected_crates`, Anchor Backfill CLI, & Reconcile Stale-Lesson Telemetry (`crates/nautilus-rust-harness/src/learning_loop_engine.rs`, `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`, `crates/nautilus-rust-harness/src/lifecycle.rs`)**:
   - Add `derive_affected_crates(anchors: &[String], allowed_paths: &[String]) -> Vec<String>` extracting normalized crate directory names (`crates/<crate-name>/...`, deduplicated sorted `BTreeSet`).
   - Update `build_upsert_trace_lessons_sql` (single canonical signature, `RC-0A`) to accept `default_affected_crates: &[String]`, derive per-lesson `affected_crates` from each lesson's `source_anchors` union `default_affected_crates`, and upsert non-empty arrays into `harness.lesson_engineering_details.affected_crates` (preserving existing non-empty arrays via `CASE WHEN cardinality(EXCLUDED.affected_crates) > 0`).
   - In `sync_lessons_and_handover_from_trace_in_dir`, resolve `allowed_paths` via `resolve_contract_allowed_paths` (`wt_dir/task_contract.json` when present, else `repo_root/task_contract.json`; fail closed with `[CONTRACT_ALLOWED_PATHS_INVALID]` if an existing `task_contract.json` is corrupt or has missing/non-array/non-string `allowed_paths`) to supply `default_affected_crates`.
   - Add `--backfill-lesson-anchors` (with optional `--dry-run`) in `try_handle_learning_cli_command` to idempotently populate empty `harness.lessons_learned.source_anchors` in PG from `extract_anchors_from_text(title + summary + rule_text)` for `domain = 'ENGINEERING' AND project_id = <project_id> AND validity_state = 'VALID'`.
   - In `--reconcile-main` (`lifecycle.rs`), when `config.state_backend == StateBackend::Postgres`, execute `prune_stale_lessons(store, true)` (non-destructive dry-run telemetry) and print checked/stale counts with the exact operator command.
4. **`REQ-WT70-04` — Auto-Log C3 Adversarial Rejections into `defect_registry` (`crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`, `crates/nautilus-rust-harness/src/lifecycle.rs`)**:
   - Add `record_c3_rejection_defects(config, store, wt_id, wt_dir, round, findings, validation_err) -> Result<usize>` alongside `persist_c3_known_debt_candidates` in `telemetry_soak_gate.rs`.
   - For each `AdversarialFinding` in `p0_p1_findings` (or a single `[C3_ARBITER:RECEIPT_REJECTED]` entry when `findings` is empty and `validation_err` is `Some`), deterministically hash `{wt_id}|C3_ARBITER|{axis}|{file_line}`, upsert into `wt_dir/defect_and_bug_registry.json` with `detected_stage = Some("C3_ARBITER")` and classified `root_cause_bucket`, and sync to PostgreSQL `harness.defect_registry` when online.
   - Invoke `record_c3_rejection_defects` from `--run-c3-review` (`lifecycle.rs`) whenever `!c3_approved` and `opts.output_override.is_none()`.
5. **`REQ-WT70-05` — Fail-Closed `--log-defect --stage <STAGE> --bucket <BUCKET>` & Closed-WT Root Resolution (`crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`, `crates/nautilus-rust-harness/src/learning_loop_engine.rs`)**:
   - Add `parse_canonical_defect_stage(raw: &str) -> Result<&'static str>` and `parse_canonical_defect_bucket(raw: &str) -> Result<&'static str>` in `telemetry_soak_gate.rs` aligned 1:1 with `sql/06_harness_v2_escape_telemetry.sql` CHECK constraints:
     - Canonical stages: `PRE_COMMIT`, `LOCAL_AUDIT`, `MUTATION_GATE`, `C3_ARBITER`, `RUNTIME_SOAK`, `POST_SEAL_ESCAPE`, `LIVE_RUNTIME`, plus ergonomic aliases `PRE_SEAL` -> `LOCAL_AUDIT`, `POST_MERGE` -> `POST_SEAL_ESCAPE`, `RUNTIME` -> `LIVE_RUNTIME`. Any unknown token fails closed with `[DEFECT_INVALID_STAGE]`.
     - Canonical buckets: `SSOT_DRIFT`, `SYNTHETIC_FALLBACK`, `HARDCODED_CONST`, `FAIL_OPEN`, `WEAK_TEST`, `UNWIRED_CODE`, `ASYNC_IO`, `GOVERNANCE`. Any unknown token fails closed with `[DEFECT_INVALID_BUCKET]`.
   - Wire `--stage` and `--bucket` into `handle_log_defect`, detecting flag presence separately from value availability (so dangling `--stage`/`--bucket` flags fail closed with `[DEFECT_INVALID_STAGE]`/`[DEFECT_INVALID_BUCKET]`), validating BEFORE any file/DB write, persisting both fields on insert and updating on upsert (never downgrading an existing stage when omitted), and resolving `defect_root` as: when a card matches `wt_id`, use its worktree directory if `.is_dir()` else `config.repo.main_root` (so closed/removed worktrees never recreate ghost `.worktrees/` folders); when no card matches `wt_id`, use `config.repo.repo_root` if `.is_dir()` else `config.repo.main_root`.

---

## 3. Acceptance Criteria

- **`AC-WT70-01`**: Unit test verifies `sync_lessons_and_handover_from_trace_in_dir` atomically bootstraps missing `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md` with the canonical 5-column header + `WT-*` row, produces a non-empty disk SHA-256, and preserves existing headers on subsequent upserts.
- **`AC-WT70-02`**: Unit test verifies `analyze_rule_graduation_candidates` links matching ledger `HL-*` IDs into `linked_lesson_ids` (zero synthetic IDs) and `print_rule_graduation_candidates_summary` surfaces active candidates cleanly.
- **`AC-WT70-03`**: Unit test verifies `derive_affected_crates`, `build_upsert_trace_lessons_sql` non-empty `affected_crates` SQL (both insert and conflict-preservation), and `build_backfill_lesson_anchors_sql` deterministic idempotent SQL generation.
- **`AC-WT70-04`**: Unit test verifies `record_c3_rejection_defects` upserts `P0/P1` findings with `detected_stage = Some("C3_ARBITER")`, increments `attempt_count` on repeated round signature, and logs receipt validation fallback when `findings` is empty.
- **`AC-WT70-05`**: Unit test verifies `parse_canonical_defect_stage` (canonical + `PRE_SEAL`/`POST_MERGE`/`RUNTIME` aliases + fail-closed invalid rejection), `parse_canonical_defect_bucket` (canonical + fail-closed invalid rejection), and `handle_log_defect` persisting `POST_SEAL_ESCAPE`/`SSOT_DRIFT` onto `main_root` when a closed WT folder no longer exists.
- **`AC-WT70-06`**: All pre-existing tests (`175+` nextest, including `test_t7_structural_anti_debt_line_ceilings_and_workspace_lints` with `<= 2500` prod lines per module), `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `--sync --verify`, `--verify-halt-gates`, C3 adversarial review, and GitHub Actions CI all PASS.

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Direct Owner approval following the live Learning Loop & Factory Harness Loop audit (5 Factory gaps scoped to `D:\harness-flow` `WT-70`; Gap #6 `public.hsm8_recommendations` triage stays on `D:\nautilus-rust-v2`). | `RESOLVED` |
| **2. Units & Bounds** | Strictly `3` Rust source files (`learning_loop_engine.rs`, `lifecycle.rs`, `telemetry_soak_gate.rs`) + `2` SPEC/PLAN docs (`5 <= 10`); `0` new external crates; `0` SQL DDL migrations; every module stays strictly `<= 2,500` production lines. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Invalid `--stage` or `--bucket` fails closed before mutating JSON or PostgreSQL (`[DEFECT_INVALID_STAGE]` / `[DEFECT_INVALID_BUCKET]`). Bootstrap of `NEXT_AGENT_HANDOVER_BRIEF.md` rolls back atomically (removes created file) if PG sync or escalation fails. `--backfill-lesson-anchors` in `FileOnly` mode fails closed with `[BACKFILL_FILE_ONLY]`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness lane (`crates/nautilus-rust-harness/**`); requires independent cross-model C3 review + Owner `\vault\sign WT-70`; `NRH-2.0.7` release binary remains Owner-executed (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Closes all 5 Factory Learning Loop breaks across both `D:\harness-flow` and `D:\nautilus-rust-v2` upon `NRH-2.0.7` cutover while remaining 100% compatible with existing `sql/06` & `sql/07` PostgreSQL constraints and `WT-69` monitor table contracts. | `RESOLVED` |
