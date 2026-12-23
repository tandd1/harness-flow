---
id: PLAN_WT70_CLOSED_LOOP_FACTORY_LEARNING_ENGINE
spec_id: SPEC_WT70_CLOSED_LOOP_FACTORY_LEARNING_ENGINE
module: nautilus_rust_harness
milestone: WT-70
status: READY_FOR_WT70
created_at: 2026-12-23
updated_at: 2026-12-23
---

# PLAN_WT70 — Closed-Loop Factory Learning Engine (`NRH-2.0.7`)

- **1:1 Authoritative Specification**: [`SPEC_WT70_CLOSED_LOOP_FACTORY_LEARNING_ENGINE.md`](../specs/SPEC_WT70_CLOSED_LOOP_FACTORY_LEARNING_ENGINE.md)
- **Allowed Paths**: `task_contract.json`, `crates/nautilus-rust-harness/**`, `docs/**`

---

## 1. Work Packages (`WP-70.1` .. `WP-70.5`)

### `WP-70.1` — Fail-Closed Defect Stage & Bucket Parsers (`telemetry_soak_gate.rs`)
1. Implement `parse_canonical_defect_stage(raw: &str) -> Result<&'static str>` supporting all 7 `sql/06` canonical stages plus `PRE_SEAL`, `POST_MERGE`, `RUNTIME` aliases; fail closed on invalid input (`[DEFECT_INVALID_STAGE]`).
2. Implement `parse_canonical_defect_bucket(raw: &str) -> Result<&'static str>` supporting all 8 `sql/06` canonical buckets; fail closed on invalid input (`[DEFECT_INVALID_BUCKET]`).

### `WP-70.2` — Handover Auto-Bootstrap, `affected_crates`, & Anchor Backfill (`learning_loop_engine.rs`)
1. Extend `plan_merge_rows` with `bootstrap_header: Option<&str>` and supply `CANONICAL_HANDOVER_BRIEF_HEADER` when staging `docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md` (`orig = None` for atomic rollback).
2. Add `derive_affected_crates(anchors, allowed_paths)` and update `build_upsert_trace_lessons_sql` (single canonical signature, updating legacy non-assertion test call-site per `RC-0A`) to populate `harness.lesson_engineering_details.affected_crates`.
3. Extract `allowed_paths` from `wt_dir/task_contract.json` in `sync_lessons_and_handover_from_trace_in_dir`.
4. Add `build_backfill_lesson_anchors_sql` + `backfill_lesson_anchors(store, dry_run)` + `--backfill-lesson-anchors` CLI flag in `try_handle_learning_cli_command`.

### `WP-70.3` — Rule Graduation Ledger Linking & Actionable Alerts (`learning_loop_engine.rs`, `telemetry_soak_gate.rs`, `lifecycle.rs`)
1. Enrich `analyze_rule_graduation_candidates` to cross-link matching `HL-*`/`L-*`/`LC-*` IDs (`len >= 4`) from the repo's canonical local ledger (`HARNESS_OS_LESSONS_LEDGER.md` / `ENGINEERING_LESSONS_LEDGER.md`, fail-closed on unreadable existing ledger, `NotFound` treated as absent) using boundary-exact token matching when either (a) a candidate WT ID and non-stopword class token (`len >= 6`) match, or (b) the ledger row matches the exact normalized `defect_class` key (`len >= 8`).
2. Add `format_rule_graduation_candidates_summary` / `print_rule_graduation_candidates_summary(main_root, max_items)` surfacing non-empty `candidates` arrays (warning on stderr for read/JSON/schema errors) and invoke it in `print_prepare_wt_learning_summary` (`--prepare-wt`) and `run_pre_sign_audit` (`--close-prepare`), preserving exact `format_user_monitor_evidence_lines` output.

### `WP-70.4` — C3 Adversarial Rejection Auto-Logging & `--log-defect` Stage/Bucket Wiring (`telemetry_soak_gate.rs`, `learning_loop_engine.rs`, `lifecycle.rs`)
1. Implement `record_c3_rejection_defects` in `telemetry_soak_gate.rs` (alongside `persist_c3_known_debt_candidates`) and invoke it in `lifecycle.rs` `--run-c3-review` whenever `!c3_approved` and `opts.output_override.is_none()`.
2. Wire `--stage` and `--bucket` into `handle_log_defect` (fail-closed validation before any write, non-destructive preservation on upsert) and resolve closed/removed WT directories back to `config.repo.main_root`.
3. Wire `prune_stale_lessons(store, true)` dry-run telemetry into `--reconcile-main` (`lifecycle.rs`) when `StateBackend::Postgres` is active.

### `WP-70.5` — Unit Tests, Line-Ceiling Verification, C3 Review, & Closure Gate
1. Add comprehensive unit tests covering all 5 requirements (`AC-WT70-01` .. `AC-WT70-05`) with zero mutations to existing test assertions (`Red Line #2`).
2. Verify production line counts of `learning_loop_engine.rs`, `lifecycle.rs`, and `telemetry_soak_gate.rs` remain strictly `<= 2,500` lines (`test_t7_structural_anti_debt_line_ceilings_and_workspace_lints`).

---

## 2. Acceptance Verification

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --no-fail-fast
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --run-c3-review WT-70 --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --audit-quality WT-70 --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-70 --repo-root D:\harness-flow
```
