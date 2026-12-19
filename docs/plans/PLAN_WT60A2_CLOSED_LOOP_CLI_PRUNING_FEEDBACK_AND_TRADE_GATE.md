# PLAN_WT60A2 — Closed-Loop Learning CLI Consolidation, Anti-Truncation Rubric, Trace->PG Upsert, Stale-Lesson Pruning, Glicko-2 Feedback & `REC-*` Trade Gate (Stage 2b)

- **Spec**: [`SPEC_WT60A2`](../specs/SPEC_WT60A2_CLOSED_LOOP_CLI_PRUNING_FEEDBACK_AND_TRADE_GATE.md)
- **Risk Lane**: `high_risk` (`--no-db-test`) | **Governed Files**: `4` `.rs` + `1` `.json` + `1` `.ps1` = **`6 <= 10`** (`0` waivers, `0` new deps) | **Diff Target**: `<= 95 KB` (`0%` C3 bundle truncation).

## Impact Analysis

- **Blast Radius**:
  - `crates/nautilus-rust-harness/src/learning_loop_engine.rs`: Fix `ORDER BY 0` (`G1`), absorb `handle_log_defect` + `print_prepare_wt_learning_summary` + `try_handle_learning_cli_command` (`R1`), harden anti-truncation DB-parity rubric & scoped defect penalty (`R2`), add transactional Trace->PG upsert (`R2`), `main_root`-scoped writes (`G6`), repo-scoped `prune_stale_lessons` (`syn` + Graphify + disk, `R3`), pure Glicko-2 effectiveness feedback & `run_post_audit_learning_loop` (`R3`), and `TradeRecommendationWire` + `validate_trade_rec_json_str` (`R4`).
  - `crates/nautilus-rust-harness/src/lifecycle.rs`: Delegate learning CLI arms to `try_handle_learning_cli_command`, delegate prepare-wt summary to `print_prepare_wt_learning_summary`, and wire `run_post_audit_learning_loop` in `run_pre_sign_audit` & `run_complete_seal`.
  - `crates/nautilus-rust-harness/src/main.rs`: Add unit tests proving `--sync-lessons`, `--prune-stale-lessons`, and `--validate-trade-rec` bypass Doct scan (`cli_requires_doct_scan == false`).
  - `crates/nautilus-rust-harness/src/error_sanitizer.rs` & `.agents/hooks/post_tool_lint.ps1`: Close `WT-60B` C3 P2 parity (`"http://"` in `DSN_SCHEMES`, `$MaxChars -le 0 => ""`).
  - `configs/gates/harness_invariants.json`: Extend `HARNESS-LEARNING-LOOP-EDGE`.
- **Line Budget (`T7 <= 2,500`)**: `lifecycle.rs <= 2,000` (from `2,125`), `learning_loop_engine.rs <= 2,300` (from `1,235`), `main.rs <= 400` (`~187`).
- **6-Mode Hazard Matrix (`FM-1..FM-6`)**:
  - `FM-1/FM-2` (missing/empty/corrupt `TRACE`, `REC-*` JSON, `graph.json`, PG response): immediate `Err` fail-closed.
  - `FM-3` (cross-repo/cross-domain lesson IDs): prune SQL locked to `domain = 'ENGINEERING' AND project_id = <current_project_id>`.
  - `FM-4` (stale/tampered worktree tree hash): all post-audit learning writes scoped to `repo.main_root`, never dirtying `.worktrees/*`.
  - `FM-5/FM-6` (unknown wire fields, `NaN`/`Inf`, `FileOnly` DB ops): `#[serde(deny_unknown_fields)]`, strict finite `[0.0, 1.0]` guards, fail-closed `[PRUNE_FILE_ONLY]` / `[TRADE_REC_INVALID]`.
- **Rollback Strategy**: Pure Git revert of merge commit (`0` SQL DDL changes; `0` row `DELETE`s).

## 1. 5-Layer ICD Checklist

- [x] **CHK-01 (Provision & Preflight)**: Run `--prepare-wt WT-60A2 --risk-lane high_risk --no-db-test`, move `SPEC_WT60A2`/`PLAN_WT60A2` into worktree, refresh CodeGraph/Graphify, pass `--preflight-wt WT-60A2`.
- [x] **CHK-02 (`L1`/`L3`/`L4`/`L5` Core Engine & CLI Consolidation)**: Implement R1–R5 (`G1`–`G9`) cleanly within `learning_loop_engine.rs`, `lifecycle.rs`, `main.rs`, `error_sanitizer.rs`, `.agents/hooks/post_tool_lint.ps1`, and `configs/gates/harness_invariants.json`.
- [x] **CHK-03 (Adversarial TDD & Projection Rule)**: Add boundary tests covering `FM-1..FM-6`, `ORDER BY` valid SQL, anti-truncation & `TIER_C_CANDIDATE` DB parity, 6-column Trace->PG upsert SQL, `main_root`-only isolation, `syn`+Graphify+disk stale pruning, Glicko-2 `[0.0, 1.0]`/`NaN`/`Inf`, `TradeRecommendationWire` (38-char `REC-*` + `INFO` + unknown field rejection), `http://` DSN redaction, and PowerShell `$MaxChars -le 0` parity.
- [ ] **CHK-04 (Full Factory Verification & Closure)**: Pass `fmt`, `clippy -D warnings`, `rustdoc -D warnings`, `nextest --profile ci`, `--sync --verify`, `--audit-quality WT-60A2` (`>= 85%` kill, `0` safety missed), C3 (`0%` truncation, `APPROVED`), and `--close-prepare WT-60A2` -> halt at `🛑 [AWAITING_OWNER_APPROVAL]` for `\vault\sign WT-60A2`.
