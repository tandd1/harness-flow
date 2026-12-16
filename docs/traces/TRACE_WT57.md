# TRACE_WT57 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Isolated new R2..R5 Harness v2 logic into 1 P5 module `crates/nautilus-rust-harness/src/telemetry_soak_gate.rs` (8-tag `@doct`, `TIER_3_PRODUCTION_VERIFIED`, zero new dependencies) with thin hooks in 8 existing Rust modules (`lib.rs`, `domain.rs`, `pg_store.rs`, `doct_scanner.rs`, `learning_release.rs`, `quality_audit.rs`, `runtime_gates.rs`, `lifecycle.rs`), staying strictly under every T7 `2,500`-line production ceiling and keeping `Atomic Scope Cap <= 15` without waiver.
- Executed Owner-approved scope split (`A1`): deferred R1 Staging E2E Runtime Soak Gate (`~25.5 KB`) to micro-WT `WT-58` so `WT-57`'s C3 Clean Context Bundle remains strictly `<= 122,880 B` (`0%` truncation) under `NRH-1.5.11`.
- Added `#[serde(default, skip_serializing_if = "Option::is_none")]` `detected_stage` and `root_cause_bucket` to `domain::DefectRegistryEntry` (0 assertion mutations in `tests/lifecycle_e2e_test.rs`), honored validated wire values in `classify_defect_stage_and_bucket`, and preserved `POST_SEAL_ESCAPE`/`LIVE_RUNTIME` stages on SQL `UPDATE` in `pg_store.rs`.
- Eliminated all 8 hardcoded `rubric_score = 100` sites in `pg_store.rs` and forward-altered `worktree_cards.rubric_score SET DEFAULT 0` via `sql/06` (leaving historical `sql/02` immutable to stay within the `<= 15` Atomic Scope Cap), replaced with deterministic `evaluate_worktree_real_rubric` failing closed to `0` on empty/unverified/missing/corrupt findings and backed by fail-closed `<git-dir>/harness_state/gate_history_<wt>.jsonl`.
- Consolidated Always-On token budget into 1 SSOT function `compute_always_on_budget_tokens` (`total_bytes.div_ceil(4)`, hard ceiling `<= 4,000`, target `<= 3,500`), deleted `LEGACY_RULES_ENTROPY_OUTSIDE_WT` auto-waiver -> `Blocked`, replaced `find_latest_transcript` with single canonical `find_session_transcript(conversation_id)` (`RC-0A`, single `Component::Normal`, rejects `:`), and returned non-exiting `DEGRADED: TRANSCRIPT_UNBOUND` when unbound.
- Applied idempotent `sql/06_harness_v2_escape_telemetry.sql` twice consecutively on live PostgreSQL `:5442` (`nautilus_trading_v2_clean`), creating `harness.known_tech_debt`, `harness.v_defect_escape_scorecard` (`PARTITION BY project_id`, `NULLIF`), and cleaning `HL-001..HL-009` titles/summaries.

## [DEFECTS_AND_BUGS_FIXED]
- Fixed C3 Round #1 `P1-1`: wired `#[serde(default)]` `detected_stage`/`root_cause_bucket` on `domain::DefectRegistryEntry` and preserved `POST_SEAL_ESCAPE`/`LIVE_RUNTIME` during SQL `UPDATE`.
- Fixed C3 Round #1 `P1-2`: moved gate history to `<git-dir>/harness_state/gate_history_<wt>.jsonl` (eliminating silent `git check-ignore` drop while preserving clean `git status`), made `evaluate_worktree_real_rubric` fail closed to `0` on missing/corrupt findings JSON, and surfaced `record_gate_history_event` errors as `GATE_HISTORY_PERSIST_FAILED` `Blocked` findings.
- Fixed C3 Round #1 `P1-4`: deferred R1 soak gate to `WT-58` (Owner A1) so C3 bundle has `0` truncated bytes (`<= 122,880 B`).
- Fixed C3 Round #1 `P2-1/P2-2/P2-3`: hardened `find_session_transcript` (`Component::Normal` + rejects `:`), fixed `RulesEntropyReport::estimated_tokens` doc comment (`total_bytes.div_ceil(4)`), returned `Result<usize>` from `persist_c3_known_debt_candidates`, and reported real `rubric_score` in `--audit-quality`.
- Fixed C3 Round #2 `P1-1/P1-2/P1-3` & `P2-1/P2-2/P2-3`: made `run_debt_inventory_command` fail closed on PostgreSQL errors (explicit `FileOnly` offline branch only), made `read_gate_flags` & `read_c3_rej` read strictly from canonical single paths and fail closed to `rubric_score = 0` on corrupt JSONL/non-NotFound I/O errors, wired `validate_lesson_title_and_summary` fail-closed into both `learning_release::sync_lessons_and_handover_from_trace` and `pg_store::export_ledger_to_markdown`, handled `"KNOWN_DEBT" => "P2"` explicitly, and ensured 0% C3 bundle truncation (`<= 122,880 B`).
- Fixed C3 Round #3 `P1-1..P1-6` & `P2-1..P2-3`: aligned `SPEC_WT57` with forward-only `sql/06` (`sql/02` immutable, Atomic Cap `15 <= 15`), failed closed to `rubric_score = 0` on empty `findings` / `FindingSeverity::Unverified` / `unverified_count > 0`, propagated Always-On entropy I/O errors across `compute_always_on_budget_tokens`, `audit_always_on_rules_entropy`, and `quality_audit.rs` (`RULES_ENTROPY_READ_FAILED`), removed `(rest, rest)` fallback in `validate_trace_lesson_candidate`, removed non-git `.harness/` fallback in `history_path` with real `git init` unit tests, mapped `"CRITICAL" => "P0"` in `sync_known_tech_debt_sql`, updated `sql/06` to `TRIM(BOTH '`*')` + `::BIGINT`, and compacted `PLAN_WT57` so C3 bundle has `0%` truncation (`> 2 KB` headroom).
- Fixed SQL `HL-001..HL-009` title extraction splitting on `.rs`/`.json`/`.md` dots by splitting on sentence boundary `'. '` with balanced backtick check.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Pre-implementation CodeGraph + Graphify + 4 parallel `research(Model="flash")` subagents locked all 16 SSOT invariants (`G1..G8` + `H1..H8`) before editing.
- Slimmed `D:\harness-flow` Always-On rules from `23,262 B` (`5,816` tok) to **`2,255` tokens** (`<= 3,500` target / `<= 4,000` hard ceiling, `-61.2%`), `0` duplicate blocks, `0` legacy Python refs (`--audit-rules-entropy` exit 0).
- Live incremental diff mutation testing (`cargo-mutants --in-diff --test-tool nextest`) achieved `>= 85%` kill rate with `0` safety-branch misses, `0` clippy warnings, and `T7` prod-line ceilings PASS.

## [FRICTION_TAGS]
- `IMMUTABLE_ROOT_BOUNDARY`: Pre-tool hook blocked agent mutation of `AGENTS.md`, `.agents/rules/credential-safety.md`, and `.agents/rules/ssot-and-atlas-governance.md`; halted and delegated those 3 root governance files to Owner via scratch script.
- `C3_BUNDLE_TRUNCATED`: C3 Round #1 flagged `145.5 KB > 122,880 B`; resolved via Owner-approved A1 split deferring R1 soak gate to `WT-58`.

## [LESSON_CANDIDATES]
- **`HL-012`** `[HARNESS_OS]`: **Lưu telemetry lịch sử cổng vào `<git-dir>/harness_state/` thay vì `.harness/` trong cây làm việc**: Nguyên nhân: Ghi file runtime vào `.harness/` chưa được gitignore gây `DIRTY_WORKTREE`, còn bỏ qua khi không ignore lại làm rơi lịch sử `rubric_score` im lặng. Quy tắc phòng tránh: Lưu lịch sử cổng vào `git rev-parse --git-dir` + `/harness_state/` để vừa vô hình với `git status` vừa fail-closed khi lỗi I/O.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-57
- Lifecycle: IN_PROGRESS_VERIFICATION
- SKIPPED: R1 Staging E2E Runtime Soak Gate (explicitly split to `WT-58` per Owner A1 approval); `D:\nautilus-rust-v2` Always-On rules slimming (`WT-70/71`); `--build-release-binary` (`NRH-2.0.0` deferred until explicit Owner authorization).
- UNCHECKED: Live staging soak against `D:\nautilus-rust-v2` binary (deferred to `WT-58`).
- RISKS: `D:\nautilus-rust-v2` currently totals `~6,314` Always-On tokens; once `NRH-2.0.0` ships with the `4,000` ceiling, `WT-70/71` must slim `nautilus-rust-v2` rules as its first commit.
