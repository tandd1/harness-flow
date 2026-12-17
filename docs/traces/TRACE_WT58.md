# TRACE_WT58 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **Scope Split (Owner Option A)**: Separated `WT-58` (`G-01..G-09`: C3 Codex JSONL/water-fill/cross-model policy, `cargo-mutants -- --lib` + isolated `CARGO_TARGET_DIR`, 6 auto-generated JSON scope-cap exemptions, self-repo `[HARNESS_OS]` escalation guard, and `post_tool_lint.ps1` / `clear_session_verify_state` phantom Stop-Gate fix) from `WT-58B` (`G-10`: R1 Staging E2E Runtime Soak Gate aligned to `D:\nautilus-rust-v2` ICDs).
- **Backward-Compatible V2 HMAC Schema**: Added `#[serde(default, skip_serializing_if = "is_false")] same_family_fallback_approved: bool` to `ReviewerAttestationReceiptV2` and `SignableReceiptV2` so historical V2 receipts retain 100% identical canonical bytes while explicit `--allow-same-family-fallback` overrides are cryptographically HMAC-bound.
- **RC-0A Owner-Approved Fixture Alignment**: Added `.agents/hooks/pre_tool_guard.ps1` to `valid_for_main` input vector in `c3_evaluator::tests::test_wt55_negative_main_root_fallback_rubric_verdict_session_and_bundle_budget` (zero assertions weakened or removed) to reflect `SPEC_WT58` R1.4 adding `.ps1/.yml/.yaml` to `is_required_c3_diff_path`.
- **Main `task_contract.json` Policy (Owner Option 1)**: Untrack `task_contract.json` on `main` post-merge via `git rm --cached task_contract.json` WITHOUT adding it to `.gitignore`, preserving L5 tamper detection inside active worktrees.

## [DEFECTS_AND_BUGS_FIXED]
- **C3-R1-P1-01**: Synchronized `templates/c3_adversarial_prompt.md` line 84 with `is_required_c3_diff_path()` (`.rs/.sql/.json/.toml/.ps1/.yml/.yaml`) + added unit assertion.
- **C3-R1-P1-02**: Guarded `already_inlined_rel.insert()` in `build_clean_c3_context_bundle()` on `!file_truncated && fits_ssot_block` so >4KB truncated SSOT files still emit their full diff in `GIT_DIFF`.
- **C3-R1-P1-03**: Added live `build_clean_c3_context_bundle()` unit test proving untruncated SSOT zero-duplication and >4KB SSOT `GIT_DIFF` retention, plus 4 P2 hardenings (budget sum invariant, top-level `tests/*.rs` tier 1, Codex `item.type` assistant-only filter, RAII `IsolatedTargetCleanupGuard`).
- **C3-R1-P1-04**: Added automated `#[cfg(windows)]` unit test invoking `.agents/hooks/post_tool_lint.ps1` with out-of-repo vs in-repo paths.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Pre-implementation cross-audit performed via CodeGraph, Graphify (`4,292` nodes / `5,869` edges), direct CLI probe (`codex-cli 0.177.4`), and cross-repo ICD check against `D:\nautilus-rust-v2` and live PostgreSQL `:5442`.
- Parallel batch file reads (`<= 800` lines/read), `lifecycle.rs` kept at `<= 2,490 / 2,500` prod lines by delegating session-state cleanup to `telemetry_soak_gate.rs`.
- Governed file footprint: `8` `.rs` + `1` `.ps1` (`13 <= 15` Atomic Cap under `NRH-1.5.11`, zero waiver required).

## [FRICTION_TAGS]
- `RED_LINE_2_RC0A_RESOLVED`: Halted on pre-existing `WT-55` negative test fixture missing `.ps1` after R1.4; Owner explicitly approved Option 1 (fixture input alignment, all assertions preserved).
- `PHANTOM_STOP_GATE_FIXED_IN_WT58`: Observed stale `.harness/session_verify_state.json` Stop-Gate blocks on clean `main` (root-caused to out-of-repo writes and un-cleared session state; fixed by `R4.2` + `R4.3`).

## [LESSON_CANDIDATES]
- **`HL-010`** `[HARNESS_OS]` **Codex JSONL stream parser vs single-JSON envelope**: Khi bật cờ `--json` trên `codex exec`, stdout là chuỗi JSONL nhiều dòng (`thread.started`, `item.completed`, `turn.completed`) nên parser chỉ đọc 1 JSON object sẽ vỡ; luôn parse JSONL theo từng dòng từ cuối về đầu và tách `thread_id` cho fresh-context check.
- **`HL-011`** `[HARNESS_OS]` **Isolated `CARGO_TARGET_DIR` & `-- --lib` trong `cargo-mutants`**: Dùng chung `%TEMP%\harness-mutants-target` gây khóa `.pdb`/`.exe` trên Windows và chạy lại E2E integration tests cho từng mutant kéo dài ~72 phút; luôn truyền `-- --lib` và `CARGO_TARGET_DIR = out_dir/target` rồi dọn sạch sau khi đọc `outcomes.json`.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-58 (`feat/wt58-core-gates-c3-mutation-and-hook-hardening`)
- SKIPPED: `G-10` R1 Staging E2E Runtime Soak Gate (explicitly split to `WT-58B` per Owner Option A); `NRH-2.0.0` release binary packaging (deferred until after `WT-59` per Owner approval).
- UNCHECKED: None
- RISKS: Low — `WT-58` hardens C3/mutation/scope/hook guards while preserving backward-compatible V2 HMAC canonical bytes (`skip_serializing_if = "is_false"`); new fast `-- --lib` mutation speedup takes effect once `NRH-2.0.0` is packaged after `WT-59`.
