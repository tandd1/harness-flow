# PLAN_WT58 — Core Gates, C3 Codex JSONL, Mutation Speed & Hook Hardening

- **Spec**: [`SPEC_WT58`](../specs/SPEC_WT58_CORE_GATES_C3_MUTATION_AND_HOOK_HARDENING.md) | `high_risk`, `8` `.rs` (6 prod + 2 test struct-literal updates) + `1` `.ps1` (`13 <= 15` Atomic Cap under `NRH-1.5.11`, zero waiver), `lifecycle.rs <= 2,495 / 2,500`, C3 `< 120 KB` (`0%` truncation).
- **Split (Owner Option A)**: `WT-58 (G-01..G-09)` -> `WT-58B (G-10 R1 Soak Gate)` -> `WT-59 (nautilus_engineering)` -> `NRH-2.0.0`.

## Impact Analysis

- **L1 (AST & Code)**:
  - `c3_evaluator.rs`: Codex `command_spec()`, JSONL parser + `thread_id` extractor, `already_inlined_rel` SSOT dedupe, priority-tier water-fill, `.ps1/.yml/.yaml` in `is_required_c3_diff_path`, `same_family_fallback_approved` (`#[serde(default, skip_serializing_if = "is_false")]`) + `high_risk` enforcement.
  - `mutation_freeze_gate.rs`: `build_cargo_mutants_invocation` (`-- --lib` + isolated `out_dir/target`), clean `out_dir/target` after reading `outcomes.json`.
  - `universal_gates.rs`: extend `is_permitted_system_artifact` with fail-closed valid-JSON checks for the 6 auto-generated governance/receipt JSON files.
  - `learning_release.rs`: `should_auto_escalate_harness_lesson` skips `[HARNESS_OS]` auto-escalation when `config.repo.is_harness_flow`.
  - `telemetry_soak_gate.rs`: add `clear_session_verify_state` / `clear_session_verify_state_best_effort` helpers.
  - `lifecycle.rs`: parse `--allow-same-family-fallback` and call `clear_session_verify_state_best_effort` on `--audit-quality` PASS & `--reconcile-main` (`<= +6` prod lines, `<= 2,489 / 2,500`).
  - `quality_audit.rs` & `tests/lifecycle_e2e_test.rs`: update test struct literals with `same_family_fallback_approved: false` (RC-0A).
- **L2 (Hooks & Environment)**:
  - `.agents/hooks/post_tool_lint.ps1`: skip `Record-SessionDirtyState` when `$fullPath` is outside `$repoRoot`.
  - Post-merge `main`: `git rm --cached task_contract.json` only (Option 1 — not `.gitignore`d).
- **L3 (DB Schema)**: Zero SQL migrations (`sql/` untouched).
- **L4 (JSON Wire)**: `ReviewerAttestationReceiptV2` / `SignableReceiptV2` additive `skip_serializing_if = "is_false"` preserves 100% historical HMAC byte compatibility.
- **L5 (Fail-Closed)**: Reject malformed Codex JSONL, reject unapproved same-family C3 on `high_risk`, reject corrupt/out-of-scope exempt JSONs, zero weakened pre-existing tests.

## Checkpoints

- [x] **CP-1**: `--prepare-wt WT-58 --risk-lane high_risk` + `--preflight-wt WT-58` (`PASS`).
- [x] **CP-2**: Implement `R1`..`R4` across target files + non-vacuous unit tests + `TRACE_WT58.md`.
- [x] **CP-3**: `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest` (`120/120`), `--sync --verify`, fast `-- --lib` mutation check.
- [ ] **CP-4**: `--run-c3-review WT-58` (`APPROVED`, `0%` truncation), push -> Remote CI 3/3 GREEN, `--close-prepare WT-58` (`ACCEPTED`), `\vault\sign WT-58` -> `--complete-seal WT-58` -> merge `--no-ff` -> `--reconcile-main` + `git rm --cached task_contract.json` on `main` -> push & cleanup.
