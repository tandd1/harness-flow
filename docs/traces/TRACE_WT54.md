# TRACE_WT54 — Antigravity Native Lifecycle Hooks, Ambiguity-Zero EARS Lock & Real Layer 2/4 AC Execution

## [CONTEXT_AND_CONTRACT]
- **Worktree ID**: `WT-54`
- **Branch**: `feat/wt54-harness-v2-native-hooks-and-real-ac-gates`
- **Spec**: `docs/specs/SPEC_WT54_HARNESS_V2_NATIVE_HOOKS_AND_REAL_AC_GATES.md`
- **Plan**: `docs/plans/PLAN_WT54_HARNESS_V2_NATIVE_HOOKS_AND_REAL_AC_GATES.md`
- **Risk Lane**: `high_risk` (Modifies `.agents/hooks*` and core Harness gates `lifecycle.rs`, `quality_audit.rs`, `pg_store.rs`, `universal_gates.rs`; requires Independent C3 Arbiter attestation + Owner Ed25519 signoff)

## [DECISIONS]
1. **Antigravity Native Lifecycle Hooks (`R1`)**: Added `.agents/hooks.json` (camelCase protojson for `PreToolUse`, `PostToolUse`, `Stop`), hardened `.agents/hooks/pre_tool_guard.ps1` (removed `HARNESS_SKIP_PREFLIGHT_HOOK` and `RED_LINE_2_WAIVER:` bypasses, added `run_command` safety guard, `ReplacementContent` capture, `reviewer_attestation_*.json`/`frozen_test_hashes` immutability, brace-depth inline `#[cfg(test)]` Red Line #2 guard, tightened `docs/` on `main` to `SPEC`/`PLAN` only), upgraded `.agents/hooks/post_tool_lint.ps1` (`.harness/session_verify_state.json` tracking, brace-depth `#[cfg(test)]` filtering, `{}` on PASS and `{"overwriteResult": ...}` only on violations), and added `.agents/hooks/stop_verify_gate.ps1` plus pure-Rust `--stop-gate` (`< 300ms` via concurrent `git rev-parse HEAD^{tree}` + `git status --porcelain`).
2. **Ambiguity-Zero EARS Lock & Preflight Hardening (`R2`)**: Added `audit_spec_ambiguity_zero_ears` enforcing all 5 axes under `## [ASSUMPTIONS_AND_OPEN_QUESTIONS]` and zero unresolved `TBD`/`UNKNOWN`/`OPEN_QUESTION` markers; fail-closed SPEC/PLAN reads; withheld/deleted `preflight_receipt_<wt>.json` on failure; closed `--close-prepare` receipt/hash bypass.
3. **Real Layer 2 AC Runner & Stop Receipt (`R3`)**: Added `expected_exit_code` & `status` (`#[serde(default)]`) to `AcceptanceCriterion`, pure-`std` `run_command_with_timeout` (`120s`, dual-thread pipe drain, shell metacharacter + self-recursion + allowlist guard), `validate_safe_relative_evidence_path` (no traversal/drive escapes), `execute_behavioral_ac_to_evidence`, `--verify-acs <WT-X>` fast CLI, and `.harness/last_verify_receipt.json` emitted only after both Layer 1–5 and C3 attestation complete.
4. **`worktree_binding`, Symmetric Empty `allowed_paths` & Multi-Binary Check (`R4`)**: Auto-provisioned `worktree_binding` (`worktree_root`, `branch_name`, `base_commit_sha`) in `pg_store.rs` and validated in Layer 4 (`validate_worktree_binding`) without colliding with RFC-8785 26-field `ExecutionBinding`; blocked empty `allowed_paths` symmetrically in both `universal_gates.rs` and `quality_audit.rs`; added `audit_multi_binary_impact_matrix_with_cargo_check` (isolated `CARGO_TARGET_DIR`).
5. **`cargo fmt` Never Silently Skipped & `@q2_coupling` Refresh (`R5`)**: Checked `rustfmt.toml`, `.nautilus-engineering/rustfmt.toml` (`--config-path`), and default `rustfmt` whenever `Cargo.toml` exists; updated `@q2_coupling` & `@q3_bounds` across all 4 modified Rust modules.

## [DEFECTS_AND_BUGS_FIXED]
- **Defect 1 (`T7` Structural Line Ceiling Exceeded on `quality_audit.rs`)**: Adding AC timeout runner & `WorktreeBinding` directly in `quality_audit.rs` pushed production lines to `2,785` (above `<= 2,500` ceiling). Extracted `WorktreeBinding`, `CommandTimeoutResult`, `validate_safe_relative_evidence_path`, `run_command_with_timeout`, `execute_behavioral_ac_to_evidence`, and `validate_worktree_binding` into `pg_store.rs` (already an upstream dependency of `quality_audit.rs`, zero new cycles), bringing both modules cleanly under `2,500` lines.
- **Defect 2 (`T3`/`T4` E2E Dirty Worktree From Unignored `.harness/last_verify_receipt.json`)**: Emitting `.harness/last_verify_receipt.json` unconditionally inside `run_pre_sign_audit` dirtied ephemeral E2E temp repositories lacking `.harness/` in `.gitignore`. Guarded `--close-prepare` receipt emission with `git check-ignore -q .harness/last_verify_receipt.json` so `--owner-sign` and `--pipeline` never encounter synthetic dirty worktrees.

## [VERIFICATION_EVIDENCE]
- `cargo fmt --all -- --check`: PASS (exit 0)
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings)
- `cargo test --workspace`: **103/103 PASS** (`90` lib + `1` bin + `12` E2E; includes `test_wt54_ac01_stop_gate_rust_and_receipt_and_anti_loop`, `test_wt54_ac02_native_hooks_schema_and_powershell_guards`, `test_wt54_ac03_ears_ambiguity_zero_lock_blocks_unresolved_markers`, `test_wt54_ac04_real_behavioral_ac_runner_and_worktree_binding_and_empty_allowed`, `test_wt54_ac04_empty_allowed_paths_blocked_and_nested_rustfmt_executed`)
- `D:\harness-flow\harness-rust.cmd --sync --verify`: PASS (`15` Rust files, `318` pub symbols, `14` Tier-3 Verified, `236` Markdown links, `0` broken)
- PowerShell AST parse & `.agents/hooks.json` schema validation: PASS (`0` syntax errors)
- Independent C3 Arbiter (`Model: pro`): Attested in `docs/reports/reviewer_attestation_wt54.json`

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Efficiency**: Pre-edit audit caught 8 SSOT gaps (`G1..G8`) before opening the worktree, avoiding broken pre-existing tests (Red Line #2) and RFC-8785 `ExecutionBinding` collisions. Zero new Cargo dependencies added.

## [FRICTION_TAGS]
- `T7_LINE_CEILING_EXTRACTION`
- `WINDOWS_POWERSHELL_COLD_START_VS_RUST_STOP_GATE`
- `GITIGNORE_GUARDED_STOP_RECEIPT`

## [LESSON_CANDIDATES]
- **Rule (`HL-054`) [ALL]**: When emitting machine telemetry/receipt files (such as `.harness/last_verify_receipt.json`) during clean-tree lifecycle gates (`--close-prepare`), always verify `git check-ignore -q` before writing so ephemeral or unignored repositories never fail downstream `assert_worktree_ready_for_gate`.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- **SKIPPED**: Global `C:\Users\daodu\.gemini\config\hooks.json` deduplication (`nautilus-phase-evidence-gate` & `nautilus-stop-verification-gate`) is intentionally outside Git repository scope and will be reported to Owner for optional consolidation post-seal; multi-repo `.agents/hooks.json` governance sync in `learning_release.rs` is intentionally deferred to `WT-57`/`WT-70` per `SPEC_WT54` Axis 5.
- **UNCHECKED**: None; all `AC-WT54-01..05` assertions (including real Windows PowerShell subprocess hook tests and pure-Rust `< 300ms` `--stop-gate` timing) executed and passed.
- **RISKS**: Legacy pre-existing `task_contract.json` fixtures without `worktree_binding` remain compatible because `validate_worktree_binding` validates strictly whenever `worktree_binding` is present (and `--prepare-wt` always provisions it on new worktrees).
