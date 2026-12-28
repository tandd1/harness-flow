# TRACE_WT76B — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Implemented single canonical 7-macro test assertion allowlist (`CANONICAL_TEST_ASSERTION_MACROS` + `line_contains_test_assertion_macro`) inside `harness_core_pure::halt_gate_rules` (`crates/harness-core-pure/src/lib.rs`) covering `assert!(`, `assert_eq!(`, `assert_ne!(`, `assert_f64_bits_eq!(`, `assert_f64_bits_ne!(`, `assert_f64_approx_eq!(`, and `approx_eq!(`.
- Routed `is_approved_ssot_version_bump_hunk`, `find_disallowed_test_assertion_mutations`, and `doct_scanner::verify_protecting_test` through `line_contains_test_assertion_macro` so Red Line #2 diff gates and Doct assertion counting stay in exact 1:1 SSOT parity.
- Synchronized `.agents/hooks/pre_tool_guard.ps1` Red Line #2 regex (`\b(?:assert(?:_eq|_ne|_f64_bits_eq|_f64_bits_ne|_f64_approx_eq)?|approx_eq)!\s*\(`) across both `edit` and `create` branches while preserving strict fail-closed denial (`RED_LINE_2_TEST_ASSERTION_REMOVAL`) whenever canonical assertion count drops.

## [DEFECTS_AND_BUGS_FIXED]
- **DEF-WT76B-01 (`HIGH`, `pre_tool_guard.ps1` Case-Insensitive Property Double-Append)**: Automated PowerShell regression test `3c` in `lifecycle::tests::test_wt54_ac02_native_hooks_schema_and_powershell_guards` caught that iterating `@("Target", "TargetContent", "target")` and `@("Content", "Replacement", "ReplacementContent", "CodeContent", "content", "replacement")` with case-insensitive `PSObject.Properties.Match(...)` appended `Target` and `Replacement` twice to `$ProposedTargetText`/`$ProposedContent`, breaking `Test-EditTouchesInlineRustTest`'s `IndexOf($normTarget)` lookup on `edit_file` payloads. Fixed by deduplicating case-equivalent keys (`@("Target", "TargetContent")` and `@("Content", "Replacement", "ReplacementContent", "CodeContent")`) since `PSObject.Properties.Match` is natively case-insensitive.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Bounded atomic scope: `4` existing code/script files (`<= 10` cap), `0` new crates, `0` `unsafe` blocks, `0` SQL DDL migrations.
- Shared `CARGO_TARGET_DIR=D:\harness-flow\target` reused compiled artifacts across worktree verification runs.
- Batched independent `read_file` and `edit_file` calls in parallel turns.

## [FRICTION_TAGS]
- `POWERSHELL_CASE_INSENSITIVE_PROPERTY_MATCH` (detected and resolved by new `edit_file` Red Line #2 hook regression test in `lifecycle.rs`).

## [LESSON_CANDIDATES]
- **LC-WT76B-01 (Deduplicate Case-Insensitive PowerShell `PSObject.Properties.Match` Lists)**: In Windows PowerShell 5.1 hooks (`.agents/hooks/*.ps1`), `PSObject.Properties.Match($name)` matches property names case-insensitively. Never include both `"Target"` and `"target"` (or `"Replacement"` and `"replacement"`) inside an additive `foreach` collector without `break`/dedup, or `Target` snippets will be duplicated and fail exact substring matching in `Test-EditTouchesInlineRustTest`.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-76B
- Lifecycle: VERIFIED_READY_FOR_AUDIT
- Scope: `.agents/hooks/pre_tool_guard.ps1`, `crates/harness-core-pure/src/lib.rs`, `crates/nautilus-rust-harness/src/doct_scanner.rs`, `crates/nautilus-rust-harness/src/lifecycle.rs`, `docs/specs/SPEC_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY.md`, `docs/plans/PLAN_WT76B_FLOAT_SSOT_ASSERTION_MACRO_GUARD_PARITY.md`, `docs/traces/TRACE_WT76B.md`
- SKIPPED: DBTest skipped by contract (`requires_db_test=false`, zero SQL DDL changes); NRH binary release build deferred pending explicit Owner authorization (Red Line #1).
- UNCHECKED: Remote GitHub Actions CI workflow (executes post-Owner-signoff during `--complete-seal WT-76B`).
- RISKS: Low residual risk — closed 7-macro allowlist preserves fail-closed Red Line #2 count invariance; downstream `nautilus-rust-v2` hooks require syncing updated `.agents/hooks/pre_tool_guard.ps1` / `NRH` release binary after `WT-76B` seals.
