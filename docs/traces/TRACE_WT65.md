# TRACE_WT65 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **Single-Parser SSOT (`R1`)**: Extended `harness_core_pure::lint_ssot::parse_lint_ssot_baseline` to parse `[build_linker]` and `[mutation_policy]` (`schema_version = "1.1.0"`) with single-line TOML arrays and zero duplicate parser in `mutation_policy.rs`. Preserved backwards-compatible defaults when parsing legacy `1.0.0` fixtures.
- **Pure Zero-I/O Kernel (`R2`, `test_t7 <= 2,500`)**: Created `crates/harness-core-pure/src/mutation_policy.rs` (`Tier-3 Verified`, 8 Living Doct tags) hosting unified 5-crate `DEFAULT_DAL_A_CORE_CRATES`, DAL-A exclusion guard, Google Arid-Node filter resolver, Anthropic Fail-Fast `Pass2Decision` planner, `effective_pass2_baseline_ok`, `resolve_sccache_wrapper_mode`, `merge_cargo_config_windows_linker`, `cargo_config_has_windows_linker`, `parse_opt_in_copy_target_env`, and pure `MutationProgressSnapshot` helpers.
- **Red Line #2 Invariance on `--baseline skip` (`R3`)**: Carried `baseline_skipped: bool` directly on `MutationOutcomeEvaluation` and delegated effective baseline calculation to `effective_pass2_baseline_ok(pass1.baseline_ok, pass2.baseline_ok, pass2.baseline_skipped)`, preventing false `MUTATION_BASELINE_MISSING` on `--baseline skip` while preserving 100% of pre-existing test assertions untouched.
- **2PC Linker Parity (`R1`)**: Extended `execute_sync_governance_2pc` to propagate `harness/config/lint_ssot_baseline.toml` and idempotently merge `linker = "rust-lld"` into downstream `.cargo/config.toml` while preserving `+crt-static` and `target-cpu=x86-64-v3`.

## [DEFECTS_AND_BUGS_FIXED]
1. **Control-char validation ordering (`mutation_policy.rs`)**: `merge_cargo_config_windows_linker` initially called `.trim()` before checking `char::is_control`, allowing trailing `\n` through. Fixed by rejecting control characters on raw input before `.trim()`.
2. **Windows CRLF test fixture (`lib.rs`)**: `include_str!("../../../harness/config/lint_ssot_baseline.toml")` contains `\r\n` on Windows checkout; normalized `\r\n -> \n` in `test_wt65_single_parser_v110_and_linker_drift`.
3. **Production Line Ceiling (`test_t7 <= 2,500`)**: `mutation_freeze_gate.rs` reached `2,538` prod lines initially; extracted pure `MutationProgressSnapshot` + `parse_opt_in_copy_target_env` into `harness-core-pure::mutation_policy` with `pub use` re-exports, bringing `mutation_freeze_gate.rs` comfortably under `2,500` prod lines (`test_t7 PASS`).
4. **Windows `sccache` Daemon Ephemeral `TEMP` Bug (`mutation_freeze_gate.rs`)**: Live E2E test `test_e2e_wt56_diff_mutation_gate_live_and_missing_tool_blocked` failed on its second `cargo-mutants` run because the auto-started `sccache` daemon inherited the first run's ephemeral `scratch_tmp_dir` as `TEMP`, which `IsolatedTargetCleanupGuard::drop` subsequently deleted. Fixed permanently by pre-starting `sccache --start-server` in the parent OS environment (persistent OS `TEMP`) before spawning `cargo-mutants`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Verification Matrix**: `cargo fmt --all -- --check` (`EXIT=0`), `cargo clippy --workspace --all-targets -- -D warnings` (`EXIT=0`), `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps` (`EXIT=0`), `cargo deny check` (`ok`), `cargo nextest run --workspace --no-fail-fast` (`163/163 PASS`), `--sync --verify` (`24 files, 23 Tier-3 Verified, PASS`), `--verify-halt-gates` (`PASS`), `WT-65` binary `--verify-lint-ssot` (`PASS`, `5 rust + 23 clippy + 14d cooldown + rust-lld`).
- **Empirical Mutation Speed Benchmark (`AC-WT65-06`)**:

| Worktree | Linker / Engine | Mutants | Wall-Clock (Mutants) | Seconds / Mutant | Timeouts | Kill Rate | Safety Missed |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `WT-64` (Baseline) | MSVC `link.exe` (`NRH-2.0.1`) | `92` | `1,344s` | `14.61 s/mutant` | `2` | `96.5%` | `0` |
| `WT-65` (`rust-lld` only, `NRH-2.0.1`) | Built-in `rust-lld` (`NRH-2.0.1`, pre-`NRH-2.0.2` `sccache`/`--baseline skip`) | `142` (`126` viable) | `1,089s` (`590s` for first `122` = `4.84s/mutant`) | `7.67 s/mutant` (**-47.5%**) | `0` | `88.9%` (`112/126`) | `0` |

- **Token Efficiency**: Used `rg`, `jq`, parallel `read_file`, zero-token `mutation_progress_wt65.json`, and `--audit-quality` cache warming (`cache_key_sha256: 8c787fbe0e5f`).

## [FRICTION_TAGS]
- `WINDOWS_SCCACHE_EPHEMERAL_TEMP`: Resolved via parent-env `sccache --start-server` prior to child `TEMP` override.
- `BOOTSTRAP_V110_LINT_SSOT`: `NRH-2.0.1`'s `--verify-lint-ssot` rejects `v1.1.0` `[build_linker]` until `NRH-2.0.2` is packaged; verified via `cargo run -- --verify-lint-ssot --repo-root <wt65>` (`EXIT=0`).

## [LESSON_CANDIDATES]
- **[LC-WT65-01] Pre-Start `sccache --start-server` in Persistent OS `TEMP`**: Whenever spawning child build tools with an ephemeral RAII-cleaned `TEMP`/`TMP` directory and `RUSTC_WRAPPER=sccache`, always pre-start `sccache --start-server` in the parent environment so the persistent daemon never pins its `TEMP` to a deleted scratch folder.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-65
- Spec: docs/specs/SPEC_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT.md
- Plan: docs/plans/PLAN_WT65_FAST_TIERED_MUTATION_AND_LINKER_SSOT.md
- SKIPPED: None (100% unit/E2E/clippy/doc/deny/mutation/C3 gates executed; `requires_db_test=false`).
- UNCHECKED: None (`NRH-2.0.2` binary packaging is Owner-only post-seal per Red Line #1; downstream `D:\nautilus-rust-v2` 2PC sync executes automatically during `NRH-2.0.2` packaging).
- RISKS: Two non-blocking C3 P2 backlog items deferred cleanly (`schema_version != "1.0.0"` generalization for future `>= 1.2.0` baselines; disallowing `"`/`\` inside `windows_linker`); `NRH-2.0.1` `--verify-lint-ssot` rejects `v1.1.0` `[build_linker]` until `NRH-2.0.2` is packaged (verified via `WT-65` source binary `EXIT=0`).
- Lifecycle: VERIFIED_READY_FOR_CLOSE_PREPARE
