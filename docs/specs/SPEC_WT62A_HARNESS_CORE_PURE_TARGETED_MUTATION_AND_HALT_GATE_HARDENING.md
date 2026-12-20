---
wt_id: WT-62A
risk_lane: high_risk
status: READY
target_files:
  - Cargo.toml
  - Cargo.lock
  - crates/harness-core-pure/Cargo.toml
  - crates/harness-core-pure/src/lib.rs
  - crates/nautilus-rust-harness/Cargo.toml
  - crates/nautilus-rust-harness/src/domain.rs
  - crates/nautilus-rust-harness/src/error_sanitizer.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/supply_chain_gate.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - docs/specs/SPEC_WT62A_HARNESS_CORE_PURE_TARGETED_MUTATION_AND_HALT_GATE_HARDENING.md
  - docs/plans/PLAN_WT62A_HARNESS_CORE_PURE_TARGETED_MUTATION_AND_HALT_GATE_HARDENING.md
  - docs/traces/TRACE_WT62A.md
---

# SPEC_WT62A — Pure Core Sub-Crate Extraction (`crates/harness-core-pure`), Targeted Pass-2 Mutation Fallback, Release/SSOT Halt-Gate Fixes & `WT-61B` C3 P2 Closure

- **Plan**: [`PLAN_WT62A`](../plans/PLAN_WT62A_HARNESS_CORE_PURE_TARGETED_MUTATION_AND_HALT_GATE_HARDENING.md)
- **Prerequisites**: `WT-61B` sealed & merged to `main` (`fcf471c` / `1a28339`).
- **Follow-on WT**: `WT-62B` — Cross-Repo Lint SSOT Unification (`harness/config/lint_ssot_baseline.toml`, `--verify-lint-ssot`, 2PC lint sync, `financial_trading` lint rollout on `nautilus-rust-v2`, `cargo_nextest` floor bump `0.9.150 -> 0.9.152`, and remaining Group-B P2 polish in `telemetry_soak_gate.rs`, `lifecycle.rs`, `git_worktree.rs`, `learning_loop_engine.rs`, `pg_store.rs`, `doct_scanner.rs`).
- **Budget**: `3` `.toml` + `7` `.rs` = **`10 <= 10` governed files** (`Cargo.lock`, `.md` are non-governed; `0` waivers, `0` new external Cargo crates, `0` SQL DDL changes -> `--no-db-test`, `0` touches to `universal_gates.rs` and `main.rs`).

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)

### R1 — Pure Zero-I/O Sub-Crate `crates/harness-core-pure` (`5-10x` Faster Pure-Logic Mutation Testing)
1. Add workspace member `crates/harness-core-pure` (`Cargo.toml`, `crates/harness-core-pure/Cargo.toml`, `crates/harness-core-pure/src/lib.rs`) depending **only** on `serde` + `serde_json` (`0` `syn`, `0` `ed25519-dalek`, `0` `pkcs8`, `0` `sha2`, `0` filesystem/network/process I/O).
2. Migrate the production implementations of `domain` (`TreeDigest`, `CommitSha`, `LifecycleState`, `CiVerdict`, `AttestationProof`, `WorktreeHarnessCardState`, `evaluate_pre_sign`, `evaluate_owner_sign`, `evaluate_seal`, `is_placeholder_merged_sha`) and `error_sanitizer` (`DEFAULT_AGENT_ERROR_MAX_CHARS`, `sanitize_agent_error`, `try_sanitize_agent_error`, `format_sanitized_cli_error_line`, `exit_code_from_cli_result`, plus redaction internals) into `crates/harness-core-pure/src/lib.rs` (single `lib.rs` with 8-tag Living Doct header and full inline unit tests so `cargo-mutants` compiles & tests only `harness-core-pure` at ~2s/mutant and remains 100% compatible with `NRH-1.5.15` Living Doct taxonomy).
3. Keep `crates/nautilus-rust-harness/src/domain.rs` and `crates/nautilus-rust-harness/src/error_sanitizer.rs` as thin `pub use harness_core_pure::{domain, error_sanitizer}::*;` re-export facades while preserving their existing `#[cfg(test)] mod tests` verbatim (zero breaking changes, zero duplicate symbols, zero Red Line #2 test deletions, and both files remain `TIER_3_PRODUCTION_VERIFIED`).
4. Host the pure decision engines for R2 & R3 inside `crates/harness-core-pure/src/lib.rs` (`pub mod mutation_planner`, `pub mod halt_gate_rules`) so `quality_audit.rs` stays safely under `2,500` production lines and new rule logic is mutation-tested in `harness-core-pure`.

### R2 — Targeted Pass-2 Missed-Only Mutation Fallback & `D:` Scratch Temp-Dir Hygiene (`mutation_freeze_gate.rs` + `harness_core_pure::mutation_planner`)
1. **Targeted Pass-2 Missed-Only Re-Verification**:
   - Update canonical `build_cargo_mutants_invocation` (`RC-0A`, no parallel wrapper) to accept `examine_re: Option<&str>` and pass `--re <regex>` when non-empty.
   - Add pure `harness_core_pure::mutation_planner::build_targeted_missed_mutants_regex(missed_specs: &[MissedMutantLocator], max_regex_len: usize) -> Option<String>` escaping `<file>:<line>:<col>:` (or `<file>:<line>:`) locators into a deterministic `|`-joined regex (returning `None` fail-closed when empty, malformed, or exceeding `max_regex_len` so caller falls back safely to full Pass 2).
   - Add pure `merge_scoped_and_targeted_fallback_eval(pass1, pass2_targeted) -> MutationOutcomeEvaluation`: when Pass 1 (`-E` scoped) completed with `baseline_ok == true` and `!pass1.missed_mutants.is_empty()` and `!is_mutation_eval_passing(&pass1)`, Pass 2 re-tests **only** the Pass 1 `missed` mutants using `--re <regex>` with full `-- --lib`. Merging preserves Pass 1's already-`caught` / `timeout` / `unviable` counts and replaces Pass 1's `missed` set with Pass 2's fail-closed outcomes (any `baseline_ok == false` or missing outcomes in Pass 2 fails closed).
2. **Repo-Local (`D:`) Scratch Temp-Dir Hygiene**:
   - Redirect `cargo-mutants` subprocess `TMP`, `TEMP`, and `TMPDIR` to a dedicated per-run directory inside `out_dir.join("tmp")` (on the worktree's volume, e.g. `D:` with >1 TB free, instead of leaking multi-GB `cargo-mutants-*` folders into `C:\Users\...\AppData\Local\Temp`), and remove it deterministically via RAII `Drop` guard (`IsolatedTargetCleanupGuard`).

### R3 — Fix `quality_audit.rs` Red Line #1 (Owner Release Commit on `main`) & Red Line #2 (SSOT-Version-Bump Rule)
1. **Red Line #1 Authorized Main-Branch Release Commit (`halt_gate_rules::is_authorized_main_release_commit`)**:
   - In `verify_candidate_diff_and_halt_gates`, resolve the active Git branch (`git rev-parse --abbrev-ref HEAD`).
   - ONLY when on `main` or `master` (never on any `feat/*`, `wt*`, or detached HEAD) AND `modified_files` contains at least one `bin/releases/NRH-<ver>/nautilus-rust-harness.exe` AND **every** file in `modified_files` belongs to the strict release allowlist (`bin/releases/NRH-<ver>/*`, `.agents/harness_runtime_lock.json`, `docs/reports/rust_binary_release_manifest.json`, `harness/config/rust_runtime_registry.json`, or `is_release_metadata_only_path`) AND the release directory's `runtime_manifest.json` and `runtime_manifest.fnv1a64` both exist on disk with valid non-empty matching checksums -> allow the Owner's `git commit` on `main` without tripping Red Line #1 against stale merged `task_contract.json`.
   - On every non-main branch/worktree, `bin/releases/**` and `.exe` modifications remain **100% unconditionally blocked** (`EXIT_AWAITING_OWNER_INPUT`).
2. **Red Line #2 SSOT-Version-Bump Exception (`halt_gate_rules::is_approved_ssot_version_bump_hunk`)**:
   - Read optional `approved_ssot_version_bumps` array from `task_contract.json` (`[{ "from": "<old_semver>", "to": "<new_semver_or_const>" }]`).
   - When a diff hunk in a test file deletes a single `assert_eq!`/`assert!`/`assert_ne!` line containing `from`, allow it **only** when the same hunk contains a matching `+` assertion line using the identical assertion macro where `from` is replaced by `to` (exact structural equivalence minus the approved version token). Any deletion, operator weakening, or unapproved edit still halts fail-closed (`RED LINE 2 - TEST MUTATION DETECTED`).

### R4 — Close `WT-61B` C3 Round #4 P2 Security & Fail-Closed Findings (`supply_chain_gate.rs`, `learning_release.rs`)
1. **`supply_chain_gate.rs`**: Replace `.unwrap_or_else(|_| repo_root.join(".git"))` on `git rev-parse --git-common-dir` with explicit non-zero exit + empty-output fail-closed error propagation (`?` + `.context(...)`).
2. **`learning_release.rs::verify_staged_git_blobs`**: When an `ACMR`-staged path no longer exists on disk (`!wt_file.is_file()`), emit fail-closed `[STAGED_BLOB_DRIFT]` instead of silently skipping the working-tree parity check.
3. **`learning_release.rs::push_runtime_to_project`**: Replace wildcard `Err(_)` fallback on `fs::read_to_string(&vault_manifest_path)` with `Err(e) if e.kind() == std::io::ErrorKind::NotFound => pin_json.clone()`, propagating all non-`NotFound` I/O errors fail-closed (`?`).

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Owner-approved `WT-62A` split (`WT62_SPEC_AND_PLAN_DRAFT.md` + `WT-61B` C3 Round #4 P2 backlog + `NRH-1.5.16` `pre-commit` Red Line #1 root-cause deadlock discovered 2026-12-20) (`RESOLVED`).
2. **Units & Bounds**: Exact `10 <= 10` governed files (`3` `.toml` + `7` `.rs`); `0` new external Cargo crates; `0` SQL DDL changes; `0` touches to `universal_gates.rs` (`2,494/2,500`) and `main.rs`; `quality_audit.rs <= 2,475/2,500` prod lines; `mutation_freeze_gate.rs <= 2,290/2,500` prod lines; `crates/harness-core-pure/src/lib.rs <= 1,800/2,500` prod lines; `max_regex_len = 4000` chars (`RESOLVED`).
3. **Failure Behavior (IF)**: Empty/malformed/oversized targeted Pass-2 regex, Pass-2 `baseline_ok == false`, Pass-2 non-monotonicity (`pass2.missed > pass1.missed` or `pass2.total_viable < pass1.missed`), non-`main` release file modification, missing/corrupt `runtime_manifest.json`/`runtime_manifest.fnv1a64` checksum parity, unapproved test assertion mutation, failed `git rev-parse --git-common-dir`, deleted `ACMR`-staged file, or non-`NotFound` I/O error reading `vault_manifest_path` -> immediate fail-closed `Err` / `EXIT_AWAITING_OWNER_INPUT` (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (`--no-db-test`, `0` SQL DDL changes); Red Line #1 Owner release allowance is restricted strictly to `main`/`master` with verified release manifests while keeping every worktree/feature branch 100% blocked on `bin/releases/**`; unit tests execute strictly in isolated temp directories (Zero-Touch `D:\nautilus-v2` and `D:\nautilus-rust-v2`) (`RESOLVED`).
5. **Cross-Domain Impact**: Workspace crate `crates/harness-core-pure` and `mutation_freeze_gate.rs` speedups apply immediately across `D:\harness-flow` and all downstream Rust repositories managed by `harness-rust.cmd` once packaged into the next `NRH-*` release binary (`RESOLVED`).

## 3. Verification & Acceptance Criteria
- `cargo fmt --all -- --check` -> Exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings` -> Exit 0.
- `cargo nextest run --workspace --no-fail-fast` -> 100% PASS (both `harness-core-pure` and `nautilus-rust-harness` test suites).
- Pinpoint `cargo mutants` on all newly added/edited safety functions (`harness_core_pure`, `mutation_freeze_gate.rs`, `quality_audit.rs`, `supply_chain_gate.rs`, `learning_release.rs`) -> `0` safety missed.
- C3 Adversarial Review (`agy-pro`) -> `APPROVED` (`P0/P1 = 0`).
- `D:\harness-flow\harness-rust.cmd --audit-quality WT-62A` -> `ACCEPTED` (`kill_rate >= 85%`, `0` safety missed, `VERIFIED` 100%, `0` duplicate symbols, all files `TIER_3_PRODUCTION_VERIFIED`).
- `D:\harness-flow\harness-rust.cmd --verify-supply-chain --offline` -> PASS.
- `D:\harness-flow\harness-rust.cmd --close-prepare WT-62A` -> `READY_FOR_OWNER_SIGN` (`AWAITING_OWNER_APPROVAL`).
