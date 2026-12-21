---
wt_id: WT-62B
risk_lane: high_risk
status: READY
target_files:
  - harness/config/lint_ssot_baseline.toml
  - Cargo.toml
  - .github/workflows/harness_flow_ci.yml
  - crates/harness-core-pure/src/lib.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/tests/skill_ssot_hygiene_test.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - docs/specs/SPEC_WT62B_CROSS_REPO_LINT_SSOT_NEXTEST_FLOOR_AND_HALT_POLISH.md
  - docs/plans/PLAN_WT62B_CROSS_REPO_LINT_SSOT_NEXTEST_FLOOR_AND_HALT_POLISH.md
  - docs/traces/TRACE_WT62B.md
---

# SPEC_WT62B — Cross-Repo Lint SSOT Unification, `--verify-lint-ssot`, 2PC Lint Sync, `cargo-nextest 0.9.152` Floor & Halt/P2 Polish

- **Plan**: [`PLAN_WT62B`](../plans/PLAN_WT62B_CROSS_REPO_LINT_SSOT_NEXTEST_FLOOR_AND_HALT_POLISH.md)
- **Prerequisites**: `WT-62A` sealed & merged to `main` (`397af22`), `NRH-1.5.16` released & pushed (`c98d03d`).
- **Follow-on Milestone**: Downstream `D:\nautilus-rust-v2` worktree applying the `WT-62B` baseline (`[workspace.lints]`, `deny.toml`, `harness/tools.toml`, `cooldown = 14`, crate-by-crate `financial_trading` rollout starting with `module-b-strategy-core` & `module-e-risk-recon`) -> Owner builds `NRH-2.0.0`.
- **Budget**: `2` `.toml` + `11` `.rs` = **`13 <= 15` governed files** (within hard cap `ATOMIC_SCOPE_BLOCK_LIMIT = 15`, `0` mega-WT waivers, `0` new external Cargo crates, `0` SQL DDL changes -> `--no-db-test`, `0` touches to `universal_gates.rs` and `main.rs`).

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)

### R1 — Central Rust Lint & Toolchain SSOT Baseline (`harness/config/lint_ssot_baseline.toml`)
1. Create `harness/config/lint_ssot_baseline.toml` as the single machine-verifiable SSOT defining:
   - `[meta]`: `schema_version = "1.0.0"`.
   - `[toolchain]`: `channel = "1.88.0"`, `profile = "minimal"`, `components = ["rustfmt", "clippy"]`.
   - `[rustfmt]`: `edition = "2024"`, `max_width = 100`, `newline_style = "Auto"`.
   - `[clippy_config]`: `allow_unwrap_in_tests = true`, `allow_expect_in_tests = true`, `allow_panic_in_tests = true`, `cognitive_complexity_threshold = 25`, `too_many_arguments_threshold = 8`, `type_complexity_threshold = 300`, `disallowed_methods = ["std::thread::sleep"]`.
   - `[supply_chain]`: `min_cooldown_days = 14`, `require_deny_toml = true`, `deny_wildcards = "deny"`, `deny_unknown_registry = "deny"`, `deny_unknown_git = "deny"`.
   - `[profile.base_rust.rust]`: `nonstandard_style = "deny"`, `unsafe_op_in_unsafe_fn = "deny"`, `unused_lifetimes = "warn"`, `unused_macro_rules = "warn"`, `unused_qualifications = "warn"`.
   - `[profile.base_rust.clippy]`: 10 `deny` lints (`await_holding_lock`, `await_holding_refcell_ref`, `dbg_macro`, `float_cmp`, `let_underscore_must_use`, `todo`, `unimplemented`, `unwrap_used`, `expect_used`, `panic`) and 13 `warn` lints (`wildcard_enum_match_arm`, `cloned_instead_of_copied`, `inefficient_to_string`, `large_stack_arrays`, `manual_let_else`, `panic_in_result_fn`, `redundant_clone`, `semicolon_if_nothing_returned`, `suspicious_doc_comments`, `uninlined_format_args`, `unnecessary_to_owned`, `unnested_or_patterns`, `use_self`).
   - `[profile.financial_trading]`: `extends = "base_rust"`, `rollout_mode = "crate_by_crate"`, `priority_crates = ["module-b-strategy-core", "module-e-risk-recon"]`, adding `indexing_slicing = "warn"`, `cast_possible_truncation = "warn"`, `cast_sign_loss = "warn"`, `cast_precision_loss = "warn"` (Owner-approved crate-by-crate rollout).

### R2 — Pure-Std `--verify-lint-ssot [--all-projects]` Fail-Closed Parity Gate (`crates/harness-core-pure` + `learning_release.rs` + `lifecycle.rs` + CI + Hygiene Test)
1. Implement pure zero-I/O `pub mod lint_ssot` in `crates/harness-core-pure/src/lib.rs` (zero new Cargo deps; fast standalone mutation testing):
   - `parse_lint_ssot_baseline(raw: &str) -> Result<LintSsotBaseline, String>`: strict fail-closed parser rejecting unknown sections/keys, invalid lint levels (`deny`/`warn`), or `min_cooldown_days < 14`.
   - `verify_repo_lint_ssot_contents(repo_label, baseline, inputs: &RepoLintSsotInputs) -> Result<LintSsotReport, Vec<String>>`: verifies `Cargo.toml` (`[workspace.lints.rust]` & `[workspace.lints.clippy]`, supporting both `"deny"` and `{ level = "deny", priority = -1 }` forms; requires `deny` where baseline requires `deny`, and `deny` or `warn` where baseline requires `warn`), `clippy.toml`, `rustfmt.toml`, `rust-toolchain.toml`, `deny.toml` (`wildcards = "deny"`, `unknown-registry = "deny"`, `unknown-git = "deny"`), and cooldown days (`harness/tools.toml` `supply_chain_cooldown_days >= 14`, plus if `Cargo.toml` declares `[workspace.metadata.cooldown]` its `days >= 14`).
   - `merge_deny_toml_preserving_advisories_ignore(ssot_deny_raw: &str, existing_target_raw: Option<&str>) -> Result<String, String>`: synchronizes SSOT `deny.toml` (`licenses`, `bans`, `sources`, `advisories.yanked`) while strictly preserving the target repository's existing `[advisories]` `ignore = [...]` block (or emitting empty `ignore = []` when bootstrapping a fresh target repo without leaking `harness-flow` CVE ignores).
2. Wire `verify_lint_ssot_for_repo` and `try_handle_verify_lint_ssot_cli` (`--verify-lint-ssot [--all-projects]`) in `learning_release.rs` and dispatch in `lifecycle.rs::try_handle_fast_cli_command`:
   - Resolve `harness/config/lint_ssot_baseline.toml` from `<repo_root>` first, falling back to `harness_flow_root`.
   - With `--all-projects`, iterate registered projects from `harness/config/rust_runtime_registry.json` (skipping Zero-Touch `nautilus-v2` and skipping missing host paths only when not matching active `repo_root`).
   - Emit `[LINT_SSOT_DRIFT]` fail-closed error listing every drift violation and exit non-zero on any drift.
3. Integrate `--verify-lint-ssot` into `.github/workflows/harness_flow_ci.yml` Job 2 and verify live `verify_lint_ssot_for_repo(&root)` passes in `crates/nautilus-rust-harness/tests/skill_ssot_hygiene_test.rs`.

### R3 — Unify `D:\harness-flow\Cargo.toml` `[workspace.lints]` & Extend 2PC `--sync-governance`
1. Update `D:\harness-flow\Cargo.toml` `[workspace.lints.rust]` and `[workspace.lints.clippy]` to match `[profile.base_rust]` 100% (enabling all 15 additional lints across production code under `-D warnings`).
2. Resolve all 9 production `unused_qualifications` warnings in `crates/nautilus-rust-harness/src/quality_audit.rs` and 2 test `redundant_clone` warnings in `crates/harness-core-pure/src/lib.rs`.
3. Add test-only `#![cfg_attr(test, allow(clippy::panic_in_result_fn, clippy::redundant_clone, unused_qualifications))]` in `crates/nautilus-rust-harness/src/lib.rs` and `#![allow(clippy::panic_in_result_fn)]` / `#![allow(clippy::panic_in_result_fn, clippy::redundant_clone)]` at the top of `tests/skill_ssot_hygiene_test.rs` & `tests/lifecycle_e2e_test.rs` so 100% of production targets (`--lib --bins`) enforce all 28 `base_rust` lints as `-D warnings` hard errors while preserving pre-existing test suites untouched (Red Line #2).
4. Extend `sync_governance_to_all_projects` (2PC in `learning_release.rs`) to atomically synchronize at each registered Rust project root (skipping self-overwrite on `harness-flow`, skipping `.worktrees/*`, and preserving Zero-Touch read-only `D:\nautilus-v2`):
   - `clippy.toml`, `rustfmt.toml`, `rust-toolchain.toml`, `harness/tools.toml` (LF-normalized SSOT), and
   - `deny.toml` via `merge_deny_toml_preserving_advisories_ignore` (preserving target repo's `advisories.ignore`).

### R4 — Automate `approved_ssot_version_bumps` YAML Propagation in `--prepare-wt` (`pg_store.rs` + `harness-core-pure`)
1. Per Owner decision (2026-12-21), keep `cargo_nextest = "0.9.150"` pinned in `WT-62B` and close the bootstrap gap permanently by wiring `extract_yaml_approved_ssot_bumps_from_spec_str` (`harness-core-pure::halt_gate_rules`) into `pg_store.rs::provision_worktree_contract_and_git_dir` so future SPEC files declaring `approved_ssot_version_bumps` in YAML frontmatter auto-populate `task_contract.json` with zero manual JSON editing.
2. Bump `cargo_nextest` `0.9.150 -> 0.9.152` cleanly in the follow-on `NRH-2.0.0` / downstream sync WT once the updated binary ships.

### R5 — Close `WT-62A` C3 P2 & High-Value Group-B P2 Fail-Closed Hardening
1. **`quality_audit.rs` (`WT-62A` C3 P2 #1 & #2)**:
   - In `is_verified_main_release_commit`, compute `compute_fnv1a64_hex` over `exe_path` bytes on disk and verify equality against `runtime_manifest.json.binary_fnv1a64` (closing the manifest-only gap).
   - When `task_contract.json` contains a non-null `approved_ssot_version_bumps`, parse strictly fail-closed (`?` / `.context("[CONTRACT_SCHEMA_INVALID] ...")`) instead of silently ignoring malformed schemas via `if let Ok(...)`.
2. **`semantic_gates.rs:104`**: Pass `"-uall"` to `git status --porcelain -uall` in `collect_live_diff_paths` so untracked directories (`?? bin/releases/NRH-*/`) never emit trailing-slash directory paths that cause false Red Line #1 rejections.
3. **`doct_scanner.rs:753`**: Exempt `crates/harness-core-pure/` alongside `crates/nautilus-rust-harness/` in `verify_workspace_directory_and_file_placement` so future submodules in `harness-core-pure` do not require a `shared_` prefix.
4. **`lifecycle.rs` & `telemetry_soak_gate.rs`**:
   - Call `clear_session_verify_state_best_effort` on `--close-prepare` and `--cicd-verify` paths in `lifecycle.rs`.
   - Bound `sync_known_tech_debt_sql` `UPDATE` CTE in `telemetry_soak_gate.rs` with deterministic `AND debt_id = (SELECT debt_id FROM harness.known_tech_debt WHERE project_id='{ep}' AND file_path='{ef}' AND category='{ec}' AND status='OPEN' ORDER BY debt_id ASC LIMIT 1)` and add a negative unit test asserting `!is_stop_gate_code_config_sql_path(".harness/last_verify_receipt.json")`.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Owner-approved `WT-62B` blueprint (`WT62_SPEC_AND_PLAN_DRAFT.md` Section 4 + 3 resolved Owner decisions on 2026-12-20: split `WT-62A/WT-62B`, crate-by-crate `financial_trading` rollout on `nautilus-rust-v2`, per-repo `advisories.ignore` preservation in `deny.toml` + `WT-62A` C3 P2 backlog + `semantic_gates.rs -uall` defect observed during `NRH-1.5.16` commit) (`RESOLVED`).
2. **Units & Bounds**: Exact `13 <= 15` governed files (`2` `.toml` + `11` `.rs`, strictly inside `ATOMIC_SCOPE_BLOCK_LIMIT = 15` with `0` waivers); `0` new external Cargo crates; `0` SQL DDL changes; `0` touches to `universal_gates.rs` and `main.rs`; `min_cooldown_days = 14`; `cargo_nextest` remains `"0.9.150"` until the automated SPEC-YAML bump ships in the next binary; every Rust module stays `<= 2,500` prod lines (`crates/harness-core-pure/src/lib.rs <= 2,200`, `learning_release.rs <= 2,000`, `lifecycle.rs <= 2,050`, `quality_audit.rs <= 2,485`) (`RESOLVED`).
3. **Failure Behavior (IF)**: Missing/malformed `lint_ssot_baseline.toml`, unknown section/key, missing or downgraded workspace lint (`warn` instead of `deny`), missing `deny.toml` or unsafe `wildcards`/`unknown-registry`/`unknown-git`, `cooldown_days < 14`, mismatched `exe_path` FNV-1a64 hash in `is_verified_main_release_commit`, malformed `approved_ssot_version_bumps` JSON, or 2PC staging/readback error -> immediate fail-closed `Err` (`[LINT_SSOT_DRIFT]` / `[CONTRACT_SCHEMA_INVALID]` / rollback) (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (`--no-db-test`, `0` SQL DDL changes); all mutations bounded strictly to `D:\harness-flow` worktree `WT-62B` (Zero-Touch `D:\nautilus-v2` and `D:\nautilus-rust-v2` during `WT-62B`; unit tests run exclusively in isolated temp dirs); `nautilus-rust-v2` lint adoption occurs in a dedicated downstream worktree after `WT-62B` seals (`RESOLVED`).
5. **Cross-Domain Impact**: `harness/config/lint_ssot_baseline.toml`, `--verify-lint-ssot`, and 2PC lint sync establish the permanent cross-repo Rust lint & supply-chain SSOT contract across `D:\harness-flow` and `D:\nautilus-rust-v2`, unblocking the `NRH-2.0.0` release binary (`RESOLVED`).

## 3. Verification & Acceptance Criteria
- `cargo fmt --all -- --check` -> Exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings` -> Exit 0 (with all 28 `base_rust` lints active on `D:\harness-flow`).
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` -> Exit 0.
- `cargo deny check` -> Exit 0 (`advisories ok, bans ok, licenses ok, sources ok`).
- `cargo nextest run --workspace --no-fail-fast` -> 100% PASS (including `skill_ssot_hygiene_test` live `--verify-lint-ssot` and `0.9.152` parity).
- `cargo run --bin nautilus-rust-harness -- --verify-lint-ssot` -> Exit 0 on `WT-62B`.
- `D:\harness-flow\harness-rust.cmd --verify-supply-chain --offline` -> PASS.
- Pinpoint `cargo mutants` on all newly added/edited safety functions (`harness_core_pure::lint_ssot`, `learning_release.rs`, `quality_audit.rs`, `semantic_gates.rs`, `doct_scanner.rs`) -> `0` safety missed.
- C3 Adversarial Review (`agy-pro`) -> `APPROVED` (`P0/P1 = 0`).
- `D:\harness-flow\harness-rust.cmd --audit-quality WT-62B` -> `ACCEPTED` / `ACCEPTED_WITH_DEFERRED_FINDINGS` (`BLOCKED = 0`, `UNVERIFIED = 0`, `0` safety missed, `GRAPH_INDEX_FRESH`).
- `D:\harness-flow\harness-rust.cmd --close-prepare WT-62B` -> `READY_FOR_OWNER_SIGN` (`AWAITING_OWNER_APPROVAL`).
