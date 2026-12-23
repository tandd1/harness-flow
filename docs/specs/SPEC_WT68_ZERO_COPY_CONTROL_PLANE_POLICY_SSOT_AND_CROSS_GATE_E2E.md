---
id: SPEC_WT68_ZERO_COPY_CONTROL_PLANE_POLICY_SSOT_AND_CROSS_GATE_E2E
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-68
status: READY_FOR_WT68
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/config.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/supply_chain_gate.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - docs/specs/SPEC_WT68_ZERO_COPY_CONTROL_PLANE_POLICY_SSOT_AND_CROSS_GATE_E2E.md
  - docs/plans/PLAN_WT68_ZERO_COPY_CONTROL_PLANE_POLICY_SSOT_AND_CROSS_GATE_E2E.md
approved_ssot_version_bumps:
  - from: 'proj_root.join("harness/tools.toml").is_file()'
    to: '!proj_root.join("harness").exists()'
  - from: 'assert!('
    to: 'assert!(!proj_root.join("harness").exists());'
  - from: 'verify_supply_chain_in_repo(&dir, Some("main")'
    to: 'verify_supply_chain_in_repo(&dir, &dir, Some("main")'
created_at: 2026-12-23
updated_at: 2026-12-23
commit_binding: be18b04
---

# SPEC_WT68 — DO-330 Zero-Copy Control Plane Policy SSOT & Cross-Gate E2E (`NRH-2.0.5`)

- **1:1 Implementation Plan**: [`PLAN_WT68_ZERO_COPY_CONTROL_PLANE_POLICY_SSOT_AND_CROSS_GATE_E2E.md`](../plans/PLAN_WT68_ZERO_COPY_CONTROL_PLANE_POLICY_SSOT_AND_CROSS_GATE_E2E.md)
- **Baseline**: `D:\harness-flow` `main` (`be18b04`, `NRH-2.0.4`), targeting patch release **`NRH-2.0.5`**.
- **Owner Architectural Decision**: Architecture A — **Zero-Copy Control Plane (DO-330 + NautilusTrader Clean-Slate)**.
- **Atomic Scope**: `7` Rust files (`6` source + `1` E2E fixture setup) + `2` SPEC/PLAN docs (`9 <= 10` governed files, `0` waivers, `0` new external crates, `ALLOWED_ROOT_DIRS == 18` untouched).

---

## 1. Empirical Root Cause (`NRH-2.0.4` Sync Failure on `D:\nautilus-rust-v2`)

1. **Cross-Gate SSOT Contradiction**:
   - `sync_governance_to_all_projects` (`learning_release.rs:776-788`, originating from `SPEC_WT62B` R3) copied Control-Plane internal policy files `harness/tools.toml` and `harness/config/lint_ssot_baseline.toml` verbatim into downstream repositories (`D:\nautilus-rust-v2\harness\`).
   - Meanwhile, `doct_scanner.rs` enforces the 5-Folder Clean-Slate Invariant (`ALLOWED_ROOT_DIRS.len() == 18`), rejecting any root `harness/` directory in non-Control-Plane repos with `[FORBIDDEN_ROOT_DIRECTORY]`.
   - Conversely, `verify_lint_ssot_for_repo`, `supply_chain_gate::verify_supply_chain_in_repo`, and `mutation_freeze_gate` looked only inside `repo_root/harness/...`, creating a Catch-22 where deleting `harness/` broke `--verify-lint-ssot` / `--verify-supply-chain` and keeping `harness/` broke `--sync --verify`.
2. **Missing Cross-Gate Verification**:
   - Prior `WT-62B` and `WT-65` unit tests validated `sync_governance_to_all_projects` + `verify_lint_ssot_for_repo` in isolation without running `doct_scanner::run_doct_sync_and_verify` and `supply_chain_gate::verify_supply_chain_in_repo` against the same synced downstream repo.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT68-01` — Canonical Control Plane Policy Resolver (`crates/nautilus-rust-harness/src/config.rs`)**:
   - Introduce `pub fn resolve_control_plane_policy_file(repo_root: &Path, control_plane_root: &Path, rel_path: &str) -> PathBuf`:
     - When `repo_root` is the Control Plane (`normalize_path_key(repo_root) == normalize_path_key(control_plane_root)`, a worktree under `control_plane_root/.worktrees/`, or `detect_project_id(repo_root) == "harness-flow"`), returns `repo_root.join(rel_path)` if `symlink_metadata().is_ok()` (failing closed on corrupt local non-file/broken-symlink entries), else falls back to `control_plane_root.join(rel_path)`.
     - When `repo_root` is a downstream repo (e.g., `nautilus-rust-v2`), ALWAYS resolves strictly to `control_plane_root.join(rel_path)` so a rogue local `harness/` file in a downstream repo can never override Control Plane SSOT policy.
2. **`REQ-WT68-02` — Zero-Copy Downstream Governance Sync & Lint SSOT (`crates/nautilus-rust-harness/src/learning_release.rs`)**:
   - Supersedes `SPEC_WT62B` R3 downstream copy of `harness/`: `sync_governance_to_all_projects` MUST sync ONLY native Rust/Git/Agent files (`clippy.toml`, `rustfmt.toml`, `rust-toolchain.toml`, `deny.toml`, `.cargo/config.toml`, `.gitignore`, `.agents/harness_runtime_lock.json`, `.agents/rules/maker_checker_policy.md`) into downstream repos and MUST NOT copy `harness/tools.toml` or `harness/config/lint_ssot_baseline.toml`.
   - `verify_lint_ssot_for_repo(repo_root, harness_flow_root)` MUST resolve both `harness/config/lint_ssot_baseline.toml` and `harness/tools.toml` via `resolve_control_plane_policy_file(repo_root, harness_flow_root, ...)`.
   - Update the two superseded downstream-copy assertions in `test_wt62b_verify_lint_ssot_and_2pc_lint_sync` and `test_wt65_2pc_sync_preserves_crt_static_and_detects_linker_drift` to enforce the stronger Zero-Copy invariant (`!proj_root.join("harness").exists()`), keeping all other assertions strictly invariant.
3. **`REQ-WT68-03` — Zero-Copy Supply-Chain Gate (`crates/nautilus-rust-harness/src/supply_chain_gate.rs`, `lifecycle.rs`)**:
   - Following `RC-0A` Canonical Signature, update:
     - `verify_supply_chain_in_repo(repo_root: &Path, control_plane_root: &Path, base_ref_opt: Option<&str>, cooldown_days_override: Option<u64>, offline: bool) -> Result<SupplyChainReport>` to resolve `TOOLS_CATALOG_REL_PATH` via `resolve_control_plane_policy_file(repo_root, control_plane_root, TOOLS_CATALOG_REL_PATH)`.
     - `try_handle_supply_chain_cli(repo: &RepoContext, args: &[String]) -> Result<bool>` to pass `&repo.repo_root` and `&repo.harness_flow_root`.
     - `lifecycle.rs` CLI dispatcher to pass `&config.repo`.
     - Update existing unit test call-sites in `supply_chain_gate.rs` to pass `&dir` as `control_plane_root` (zero weakened assertions).
4. **`REQ-WT68-04` — Zero-Copy Mutation Policy & Cache Key Parity (`crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`, `tests/lifecycle_e2e_test.rs`)**:
   - Following `RC-0A` Canonical Signature, update `pub fn compute_mutation_cache_key_sha256(repo_root: &Path, control_plane_root: &Path, touched_rs: &[String], diff_patch: &str) -> Result<String>` directly (zero parallel wrappers) and resolve `harness/config/lint_ssot_baseline.toml` via `resolve_control_plane_policy_file(repo_root, control_plane_root, "harness/config/lint_ssot_baseline.toml")` sharing one `control_plane_root` with `load_mutation_policy_from_baseline` in `run_diff_mutation_gate_using_programs`.
   - **Fail-Closed Contract & Ordering (Owner-approved Option B)**: Remove the silent `MutationPolicySsot::default()` fallback. In `run_diff_mutation_gate_using_programs`, validate `load_mutation_policy_from_baseline` **before** cache-key computation and cache lookup so when `harness/config/lint_ssot_baseline.toml` is missing from both `repo_root` and `control_plane_root` (`LINT_SSOT_BASELINE_MISSING`), fails I/O read (`LINT_SSOT_BASELINE_READ_FAILED`), or fails policy parsing (`MUTATION_POLICY_INVALID`), the gate ALWAYS invalidates stale cache, records a `FindingSeverity::Blocked` finding, **and** returns `Err(...)` directly (propagated via `?` by its sole production caller `quality_audit.rs:2073`).
   - Seed the real SSOT `harness/config/lint_ssot_baseline.toml` into `fx.main_dir` (Control Plane root, keeping `wt_dir` zero-copy) in `lifecycle_e2e_test.rs::test_e2e_wt56_diff_mutation_gate_live_and_missing_tool_blocked` without modifying any assertions.
5. **`REQ-WT68-05` — Cross-Gate E2E Invariant Test (`crates/nautilus-rust-harness/src/learning_release.rs`)**:
   - Add `test_wt68_zero_copy_control_plane_cross_gate_e2e` exercising ALL four gates on the same synced mock downstream repo (`nautilus-rust-v2`):
     1. `sync_governance_to_all_projects(&hf_ctx)` creates zero `proj_root/harness/` directory,
     2. `doct_scanner::run_doct_sync_and_verify` reports `0` `[FORBIDDEN_ROOT_DIRECTORY]` directives,
     3. `verify_lint_ssot_for_repo(&proj_root, &hf_root)` PASSES reading Control Plane policy,
     4. `supply_chain_gate::verify_supply_chain_in_repo(&proj_root, &hf_root, Some("main"), None, true)` PASSES reading `harness/tools.toml` from Control Plane without any copy in `proj_root`.
6. **`REQ-WT68-06` — Hermetic Linux CI Control-Plane Binding & Codex C3 High-Reasoning Restore (`lifecycle.rs`, `c3_evaluator.rs`, Owner-approved zero-debt bundle for `NRH-2.0.5`)**:
   - Bind `cfg.repo.harness_flow_root = root.clone()` inside `lifecycle::tests::test_wt61b_fast_cli_routes_supply_chain_and_verify_staged` so hermetic Linux CI runs never depend on Windows default `D:\harness-flow`.
   - Pass `"-c", "model_reasoning_effort=high"` in `C3Provider::Codex.command_spec()` so `--ignore-user-config` no longer degrades `codex-c3` to `reasoning_output_tokens = 0`; update `test_wt58_codex_jsonl_priority_waterfill_and_cross_model_enforcement` to assert the exact hardened CLI flag list.

---

## 3. Acceptance Criteria

- **`AC-WT68-01`**: `test_wt68_zero_copy_control_plane_cross_gate_e2e` proves `sync_governance_to_all_projects` leaves `proj_root/harness/` absent while `doct_scanner`, `verify_lint_ssot_for_repo`, and `verify_supply_chain_in_repo` all PASS simultaneously on the same downstream repo.
- **`AC-WT68-02`**: Unit test in `supply_chain_gate.rs` proves a downstream repo with zero `harness/tools.toml` resolves `tools.toml` from `control_plane_root` and still fails closed (`[TOOLS_TOML_MISSING]`) when neither `repo_root` nor `control_plane_root` contains `harness/tools.toml`.
- **`AC-WT68-03`**: `doct_scanner.rs` (`ALLOWED_ROOT_DIRS.len() == 18`) and `crates/harness-core-pure` remain 100% untouched.
- **`AC-WT68-04`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --no-fail-fast`, `--sync --verify`, `--verify-lint-ssot`, `--verify-supply-chain --offline`, `--audit-quality WT-68`, and C3 review all PASS.
- **`AC-WT68-05`**: `lifecycle::tests::test_wt61b_fast_cli_routes_supply_chain_and_verify_staged` passes hermetically on Ubuntu Linux GitHub Actions CI without `D:\harness-flow`, and `C3Provider::Codex.command_spec()` emits `-c model_reasoning_effort=high` (verified live to produce `reasoning_output_tokens > 0`).

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Explicit Owner architectural decision (`Architecture A: DO-330 Zero-Copy Control Plane`) following `NRH-2.0.4` `--sync --verify` `[FORBIDDEN_ROOT_DIRECTORY]` HALT on `D:\nautilus-rust-v2`. | `RESOLVED` |
| **2. Units & Bounds** | Strictly `7` Rust files (`6` source + `1` E2E fixture setup) + `2` SPEC/PLAN docs (`9 <= 10`); `0` new external crates; `ALLOWED_ROOT_DIRS == 18` untouched; `crates/harness-core-pure` untouched. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | If neither `repo_root` nor `control_plane_root` has `harness/tools.toml` or `harness/config/lint_ssot_baseline.toml`, or if reading/parsing the baseline fails, gates fail closed with hard `Err` (`[TOOLS_TOML_MISSING]` / `[LINT_SSOT_BASELINE_MISSING]` / `[LINT_SSOT_BASELINE_READ_FAILED]` / `[MUTATION_POLICY_INVALID]`, plus `Blocked` finding in `mutation_freeze_gate`). Any rogue `harness/` directory left in downstream repo fails closed via `doct_scanner` (`[FORBIDDEN_ROOT_DIRECTORY]`). | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness lane (`crates/nautilus-rust-harness/**`); requires independent C3 review + Owner `\vault\sign WT-68`; `NRH-2.0.5` binary packaging (`--build-release-binary`) remains strictly Owner-executed (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Unblocks clean `NRH-2.0.5` governance sync and `WT-70A/B/C` rollout on `D:\nautilus-rust-v2` with zero duplicate policy files across repositories. | `RESOLVED` |
