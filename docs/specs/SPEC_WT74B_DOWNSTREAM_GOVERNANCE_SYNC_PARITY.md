---
id: SPEC_WT74B_DOWNSTREAM_GOVERNANCE_SYNC_PARITY
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-74B
status: READY_FOR_WT74B
superseded_by: null
approved_ssot_version_bumps:
  - from: "configs/gates/ast_rules"
    to: ".agents/ast_rules"
target_files:
  - crates/harness-core-pure/src/mutation_policy.rs
  - crates/nautilus-rust-harness/src/ast_policy_gate.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - .agents/hooks/stop_verify_gate.ps1
  - .agents/ast_rules/no_silent_ok_unwrap_or_default.yml
  - configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml
  - .github/workflows/harness_flow_mutation_offload.yml
  - docs/specs/SPEC_WT74B_DOWNSTREAM_GOVERNANCE_SYNC_PARITY.md
  - docs/plans/PLAN_WT74B_DOWNSTREAM_GOVERNANCE_SYNC_PARITY.md
created_at: 2026-12-26
updated_at: 2026-12-26
commit_binding: 40ee9ca
---

# SPEC_WT74B — Downstream Governance Sync Parity: `.agents/ast_rules`, Halt-Gate Auto-Sync Exemptions & Clippy `disallowed-methods` Merge (`NRH-2.0.10`)

- **1:1 Implementation Plan**: [`PLAN_WT74B_DOWNSTREAM_GOVERNANCE_SYNC_PARITY.md`](../plans/PLAN_WT74B_DOWNSTREAM_GOVERNANCE_SYNC_PARITY.md)
- **Baseline**: `D:\harness-flow` `main` (`40ee9ca`, immediately following sealed `WT-74A`, bundled into `NRH-2.0.10` before `WT-74` Unified Living Architecture SSOT).
- **Atomic Scope**: `7` Rust source files (`mutation_policy.rs`, `ast_policy_gate.rs`, `learning_release.rs`, `quality_audit.rs`, `universal_gates.rs`, `git_worktree.rs`, `telemetry_soak_gate.rs`) + `1` PowerShell Stop Gate hook (`.agents/hooks/stop_verify_gate.ps1`) + `1` relocated YAML AST rule (`configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml` -> `.agents/ast_rules/no_silent_ok_unwrap_or_default.yml`) + `2` SPEC/PLAN docs (`0` new external crates, `0` SQL DDL migrations, every `crates/nautilus-rust-harness/src/*.rs` strictly `<= 2,500` production lines per `T7`).

---

## 1. Root Causes Identified from Downstream Project (`D:\nautilus-rust-v2`)

1. **`configs/` SSOT Cardinality Conflict (`configs/gates/ast_rules/`)**: `WT-72`/`WT-73` placed declarative `ast-grep` rules inside `configs/gates/ast_rules/`, causing `sync_governance_to_all_projects` to inject an extra file under `D:\nautilus-rust-v2\configs\` (`19 -> 20`), breaking `test_wt61_p5_config_ssot_completeness_and_unified_gate_invariants`.
2. **Asymmetric Runtime Lock & AST-Rule Exemption in `--verify-halt-gates`**: `git_worktree.rs`, `universal_gates.rs`, and `stop_verify_gate.ps1` exempted `.agents/harness_runtime_lock.json`, whereas `quality_audit::validate_candidate_allowed_paths` omitted it (and newly synced `.agents/ast_rules/*.yml`), causing `--verify-halt-gates` to self-block files updated by the Harness runtime itself.
3. **Destructive Downstream `clippy.toml` Overwrite**: `sync_governance_to_all_projects` blindly overwrote `<downstream>/clippy.toml` with `D:\harness-flow\clippy.toml`, erasing `WT-70B`'s downstream-stricter `std::process::Command::new` entry in `D:\nautilus-rust-v2\clippy.toml` (whereas adding `Command::new` directly to `D:\harness-flow\clippy.toml` would break ~80 legitimate CLI subprocess calls inside `nautilus-rust-harness`).

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT74B-01` — Relocate Declarative AST Rules to `.agents/ast_rules` (`ast_policy_gate.rs`, `learning_release.rs`, `.agents/ast_rules/`)**:
   - Change `AST_RULES_REL_DIR` in `crates/nautilus-rust-harness/src/ast_policy_gate.rs` from `"configs/gates/ast_rules"` to `".agents/ast_rules"`.
   - Copy `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml` to `.agents/ast_rules/no_silent_ok_unwrap_or_default.yml` (Owner-approved Option A: retain the legacy `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml` transition shim solely inside `D:\harness-flow` for this `NRH-2.0.9 -> NRH-2.0.10` bootstrap release so installed `NRH-2.0.9` passes Stage 1 `--verify-halt-gates` & `--audit-quality` on `WT-74B`; remove the legacy directory in `WT-74` once `NRH-2.0.10` is active).
   - Keep `sync_governance_to_all_projects` propagating validated LF-normalized `.agents/ast_rules/*.yml`/`.yaml` rules fail-closed exclusively to `<downstream>/.agents/ast_rules/` without ever touching `<downstream>/configs/`.

2. **`REQ-WT74B-02` — Symmetric Fail-Closed Exemption for `.agents/harness_runtime_lock.json` and Flat `.agents/ast_rules/*.yml|.yaml` (`ast_policy_gate.rs`, `quality_audit.rs`, `universal_gates.rs`, `git_worktree.rs`, `telemetry_soak_gate.rs`, `.agents/hooks/stop_verify_gate.ps1`)**:
   - Define single-source-of-truth helpers in `crates/nautilus-rust-harness/src/ast_policy_gate.rs`:
     - `is_runtime_auto_synced_ast_rule_path(raw_path: &str) -> bool`: returns `true` ONLY for normalized flat direct children `.agents/ast_rules/<name>.yml` or `.yaml` (case-insensitive extension, non-empty filename, no nested `/`, no `..` traversal).
     - `is_runtime_auto_synced_governance_path(raw_path: &str) -> bool`: returns `true` ONLY for `.agents/harness_runtime_lock.json` or `is_runtime_auto_synced_ast_rule_path(raw_path)`.
     - `is_valid_runtime_auto_synced_ast_rule(repo_root: &Path, raw_path: &str) -> bool`: fail-closed check requiring `is_runtime_auto_synced_ast_rule_path`, regular non-symlink file on disk (`symlink_metadata().is_file()`), and valid `harness_core_pure::policy_graduation::parse_ast_rule_yaml`.
   - Wire these helpers symmetrically into:
     - `quality_audit::validate_candidate_allowed_paths` (`+1` prod line, keeping `quality_audit.rs <= 2,500`).
     - `universal_gates::is_permitted_system_artifact` (`0` net prod lines, keeping `universal_gates.rs == 2,500`).
     - `git_worktree::is_ephemeral_harness_receipt_path`.
     - `telemetry_soak_gate::is_stop_gate_code_config_sql_path` and `.agents/hooks/stop_verify_gate.ps1::Test-IsCodeConfigSqlPath` (identical flat `.yml`/`.yaml` + no `..` predicate).

3. **`REQ-WT74B-03` — Pure Fail-Closed `clippy.toml` `disallowed-methods` Merge (`mutation_policy.rs`, `learning_release.rs`)**:
   - Implement pure zero-I/O `merge_clippy_toml_preserving_disallowed_methods(ssot_clippy_raw: &str, existing_target_raw: Option<&str>) -> Result<String, String>` in `crates/harness-core-pure/src/mutation_policy.rs`:
     - Synchronizes all base SSOT settings and baseline `disallowed-methods` entries from `ssot_clippy_raw` (in SSOT order, updating SSOT reasons if changed).
     - Strictly preserves (unions) any additional `disallowed-methods` entries present in `existing_target_raw` whose `path` is not already in SSOT (e.g., `WT-70B`'s `std::process::Command::new` in `D:\nautilus-rust-v2\clippy.toml`), deduplicating by canonical `path` and preserving target order.
     - Fails closed with typed error tags (`[CLIPPY_MERGE_INVALID_SSOT]`, `[CLIPPY_MERGE_INVALID_TARGET]`, `[CLIPPY_MERGE_INVALID_ENTRY]`) on missing/unclosed `disallowed-methods = [...]` in SSOT, unclosed `disallowed-methods` in target, or entries missing a non-empty `path` string.
     - Normalizes output to LF with trailing newline.
   - Wire `merge_clippy_toml_preserving_disallowed_methods` in `learning_release::sync_governance_to_all_projects` when syncing `clippy.toml` to downstream projects (`proj_path != repo.harness_flow_root`).

4. **`REQ-WT74B-04` — Mutation Offload Workflow `ast-grep 0.51.4` Parity (Owner-Approved Option A, `.github/workflows/harness_flow_mutation_offload.yml`)**:
   - Add the exact pinned SHA-256 verified `ast-grep 0.51.4` installation step (matching `.github/workflows/harness_flow_ci.yml:40-50`) to the `mutate-shard` job so mutation baselines touching `ast_policy_gate.rs` execute identically to `Canary CI` on `ubuntu-latest`.

---

## 3. Acceptance Criteria

- **`AC-WT74B-01`**: `AST_RULES_REL_DIR == ".agents/ast_rules"`, `.agents/ast_rules/no_silent_ok_unwrap_or_default.yml` exists, and `sync_governance_to_all_projects` propagates validated rules strictly to `<downstream>/.agents/ast_rules/` leaving `<downstream>/configs/` untouched (while `D:\harness-flow` retains the `NRH-2.0.9 -> NRH-2.0.10` bootstrap copy in `configs/gates/ast_rules/` per Owner-approved Option A).
- **`AC-WT74B-02`**: `validate_candidate_allowed_paths`, `is_permitted_system_artifact`, `is_ephemeral_harness_receipt_path`, `is_stop_gate_code_config_sql_path`, and `.agents/hooks/stop_verify_gate.ps1` accept `.agents/harness_runtime_lock.json` and valid flat `.agents/ast_rules/*.yml`/`.yaml` while rejecting nested paths, path traversal (`..`), non-YAML files, malformed YAML (in `universal_gates`), and unrelated `.agents/**` files.
- **`AC-WT74B-03`**: `merge_clippy_toml_preserving_disallowed_methods` preserves downstream `std::process::Command::new` (and arbitrary extra `disallowed-methods`), updates SSOT thresholds/reasons, deduplicates matching `path` entries, fails closed on malformed/unclosed arrays, and `sync_governance_to_all_projects` uses it without overwriting `D:\nautilus-rust-v2`'s extra `disallowed-methods`.
- **`AC-WT74B-04`**: Full workspace `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo doc --no-deps --workspace`, `cargo nextest run --workspace`, `--verify-lint-ssot --all-projects`, `--sync --verify`, `--verify-halt-gates`, `--dbtest-verify WT-74B`, `--audit-quality WT-74B`, and C3 review all pass with zero regressions.

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner requested bundling 3 downstream sync parity fixes from `D:\nautilus-rust-v2` into `WT-74B` prior to cutting `NRH-2.0.10`, keeping **`WT-74` (`WP-74.1..74.5`)** reserved unchanged for `SPEC_PLAN_UNIFIED_LIVING_SSOT.md`. | `RESOLVED` |
| **2. Units & Bounds** | `7` Rust source files (`<= 7` surgical cap, `<= 15` atomic scope cap), `1` PowerShell Stop Gate hook, `1` relocated YAML AST rule; `0` new external crates; `0` SQL DDL migrations; `universal_gates.rs == 2,500` prod lines (`0` net delta); `quality_audit.rs <= 2,500`; `learning_release.rs <= 2,500`. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Any nested path, `..` traversal, non-YAML file, symlink, or invalid YAML under `.agents/ast_rules/` fails closed; any missing/unclosed `disallowed-methods` array or malformed entry in `clippy.toml` fails closed with typed error tags (`[CLIPPY_MERGE_INVALID_*]`). | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness OS lane (`crates/harness-core-pure/**`, `crates/nautilus-rust-harness/**`, `.agents/hooks/**`, `.agents/ast_rules/**`); requires cross-model C3 review + Owner `\vault\sign WT-74B`; release binary packaging (`NRH-2.0.10`) deferred to Owner terminal (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Relocating AST rules to `.agents/ast_rules/` preserves `D:\nautilus-rust-v2\configs\` cardinality (`19` files, unblocking `test_wt61_p5_config_ssot_completeness_and_unified_gate_invariants`), prevents `--verify-halt-gates` self-blocking on runtime lock/AST sync, and preserves downstream `WT-70B` `std::process::Command::new` in `clippy.toml` without mutating `D:\harness-flow` CLI call sites. | `RESOLVED` |
