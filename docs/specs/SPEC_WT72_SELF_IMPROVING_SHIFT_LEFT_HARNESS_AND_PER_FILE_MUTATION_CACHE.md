---
id: SPEC_WT72_SELF_IMPROVING_SHIFT_LEFT_HARNESS_AND_PER_FILE_MUTATION_CACHE
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-72
status: READY_FOR_WT72
superseded_by: null
target_files:
  - crates/harness-core-pure/src/lib.rs
  - crates/harness-core-pure/src/policy_graduation.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/ast_policy_gate.rs
  - crates/nautilus-rust-harness/src/learning_loop_engine.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml
  - .github/workflows/harness_flow_ci.yml
  - docs/specs/SPEC_WT72_SELF_IMPROVING_SHIFT_LEFT_HARNESS_AND_PER_FILE_MUTATION_CACHE.md
  - docs/plans/PLAN_WT72_SELF_IMPROVING_SHIFT_LEFT_HARNESS_AND_PER_FILE_MUTATION_CACHE.md
created_at: 2026-12-24
updated_at: 2026-12-24
commit_binding: 8533121
---

# SPEC_WT72 — 2-Lane Self-Improving Shift-Left Harness, Declarative AST Engine, Per-File Mutation Cache & Upstream Fail-Closed Fixes (`NRH-2.0.9`)

- **1:1 Implementation Plan**: [`PLAN_WT72_SELF_IMPROVING_SHIFT_LEFT_HARNESS_AND_PER_FILE_MUTATION_CACHE.md`](../plans/PLAN_WT72_SELF_IMPROVING_SHIFT_LEFT_HARNESS_AND_PER_FILE_MUTATION_CACHE.md)
- **Baseline**: `D:\harness-flow` `main` (`NRH-2.0.8`, commit `8533121`), targeting release **`NRH-2.0.9`** (packaged only after active downstream worktrees on `D:\nautilus-rust-v2` close cleanly).
- **Atomic Scope**: `9` Rust source files (`2` new cohesive modules + `7` surgical edits) + `1` declarative AST PDI rule (`configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml`) + `1` pinned Linux CI tool setup (`.github/workflows/harness_flow_ci.yml`) + `2` SPEC/PLAN docs (`13 <= 15` governed files, `0` new external crates, `0` SQL DDL migrations, `0` pre-existing test assertion mutations, `0` bytes added to `.agents/`, every `crates/nautilus-rust-harness/src/*.rs` strictly `<= 2,500` production lines per `T7`).

---

## 1. Empirical Root Causes

1. **No Distinction Between Hot-Reloadable Policy (`PDI`) vs Compiled Engine Upgrades (`EOC`)**: During `WT-71` and `WT-70A`, every newly discovered recurring defect pattern (even pure structural AST anti-patterns) required a full `D:\harness-flow` WT + C3 + `\vault\sign` + `NRH` binary release cycle before taking effect.
2. **Whole-Worktree Mutation Cache Invalidation (`~45 min` Re-Audit Penalty)**: `mutation_freeze_gate.rs` hashes the entire worktree diff and all files under `crates/` into a single key. Editing `1` file after C3 review invalidates all unchanged files in the same WT and forces a full re-run of `cargo-mutants` across every touched file.
3. **Late `ACCOUNTABILITY_FOOTER` & `DISHONEST_TRACE_RECONCILIATION` Checks**: `audit_trace_file` and `audit_trace_honesty` currently execute only in `--close-prepare` (`lifecycle.rs:688,727`) — AFTER cross-model C3 review — causing avoidable extra commits and C3 rounds (`GRAD-AUDIT-FAIL--ACCOUNTABILITY-FOOTER-IN` 9x, `GRAD-DISHONEST-TRACE-RECONCILIATION` 6x).
4. **Fail-Open Missing `MERGE_HEAD` in `verify_merge_head_sealed_provenance`**: `learning_release.rs:1441-1443` returns `Ok(())` when `resolve_ref_sha(repo_root, "MERGE_HEAD")` is `None` on `main`/`master` (such as clean conflict-free `git merge --no-ff` before Git writes `.git/MERGE_HEAD`).
5. **Ephemeral `%TEMP%` Test Directories Polluting `rust_runtime_registry.json`**: `ensure_runtime_binary_auto_synced` (`learning_release.rs:342-350`) auto-registers any existing directory passed to `--repo-root`, polluting `D:\harness-flow\harness\config\rust_runtime_registry.json` with dead `AppData/Local/Temp/*` integration-test directories.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT72-01` — 2-Lane Upgrade Classification (`HOT_POLICY_NOW` vs `COMPILED_ENGINE_NEXT`) & Remediation Hints (`crates/harness-core-pure/src/policy_graduation.rs`, `learning_loop_engine.rs`, `telemetry_soak_gate.rs`)**:
   - Define `UpgradeLane` (`HotPolicyNow`, `CompiledEngineNext`) with stable string serialization (`"HOT_POLICY_NOW"`, `"COMPILED_ENGINE_NEXT"`) and pure `classify_upgrade_lane(recommended_gate_type, target_left_stage, symptom, root_cause) -> (UpgradeLane, String)` returning both lane and an actionable fail-closed `remediation_hint`.
   - Extend `RuleGraduationCandidate` additively with `#[serde(default)] pub upgrade_lane: String` and `#[serde(default)] pub remediation_hint: String`, populated in `analyze_rule_graduation_candidates`, persisted into `docs/reports/rule_graduation_candidates.json`, and displayed in `format_rule_graduation_candidates_summary`.

2. **`REQ-WT72-02` — Declarative AST Policy Engine (`configs/gates/ast_rules/*.yml`, `crates/harness-core-pure/src/policy_graduation.rs`, `crates/nautilus-rust-harness/src/ast_policy_gate.rs`, `quality_audit.rs`)**:
   - Parse and fail-closed validate declarative YAML AST rule files in `configs/gates/ast_rules/*.yml` using pure stdlib parsing (zero external YAML crate), requiring non-empty `id`, `language`, `severity`, `message`, `remediation_hint`, and `rule:` pattern block, plus optional `must_match:` / `must_not_match:` self-test samples.
   - Execute active `.yml` rules via `ast-grep` (resolving `ast-grep` first, fallback verified `sg` whose `--version` output contains `ast-grep` to reject Linux `/usr/bin/sg` from `shadow-utils`, fail-closed `FindingSeverity::Blocked` if binary missing, non-zero execution failure, or invalid JSON output) using `ast-grep scan --rule <file> --json=compact <targets>`, filtering out matches strictly inside `#[cfg(test)]` regions of `.rs` files via `semantic_gates::extract_production_code_lines`, and pin SHA-256 verified `ast-grep 0.51.4` in `.github/workflows/harness_flow_ci.yml` for Ubuntu CI parity.
   - Ship initial PDI rule `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml` catching single-line and multi-line `$EXPR.ok().unwrap_or_default()` in Rust production code with `0` false positives across `D:\harness-flow`.
   - Wire declarative AST evaluation into BOTH Stage 1 (`verify_candidate_diff_and_halt_gates`, blocking dirty `.rs` violations with remediation hint) AND Layer 3 (`execute_quality_audit_detailed`, emitting `FindingSeverity::Blocked` / `FindingSeverity::Verified`).

3. **`REQ-WT72-03` — `--promote-policy <GRAD-ID>` CLI With Google Tricorder Dry-Run (`ast_policy_gate.rs`, `learning_loop_engine.rs`)**:
   - Wire `--promote-policy <GRAD-ID>` (with optional `--dry-run`) in `try_handle_learning_cli_command`.
   - Load `docs/reports/rule_graduation_candidates.json`; fail closed if `<GRAD-ID>` is absent or `upgrade_lane != "HOT_POLICY_NOW"` (instructing Owner to track it under `COMPILED_ENGINE_NEXT`).
   - Synthesize candidate PDI rule (AST YAML or `harness_invariants.json` forbidden pattern) with explicit `remediation_hint` + `must_match` / `must_not_match` fixtures.
   - Execute **Tricorder Verification** before writing any file:
     1. Positive fixture MUST match (`>= 1` hit) and negative fixture MUST NOT match (`0` hits);
     2. Dry-run across all production `.rs` files in `crates/` MUST yield **`0` false positives**; any `> 0` match triggers automatic abort/rollback with `[TRICORDER_DRY_RUN_FALSE_POSITIVE]` and leaves `configs/gates/` untouched.
   - Only when `dry_run == false` and Tricorder passes with `0` false positives does it atomically write the rule into `configs/gates/`.

4. **`REQ-WT72-04` — Per-File Hash-Keyed Incremental Mutation Cache (`policy_graduation.rs`, `ast_policy_gate.rs`, `mutation_freeze_gate.rs`)**:
   - Add pure `PerFileMutationEntry` (`relative_path`, `file_blob_sha256`, `diff_hunk_sha256`, `workspace_env_sha256`, `total_viable`, `caught`, `timeout`, `missed`, `unviable`, `safety_branch_missed_count`), `split_unified_diff_by_file`, `select_reusable_per_file_entries`, and `merge_per_file_cached_and_fresh_eval` in `crates/harness-core-pure/src/policy_graduation.rs`.
   - Persist per-file verified cache at `.harness/mutation_per_file_cache_<wt_slug>.json` alongside the existing full-WT cache receipt (preserving backward compatibility with all existing cache tests).
   - Enforce strict fail-closed reuse invariants:
     - `workspace_env_sha256` covers `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.config/nextest.toml`, `.cargo/*`, `lint_ssot_baseline.toml`, AND all integration test files under `crates/*/tests/**`.
     - A cached file `F` is reusable ONLY IF `F`'s current `file_blob_sha256`, `diff_hunk_sha256`, and `workspace_env_sha256` match verbatim, `F.missed == 0`, `F.safety_branch_missed_count == 0`, `F.total_viable > 0`, AND conservative module-reference invalidation confirms `F` does not reference any changed module's stem (`changed_stem`) nor did any shared crate root (`lib.rs`, `config.rs`, `domain.rs`) change.
     - When `reusable` and `changed_files` are both non-empty, write `.harness/wt_diff_incremental.patch` containing only `changed_files` diff hunks, execute `cargo-mutants` with live baseline (`skip_baseline = false`), merge fresh outcomes + cached per-file counts with exact conservation, and verify final `kill_rate >= required_threshold && safety_branch_missed.is_empty()`.
     - On `HARNESS_MUTATION_NO_CACHE=1`, baseline failure, policy error, or any gate failure, clear BOTH full-WT and per-file caches (fail-closed).

5. **`REQ-WT72-05` — Shift-Left `TRACE_<WT>.md` `ACCOUNTABILITY_FOOTER` & Honesty Check Into `--audit-quality` (`quality_audit.rs`)**:
   - In `execute_quality_audit_detailed`, when `docs/traces/TRACE_<WT_SLUG>.md` exists in `repo_root` (or when `wt_id` is a real worktree ID with `task_contract.json`), execute `audit_trace_file` (`SKIPPED` / `UNCHECKED` / `RISKS`) and `universal_gates::audit_trace_honesty` (`DISHONEST_TRACE_RECONCILIATION`) BEFORE finalizing Layer 5 `audit_findings_<wt>.json` so incomplete or dishonest trace footers fail at Stage 2 (`--audit-quality`) rather than after C3 review at `--close-prepare`.

6. **`REQ-WT72-06` — Fail-Closed Missing `MERGE_HEAD` in `verify_merge_head_sealed_provenance` (`learning_release.rs`)**:
   - In `verify_merge_head_sealed_provenance`, when current branch is `main` or `master` and `resolve_ref_sha(repo_root, "MERGE_HEAD")` is `None`, fail closed with `🛑 [MERGE_BLOCKED: MISSING_MERGE_HEAD]` instead of silently returning `Ok(())`.

7. **`REQ-WT72-07` — Block Ephemeral `%TEMP%` Directories From Auto-Registration (`policy_graduation.rs`, `learning_release.rs`)**:
   - Implement pure `is_ephemeral_temp_project_root(normalized_path: &str, temp_roots: &[String]) -> bool` matching OS `std::env::temp_dir()`, `AppData/Local/Temp/`, `/.harness_mutants_tmp/`, `/tmp/`, `/var/tmp/`.
   - In `ensure_runtime_binary_auto_synced`, production builds (`#[cfg(not(test))]`) MUST unconditionally return `Ok(())` immediately without reading/modifying `harness/config/rust_runtime_registry.json` or pushing runtime pins whenever `is_ephemeral_temp_project_root` is `true` (under `#[cfg(test)]` only, a co-located sibling sandbox where both `harness_flow_root` and `repo_root` share the same temp parent is permitted solely to preserve pre-existing E2E sandbox unit test invariance under Red Line #2).

---

## 3. Acceptance Criteria

- **`AC-WT72-01`**: Unit tests verify `classify_upgrade_lane` routes config/regex/AST patterns to `HOT_POLICY_NOW` and Rust engine/CLI/schema defects to `COMPILED_ENGINE_NEXT`, always with non-empty `remediation_hint`, and `analyze_rule_graduation_candidates` persists both fields into `rule_graduation_candidates.json`.
- **`AC-WT72-02`**: Unit + live `ast-grep` tests verify `ast_policy_gate` loads `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml`, catches single-line and multi-line `.ok().unwrap_or_default()` in production `.rs` code, ignores `#[cfg(test)]`, fails closed on malformed YAML or missing binary, and yields `0` false positives across `D:\harness-flow`.
- **`AC-WT72-03`**: Unit tests verify `--promote-policy` rejects `COMPILED_ENGINE_NEXT` candidates, aborts with `[TRICORDER_DRY_RUN_FALSE_POSITIVE]` and leaves `configs/gates/` untouched when dry-run hits a match, and atomically writes the promoted rule when fixtures and dry-run pass with `0` false positives.
- **`AC-WT72-04`**: Unit tests verify `split_unified_diff_by_file`, `select_reusable_per_file_entries` (blob mismatch, hunk mismatch, env mismatch, missed > 0, conservative module-reference invalidation, and clean reuse), `merge_per_file_cached_and_fresh_eval`, and live per-file cache save/load/invalidation without weakening any pre-existing `mutation_freeze_gate` test.
- **`AC-WT72-05`**: Unit tests verify `--audit-quality` (`execute_quality_audit_detailed`) flags missing `SKIPPED`/`UNCHECKED`/`RISKS` or dishonest `None` claims in `TRACE_<WT>.md` as `FindingSeverity::Blocked` before C3 review.
- **`AC-WT72-06`**: Unit test verifies `verify_merge_head_sealed_provenance` on `main` without `MERGE_HEAD` fails closed with `[MERGE_BLOCKED: MISSING_MERGE_HEAD]`, while non-`main` branches return `Ok(())`.
- **`AC-WT72-07`**: Unit tests verify `is_ephemeral_temp_project_root` catches `AppData/Local/Temp/*`, `/tmp/*`, and OS `temp_dir()`, and `ensure_runtime_binary_auto_synced` does NOT mutate `rust_runtime_registry.json` for temp roots.
- **`AC-WT72-08`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace` (including `T7` `<= 2,500` production lines per `src/*.rs` module), `--sync --verify`, `--verify-halt-gates`, `--audit-quality WT-72`, C3 cross-model review (`APPROVED`), and `--close-prepare WT-72` all PASS.

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner-approved `WT-72` blueprint (`wt72_self_improving_harness_research.md`) + 3 upstream bugs observed during `WT-70A` (`ACCOUNTABILITY_FOOTER` late gate, `MERGE_HEAD` fail-open, `%TEMP%` registry pollution). | `RESOLVED` |
| **2. Units & Bounds** | `13 <= 15` governed files; `0` new external crates; `0` SQL DDL migrations; `0` bytes added to `.agents/`; every `crates/nautilus-rust-harness/src/*.rs` strictly `<= 2,500` production lines (`T7`). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Missing `ast-grep`/`sg`, malformed YAML rule, Tricorder false positive (`> 0`), per-file cache mismatch/reference coupling, missing `MERGE_HEAD` on `main`, or incomplete `TRACE` footer all fail closed (`BLOCKED` / `Err`). | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness OS lane (`crates/harness-core-pure/**`, `crates/nautilus-rust-harness/**`, `configs/gates/**`); requires cross-model C3 review + Owner `\vault\sign WT-72`; **`--build-release-binary` (`NRH-2.0.9`) is explicitly deferred until Owner confirms downstream `D:\nautilus-rust-v2` micro-WTs are closed cleanly (`Red Line #1`)**. | `RESOLVED` |
| **5. Cross-Domain Impact** | Zero impact on active `D:\nautilus-rust-v2` worktrees while `NRH-2.0.8` remains active in `rust_runtime_registry.json`; once Owner cuts over to `NRH-2.0.9`, both repos immediately gain 2-lane hot AST policies and per-file incremental mutation caching. | `RESOLVED` |
