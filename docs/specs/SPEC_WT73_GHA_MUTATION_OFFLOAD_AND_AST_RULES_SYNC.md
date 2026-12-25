---
id: SPEC_WT73_GHA_MUTATION_OFFLOAD_AND_AST_RULES_SYNC
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-73
status: READY_FOR_WT73
superseded_by: null
target_files:
  - crates/harness-core-pure/src/lib.rs
  - crates/harness-core-pure/src/mutation_offload.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/mutation_offload_gate.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - harness/tools.toml
  - .github/workflows/harness_flow_mutation_offload.yml
  - docs/specs/SPEC_WT73_GHA_MUTATION_OFFLOAD_AND_AST_RULES_SYNC.md
  - docs/plans/PLAN_WT73_GHA_MUTATION_OFFLOAD_AND_AST_RULES_SYNC.md
created_at: 2026-12-25
updated_at: 2026-12-25
commit_binding: 27483aa
---

# SPEC_WT73 — Fail-Closed GitHub Actions Mutation Offload Pilot & Automatic `configs/gates/ast_rules/*.yml` Governance Sync (`NRH-2.0.9`)

- **1:1 Implementation Plan**: [`PLAN_WT73_GHA_MUTATION_OFFLOAD_AND_AST_RULES_SYNC.md`](../plans/PLAN_WT73_GHA_MUTATION_OFFLOAD_AND_AST_RULES_SYNC.md)
- **Baseline**: `D:\harness-flow` `main` (`NRH-2.0.8`, commit `27483aa` including sealed `WT-72`), targeting consolidated release **`NRH-2.0.9`** once `WT-73` is sealed and merged onto `main`.
- **Atomic Scope**: `7` Rust source files (`2` new cohesive modules + `5` surgical edits) + `1` supply-chain pin (`harness/tools.toml`) + `1` pinned GitHub Actions workflow (`.github/workflows/harness_flow_mutation_offload.yml`) + `2` SPEC/PLAN docs (`8 <= 10` governed `.rs`/`.toml` files, `11 <= 15` total files, `0` new external crates, `0` SQL DDL migrations, `0` pre-existing test assertion mutations, `0` bytes added to `.agents/`, every `crates/nautilus-rust-harness/src/*.rs` strictly `<= 2,500` production lines per `T7`).

---

## 1. Empirical Root Causes

1. **Local CPU Thermal & Concurrency Pressure During Heavy Diff Mutation Audits**: Running `cargo-mutants` + `cargo-nextest` locally on a developer laptop causes sustained high CPU utilization when auditing multi-file Rust worktrees, even though fast shift-left gates (`cargo fmt`, `clippy -D warnings`, `ast-grep`, `nextest` capped threads, Living Doct) complete locally in seconds.
2. **Zero Verified Offload Path to Remote GitHub Actions Runners**: `mutation_freeze_gate.rs` only executes `cargo-mutants` locally. There is no fail-closed contract to offload diff-scoped mutation execution to a pinned GitHub Actions runner and cryptographically bind the remote artifact receipt back to the exact local commit, diff patch, and `MutationPolicySsot`.
3. **Missing `configs/gates/ast_rules/*.yml` Propagation During Governance Sync (`WT-72` Follow-up Item #3)**: `WT-72` introduced the declarative `ast-grep` policy gate requiring `configs/gates/ast_rules/*.yml` in every Rust repo with `crates/`, but `sync_governance_to_all_projects` (`learning_release.rs`) only syncs `clippy.toml`, `rustfmt.toml`, `rust-toolchain.toml`, `.cargo/config.toml`, and `deny.toml` — leaving downstream repositories (`D:\nautilus-rust-v2`) without `configs/gates/ast_rules/` until manually copied.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT73-01` — Pure Zero-I/O Mutation Offload Contract & Fail-Closed Receipt Verifier (`crates/harness-core-pure/src/mutation_offload.rs`, `crates/harness-core-pure/src/lib.rs`)**:
   - Define `MutationOffloadMode` (`Local`, `GitHubActions`) and pure `parse_mutation_offload_mode(raw: Option<&str>) -> Result<MutationOffloadMode, String>`:
     - `None` / empty / `"local"` (case-insensitive) -> `Ok(MutationOffloadMode::Local)`.
     - `"github_actions"` / `"gha"` (case-insensitive) -> `Ok(MutationOffloadMode::GitHubActions)`.
     - Any other string -> `Err("[MUTATION_OFFLOAD_INVALID_MODE] ...")` (`L5_FAIL_CLOSED`).
   - Define `MutationCiReceipt` (`#[serde(deny_unknown_fields)]`, `MUTATION_CI_RECEIPT_SCHEMA_VERSION = "1.0.0"`, `MUTATION_OFFLOAD_WORKFLOW_FILE = "harness_flow_mutation_offload.yml"`, `MUTATION_CI_RECEIPT_ARTIFACT_PREFIX = "harness-mutation-ci-receipt-"`) carrying: `schema_version`, `repository`, `workflow_name`, `run_id`, `run_attempt`, `head_sha`, `base_sha`, `diff_patch_sha256`, `policy_sha256`, `touched_rs`, `applicable`, `baseline_ok`, `total_viable`, `caught`, `timeout`, `missed`, `unviable`, `kill_rate`, `required_threshold`, `timeout_saturated`, `missed_details`, `safety_branch_missed`, `passed`, `emitted_at`.
   - Implement pure `canonical_mutation_policy_payload(policy: &MutationPolicySsot) -> Result<String, String>`, `normalize_github_repo_slug(remote_url: &str) -> Result<String, String>` (supporting `https://github.com/owner/repo(.git)` and `git@github.com:owner/repo(.git)`), `mutation_ci_artifact_name(head_sha: &str) -> String`, `is_timeout_saturated_pure(caught, timeout, total_viable) -> bool`, and fail-closed `validate_mutation_ci_receipt(receipt: &MutationCiReceipt, expected: &MutationOffloadExpectations) -> Result<(), String>` enforcing:
     - Exact `schema_version == "1.0.0"`, valid 40-hex `head_sha` / `base_sha`, valid 64-hex `diff_patch_sha256` / `policy_sha256`.
     - Exact provenance parity: `repository` (case-insensitive `owner/repo`), `run_id > 0` matching queried GitHub run ID, `head_sha == expected.head_sha`, `diff_patch_sha256 == expected.diff_patch_sha256`, `policy_sha256 == expected.policy_sha256`, sorted `touched_rs == expected.touched_rs`.
     - Exact mathematical conservation and independent threshold re-evaluation: `applicable == true`, `baseline_ok == true`, `total_viable == caught + timeout + missed`, `!timeout_saturated && !is_timeout_saturated_pure(caught, timeout, total_viable)`, `safety_branch_missed.is_empty()`, `missed == missed_details.len()`, finite `kill_rate` in `[0.0, 1.0]` matching recomputed kill rate within `1e-9` AND `>= expected.required_threshold`, and `passed == true`.

2. **`REQ-WT73-02` — Fail-Closed GitHub Actions Offload Verifier & Pure-Rust CI Receipt Emitter (`crates/nautilus-rust-harness/src/mutation_offload_gate.rs`, `lib.rs`, `mutation_freeze_gate.rs`, `lifecycle.rs`)**:
   - Wire `--emit-mutation-ci-receipt` in `lifecycle.rs::try_handle_fast_cli_command` -> `mutation_offload_gate::try_handle_mutation_offload_cli(&config.repo, args)`:
     - Executes the canonical Pure-Rust diff mutation pipeline (`collect_crates_prod_rust_diff`, `load_mutation_policy_from_baseline`, `resolve_dal_arid_exclusions`, `resolve_mutation_target_filter_for_repo`, `execute_cargo_mutants_once`, Pass-2 `decide_pass2_fallback`) in CI, computes exact `diff_patch_sha256` and `policy_sha256`, reads GitHub Actions metadata (`GITHUB_REPOSITORY`, `GITHUB_WORKFLOW`, `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT`), writes canonical JSON to `--output <path>` (default `.harness/mutation_ci_receipt.json`), and exits non-zero if `applicable && !passed` so GitHub Actions marks the run failed (`L5_FAIL_CLOSED`).
   - Wire opt-in `HARNESS_MUTATION_OFFLOAD=github_actions` inside `mutation_freeze_gate::run_diff_mutation_gate_with_control_plane` via a minimal delegation to `mutation_offload_gate::try_run_github_actions_mutation_offload(...)` (keeping `mutation_freeze_gate.rs` strictly `<= 2,500` production lines):
     - Fail closed on invalid `HARNESS_MUTATION_OFFLOAD` value (`[MUTATION_OFFLOAD_INVALID_MODE]`).
     - Reject any dirty working-tree changes affecting `crates/`, `Cargo.toml`, `Cargo.lock`, `.config/nextest.toml`, or `harness/config/lint_ssot_baseline.toml` (`[MUTATION_OFFLOAD_DIRTY_WORKTREE]`).
     - Query `gh run list --workflow harness_flow_mutation_offload.yml --commit <head_sha> --json databaseId,status,conclusion,workflowName,headSha,url`; fail closed if `gh` fails (`[MUTATION_OFFLOAD_GH_ERROR]`), no run exists (`[MUTATION_OFFLOAD_RUN_MISSING]`), run is still pending (`[MUTATION_OFFLOAD_RUN_PENDING]`), or conclusion != `"success"` (`[MUTATION_OFFLOAD_RUN_FAILED]`).
     - Download artifact `harness-mutation-ci-receipt-<head_sha>` from the exact verified `databaseId`, parse `mutation_ci_receipt.json`, run `validate_mutation_ci_receipt`, and on PASS write through to local verified `MutationGateCacheReceipt` and emit `DIFF_MUTATION_GATE_OFFLOAD_GHA_PASSED`. On any failure, clear local caches and emit `FindingSeverity::Blocked`.

3. **`REQ-WT73-03` — Pinned GitHub Actions Mutation Offload Workflow & Supply-Chain Pin (`harness/tools.toml`, `.github/workflows/harness_flow_mutation_offload.yml`)**:
   - Pin `"actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02" = "2025-03-19T17:34:59Z"` in `harness/tools.toml` under `[gha_pins]` (`> 14` days cooldown satisfied).
   - Add dedicated workflow `.github/workflows/harness_flow_mutation_offload.yml` triggered on `push` (`feat/*`), `pull_request` (`main`), and `workflow_dispatch`, using ONLY 40-hex pinned actions from `harness/tools.toml`, checking out `ref: ${{ github.event.pull_request.head.sha || github.sha }}` (so `pull_request` runs bind identically to the PR head SHA rather than GitHub's synthetic merge ref), Rust `1.88.0`, `cargo-nextest@0.9.152`, and `cargo-mutants@27.1.0`, executing `cargo run --bin nautilus-rust-harness -- --emit-mutation-ci-receipt --repo-root "${{ github.workspace }}" --output .harness/mutation_ci_receipt.json` with `GITHUB_SHA: ${{ github.event.pull_request.head.sha || github.sha }}`, and uploading `.harness/mutation_ci_receipt.json` as artifact `harness-mutation-ci-receipt-${{ github.event.pull_request.head.sha || github.sha }}` (`if: always()` so failure diagnostics are preserved while failing runs remain `conclusion != success`).
   - Preserve the existing local shift-left fast path (`cargo fmt`, `clippy -D warnings`, `ast-grep`, `nextest`, Living Doct, and default local `cargo-mutants` when `HARNESS_MUTATION_OFFLOAD` is unset or `local`) with zero regressions.

4. **`REQ-WT73-04` — Automatic 2PC Sync of `configs/gates/ast_rules/*.yml` Across Registered Projects (`crates/nautilus-rust-harness/src/learning_release.rs`)**:
   - Extend `sync_governance_to_all_projects` (`if proj_path != repo.harness_flow_root`) to discover all regular `.yml` / `.yaml` files under `repo.harness_flow_root/configs/gates/ast_rules/` in deterministic sorted order, validate each rule via `harness_core_pure::policy_graduation::parse_ast_rule_yaml` (fail-closed before writing any downstream file), normalize line endings (`\r\n` -> `\n`), and stage them into `planned_writes` at `<proj_path>/configs/gates/ast_rules/<filename>` for atomic 2PC commit.
   - Zero-Touch `nautilus-v2` remains strictly skipped; invalid YAML fails closed and leaves downstream projects untouched.

---

## 3. Acceptance Criteria

- **`AC-WT73-01`**: Unit tests in `crates/harness-core-pure/src/mutation_offload.rs` verify `parse_mutation_offload_mode`, `normalize_github_repo_slug` (HTTPS, SSH, trailing `.git`, non-GitHub fail-closed), `validate_mutation_ci_receipt` (valid pass, schema mismatch, head SHA mismatch, diff patch SHA mismatch, policy SHA mismatch, repo mismatch, run_id mismatch, non-applicable mismatch, baseline_ok=false, count conservation tamper, timeout saturation tamper, safety_branch_missed non-empty, kill_rate tamper/below-threshold, passed=false).
- **`AC-WT73-02`**: Unit tests in `crates/nautilus-rust-harness/src/mutation_offload_gate.rs` verify dirty-worktree fail-closed rejection, invalid `HARNESS_MUTATION_OFFLOAD` mode fail-closed rejection, mocked `gh` run missing / pending / failed / tampered artifact rejection, and verified receipt pass + local cache write-through.
- **`AC-WT73-03`**: `--verify-supply-chain --offline` PASSES with `.github/workflows/harness_flow_mutation_offload.yml` and `harness/tools.toml` 40-hex SHA pins, AND live GitHub Actions E2E on `feat/wt73-gha-mutation-offload-and-ast-rules-sync` completes with `conclusion == success` and passes local `HARNESS_MUTATION_OFFLOAD=github_actions` `--audit-quality WT-73` verification against the real downloaded artifact receipt.
- **`AC-WT73-04`**: Unit tests in `crates/nautilus-rust-harness/src/learning_release.rs` verify `sync_governance_to_all_projects` atomically syncs valid `configs/gates/ast_rules/*.yml` to downstream projects, skips Zero-Touch `nautilus-v2`, ignores non-YAML/subdirectories, and fails closed without mutating downstream files when a source AST rule YAML is malformed.
- **`AC-WT73-05`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace` (including `T7 <= 2,500` production lines per `src/*.rs`), `--sync --verify`, `--verify-halt-gates`, `--audit-quality WT-73`, C3 cross-model review (`APPROVED`), and `--close-prepare WT-73` all PASS.

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner-approved Option A (`WT-73` pilot offloading heavy Rust diff mutation testing to GitHub Actions + consolidating `WT-72` follow-up Item #3 automatic `configs/gates/ast_rules/*.yml` sync into one `NRH-2.0.9` release). | `RESOLVED` |
| **2. Units & Bounds** | `8 <= 10` governed `.rs`/`.toml` files (`11 <= 15` total); `0` new external crates; `0` SQL DDL migrations; `0` bytes added to `.agents/`; every `crates/nautilus-rust-harness/src/*.rs` strictly `<= 2,500` production lines (`T7`). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Invalid `HARNESS_MUTATION_OFFLOAD`, dirty worktree, `gh` error, missing/pending/failed GHA run, missing/tampered `mutation_ci_receipt.json`, or malformed `configs/gates/ast_rules/*.yml` all fail closed (`BLOCKED` / `Err`) and clear stale caches. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness OS lane (`crates/harness-core-pure/**`, `crates/nautilus-rust-harness/**`, `.github/workflows/**`, `harness/tools.toml`); requires cross-model C3 review + Owner `\vault\sign WT-73`; `--build-release-binary --release-id NRH-2.0.9` is executed solely by the Owner in their terminal after `WT-73` merges to `main` (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Zero impact on `D:\nautilus-rust-v2` (clean on `main`, zero open WTs) while `NRH-2.0.8` stays active; once Owner releases `NRH-2.0.9` after `WT-73` seal, `sync_governance_to_all_projects` automatically installs `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml` into `D:\nautilus-rust-v2` with zero manual copy. | `RESOLVED` |
