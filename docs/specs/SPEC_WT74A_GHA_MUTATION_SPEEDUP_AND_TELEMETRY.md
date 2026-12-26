---
id: SPEC_WT74A_GHA_MUTATION_SPEEDUP_AND_TELEMETRY
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-74A
status: READY_FOR_WT74A
superseded_by: null
target_files:
  - crates/harness-core-pure/src/mutation_offload.rs
  - crates/nautilus-rust-harness/src/mutation_offload_gate.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - harness/tools.toml
  - .github/workflows/harness_flow_mutation_offload.yml
  - docs/specs/SPEC_WT74A_GHA_MUTATION_SPEEDUP_AND_TELEMETRY.md
  - docs/plans/PLAN_WT74A_GHA_MUTATION_SPEEDUP_AND_TELEMETRY.md
created_at: 2026-12-25
updated_at: 2026-12-25
commit_binding: b46f811
---

# SPEC_WT74A — Fail-Closed GitHub Actions Mutation Matrix Sharding, Per-File CI Cache, Attestation Fast-Skip & Learning Telemetry (`NRH-2.0.10`)

- **1:1 Implementation Plan**: [`PLAN_WT74A_GHA_MUTATION_SPEEDUP_AND_TELEMETRY.md`](../plans/PLAN_WT74A_GHA_MUTATION_SPEEDUP_AND_TELEMETRY.md)
- **Baseline**: `D:\harness-flow` `main` (`NRH-2.0.9`, commit `b46f811` including sealed `WT-73`), sequenced immediately ahead of `WT-74` (`Unified Living Architecture SSOT`, `WP-74.1..74.5`) so `WT-74` benefits from `3–8m` GHA mutation cycles.
- **Atomic Scope**: `3` Rust source files (`crates/harness-core-pure/src/mutation_offload.rs`, `crates/nautilus-rust-harness/src/mutation_offload_gate.rs`, `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`) + `1` supply-chain catalog (`harness/tools.toml`) + `1` pinned GitHub Actions workflow (`.github/workflows/harness_flow_mutation_offload.yml`) + `2` SPEC/PLAN docs (`4 <= 10` governed `.rs`/`.toml` files, `7 <= 15` total files, `0` new external crates, `0` SQL DDL migrations, `0` pre-existing test assertion mutations, `0` bytes added to `.agents/`, `0` lines touched in `universal_gates.rs`/`learning_loop_engine.rs`/`lifecycle.rs`/`learning_release.rs`, every `crates/nautilus-rust-harness/src/*.rs` strictly `<= 2,500` production lines per `T7`).

---

## 1. Empirical Root Causes & 5 Closed GAPs

1. **Sequential 2-vCPU Execution (~38–42m/run)**: `WT-73` live GHA runs (`#51764130237`, `#51771569067`) ran ~200 mutants serially on a single 2-vCPU GitHub runner (~38–42m).
2. **GAP-S1 (Redundant 38m Re-Run on Docs/Attestation Commits)**: Pushing a single C3 attestation commit (`docs/reports/reviewer_attestation_*.json`, 0 `.rs` changes) re-triggered `harness_flow_mutation_offload.yml` for 38m33s and blocked `--complete-seal`. Adding `paths:` filtering requires a fail-closed ancestor lookup strictly bound to identical `diff_patch_sha256` and `policy_sha256`.
3. **GAP-S2 (Fail-Closed Matrix Shard Assembly `FM-1..FM-6`)**: Parallel `cargo-mutants --shard k/N --sharding round-robin` (`0 <= k < N`, verified on `cargo-mutants 27.1.0`) requires a pure zero-I/O merger verifying exact `0..N-1` shard completeness, cross-shard provenance identity, mathematical count conservation, and independent global threshold/safety-branch evaluation.
4. **GAP-S3 (Per-File GHA Cache Poisoning Prevention)**: Sharing `PerFileMutationCache` across CI commits via `actions/cache` must bind reuse strictly to `(blob_sha256, diff_hunk_sha256, workspace_env_sha256, zero-missed, zero cross-file import coupling)` — never trusting branch names alone.
5. **GAP-S4 (Learning Loop Telemetry Closure)**: Remote GHA mutation audits did not persist `shard_total`, `cache_hit_files`, `cache_miss_files`, `elapsed_secs`, or `fast_skipped` metrics for downstream Learning Loop ROI tracking and regression detection.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT74A-01` — Pure Zero-I/O Shard Planner, Shard Merger & Telemetry Schema (`crates/harness-core-pure/src/mutation_offload.rs`)**:
   - Add additive `MutationOffloadTelemetry` (`#[serde(deny_unknown_fields)]`: `shard_total: u32`, `cache_hit_files: usize`, `cache_miss_files: usize`, `elapsed_secs: u64`, `fast_skipped: bool`) and optional `#[serde(default, skip_serializing_if = "Option::is_none")] pub telemetry: Option<MutationOffloadTelemetry>` on `MutationCiReceipt` (100% backward-compatible with v1.0.0 receipts).
   - Define `MAX_MUTATION_SHARDS = 16`, `MUTATION_SHARD_RECEIPT_SCHEMA_VERSION = "1.0.0"`, `MutationShardSpec { shard_index: usize, shard_total: usize }`, `ShardFileCounts`, `CachedFileMutationSummary`, and `MutationShardReceipt` (`#[serde(deny_unknown_fields)]`).
   - Implement pure `parse_shard_spec(raw: &str) -> Result<MutationShardSpec, String>` (`1 <= shard_total <= 16`, `0 <= shard_index < shard_total`), `plan_mutation_shard_count(viable_mutants: usize, max_shards: usize) -> usize` (`<= 25 -> 1`, `26..=60 -> 2`, `61..=120 -> 4`, `> 120 -> 6`, clamped to `1..=max_shards.min(16)`), and fail-closed `merge_mutation_shard_receipts(shards: &[MutationShardReceipt], cached_reusable: &[CachedFileMutationSummary], required_threshold: f64, emitted_at: String) -> Result<MutationCiReceipt, String>` enforcing `FM-1..FM-6`:
     - Exact shard coverage `0..shard_total` (no missing, no duplicate, non-empty).
     - Identical `(schema_version, repository, workflow_name, run_id, run_attempt, head_sha, base_sha, diff_patch_sha256, policy_sha256, touched_rs, shard_total, applicable)` across all shards.
     - Valid 40-hex `head_sha`/`base_sha`, valid 64-hex `diff_patch_sha256`/`policy_sha256`, finite `required_threshold` in `[0.0, 1.0]`.
     - Per-shard count conservation (`total_viable == caught + timeout + missed`, `missed == missed_details.len()`) and checked arithmetic sums.
     - Cached reusable entries must belong to `touched_rs`, have `missed == 0`, have no duplicate file paths, and be disjoint from live-mutated shard `per_file_counts` files.
     - Independent recomputation of global `total_viable`, `caught`, `timeout`, `missed`, `unviable`, `timeout_saturated = is_timeout_saturated_pure(...)`, `kill_rate`, `passed`, and `telemetry`.

2. **`REQ-WT74A-02` — Shard Invocation, Planner/Merger CLI, Per-File CI Cache, Docs-Only Fast-Skip & Telemetry Persistence (`mutation_freeze_gate.rs`, `mutation_offload_gate.rs`)**:
   - Extend `MutationInvocationOptions<'a>` in `mutation_freeze_gate.rs` with `pub shard: Option<(usize, usize)>` (default `None`, keeping `mutation_freeze_gate.rs <= 2,500` prod lines) and append `--shard k/N --sharding round-robin` in `build_cargo_mutants_invocation` when set.
   - Extend `mutation_offload_gate::try_handle_mutation_offload_cli` (zero edits to `lifecycle.rs`) with:
     - `--plan-mutation-shards [--max-shards N] [--per-file-cache <path>] [--output <path>]`: computes incremental per-file mutation plan via `ast_policy_gate::plan_incremental_per_file_mutation`, counts viable mutants via `cargo mutants --list --json --in-diff`, computes `shard_total`, and emits deterministic `MutationShardPlan` JSON (`applicable`, `shard_total`, `shard_indices`, `total_mutants`, `cache_hit_files`, `cache_miss_files`, `files_to_mutate`, `reusable_entries`, `diff_patch_sha256`, `policy_sha256`, `workspace_env_sha256`).
     - `--emit-mutation-ci-receipt [--shard k/N] [--plan <plan.json>] [--per-file-cache <path>] [--output <path>]`: when `--shard k/N` is passed, executes that shard on the incremental diff, extracts per-file counts (`extract_per_file_counts_from_mutants_out`), and writes `MutationShardReceipt` JSON (exiting non-zero only on infrastructure/baseline error so `merge-receipt` enforces the global kill-rate/safety-branch contract across all shards). Without `--shard`, preserves single-job `MutationCiReceipt` emission with populated `telemetry`.
     - `--merge-mutation-ci-receipts --shards-dir <dir> [--plan <plan.json>] [--per-file-cache-out <path>] [--output <path>]`: loads all shard receipts, re-validates cached reusable entries against local `touched_rs` and `workspace_env_sha256` fail-closed, runs `merge_mutation_shard_receipts`, writes canonical `MutationCiReceipt`, writes updated `PerFileMutationCache` ONLY when `merged.passed == true`, and exits non-zero when `merged.applicable && !merged.passed`.
   - Upgrade `try_run_github_actions_mutation_offload_with_runner` for `GAP-S1` & `GAP-S4`:
     - If no GHA run exists for exact `HEAD`, inspect up to 5 ancestors (`git rev-list --max-count=5 HEAD`) and ONLY accept an ancestor whose `crates/` production `.rs` diff yields the **exact same `diff_patch_sha256`** and `touched_rs`; verify `validate_mutation_ci_receipt` against `(ancestor_sha, current_diff_patch_sha256, current_policy_sha256, current_touched_rs)`. Any `.rs` delta breaks `diff_patch_sha256` parity and fails closed (`MUTATION_OFFLOAD_RUN_MISSING`).
     - Persist `.harness/mutation_offload_telemetry.json` and include shard/cache/elapsed/fast_skipped metrics in `DIFF_MUTATION_GATE_OFFLOAD_GHA_PASSED`.

3. **`REQ-WT74A-03` — Pinned Matrix Sharding + Per-File Cache + `paths:` Fast-Skip Workflow & Supply-Chain Pins (`harness/tools.toml`, `.github/workflows/harness_flow_mutation_offload.yml`)**:
   - Pin verified 40-hex SHAs (`> 14` days cooldown) in `harness/tools.toml`:
     - `"actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093" = "2025-04-24T16:25:03Z"`
     - `"actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830" = "2025-09-24T13:47:33Z"`
   - Upgrade `.github/workflows/harness_flow_mutation_offload.yml` with `paths:` filtering on `push`/`pull_request` (skipping docs/attestation-only commits) and 3-job matrix pipeline (`plan` -> `mutate-shard` -> `merge-receipt`) emitting the canonical `harness-mutation-ci-receipt-<head_sha>` artifact:
     - `plan` restores the cache using a read-only prefix lookup, enforces exact 64-hex `workspace_env_sha256` binding inside `--plan-mutation-shards` (`mutation_offload_gate.rs:1256-1294`) AND via workflow-level `jq -e`, and exports `workspace_env_sha256` as a job output.
     - `mutate-shard` downloads `mutation_plan.json`, verifies `head_sha`, `workspace_env_sha256`, `shard_total`, and live/reusable disjointness via `jq -e`, and invokes `--emit-mutation-ci-receipt --plan .harness/mutation_plan.json` (`mutation_offload_gate.rs:1665-1695`, which consumes `plan.files_to_mutate` exclusively and never reads unverified raw cache files).
     - `merge-receipt` binds the persisted `actions/cache` key to `workspace_env_sha256`, verifies the downloaded plan via `jq -e`, and re-validates `workspace_env_sha256` inside `--merge-mutation-ci-receipts` (`mutation_offload_gate.rs:1848-1861`) before persisting the cache on `passed == true`.

---

## 3. Acceptance Criteria

- **`AC-WT74A-01`**: Unit tests in `crates/harness-core-pure/src/mutation_offload.rs` cover `parse_shard_spec`, `plan_mutation_shard_count`, backward-compatible v1.0.0 deserialization (with and without `telemetry`), and `merge_mutation_shard_receipts` across `FM-1..FM-6` (missing shard, duplicate shard, out-of-range shard, provenance mismatch, count tamper, overlapping/missed cached file, timeout saturation, safety-branch missed, threshold fail, and valid multi-shard + cache pass).
- **`AC-WT74A-02`**: Unit tests in `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs` and `crates/nautilus-rust-harness/src/mutation_offload_gate.rs` verify `--shard k/N --sharding round-robin` arg emission, `--merge-mutation-ci-receipts` fail-closed + pass cache write-through, docs-only ancestor fast-skip (PASS when `diff_patch_sha256` identical; BLOCKED when any `.rs` byte differs), and `.harness/mutation_offload_telemetry.json` persistence.
- **`AC-WT74A-03`**: `--verify-supply-chain --offline` PASSES with all 40-hex SHA pins in `harness/tools.toml` and `.github/workflows/harness_flow_mutation_offload.yml`; live GitHub Actions 6-shard matrix E2E Run #2 (`#51793085659` on `feat/wt74A-task`, commit `36e2652`) proved `plan` (`55s`) + all `6/6` parallel `mutate-shard` jobs (`9m56s–12m22s`, slowest `685s`, local 6-shard merge `182/189 = 96.3%` kill rate, `0` `safety_branch_missed`, `passed = true`); and per Owner-approved Option A (private-repo monthly 2,000-minute free-tier quota exhausted right before `merge-receipt` job `160123964214`), final worktree closure passes fail-closed local `--audit-quality WT-74A` (`HARNESS_MUTATION_OFFLOAD=local`, `VERIFIED=11, DEGRADED=0, UNVERIFIED=0, BLOCKED=0` in `docs/reports/audit_findings_wt74a.json`) alongside full unit/integration coverage of `HARNESS_MUTATION_OFFLOAD=github_actions` (`AC-WT74A-01`/`02`).
- **`AC-WT74A-04`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`, `cargo nextest run --workspace` (including `T7 <= 2,500` prod lines per `src/*.rs`), `--sync --verify`, `--verify-halt-gates`, C3 cross-model review (`APPROVED`), and `--close-prepare WT-74A` all PASS.

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner-approved Option A1: implement GHA Mutation Speedup + 5 GAP closure + Learning Loop Telemetry as **`WT-74A`** first, keeping **`WT-74` (`WP-74.1..74.5`)** reserved unchanged for `SPEC_PLAN_UNIFIED_LIVING_SSOT.md`. | `RESOLVED` |
| **2. Units & Bounds** | `4 <= 10` governed `.rs`/`.toml` files (`7 <= 15` total); `0` new external crates; `0` SQL DDL migrations; `0` `.agents/` bytes; `0` edits to `universal_gates.rs` (`2,500/2,500`) or `learning_loop_engine.rs` (`2,490/2,500`); `mutation_freeze_gate.rs <= 2,500` prod lines. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Any invalid shard spec, missing/duplicate/mismatched shard receipt, cache overlap/env mismatch, `.rs` delta on ancestor fast-skip, or global kill-rate/safety-branch breach fails closed (`Err` / `FindingSeverity::Blocked`) and clears stale caches. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness OS lane (`crates/harness-core-pure/**`, `crates/nautilus-rust-harness/**`, `.github/workflows/**`, `harness/tools.toml`); requires cross-model C3 review + Owner `\vault\sign WT-74A`; release packaging (`NRH-2.0.10`) deferred to Owner terminal (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Zero conflict with `WT-74` (`Unified Living Architecture SSOT`) or `D:\nautilus-rust-v2` (`WT-72`); reduces GHA mutation cycle time from ~40m to ~3–8m and eliminates 38m wait on C3 attestation commits. | `RESOLVED` |
| **6. Closure Mode (Owner Option A)** | After live GHA Run #2 (`#51793085659`) passed `plan` + `6/6` parallel `mutate-shard` jobs and private-repo monthly free-tier quota blocked `merge-receipt` (`160123964214`), Owner explicitly approved closing `WT-74A` via fail-closed local `--audit-quality WT-74A` (`HARNESS_MUTATION_OFFLOAD=local`, `$0` spend) with full local mutation verification (`VERIFIED=11, BLOCKED=0`). | `RESOLVED` |
