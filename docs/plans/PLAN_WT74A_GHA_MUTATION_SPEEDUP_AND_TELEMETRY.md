---
id: PLAN_WT74A_GHA_MUTATION_SPEEDUP_AND_TELEMETRY
spec_id: SPEC_WT74A_GHA_MUTATION_SPEEDUP_AND_TELEMETRY
module: nautilus_rust_harness
milestone: WT-74A
status: READY_FOR_WT74A
created_at: 2026-12-25
updated_at: 2026-12-25
---

# PLAN_WT74A — Fail-Closed GitHub Actions Mutation Matrix Sharding, Per-File CI Cache, Attestation Fast-Skip & Learning Telemetry (`NRH-2.0.10`)

- **1:1 Authoritative Specification**: [`SPEC_WT74A_GHA_MUTATION_SPEEDUP_AND_TELEMETRY.md`](../specs/SPEC_WT74A_GHA_MUTATION_SPEEDUP_AND_TELEMETRY.md)
- **Allowed Paths**: `task_contract.json`, `crates/harness-core-pure/**`, `crates/nautilus-rust-harness/**`, `harness/tools.toml`, `.github/workflows/harness_flow_mutation_offload.yml`, `docs/**`

---

## 1. Work Packages (`WP-74A.1` .. `WP-74A.4`)

### `WP-74A.1` — Pure Zero-I/O Shard Planner, Shard Merger & Telemetry Schema (`crates/harness-core-pure/src/mutation_offload.rs`)
1. Add `MutationOffloadTelemetry`, `MutationShardSpec`, `ShardFileCounts`, `CachedFileMutationSummary`, `MutationShardReceipt`, `parse_shard_spec`, `plan_mutation_shard_count`, and fail-closed `merge_mutation_shard_receipts`.
2. Add additive `#[serde(default, skip_serializing_if = "Option::is_none")] pub telemetry: Option<MutationOffloadTelemetry>` to `MutationCiReceipt`.
3. Add table-driven & adversarial unit tests covering `FM-1..FM-6` (`AC-WT74A-01`).

### `WP-74A.2` — Shard Invocation, Planner/Merger CLI, Per-File CI Cache, Ancestor Fast-Skip & Telemetry (`mutation_freeze_gate.rs`, `mutation_offload_gate.rs`)
1. Add `pub shard: Option<(usize, usize)>` to `MutationInvocationOptions<'a>` and emit `--shard k/N --sharding round-robin` in `build_cargo_mutants_invocation` (`+9` prod lines in `mutation_freeze_gate.rs`).
2. Implement `--plan-mutation-shards`, `--emit-mutation-ci-receipt --shard k/N`, and `--merge-mutation-ci-receipts` inside `mutation_offload_gate.rs`, reusing `ast_policy_gate::plan_incremental_per_file_mutation` and `extract_per_file_counts_from_mutants_out`.
3. Implement fail-closed diff-bound ancestor fast-skip (up to 5 ancestors matching exact `diff_patch_sha256` & `touched_rs`) and `.harness/mutation_offload_telemetry.json` persistence in `try_run_github_actions_mutation_offload_with_runner`.
4. Add real-boundary unit tests covering `AC-WT74A-02` (zero test-only seams, zero pre-existing test assertion mutations).

### `WP-74A.3` — Pinned Matrix Sharding Workflow & Supply-Chain Pins (`harness/tools.toml`, `.github/workflows/harness_flow_mutation_offload.yml`)
1. Pin 40-hex SHAs for `actions/download-artifact@v4` (`d3f86a106a0bac45b974a628896c90dbdf5c8093`) and `actions/cache@v4` (`0057852bfaa89a56745cba8c7296529d2fc39830`) in `harness/tools.toml`.
2. Upgrade `.github/workflows/harness_flow_mutation_offload.yml` to `paths:`-filtered 3-job matrix pipeline (`plan` -> `mutate-shard` -> `merge-receipt`) with `actions/cache` per-file cache and canonical `harness-mutation-ci-receipt-<head_sha>` output.

### `WP-74A.4` — Full Local CI Parity, Live GHA Matrix E2E, C3 Review & Close-Prepare
1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`, `cargo nextest run --workspace`, `--verify-supply-chain --offline`, `--sync --verify`, and `--verify-halt-gates`.
2. Push `feat/wt74A-task`, observe live GitHub Actions matrix sharded run complete GREEN, and verify local `HARNESS_MUTATION_OFFLOAD=github_actions` `--audit-quality WT-74A` (`AC-WT74A-03`).
3. Run `--run-c3-review WT-74A`, commit C3 receipt (verifying `paths:` fast-skip does NOT re-run 38m GHA mutation!), run `--close-prepare WT-74A`, and present `\vault\sign WT-74A` to Owner.

---

## Impact Analysis

- **Blast Radius**: `3` Rust source files (`mutation_offload.rs`, `mutation_offload_gate.rs`, `mutation_freeze_gate.rs`), `1` supply-chain catalog (`harness/tools.toml`), `1` GHA workflow (`.github/workflows/harness_flow_mutation_offload.yml`), and `2` SPEC/PLAN docs. Zero edits to `universal_gates.rs` (`2,500/2,500`), `learning_loop_engine.rs` (`2,490/2,500`), `lifecycle.rs`, or `learning_release.rs` — zero merge conflicts with queued `WT-74` (`Unified Living Architecture SSOT`).
- **Line Budget (`T7 <= 2,500` Prod Lines)**: `mutation_offload.rs` (`387 -> ~700`), `mutation_offload_gate.rs` (`981 -> ~1,550`), `mutation_freeze_gate.rs` (`2,468 -> ~2,477 <= 2,500`).
- **Rollback Strategy**: Isolated worktree branch `feat/wt74A-task`; `MutationCiReceipt` v1.0.0 remains 100% wire-compatible and default local mutation mode is unchanged.

---

## 2. Acceptance Verification

```powershell
$env:CARGO_BUILD_JOBS='4'; $env:NEXTEST_TEST_THREADS='4'
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS='-D warnings'; cargo doc --no-deps --workspace
cargo nextest run --workspace --no-fail-fast
D:\harness-flow\harness-rust.cmd --verify-supply-chain --offline --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root <WT_DIR>
$env:HARNESS_MUTATION_OFFLOAD='github_actions'; D:\harness-flow\harness-rust.cmd --audit-quality WT-74A --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --run-c3-review WT-74A --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-74A --repo-root D:\harness-flow
```
