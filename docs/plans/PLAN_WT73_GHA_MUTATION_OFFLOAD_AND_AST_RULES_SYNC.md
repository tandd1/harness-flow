---
id: PLAN_WT73_GHA_MUTATION_OFFLOAD_AND_AST_RULES_SYNC
spec_id: SPEC_WT73_GHA_MUTATION_OFFLOAD_AND_AST_RULES_SYNC
module: nautilus_rust_harness
milestone: WT-73
status: READY_FOR_WT73
created_at: 2026-12-25
updated_at: 2026-12-25
---

# PLAN_WT73 — Fail-Closed GitHub Actions Mutation Offload Pilot & Automatic `configs/gates/ast_rules/*.yml` Governance Sync (`NRH-2.0.9`)

- **1:1 Authoritative Specification**: [`SPEC_WT73_GHA_MUTATION_OFFLOAD_AND_AST_RULES_SYNC.md`](../specs/SPEC_WT73_GHA_MUTATION_OFFLOAD_AND_AST_RULES_SYNC.md)
- **Allowed Paths**: `task_contract.json`, `crates/harness-core-pure/**`, `crates/nautilus-rust-harness/**`, `harness/tools.toml`, `.github/workflows/harness_flow_mutation_offload.yml`, `docs/**`

---

## 1. Work Packages (`WP-73.1` .. `WP-73.5`)

### `WP-73.1` — Pure Zero-I/O Mutation Offload Schema & Verifier (`crates/harness-core-pure/src/mutation_offload.rs`, `lib.rs`)
1. Implement `MutationOffloadMode`, `parse_mutation_offload_mode`, `MutationCiReceipt` (`#[serde(deny_unknown_fields)]`), `MutationOffloadExpectations`, `canonical_mutation_policy_payload`, `normalize_github_repo_slug`, `mutation_ci_artifact_name`, `is_timeout_saturated_pure`, and `validate_mutation_ci_receipt`.
2. Export `pub mod mutation_offload;` in `crates/harness-core-pure/src/lib.rs`.
3. Add exhaustive unit tests covering all provenance, math conservation, timeout saturation, safety-branch, and threshold fail-closed invariants (`AC-WT73-01`).

### `WP-73.2` — GitHub Actions Offload Runner, Receipt Emitter CLI & Thin Gate Hook (`mutation_offload_gate.rs`, `lib.rs`, `mutation_freeze_gate.rs`, `lifecycle.rs`)
1. Implement `crates/nautilus-rust-harness/src/mutation_offload_gate.rs` with 8-tag `@doct` header:
   - `try_handle_mutation_offload_cli` (`--emit-mutation-ci-receipt`) running the canonical diff mutation pipeline and emitting `mutation_ci_receipt.json` with fail-closed exit status.
   - `try_run_github_actions_mutation_offload` checking `HARNESS_MUTATION_OFFLOAD`, rejecting dirty worktrees, querying `gh run list` + `gh run download`, running `validate_mutation_ci_receipt`, writing through to local `MutationGateCacheReceipt`, and emitting `DIFF_MUTATION_GATE_OFFLOAD_GHA_PASSED` or `FindingSeverity::Blocked`.
2. Export `pub mod mutation_offload_gate;` in `crates/nautilus-rust-harness/src/lib.rs`.
3. Add minimal delegation hooks in `mutation_freeze_gate.rs` (keeping production lines strictly `<= 2,500`) and `lifecycle.rs::try_handle_fast_cli_command`.
4. Add unit tests covering invalid mode, dirty worktree, missing/pending/failed/tampered `gh` responses, and verified cache write-through (`AC-WT73-02`).

### `WP-73.3` — Pinned GitHub Actions Mutation Offload Workflow & Supply-Chain Pin (`harness/tools.toml`, `.github/workflows/harness_flow_mutation_offload.yml`)
1. Pin `"actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02" = "2025-03-19T17:34:59Z"` in `harness/tools.toml`.
2. Author `.github/workflows/harness_flow_mutation_offload.yml` with 100% 40-hex pinned actions, Rust `1.88.0`, `cargo-nextest@0.9.152`, `cargo-mutants@27.1.0`, running `--emit-mutation-ci-receipt` and uploading `harness-mutation-ci-receipt-${{ github.sha }}`.

### `WP-73.4` — Automatic 2PC `configs/gates/ast_rules/*.yml` Governance Sync (`learning_release.rs`)
1. Extend `sync_governance_to_all_projects` to discover sorted `.yml` / `.yaml` files under `configs/gates/ast_rules/`, fail-closed validate each file via `parse_ast_rule_yaml`, normalize LF endings, and stage them into `planned_writes` for downstream registered projects (skipping Zero-Touch `nautilus-v2`).
2. Add unit tests verifying valid propagation, non-YAML/subdir skip, Zero-Touch skip, and fail-closed rollback on malformed source YAML (`AC-WT73-04`).

### `WP-73.5` — Verification Gates, Live GitHub Actions Pilot E2E, C3 Review & Seal
1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace` (including `T7 <= 2,500` production lines per `src/*.rs`), `--verify-supply-chain --offline`, `--sync --verify`, and `--verify-halt-gates`.
2. Commit and push `feat/wt73-gha-mutation-offload-and-ast-rules-sync` to `origin`, verify live GitHub Actions `harness_flow_mutation_offload.yml` + `harness_flow_ci.yml` pass cleanly, and run real `HARNESS_MUTATION_OFFLOAD=github_actions` `--audit-quality WT-73` verification (`AC-WT73-03`).
3. Run `--run-c3-review WT-73`, commit C3 receipt, run `--close-prepare WT-73`, await Owner `\vault\sign WT-73`, seal & merge onto `main`, and hand Owner the single `--build-release-binary --release-id NRH-2.0.9` command.

---

## Impact Analysis

- **Blast Radius**: `7` Rust source files (`2` new cohesive modules + `5` localized edits), `1` TOML catalog pin (`harness/tools.toml`), `1` new GitHub Actions workflow (`.github/workflows/harness_flow_mutation_offload.yml`), and `2` SPEC/PLAN docs (`8 <= 10` governed `.rs`/`.toml` files). Zero SQL DDL migrations, zero new external crates, zero `.agents/` byte additions, zero mutations to pre-existing test assertions (`Red Line #2`).
- **Line Budget (`T7 <= 2,500` Production Lines / Module)**: All new offload logic lives in dedicated `crates/harness-core-pure/src/mutation_offload.rs` and `crates/nautilus-rust-harness/src/mutation_offload_gate.rs`; `mutation_freeze_gate.rs` stays `<= 2,500` production lines by delegating directly to `mutation_offload_gate.rs` (moving small internal helpers if needed); `learning_release.rs` (`~1,950` -> `<= 2,000`) and `lifecycle.rs` (`<= 2,350`) remain well under budget.
- **Rollback Strategy**: Isolated git worktree branch `feat/wt73-gha-mutation-offload-and-ast-rules-sync`. Default mutation mode remains `local` when `HARNESS_MUTATION_OFFLOAD` is unset, so reverting the branch or omitting the env var restores prior behavior with zero schema or runtime drift.

---

## 3. Acceptance Verification

```powershell
$env:CARGO_BUILD_JOBS='4'; $env:NEXTEST_TEST_THREADS='4'
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --no-fail-fast
D:\harness-flow\harness-rust.cmd --verify-supply-chain --offline --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root <WT_DIR>
$env:HARNESS_MUTATION_OFFLOAD='github_actions'; D:\harness-flow\harness-rust.cmd --audit-quality WT-73 --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --run-c3-review WT-73 --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-73 --repo-root D:\harness-flow
```
