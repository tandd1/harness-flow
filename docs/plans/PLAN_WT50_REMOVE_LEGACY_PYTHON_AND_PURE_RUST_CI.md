# PLAN_WT50 — Physical Removal of Legacy Python Runtime & 100% Pure-Rust CI

## 1. Execution Sequence
1. Expand `task_contract.json.allowed_paths` in `.worktrees/wt50-task` to match Owner-approved deletion & CI/hook cleanup scope, refresh Graphify, and pass `--preflight-wt WT-50`.
2. Physically delete the 369 retired legacy Python/wrapper files via `git rm -rf` (`harness/src`, `harness/tests`, `tools/harness`, `scripts/guards`, `scripts/bin`, `harness.cmd`, `harness.ps1`, `harness/config/runtime_registry.yaml`, `harness/config/deployment_topology.yaml`).
3. Replace Python steps in Jobs 2 & 3 of `.github/workflows/harness_flow_ci.yml` with 100% Pure-Rust governance (`--verify`, `--audit-rules-entropy`) and E2E canary (`cargo test --test lifecycle_e2e_test`) while retaining the 3 canonical Job IDs enforced by `runtime_gates.rs`.
4. Harden `.agents/hooks/post_tool_lint.ps1` (self-scanner exemptions & generic `#[cfg(test)] mod <ident>` split).
5. Update `harness/FLOW.md`, `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, and `docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md` to eliminate every broken link and retired `harness-cli` contradiction.
6. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, `codegraph sync`, `graphify update .`, `--dbtest-verify WT-50`, independent C3 Arbiter (`Model: pro`), `--close-prepare WT-50`, push & verify remote CI GREEN, await `\vault\sign WT-50`, `--complete-seal WT-50`, and merge into `main`.

## Impact Analysis
- **Deleted Legacy Python & Wrappers (`369` files: `harness/src/**`, `harness/tests/**`, `tools/harness/**`, `scripts/guards/**`, `scripts/bin/**`, `harness.cmd`, `harness.ps1`, `harness/config/runtime_registry.yaml`, `harness/config/deployment_topology.yaml`)**: Verified via crate-wide grep & CodeGraph that **0** Rust source/test files under `crates/nautilus-rust-harness/` reference any of these retired paths. Deleting them removes >95% graph pollution (5/5 retired Python God Nodes) from CodeGraph and Graphify.
- **`.github/workflows/harness_flow_ci.yml`** (`P6`, `L2_CONTAINER_ENV`): Removing Jobs 2 & 3 in the same atomic commit as deleting `harness/tests/`, `harness/src/`, and `scripts/guards/` prevents CI breakage while preserving 100% Pure-Rust fmt/clippy/test/Living Doct verification in Job 1.
- **`.agents/hooks/post_tool_lint.ps1`** (`P4`, `L4_JSON_WIRE`): Eliminates pattern-literal false positives on internal scanner modules (`doct_scanner.rs`, `quality_audit.rs`, `semantic_gates.rs`, `universal_gates.rs`) without weakening DO-178C `@doct` or anti-stub checks on production code.
- **`harness/FLOW.md`, `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md`** (`P5/P6`, `L4_JSON_WIRE`): Aligns documentation with 100% Pure-Rust `harness-rust.cmd` SSOT and ensures `--sync --verify` passes with 0 broken links.

## 2. Allowed Mutation Scope
- `task_contract.json`
- `.github/workflows/harness_flow_ci.yml`
- `.agents/hooks/post_tool_lint.ps1`
- `harness/src/**`, `harness/tests/**`, `harness/FLOW.md`, `harness/config/runtime_registry.yaml`, `harness/config/deployment_topology.yaml`
- `tools/harness/**`, `scripts/guards/**`, `scripts/bin/**`, `harness.cmd`, `harness.ps1`
- `crates/**`, `docs/**`
