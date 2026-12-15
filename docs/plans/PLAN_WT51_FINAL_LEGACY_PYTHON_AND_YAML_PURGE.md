# PLAN_WT51 — Final Legacy Python, Scratch, `tools/data` & Unused `harness/config` YAML Purge

## 1. Execution Sequence
1. Provision `WT-51` via `--prepare-wt WT-51 --risk-lane high_risk --force-contract` (using `SPEC_WT51` YAML `target_files`), sync `SPEC_WT51`/`PLAN_WT51` into the worktree, remove untracked copies from `main`, refresh Graphify, and pass `--preflight-wt WT-51`.
2. Physically delete Group A (`harness/__init__.py`, `harness/engine/`, `harness/scripts/`, `scripts/`, `tests/`, `scratch/`), `tools/data/`, and all 74 legacy YAML/JSON configs in `harness/config/` (strictly preserving `rust_runtime_registry.json` & `owner_public_key.pem`).
3. Convert 2 historical `file:///` links (`SPEC_03`, `SPEC_12`) to inline code spans and write complete DO-178C `TRACE_WT51.md` (with exact `- NONE` under `## [HARNESS_ESCALATION]`).
4. Run `--sync --verify`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (95/95 tests), rebuild CodeGraph & Graphify, and run `--dbtest-verify WT-51`.
5. Invoke Independent C3 Arbiter (`Model: pro`), bind `docs/reports/reviewer_attestation_wt51.json`, push branch, run `--close-prepare WT-51`, verify 3/3 Pure-Rust CI GREEN, await `\vault\sign WT-51`, `--complete-seal WT-51`, merge into `main`, `--reconcile-main`, and clean untracked `.ruff_cache`/`.pytest_cache`/`__pycache__` on `main`.

## Impact Analysis
- **Deleted Legacy Python, Scratch, `tools/data` & 74 `harness/config` YAML/JSON files (~107 tracked files)**: Verified via crate-wide grep that **0** Rust files (`crates/nautilus-rust-harness/**`), **0** hooks (`.agents/hooks/*`, `.githooks/*`), and **0** CI workflows (`.github/workflows/*`) reference any deleted file. Preserves strictly `harness/config/rust_runtime_registry.json` and `harness/config/owner_public_key.pem`.
- **`docs/specs/SPEC_03_*` & `docs/specs/SPEC_12_*`**: Converts 2 historical dead `file:///` links to inline backtick spans so Living Doct `--sync --verify` maintains 0 broken links.
- **Graph & Token Hygiene**: Brings `D:\harness-flow` to **0 tracked `.py` files**, removing the last legacy Python hubs (`architecture_guard.py`, `ChecklistGuard`, `sync_spec_worktree.py`, `handoff_broker.py`) and YAML `"properties"` hubs from Graphify.

## 2. Allowed Mutation Scope
Auto-provisioned strictly from `SPEC_WT51` YAML `target_files` via `--prepare-wt WT-51 --risk-lane high_risk --force-contract`.
