---
wt_id: WT-61B
risk_lane: high_risk
status: READY_AFTER_WT61A
target_files:
  - harness/tools.toml
  - crates/nautilus-rust-harness/src/supply_chain_gate.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/tests/skill_ssot_hygiene_test.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - configs/gates/harness_invariants.json
  - .github/workflows/harness_flow_ci.yml
  - .githooks/pre-commit
  - .githooks/pre-merge-commit
  - .agents/hooks/stop_verify_gate.ps1
  - docs/specs/SPEC_WT61B_SUPPLY_CHAIN_COOLDOWN_TOOLS_TOML_AND_2PC_GOVERNANCE_SYNC.md
  - docs/plans/PLAN_WT61B_SUPPLY_CHAIN_COOLDOWN_TOOLS_TOML_AND_2PC_GOVERNANCE_SYNC.md
  - docs/traces/TRACE_WT61B.md
---

# SPEC_WT61B — Pure-Rust Supply-Chain Cooldown, `harness/tools.toml` (`cargo-nextest 0.9.152`), GHA SHA Pinning, 2PC Governance Sync & Group-A Root-Cause Hardening

- **Plan**: [`PLAN_WT61B`](../plans/PLAN_WT61B_SUPPLY_CHAIN_COOLDOWN_TOOLS_TOML_AND_2PC_GOVERNANCE_SYNC.md)
- **Prerequisites**: `WT-61A` sealed & merged to `main` (`bbf3ef5`), plus host `cargo-nextest` upgraded from `0.9.150` to `0.9.152` and `cargo-deny 0.22.3` installed.
- **Follow-on WT**: `WT-62` — Extract pure math/parser modules (`glicko2`, `error_sanitizer`, `supply_chain_gate`, `mutation_progress`) into workspace sub-crate `crates/harness-core-pure` (~25m -> ~5m `cargo-mutants`), upgrade Red Line #2 SSOT-version-bump awareness in `quality_audit.rs` + bump floor `cargo_nextest` `0.9.150 -> 0.9.152`, unify cross-repo Lint SSOT (`[workspace.lints]`, `deny.toml`, `clippy.toml`, `rustfmt.toml`), and close remaining Group-B P2 polish (`telemetry_soak_gate.rs`, `lifecycle.rs`, `git_worktree.rs`, `learning_loop_engine.rs`, `pg_store.rs`).
- **Budget**: `1` `.toml` + `8` `.rs` + `1` `.json` = **`10 <= 10` governed files** (`.yml`, `.githooks/*`, `.ps1`, `.md` are non-governed; `0` waivers, `0` new Cargo deps, `0` SQL DDL changes -> `--no-db-test`, `0` touches to `universal_gates.rs` and `main.rs`).

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`, Selective `nautilus_engineering` R6 Adoption + Group-A Root-Cause Fixes)

### R1 — `harness/tools.toml` Central Tool-Version Catalog SSOT & `cargo-nextest` Parity
1. Create `harness/tools.toml` as the single source of truth for toolchain, CI versions, cooldown windows, and verified GitHub Actions SHA pins (`[tools]` + `[supply_chain]` + `[gha_pins]`):
   - `rust_toolchain = "1.88.0"`, `cargo_nextest = "0.9.150"` (minimum SSOT floor while `NRH-1.5.15` Red Line #2 locks pre-existing `"0.9.150"` assertion; host verified at `0.9.152 >= 0.9.150`), `cargo_mutants = "27.1.0"`, `cargo_deny = "0.22.3"`, `supply_chain_cooldown_days = 14`, `gha_cooldown_days = 14`.
2. Enforce strict `cargo-nextest` SSOT parity across `harness/tools.toml`, `.github/workflows/harness_flow_ci.yml`, `mutation_freeze_gate.rs` (eliminating hardcoded `(0, 9, 150)` fallback tuple), `tests/lifecycle_e2e_test.rs` (importing `NAUTILUS_PINNED_NEXTEST_VERSION`), and `tests/skill_ssot_hygiene_test.rs` (fail-closed on any version drift across `tools.toml`, Rust const, and CI workflow).
3. Close `WT-61A` C3 P2 #2 in `mutation_freeze_gate.rs`: append ANSI clear-to-EOL (`\x1b[K`) in `format_mutation_progress_tty` so shorter frames clear trailing `(ETA ~Xs)` characters cleanly.

### R2 — Pure-Rust `Cargo.lock` Release-Age Cooldown Gate (`supply_chain_gate.rs`, 0 New Cargo Deps)
1. Expose fast-CLI `--verify-supply-chain [--cooldown-days <u64>] [--base-ref <ref>] [--offline]` via `lifecycle.rs::try_handle_fast_cli_command` (bypassing Living Doct scan without touching `main.rs`), register `supply_chain_gate.rs` in `semantic_gates.rs::is_high_risk_path`, and register `HARNESS-SUPPLY-CHAIN-EDGE` in `configs/gates/harness_invariants.json`.
2. Patch all 4 upstream `nautilus_engineering` bash/AWK failure modes in pure `std` Rust (`0` external `toml`/`regex`/`reqwest`/`chrono` crates):
   - **No Shallow-Clone Bypass**: Fail-closed (`[SUPPLY_CHAIN_SHALLOW_CLONE]`) when `git rev-parse --is-shallow-repository` returns `true` or `<base-ref>` cannot be resolved.
   - **No Seed-DB / Empty-Cache Bypass**: Missing `published_at` metadata for any newly added/upgraded crates.io package MUST fail-closed (`[SUPPLY_CHAIN_METADATA_MISSING]`) unless covered by an explicit non-expired waiver entry (`expires_at_utc > now_utc`). When `HEAD` adds/upgrades `0` crates vs `<base-ref>`, pass cleanly offline with `0` network calls.
   - **No 3-Line Unified-Diff Reset**: Parse full `[[package]]` tables from `<base-ref>:Cargo.lock` and `HEAD` `Cargo.lock` and diff `(name, version, source)` sets directly.
   - **No Stale `mkdir` Lock**: Persist cache (`<git-dir>/harness_state/supply_chain_cache.json`) via `learning_loop_engine::write_file_atomic` guarded by a PID-liveness + TTL lock marker (`[SUPPLY_CHAIN_LOCK_BUSY]` on live contention, automatic stale-lock recovery only when PID is dead or TTL expired).

### R3 — GitHub Actions Full-SHA Pinning & 14-Day Cooldown Gate (`supply_chain_gate.rs` + `.github/workflows/harness_flow_ci.yml`)
1. Scan `.github/workflows/*.yml` and reject any external `uses:` reference that is not pinned to a full 40-hex commit SHA (`owner/repo[/path]@<40-hex>`), rejecting mutable tags/branches (`@v4`, `@v2`, `@master`, `@main`) and short/non-hex SHAs.
2. Enforce `gha_cooldown_days` (default `14`, loaded from `harness/tools.toml`) against verified RFC-3339 commit timestamps in `harness/tools.toml` `[gha_pins]` (fail-closed when an action SHA is absent, malformed, or newer than `gha_cooldown_days`).
3. Migrate all 12 `uses:` steps in `.github/workflows/harness_flow_ci.yml` to verified 40-hex commit SHAs (`>= 14` days old), pin CI `cargo-nextest@0.9.150` matching `harness/tools.toml`, and wire `--verify-supply-chain --offline` into CI Job 2.

### R4 — 2PC Governance Sync, `--verify-staged` Git Blob Check & Release/Hook Root-Cause Fixes (`learning_release.rs`, `.githooks/*`, `stop_verify_gate.ps1`)
1. Upgrade `sync_governance_to_all_projects` (`learning_release.rs`) to strict 2-Phase Commit:
   - **Phase 1 (Stage)**: Acquire PID-liveness/TTL exclusive lock marker, stage all target writes into a temporary staging directory, and validate JSON/UTF-8 content and SHA-256 digests before mutating live targets.
   - **Phase 2 (Commit / Rollback)**: Back up existing live targets, commit staged files via `write_file_atomic`; on any failure, restore all backups atomically and return `Err` fail-closed (eliminating silent `⚠️ Skipped` swallows).
   - Update stale `red_lines_block` (`4 Red Lines` / `arch_doc_sync` -> `5 Red Lines` / `harness-rust.cmd`) and align all ephemeral `.gitignore` receipt patterns.
2. Add fast-CLI `--verify-staged` (`lifecycle.rs` -> `learning_release.rs`) inspecting staged Git index blobs via `git show :<path>` (checking `harness/tools.toml`, `.github/workflows/harness_flow_ci.yml`, `configs/gates/harness_invariants.json`, and staged `.rs` / `.json` files against working-tree / SSOT drift fail-closed).
3. Patch Group-A operational root causes discovered in `WT-60..WT-61A` logs:
   - **`ensure_runtime_binary_auto_synced` (`learning_release.rs`)**: Canonicalize/validate `main_proj_root.is_dir()` and compare `registered_projects` case-insensitively on Windows BEFORE mutating `rust_runtime_registry.json`, preventing malformed `--repo-root` paths from dirtying the registry or triggering `os error 123`; replace `SystemTime` `.unwrap_or_else(|_| "0")` and raw `fs::write` in `push_runtime_to_project` with fail-closed `SystemTime?` + `write_file_atomic`.
   - **`is_release_metadata_only_path` (`learning_release.rs`)**: Allow auto-synced Living Architecture Atlas outputs (`docs/architecture/living_atlas_status.json`, `docs/architecture/migration_ssot_registry.json`, `docs/reports/living_architecture_6pillars.html`, `docs/reports/living_architecture_dataflow.html`, `docs/reports/living_architecture_interactive.html`, `docs/reports/living_architecture_snapshot_prev.json`, `docs/reports/migration_audit_summary.json`) so Gate 3 `--build-release-binary` no longer conflicts with post-merge `--sync`.
   - **Windows Git Hook Hang (`.githooks/pre-commit`, `.githooks/pre-merge-commit`)**: Replace `cmd.exe /c` with `cmd.exe //c` and normalize `$REPO_ROOT` via `cygpath -w` (fallback `pwd -W`) so MSYS2 never hangs or mangles `--repo-root`.
   - **Stop-Gate Lockfile Noise (`.agents/hooks/stop_verify_gate.ps1`)**: Exclude `.agents/harness_runtime_lock.json` from `Test-IsCodeConfigSqlPath` so runtime pin auto-sync never triggers false `STOP_GATE_BLOCKED`.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Deferred `SPEC_WT60B` R6 (`nautilus_engineering` forensic audit) + Owner-approved Option 1 (`cargo-nextest 0.9.152` + Group-A root-cause fixes) (`RESOLVED`).
2. **Units & Bounds**: Exact `10 <= 10` governed files (`.rs`, `.toml`, `.json`); `0` Bash/Python/Makefile/Node scripts added; `0` new Cargo deps; `0` touches to `universal_gates.rs` (`2,494/2,500`) and `main.rs`; `lifecycle.rs <= 2,000` prod lines; `supply_chain_gate.rs <= 900` prod lines; cooldown defaults `14` days (`1_209_600` s) (`RESOLVED`).
3. **Failure Behavior (IF)**: Shallow clone, unresolvable `<base-ref>`, missing `published_at` without non-expired waiver, crate/action age `< cooldown_days`, unpinned GHA tag or non-40-hex SHA, live lock contention, Phase 1/2 sync failure, invalid `repo_root` on auto-sync, or staged-vs-working-tree SSOT drift -> immediate `Err` fail-closed (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (`--no-db-test`, `0` SQL DDL changes); unit tests run strictly in isolated temp directories (Zero-Touch `D:\nautilus-v2` and never mutate real `D:\nautilus-rust-v2`) (`RESOLVED`).
5. **Cross-Domain Impact**: `harness/tools.toml` and 2PC `--sync-governance` apply across `D:\harness-flow` and `D:\nautilus-rust-v2` while preserving read-only Zero-Touch `D:\nautilus-v2` (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT61B-01 (R1 `tools.toml`, `nextest` SSOT Parity & TTY `\x1b[K`)**: `harness/tools.toml` pins `cargo_nextest = "0.9.150"` (host `0.9.152 >= 0.9.150`); `skill_ssot_hygiene_test.rs` and `lifecycle_e2e_test.rs` enforce SSOT parity across `tools.toml`, `NAUTILUS_PINNED_NEXTEST_VERSION`, and `.github/workflows/harness_flow_ci.yml`; `format_mutation_progress_tty` emits `\x1b[K`.
2. **AC-WT61B-02 (R2 Supply-Chain Cooldown)**: Adversarial tests in real temp Git repos prove shallow clones, missing `published_at`, expired waivers, full `Cargo.lock` `[[package]]` diffs (>100 lines apart), and live/stale PID locks are handled fail-closed.
3. **AC-WT61B-03 (R3 GHA SHA & Cooldown)**: Unit tests prove `@v4`/`@master`/39-char/non-hex/unpinned-in-`tools.toml`/too-young SHAs are rejected, and live `--verify-supply-chain --offline` passes cleanly on `.github/workflows/harness_flow_ci.yml`.
4. **AC-WT61B-04 (R4 2PC Sync, `--verify-staged` & Group-A Root Causes)**: Unit tests prove Phase 2 failure rolls back cleanly with zero partial writes, `--verify-staged` catches stale `git show :<path>` blobs, `ensure_runtime_binary_auto_synced` rejects malformed paths without dirtying `rust_runtime_registry.json`, and `is_release_metadata_only_path` permits Living Atlas `--sync` outputs while still rejecting source/config files.
5. **AC-WT61B-05 (Full Factory Gates)**: `fmt`, `clippy --all-targets -- -D warnings`, `rustdoc -D warnings`, `nextest --profile ci`, `cargo deny check`, `--sync --verify`, `--verify-supply-chain --offline`, `--verify-staged`, `--audit-quality WT-61B` (`>= 85%` kill, `0` safety missed), C3 `APPROVED`, Remote CI GREEN, `--close-prepare WT-61B` PASS.
