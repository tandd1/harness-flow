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
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/tests/skill_ssot_hygiene_test.rs
  - .github/workflows/harness_flow_ci.yml
  - configs/gates/harness_invariants.json
  - docs/specs/SPEC_WT61B_SUPPLY_CHAIN_COOLDOWN_TOOLS_TOML_AND_2PC_GOVERNANCE_SYNC.md
  - docs/plans/PLAN_WT61B_SUPPLY_CHAIN_COOLDOWN_TOOLS_TOML_AND_2PC_GOVERNANCE_SYNC.md
  - docs/traces/TRACE_WT61B.md
---

# SPEC_WT61B — Pure-Rust Supply-Chain Cooldown, `harness/tools.toml` (`cargo-nextest 0.9.152`), GHA SHA Pinning & 2PC Governance Sync

- **Plan**: [`PLAN_WT61B`](../plans/PLAN_WT61B_SUPPLY_CHAIN_COOLDOWN_TOOLS_TOML_AND_2PC_GOVERNANCE_SYNC.md)
- **Prerequisites**: `WT-61A` sealed & merged to `main`, plus host `cargo-nextest` upgraded from `0.9.150` to `0.9.152`.
- **Follow-on WT**: `WT-62` — Extract pure math/parser modules (`glicko2`, `error_sanitizer`, `supply_chain_gate`, `mutation_progress`) into workspace sub-crate `crates/harness-core-pure` to reduce `cargo-mutants` compile time (~25m -> ~5m).
- **Budget**: `1` `.toml` + `7` `.rs` + `1` `.json` = **`9 <= 10` governed files** (`0` waivers, `0` new Cargo deps, `0` SQL DDL changes -> `--no-db-test`, `0` touches to `universal_gates.rs`).

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`, Selective `nautilus_engineering` R6 Adoption)

### R1 — `harness/tools.toml` Central Tool-Version Catalog SSOT & `cargo-nextest 0.9.152` Upgrade
1. Create `harness/tools.toml` as the single source of truth for toolchain & CI versions: `rust_toolchain = "1.88.0"`, `cargo_nextest = "0.9.152"`, `cargo_mutants = "27.1.0"`, `cargo_deny`, `supply_chain_cooldown_days = 14`, `gha_cooldown_days = 14`.
2. Upgrade `cargo-nextest` from `0.9.150` to `0.9.152` consistently across `harness/tools.toml`, `.github/workflows/harness_flow_ci.yml`, `mutation_freeze_gate.rs`, and `tests/skill_ssot_hygiene_test.rs` (fail-closed on any version mismatch across files).

### R2 — Pure-Rust `Cargo.lock` Release-Age Cooldown Gate (`supply_chain_gate.rs`)
1. Expose fast-CLI `--verify-supply-chain [--cooldown-days 14] [--base-ref <ref>]` (bypassing Doct scan in `main.rs`) and register the invariant in `configs/gates/harness_invariants.json`.
2. Patch all 4 upstream `nautilus_engineering` bash/AWK failure modes in pure Rust:
   - **No Shallow-Clone Bypass**: Fail-closed (`[SUPPLY_CHAIN_SHALLOW_CLONE]`) when `git rev-parse --is-shallow-repository` returns `true` or `<base-ref>` cannot be resolved.
   - **No Seed-DB / Empty-Cache Bypass**: Missing `published_at` metadata for any newly added/upgraded crates.io package MUST fail-closed unless covered by an explicit non-expired signed/audited waiver entry.
   - **No 3-Line Unified-Diff Reset**: Parse full `[[package]]` tables from `<base-ref>:Cargo.lock` and `HEAD` `Cargo.lock` and diff `(name, version, source)` sets directly.
   - **No Stale `mkdir` Lock**: Use atomic cache writes (`temp(pid+nanos) + sync_all + rename`) with PID-liveness/TTL lock inspection instead of raw directory locks.

### R3 — GitHub Actions Full-SHA Pinning & 14-Day Cooldown Gate (`supply_chain_gate.rs`)
1. Scan `.github/workflows/*.yml` and reject any external `uses:` reference that is not pinned to a full 40-hex commit SHA (`owner/repo@<40-hex>`), rejecting mutable tags (`@v4`, `@main`).
2. Enforce `gha_cooldown_days` (default `14`) against commit timestamp metadata / verified pin manifest (fail-closed when unverified).

### R4 — 2PC Staging, Exclusive Lock Marker & `--verify-staged` Git Blob Check (`learning_release.rs`)
1. Upgrade `sync_governance_to_all_projects` (`learning_release.rs`) to 2-Phase Commit:
   - **Phase 1 (Stage)**: Acquire PID-checked exclusive lock marker, write all target files into temporary staging directory, validate hashes & syntax before touching live working trees.
   - **Phase 2 (Commit / Rollback)**: Swap atomically per file; on any failure, restore backups atomically and return `Err` fail-closed.
2. Add `--verify-staged` mode inspecting staged Git index blobs via `git show :<path>` to catch staged-vs-working-tree SSOT drift.

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]
1. **Origin**: Deferred `SPEC_WT60B` R6 (`nautilus_engineering` forensic audit) + Owner-approved `cargo-nextest 0.9.152` bump (`RESOLVED`).
2. **Units & Bounds**: `9 <= 10` governed files; `0` Bash/Python/Makefile/Node scripts; `0` nightly-only tools (`cargo-hawk`, nightly `rustfmt.toml`); `0` touches to `universal_gates.rs` (`RESOLVED`).
3. **Failure Behavior (IF)**: Shallow clone, missing `published_at`, unpinned GHA tag, non-40-hex SHA, Phase 1/2 sync failure, or staged blob drift -> immediate `Err` fail-closed (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (`--no-db-test`, `0` SQL DDL changes) (`RESOLVED`).
5. **Cross-Domain Impact**: `harness/tools.toml` and 2PC `--sync-governance` apply across `D:\harness-flow` and `D:\nautilus-rust-v2` while preserving read-only Zero-Touch `D:\nautilus-v2` (`RESOLVED`).

## 3. Acceptance Criteria
1. **AC-WT61B-01 (R1 `tools.toml` & `nextest 0.9.152`)**: `harness/tools.toml` pins `cargo_nextest = "0.9.152"` and `skill_ssot_hygiene_test.rs` fails closed on any drift across `tools.toml`, `mutation_freeze_gate.rs`, and `.github/workflows/harness_flow_ci.yml`.
2. **AC-WT61B-02 (R2 Supply-Chain Cooldown)**: Adversarial tests in real temp Git repos prove shallow clones, missing `published_at`, full `Cargo.lock` `[[package]]` diffs (>100 lines apart), and stale locks are handled fail-closed.
3. **AC-WT61B-03 (R3 GHA SHA & Cooldown)**: Unit tests prove `@v4`/`@main`/39-char/non-hex refs are rejected and valid `@<40-hex>` refs enforce `gha_cooldown_days`.
4. **AC-WT61B-04 (R4 2PC Governance Sync & Staged Blob Check)**: Unit tests prove Phase 2 failure rolls back cleanly without partial writes and `--verify-staged` catches stale `git show :<path>` blobs.
5. **AC-WT61B-05 (Full Factory Gates)**: `fmt`, `clippy -D warnings`, `rustdoc -D warnings`, `nextest --profile ci`, `--sync --verify`, `--audit-quality WT-61B` (`>= 85%` kill, `0` safety missed), C3 `APPROVED`, Remote CI GREEN, `--close-prepare WT-61B` PASS.
