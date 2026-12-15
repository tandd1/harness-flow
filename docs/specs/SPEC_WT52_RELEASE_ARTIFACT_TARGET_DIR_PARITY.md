---
wt_id: WT-52
risk_lane: high_risk
target_files:
  - crates/nautilus-rust-harness/src/learning_release.rs
  - docs/specs/SPEC_WT52_RELEASE_ARTIFACT_TARGET_DIR_PARITY.md
  - docs/plans/PLAN_WT52_RELEASE_ARTIFACT_TARGET_DIR_PARITY.md
  - docs/traces/TRACE_WT52.md
---

# SPEC_WT52 — Fail-Closed Cargo Release Artifact Resolution & Full-Crate Source Digest (`L1/L2/L5`)

## 1. Objective & Root-Cause Evidence
During live execution of `D:\harness-flow\harness-rust.cmd --vault-migrate-v2` under `NRH-1.5.8`, the flag fell through to the default Living Architecture Doct scan. Forensic binary comparison proved:
- Host `~/.cargo/config.toml` sets `[build] target-dir = "D:/nautilus-rust-v2/target"`.
- `execute_build_release_binary` in `crates/nautilus-rust-harness/src/learning_release.rs` invoked `cargo build --release --manifest-path Cargo.toml --bin nautilus-rust-harness` (which wrote the freshly compiled `WT-49` binary with `--vault-migrate-v2` to `D:\nautilus-rust-v2\target\release\nautilus-rust-harness.exe`, `4,401,664 B`, `sha256=F6BA0E73A6EA9794`), **but then hardcoded copying from `harness_root/target/release/nautilus-rust-harness.exe`** (`4,403,200 B`, `sha256=EB3C67A4DB9BF541`, stale from `NRH-1.5.6`).
- Consequently, `NRH-1.5.6`, `NRH-1.5.7`, and `NRH-1.5.8` all packaged the exact same stale `NRH-1.5.6` binary!
- In addition, `source_code_fnv1a64` only hashed `src/main.rs`, leaving the source digest blind to changes in `vault_crypto.rs`, `learning_release.rs`, `config.rs`, and all other library modules.

## 2. Requirements (`R1..R3`)

### R1 — Authoritative Cargo JSON Executable Artifact Resolution (`L2/L5_FAIL_CLOSED`)
- Invoke `cargo build --release --manifest-path <Cargo.toml> --bin nautilus-rust-harness --message-format=json-render-diagnostics` and capture stdout/stderr.
- Forward any Cargo stderr diagnostics cleanly while parsing stdout JSON lines via a pure helper `parse_cargo_artifact_executable(stdout: &str, expected_bin_name: &str) -> Result<PathBuf>`.
- Select strictly `"reason": "compiler-artifact"` entries where `target.name == expected_bin_name` and `target.kind` contains `"bin"`, returning the resolved non-empty `"executable"` path.
- Fail-closed (`[BUILD_FAILED: MISSING_CARGO_EXECUTABLE_ARTIFACT]`) if no executable artifact is emitted or if the resolved path does not exist on disk. Never hardcode `harness_root/target/release/...`.
- After copying the resolved artifact into `bin/releases/<NRH-X>/nautilus-rust-harness.exe`, verify post-copy byte-length & FNV-1a-64 hash parity against the source artifact (`L5_FAIL_CLOSED`).

### R2 — Deterministic Full-Crate Source Digest (`compute_harness_source_fnv1a64`)
- Replace single-file `src/main.rs` hashing with a deterministic `compute_harness_source_fnv1a64(harness_root: &Path) -> Result<String>` helper that recursively collects `crates/nautilus-rust-harness/src/**/*.rs` plus `crates/nautilus-rust-harness/Cargo.toml` (when present), sorts by normalized forward-slash relative path, and hashes `(relative_path + "\n" + raw_bytes)` via FNV-1a-64.
- Fail-closed if zero `.rs` source files are found under `crates/nautilus-rust-harness/src`.

### R3 — Anti-Vacuous Regression Tests & End-to-End Parity
- Add unit tests in `crates/nautilus-rust-harness/src/learning_release.rs`:
  1. `test_wt52_parse_cargo_artifact_executable_resolves_custom_target_dir`: verifies extraction from custom Windows/POSIX `target-dir` JSON streams (ignoring dependency/lib artifacts) and fail-closed rejection when the target binary artifact is absent or `executable` is null.
  2. `test_wt52_compute_harness_source_fnv1a64_detects_non_main_module_edits`: verifies determinism and proves that mutating a non-`main.rs` module (e.g., `vault_crypto.rs`) changes `source_code_fnv1a64`.
- Pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, `--dbtest-verify WT-52`, Remote GitHub Actions CI (3/3 Pure-Rust jobs), and Independent C3 Arbiter (`Model: pro`).

## 3. Acceptance Criteria
1. Zero hardcoded `harness_root.join("target").join("release")` remains in `execute_build_release_binary`.
2. `parse_cargo_artifact_executable` resolves the exact executable path reported by Cargo regardless of `~/.cargo/config.toml` `target-dir` or `CARGO_TARGET_DIR`.
3. `compute_harness_source_fnv1a64` hashes all `crates/nautilus-rust-harness/src/**/*.rs` (and `Cargo.toml`) deterministically.
4. All unit + E2E tests pass 100% (`cargo test --workspace`) with zero clippy warnings and 0 broken Doct links.
5. Remote CI 3/3 Pure-Rust jobs pass GREEN and C3 Arbiter attests `APPROVED`.
