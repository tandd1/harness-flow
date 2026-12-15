# TRACE_WT52 — Fail-Closed Cargo Release Artifact Resolution & Full-Crate Source Digest

## [CONTEXT_AND_CONTRACT]
- **Worktree ID**: `WT-52`
- **Branch**: `feat/wt52-task`
- **Spec**: `docs/specs/SPEC_WT52_RELEASE_ARTIFACT_TARGET_DIR_PARITY.md`
- **Plan**: `docs/plans/PLAN_WT52_RELEASE_ARTIFACT_TARGET_DIR_PARITY.md`
- **Risk Lane**: `high_risk` (Modifies SLSA release binary packager in `crates/nautilus-rust-harness/src/learning_release.rs`; requires Independent C3 Arbiter attestation + Owner Ed25519 signoff)

## [DECISIONS]
1. **Zero Hardcoded `target/release` Path**: Replaced `harness_root.join("target").join("release").join("nautilus-rust-harness.exe")` with `cargo build --release --manifest-path Cargo.toml --bin nautilus-rust-harness --message-format=json-render-diagnostics` + `parse_cargo_artifact_executable`, so release packaging is 100% immune to `~/.cargo/config.toml` `[build] target-dir`, `CARGO_TARGET_DIR`, or stale binaries left in `D:\harness-flow\target\release\`.
2. **Post-Copy Integrity Verification (`L5_FAIL_CLOSED`)**: Added explicit byte-length and FNV-1a-64 hash parity verification between the Cargo-emitted artifact and the copied `bin/releases/<NRH-X>/nautilus-rust-harness.exe`.
3. **Full-Crate Source Digest (`compute_harness_source_fnv1a64`)**: Replaced single-file `src/main.rs` hashing with a deterministic sorted walk over `crates/nautilus-rust-harness/src/**/*.rs` + `crates/nautilus-rust-harness/Cargo.toml` reusing `compute_fnv1a64_hex`, failing closed if the source tree is empty.

## [DEFECTS_AND_BUGS_FIXED]
- **Defect 1 (Critical Release Packaging Drift — `NRH-1.5.7`/`NRH-1.5.8` Packaged Stale `NRH-1.5.6` Binary)**: Live `--vault-migrate-v2` under `NRH-1.5.8` fell through to Living Doct scan because host `~/.cargo/config.toml` set `target-dir = "D:/nautilus-rust-v2/target"` while `execute_build_release_binary` hardcoded copying from `D:\harness-flow\target\release\nautilus-rust-harness.exe` (`sha256=EB3C67A4DB9BF541`, `21:31:06`), silently packaging stale `NRH-1.5.6` into `NRH-1.5.7` and `NRH-1.5.8`. Fixed at root cause via Cargo JSON artifact resolution + post-copy hash parity.
- **Defect 2 (Blind `source_code_fnv1a64` Digest)**: `execute_build_release_binary` previously hashed only `src/main.rs`, producing identical `source_code_fnv1a64` across releases whenever library modules (`vault_crypto.rs`, `learning_release.rs`, `config.rs`) changed. Fixed via deterministic full-crate `compute_harness_source_fnv1a64`.

## [VERIFICATION_EVIDENCE]
- `cargo fmt --all -- --check`: PASS (exit 0)
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS (0 warnings)
- `cargo test --workspace`: **97/97 PASS** (84 lib + 1 bin + 12 E2E; includes `test_wt52_parse_cargo_artifact_executable_resolves_custom_target_dir` and `test_wt52_compute_harness_source_fnv1a64_detects_non_main_module_edits`)
- `D:\harness-flow\harness-rust.cmd --sync --verify`: PASS (15 Rust files, 302 pub symbols, 236 Markdown links, 0 broken)
- `D:\harness-flow\harness-rust.cmd --dbtest-verify WT-52`: PASS on live PostgreSQL `:5442`
- Independent C3 Arbiter (`Model: pro`): Attested in `docs/reports/reviewer_attestation_wt52.json`

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Efficiency**: Targeted single-file Rust fix (`learning_release.rs`) with 0 new external dependencies, reusing `serde_json` and `compute_fnv1a64_hex`; 97/97 tests and clippy passed on first compilation.

## [FRICTION_TAGS]
- `RELEASE_TARGET_DIR_DRIFT_CAUGHT_BEFORE_PUSH`

## [LESSON_CANDIDATES]
- **Rule (`HL-052`) [ALL]**: Never hardcode `<repo>/target/release/<bin>` when packaging Cargo artifacts; always invoke `cargo build --message-format=json-render-diagnostics` and resolve the authoritative `compiler-artifact.executable` path + post-copy hash parity.

## [HARNESS_ESCALATION]
- Build and promote `NRH-1.5.9` on `main` (bootstrapped via `cargo run --bin nautilus-rust-harness -- --repo-root D:\harness-flow --build-release-binary`) after merging `WT-52` so active runtime binary includes `WT-48`, `WT-49`, and `WT-52`.

## [ACCOUNTABILITY_FOOTER]
- **SKIPPED**: Live `--build-release-binary` execution is intentionally deferred until after `WT-52` is Owner-signed, sealed, and merged onto `main` (per Gate 3 provenance lock & Red Line #1).
- **UNCHECKED**: Windows-vs-Linux `target_vault_exe` filename normalization remains `nautilus-rust-harness.exe` per current Windows release vault contract (`harness-rust.cmd`).
- **RISKS**: Bootstrapping `NRH-1.5.9` from `main` MUST invoke the newly compiled `WT-52` code (`cargo run --bin nautilus-rust-harness -- --repo-root D:\harness-flow --build-release-binary`) rather than stale `NRH-1.5.8`, because `NRH-1.5.8` still contains the old hardcoded path.
