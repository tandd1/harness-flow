# PLAN_WT52 — Fail-Closed Cargo Release Artifact Resolution & Full-Crate Source Digest

## 1. Execution Scope & Approved Mutation Boundary
- **Worktree**: `D:\harness-flow\.worktrees\wt52-task` (`feat/wt52-task`, `high_risk`)
- **Single Rust Target**: `crates/nautilus-rust-harness/src/learning_release.rs`
- **Docs**: `SPEC_WT52`, `PLAN_WT52`, `TRACE_WT52`
- **Dependencies**: 0 new external crates (`serde_json` is already in `Cargo.toml`).

## 2. Blast Radius & Impact Analysis (`CodeGraph` + `L1..L5`)
- `execute_build_release_binary` (`learning_release.rs:1239`) has 2 callers: `lifecycle.rs:1174` and unit test `learning_release.rs:2202`.
- Signature of `execute_build_release_binary(config: &HarnessRuntimeConfig, requested_version: Option<&str>) -> Result<()>` remains **100% unchanged** (`d=1` zero breaking change).
- New helpers `parse_cargo_artifact_executable` and `compute_harness_source_fnv1a64` are additive pure functions inside `learning_release.rs` with zero cross-module signature impact.
- `RustBinaryReleaseManifest` and `RustRuntimeRegistry` wire schemas (`L4_JSON_WIRE`) remain 100% unchanged (`source_code_fnv1a64` remains a 16-char lowercase hex FNV-1a-64 digest, now covering the full crate instead of `main.rs` alone).

## 3. Step-by-Step Implementation Plan
1. Add `parse_cargo_artifact_executable(stdout: &str, expected_bin_name: &str) -> Result<PathBuf>` in `learning_release.rs`:
   - Parse each non-empty line as `serde_json::Value`.
   - Match `reason == "compiler-artifact"`, `target.name == expected_bin_name`, `target.kind` array containing `"bin"`, and non-empty string `executable`.
   - Prefer the last matching artifact in stream order; fail-closed if none found.
2. Add `compute_harness_source_fnv1a64(harness_root: &Path) -> Result<String>` in `learning_release.rs`:
   - Recursively walk `crates/nautilus-rust-harness/src` collecting all `*.rs` files, plus `crates/nautilus-rust-harness/Cargo.toml` if present.
   - Sort lexicographically by normalized `/` relative path.
   - Stream `(rel_path + "\n" + raw_bytes)` into standard FNV-1a-64 (`0xcbf29ce484222325` / `0x100000001b3`).
   - Fail-closed if zero `.rs` files found.
3. Update `execute_build_release_binary` in `learning_release.rs`:
   - Run `cargo build --release --manifest-path <Cargo.toml> --bin nautilus-rust-harness --message-format=json-render-diagnostics` with `.output()`.
   - Echo stderr diagnostics if non-empty, fail-closed on non-zero exit.
   - Resolve `built_exe = parse_cargo_artifact_executable(&stdout_str, "nautilus-rust-harness")?` and verify `built_exe.is_file()`.
   - Print `• Resolved Cargo Artifact : <built_exe>` for operator auditability.
   - Copy `built_exe -> target_vault_exe` and verify post-copy byte length & FNV-1a-64 hash match `built_exe`.
   - Compute `source_code_fnv1a64 = compute_harness_source_fnv1a64(harness_root)?`.
4. Add unit tests `test_wt52_parse_cargo_artifact_executable_resolves_custom_target_dir` and `test_wt52_compute_harness_source_fnv1a64_detects_non_main_module_edits`.
5. Run verification suite (`cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, `--dbtest-verify WT-52`), Independent C3 Arbiter (`Model: pro`), push branch for Remote CI 3/3 GREEN, then `--close-prepare WT-52`.
6. Post-Owner-Sign: `--complete-seal WT-52` → `git merge --no-ff` on `main` → `--reconcile-main` → package genuine **`NRH-1.5.9`** (verify `has_v2=True` and fresh `sha256`!) → run `D:\harness-flow\harness-rust.cmd --vault-migrate-v2` → `git push origin main`.
