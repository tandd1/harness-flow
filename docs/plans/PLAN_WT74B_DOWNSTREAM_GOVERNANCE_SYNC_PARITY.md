---
id: PLAN_WT74B_DOWNSTREAM_GOVERNANCE_SYNC_PARITY
spec_id: SPEC_WT74B_DOWNSTREAM_GOVERNANCE_SYNC_PARITY
module: nautilus_rust_harness
milestone: WT-74B
status: READY_FOR_WT74B
created_at: 2026-12-26
updated_at: 2026-12-26
---

# PLAN_WT74B — Downstream Governance Sync Parity: `.agents/ast_rules`, Halt-Gate Auto-Sync Exemptions & Clippy `disallowed-methods` Merge (`NRH-2.0.10`)

- **1:1 Authoritative Specification**: [`SPEC_WT74B_DOWNSTREAM_GOVERNANCE_SYNC_PARITY.md`](../specs/SPEC_WT74B_DOWNSTREAM_GOVERNANCE_SYNC_PARITY.md)
- **Allowed Paths**: `task_contract.json`, `crates/**`, `docs/**`, `.agents/ast_rules/**`, `.agents/hooks/stop_verify_gate.ps1`, `configs/gates/ast_rules/**`, `.github/workflows/harness_flow_mutation_offload.yml`

---

## 1. Work Packages (`WP-74B.1` .. `WP-74B.4`)

### `WP-74B.1` — Pure Fail-Closed `clippy.toml` `disallowed-methods` Merger (`crates/harness-core-pure/src/mutation_policy.rs`)
1. Implement `merge_clippy_toml_preserving_disallowed_methods(ssot_clippy_raw: &str, existing_target_raw: Option<&str>) -> Result<String, String>` with bracket/quote/comment-aware parsing and typed fail-closed errors (`[CLIPPY_MERGE_INVALID_SSOT]`, `[CLIPPY_MERGE_INVALID_TARGET]`, `[CLIPPY_MERGE_INVALID_ENTRY]`).
2. Add unit tests covering fresh target, preserving `std::process::Command::new`, updating SSOT reason while deduplicating `std::thread::sleep`, legacy target without `disallowed-methods`, string-form entries, CRLF normalization, and malformed/unclosed rejection.

### `WP-74B.2` — Relocate `AST_RULES_REL_DIR` to `.agents/ast_rules` & Add SSOT Exemption Predicates (`ast_policy_gate.rs`, `.agents/ast_rules/`)
1. Change `AST_RULES_REL_DIR` to `".agents/ast_rules"` and add `.agents/ast_rules/no_silent_ok_unwrap_or_default.yml` (retaining `configs/gates/ast_rules/no_silent_ok_unwrap_or_default.yml` in `D:\harness-flow` solely as a 1-release `NRH-2.0.9 -> NRH-2.0.10` bootstrap transition shim per Owner Option A, to be deleted in `WT-74` after `NRH-2.0.10` activates).
2. Add `is_runtime_auto_synced_ast_rule_path`, `is_runtime_auto_synced_governance_path`, and `is_valid_runtime_auto_synced_ast_rule` in `ast_policy_gate.rs` with positive + adversarial negative unit tests.

### `WP-74B.3` — Wire Symmetric Exemptions & Clippy Merge Across Gates (`quality_audit.rs`, `universal_gates.rs`, `git_worktree.rs`, `telemetry_soak_gate.rs`, `learning_release.rs`, `.agents/hooks/stop_verify_gate.ps1`)
1. Wire `is_runtime_auto_synced_governance_path` in `quality_audit::validate_candidate_allowed_paths`, `git_worktree::is_ephemeral_harness_receipt_path`, and `telemetry_soak_gate::is_stop_gate_code_config_sql_path` (plus symmetric regex in `.agents/hooks/stop_verify_gate.ps1`).
2. Wire `is_valid_runtime_auto_synced_ast_rule` in `universal_gates::is_permitted_system_artifact` (`0` net production lines, keeping `universal_gates.rs == 2,500`).
3. Wire `merge_clippy_toml_preserving_disallowed_methods` in `learning_release::sync_governance_to_all_projects` and update AST rule sync test path per `approved_ssot_version_bumps` + add downstream `clippy.toml` preservation integration test.

### `WP-74B.4` — Full Verification, C3 Review & Pre-Sign Closeout
1. Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`, `cargo nextest run --workspace`, `--verify-lint-ssot --all-projects`, `--sync --verify`, `--verify-halt-gates`, `--dbtest-verify WT-74B`, and `--audit-quality WT-74B`.
2. Run `--run-c3-review WT-74B`, commit signed C3 receipt, run `--close-prepare WT-74B`, and await Owner 2PC `\vault\sign WT-74B`.

---

## Impact Analysis

- **Blast Radius**: `7` Rust source files (`mutation_policy.rs`, `ast_policy_gate.rs`, `learning_release.rs`, `quality_audit.rs`, `universal_gates.rs`, `git_worktree.rs`, `telemetry_soak_gate.rs`), `1` PowerShell Stop Gate hook (`.agents/hooks/stop_verify_gate.ps1`), `1` relocated YAML AST rule, and `2` SPEC/PLAN docs (`<= 7` Rust source files, `<= 15` atomic scope cap).
- **Line Budget (`T7 <= 2,500` Prod Lines)**: `mutation_policy.rs` (`635 -> ~790`), `ast_policy_gate.rs` (`1,293 -> ~1,335`), `learning_release.rs` (`2,022 -> ~2,040`), `quality_audit.rs` (`2,488 -> 2,489`), `universal_gates.rs` (`2,500 -> 2,500`, `0` net delta), `git_worktree.rs` (`488 -> 488`), `telemetry_soak_gate.rs` (`1,443 -> 1,443`).
- **STPA Fail-Closed Hazards**:
  - `FM-1` (Over-broad `.agents/**` exemption): Mitigated by restricting exemption strictly to exact `.agents/harness_runtime_lock.json` and flat `.agents/ast_rules/<name>.yml|.yaml` with no `/`, no `..`, regular file check, and full `parse_ast_rule_yaml` validation in `universal_gates.rs`.
  - `FM-2` (Corrupt downstream `clippy.toml` weakens SSOT lints): Mitigated by rebuilding from SSOT `clippy.toml` first and union-appending only valid extra `disallowed-methods` entries, failing closed on any unclosed/malformed array.
- **Rollback Strategy**: Isolated branch `feat/wt74B-task`; zero schema changes and zero edits to `D:\nautilus-rust-v2` until Owner builds `NRH-2.0.10`.

---

## 2. Acceptance Verification

```powershell
$env:CARGO_BUILD_JOBS='4'; $env:NEXTEST_TEST_THREADS='4'
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS='-D warnings'; cargo doc --no-deps --workspace
cargo nextest run --workspace --no-fail-fast
D:\harness-flow\harness-rust.cmd --verify-lint-ssot --all-projects --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --sync --verify --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --dbtest-verify WT-74B --repo-root <WT_DIR>
D:\harness-flow\harness-rust.cmd --audit-quality WT-74B --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --run-c3-review WT-74B --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-74B --repo-root D:\harness-flow
```
