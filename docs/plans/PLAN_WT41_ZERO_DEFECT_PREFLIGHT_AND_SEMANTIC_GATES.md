---
id: PLAN_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-41
status: APPROVED_FOR_EXECUTION
target_repo: D:\harness-flow
target_files:
  - task_contract.json
  - configs/gates/harness_invariants.json
  - crates/nautilus-rust-harness/src/domain.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - docs/specs/SPEC_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md
  - docs/plans/PLAN_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md
  - docs/traces/TRACE_WT41.md
created_at: 2026-12-14
updated_at: 2026-12-14
---

# PLAN_WT41 — Zero-Defect Pre-Flight Checklist, Semantic Anti-Regression & Bidirectional SSOT Gates (`NRH-1.5.0`)

- **Spec 1:1:** [`SPEC_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md`](../specs/SPEC_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md)
- **Execution Order (Owner Option A)**: Complete & seal `WT-41` in `D:\harness-flow` -> obtain Owner release sign-off to package `NRH-1.5.0` -> enable `.githooks/pre-commit` + `.agents/hooks.json` in `D:\nautilus-rust-v2` -> execute `WT-67 -> WT-68 -> WT-69` sequentially under the new Pre-Flight / Post-Flight lock.

---

## Impact Analysis (`10` `.rs` Files + Invariants Manifest)

- **Files Touched (`10` `.rs` files)**: `domain.rs`, `pg_store.rs`, `lifecycle.rs`, `main.rs`, `doct_scanner.rs`, `quality_audit.rs`, `universal_gates.rs`, `runtime_gates.rs`, `learning_release.rs`, and `tests/lifecycle_e2e_test.rs`, plus `configs/gates/harness_invariants.json` and `docs/`.
- **Line-Budget Strategy (`T7 <= 2,500` prod lines/module)**:
  - Deduplicating `audit_silent_error_and_unbounded_queries` and `find_latest_transcript` reduces production line count in `quality_audit.rs` (~2,214 -> ~2,080) and `runtime_gates.rs`.
  - All substantial new scanners (Fail-Open `.unwrap_or`, Global SSOT Symbol Uniqueness, Surviving Sibling Literal Scanner) reside in `universal_gates.rs`; `--preflight-wt` resides in `lifecycle.rs`; Bidirectional SQL & `:8089` probes reside in `runtime_gates.rs`.
- **Blast Radius & Cross-Repo Compatibility**:
  - Backward-compatible JSON/PostgreSQL deserialization (`#[serde(default)]` on `pre_sign_tree_hash`, `is_associated_item`, `sibling_literal_waivers`, `duplicate_symbol_allowlist`).
  - Zero new Cargo dependencies; active `NRH-1.4.14` binary remains untouched until `WT-41` is sealed and Owner authorizes `--build-release-binary`.
  - **Note on Linux Cloud CI (`nautilus-rust-v2`)**: On Windows, `D:\nautilus-rust-v2\crates\nautilus-rust-node\src\bin\arch_doc_sync.rs` delegates 100% to `NRH-*.exe`; Linux GitHub Actions runs `run_standalone_ci_verification` (handled separately in `nautilus-rust-v2` if parity is needed).

---

## 1. Pre-Flight & Worktree Provisioning
1. Commit `SPEC_WT41` and `PLAN_WT41` on `D:\harness-flow` `main` (verified via `--sync --verify`).
2. Provision isolated worktree `WT-41` via `D:\harness-flow\harness-rust.cmd --prepare-wt WT-41 --repo-root D:\harness-flow --risk-lane high_risk --force-contract`.
3. Align `task_contract.json` `allowed_paths`, `forbidden_paths` (`bin/releases/**`), `risk_lane: "high_risk"`, `requires_independent_reviewer: true`, `spec_path`, and `plan_path` inside `.worktrees/wt41-*`.

---

## 2. Implementation Checkpoints (`G-4 IMPLEMENT`)

### Checkpoint 1 (`R1` & `R2`): `--preflight-wt`, Risk-Lane Auto-Escalation, Pre-Sign TOCTOU & Maker–Checker
- [ ] Add `pre_sign_tree_hash: Option<String>` (`#[serde(default)]`) to `WorktreeHarnessCardState` (`domain.rs`) and enforce `[PRE_SIGN_TREE_DRIFT]` in `evaluate_owner_sign` + `run_owner_sign` (`lifecycle.rs`).
- [ ] Implement `risk_lane` normalization (`"high"` -> `"high_risk"`), allowlist validation, high-risk auto-escalation, repo-aware `forbidden_paths`, and worktree-first SPEC/PLAN resolution (`lifecycle.rs`, `pg_store.rs`).
- [ ] Implement `lifecycle::run_preflight_wt` and route `--preflight-wt <WT-ID>` in `main.rs` (emitting `docs/reports/preflight_receipt_<wt_lower>.json`).
- [ ] Tighten `validate_reviewer_attestation_receipt` (non-empty `maker_role` & `findings_summary`) and enforce `ReviewerAttestationReceipt` in `--audit-quality` and `run_complete_seal`.

### Checkpoint 2 (`R3` & `R4`): Semantic Hygiene, Deduplication, `in_test_mod` Fix & Hard-Blocked Graphify
- [ ] Deduplicate `audit_silent_error_and_unbounded_queries` and `find_latest_transcript` across `quality_audit.rs`, `runtime_gates.rs`, `learning_release.rs`.
- [ ] Fix mid-file `#[cfg(test)]` `in_test_mod` truncation in `quality_audit.rs` & `runtime_gates.rs`.
- [ ] Fix `.unwrap()` / `unwrap_or` loophole (`quality_audit.rs:1207`), add `[FAIL_OPEN_UNWRAP_OR]` scanner (`universal_gates.rs`), expand `let _ =` & unbounded SQL scanners, scope `audit_trace_file` footer check, tighten `behavioral_acs` validation & `verify_candidate_diff_and_halt_gates` (`merge-base..HEAD` + inline `#[cfg(test)]`), and fix legacy report log path (`L2068`).
- [ ] Escalate `GRAPH_INDEX_STALE` (`quality_audit.rs:2006-2011`) from warning to `FindingSeverity::Blocked`.

### Checkpoint 3 (`R5` & `R6`): Global SSOT Uniqueness, `pub const fn` Fix, `4+1` Atlas & Sibling Literal Scanner
- [ ] Fix `extract_pub_symbol` (`pub const fn` before `pub const`, plus `type`/`trait`/`static`/`unsafe fn`) and add `impl`/`trait` depth tracking (`is_associated_item`) in `doct_scanner.rs`.
- [ ] Implement `audit_global_ssot_symbol_uniqueness` (`[DUPLICATE_SSOT_SYMBOL]`) in `universal_gates.rs` and wire into `--sync --verify` and `--audit-quality`.
- [ ] Update `doct_scanner.rs` Mermaid Atlas generator to `4+1` Pure-Rust (`nautilus-rust-v2`) and Pure-Rust Harness OS (`harness-flow`).
- [ ] Implement `audit_surviving_sibling_literals` (`[PARTIAL_SITE_FIX_SURVIVING_OCCURRENCE]`) in `universal_gates.rs`, harden `audit_multi_binary_impact_matrix`, switch `required_call_edges` to word-boundary identifier match, and wire `validate_execution_binding`.

### Checkpoint 4 (`R7` & `R8`): Bidirectional SQL Coverage, `:8089` Runtime Security Probe & Regression Suite
- [ ] Expand `extract_rust_sql_table_references` (`INSERT`/`UPDATE`/`DELETE`/`FROM`/`JOIN`) and add SQL -> Rust bidirectional coverage (`sql_table_classification.json` + newly added diff DDL fail-closed) in `runtime_gates.rs`.
- [ ] Upgrade `probe_bounded_runtime_status` in `runtime_gates.rs` for full-body reads on `/api/klines`, `/api/health` (`status == "OK"`, `git_sha != "unknown"`), `/api/digest`, and fail-closed unauthenticated `POST /api/cash_flow` (`401`/`403`, never `200 OK`).
- [ ] Add unit & E2E regression tests covering `R1..R7`, verify `T7` production line ceilings (`<= 2,500`), and update `configs/gates/harness_invariants.json` if required.

---

## 3. Verification & Closure (`G-5` & `G-6`)
1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace -- --test-threads=4`, and `harness-rust.cmd --sync --verify --repo-root <wt41>`.
2. Complete `docs/traces/TRACE_WT41.md` (6 DO-178C blocks + `[ACCOUNTABILITY_FOOTER]`) and commit on `WT-41`.
3. Run independent C3 Arbiter (`Model: pro`, `<= 3` turns, read-only) and commit `docs/reports/reviewer_attestation_wt41.json`.
4. Run `--dbtest-verify WT-41`, `--audit-quality WT-41`, and `--close-prepare WT-41` -> halt cleanly at `🛑 [AWAITING_OWNER_APPROVAL]` for `\vault\sign WT-41`.
5. After Owner signs and `WT-41` merges to `main`: await explicit Owner authorization to run `--build-release-binary --release-id NRH-1.5.0`, sync lockfile to `D:\nautilus-rust-v2`, then activate `.githooks/pre-commit` + `.agents/hooks.json` and execute `WT-67 -> WT-68 -> WT-69`.
