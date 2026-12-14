---
id: PLAN_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES
module: nautilus-rust-harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-41
status: APPROVED_FOR_EXECUTION
target_repo: D:\harness-flow
target_files:
  - task_contract.json
  - .gitignore
  - .githooks/pre-commit
  - .agents/hooks/pre_tool_guard.ps1
  - .agents/hooks/post_tool_lint.ps1
  - configs/gates/harness_invariants.json
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/domain.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/runtime_gates.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - docs/specs/SPEC_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md
  - docs/plans/PLAN_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md
  - docs/traces/TRACE_WT41.md
created_at: 2026-12-14
updated_at: 2026-12-14
---

# PLAN_WT41 — Closed-Loop Factory Engineering: Pre-Flight/Post-Flight Gates, Deterministic Hooks, Semantic Anti-Regression & Smart Learning Loop (`NRH-1.5.0`)

- **Spec 1:1:** [`SPEC_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md`](../specs/SPEC_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md)
- **Factory Engineering Execution Order (Owner Option A)**:
  1. Owner approves revised `SPEC_WT41` & `PLAN_WT41` (including `allowed_paths` expansion for `.gitignore`, `.githooks/**`, `.agents/hooks/**`).
  2. Implement, verify, C3-attest, Owner-sign (`\vault\sign WT-41`), seal, and merge `WT-41` on `D:\harness-flow`.
  3. Obtain explicit Owner authorization to package `NRH-1.5.0` (`--build-release-binary`), run `--sync-governance` to repair `D:\nautilus-rust-v2\.cloud-harness\hooks.json` & `.githooks/pre-commit`, and clean legacy Python references in Always-On rules.
  4. Execute `WT-67 -> WT-68 -> WT-69` in `D:\nautilus-rust-v2` under the full 3-ring Factory lock (`Pre-Flight -> In-Flight Hooks -> Post-Flight -> Graduate & Compact`).

---

## Impact Analysis (`12` `.rs` Files + Hooks + `.gitignore` + Invariants Manifest)

- **Files Touched**:
  - **Rust Crate (`12` files)**: `lib.rs`, `domain.rs`, `pg_store.rs`, `lifecycle.rs`, `main.rs`, `doct_scanner.rs`, `quality_audit.rs`, `universal_gates.rs`, **NEW `semantic_gates.rs`**, `runtime_gates.rs`, `learning_release.rs`, `tests/lifecycle_e2e_test.rs`.
  - **Factory Hooks & Config (`5` files)**: `.gitignore`, `.githooks/pre-commit`, `.agents/hooks/pre_tool_guard.ps1`, `.agents/hooks/post_tool_lint.ps1`, `configs/gates/harness_invariants.json`.
  - **Docs (`3` files)**: `SPEC_WT41`, `PLAN_WT41`, `TRACE_WT41`.
- **Module Line-Budget Strategy (`T7 <= 2,500` prod lines across 100% of modules — zero exemptions)**:
  - `semantic_gates.rs` (NEW, `~600` prod lines): houses `is_production_code_line` brace tracker, unified `audit_silent_error_and_unbounded_queries`, `[FAIL_OPEN_UNWRAP_OR]`, `audit_global_ssot_symbol_uniqueness`, and `audit_surviving_sibling_literals`.
  - `universal_gates.rs` (`2,277` -> `~2,320` prod lines): stays safely below `2,500`; remove the legacy exemption in `T7` (`tests/lifecycle_e2e_test.rs:865`).
  - `quality_audit.rs` (`~2,214` -> `~2,050` prod lines): shrinks via deduplication of `audit_silent_error_and_unbounded_queries` and `find_latest_transcript`.
  - `doct_scanner.rs` (`2,289` -> `~2,330`), `pg_store.rs` (`1,978` -> `~2,090`), `runtime_gates.rs` (`1,498` -> `~1,700`), `lifecycle.rs` (`1,246` -> `~1,550`), `learning_release.rs` (`1,329` -> `~1,650`), `domain.rs` (`476` -> `~530`), `main.rs` (`174` -> `~210`, ceiling `<= 450`).
- **5-Layer ICD & Blast Radius Verification**:
  - `L1_AST`: Zero new Cargo dependencies; new `pub mod semantic_gates;` additive in `lib.rs`.
  - `L2_CONTAINER_ENV`: Ephemeral receipts (`preflight_receipt_*.json`, `rule_graduation_candidates.json`) added to `.gitignore`; worktree-aware `graphify-out/` resolution prevents `.gitignore` deadlock; `:8089`/`:5443` trading runtime probes gated on `!config.repo.is_harness_flow`.
  - `L3_DB_SCHEMA`: `pre_sign_tree_hash` & `preflight_spec_hash` stored inside existing `settled_state_card` JSONB (zero DDL migration needed); `fetch_jit_lessons` reuses existing `harness.lesson_engineering_details.affected_crates` GIN index and `validity_state`; SQL Rust<->DDL matcher handles `VIEW`/`MATERIALIZED VIEW` and PG/Timescale system catalogs.
  - `L4_JSON_WIRE`: Backward-compatible `#[serde(default)]` on all new JSON fields (`pre_sign_tree_hash: Option<TreeDigest>`, `preflight_spec_hash`, `is_associated_item`, `sibling_literal_waivers`, `duplicate_symbol_allowlist`).
  - `L5_FAIL_CLOSED`: Strict `TreeDigest` validation, dynamic live-diff risk-lane recomputation, mechanical Pre-Flight receipt enforcement, zero self-exemptions in `quality_audit.rs`, and `401`/`403` enforcement on unauthenticated `POST /api/cash_flow`.
- **Rollback Plan**: Pure worktree isolation on `feat/wt41-zero-defect-preflight-and-semantic-gates`; active `NRH-1.4.14` binary in `bin/releases/` remains untouched until explicit Owner release approval.

---

## 1. Pre-Flight & Contract Scope Alignment (`G-3 -> Owner Gate`)
1. Obtain Owner approval of this revised `SPEC_WT41` & `PLAN_WT41` and authorization to expand `WT-41/task_contract.json.allowed_paths` to include `.gitignore`, `.githooks/**`, and `.agents/hooks/**` (aligned via `--prepare-wt WT-41 --force-contract` or approved contract update).
2. Commit revised `SPEC_WT41` & `PLAN_WT41` (synced symmetrically between `main` and `WT-41` per Bidirectional Spec Sync).

---

## 2. Implementation Checkpoints (`G-4 IMPLEMENT`)

### Checkpoint 1 (`R1` & `R2`): `--preflight-wt`, Dual-Point Risk-Lane, PG JSONB `TreeDigest` TOCTOU & Maker–Checker
- [ ] Add `pre_sign_tree_hash: Option<TreeDigest>` and `preflight_spec_hash: Option<String>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`) to `WorktreeHarnessCardState` (`domain.rs`) and enforce `[PRE_SIGN_TREE_DRIFT]` in `evaluate_owner_sign` + `run_owner_sign` (`lifecycle.rs`).
- [ ] Persist & reload `pre_sign_tree_hash` and `preflight_spec_hash` inside `settled_state_card` JSONB in `pg_store.rs` (`load_cards_from_postgres` & `build_upsert_card_sql`), and make `provision_worktree_contract_and_git_dir` repo-aware (`forbidden_paths`, `AC-DOCT-SSOT`, `requires_independent_reviewer`).
- [ ] Implement `is_high_risk_path` SSOT, `risk_lane` normalization (`"high"` -> `"high_risk"`), feedforward auto-escalation at `--prepare-wt`, and feedback live-diff auto-escalation in `audit_reviewer_attestation_gate` (`quality_audit.rs`).
- [ ] Implement `lifecycle::run_preflight_wt` (emitting `.gitignore`d `docs/reports/preflight_receipt_<wt_lower>.json` + persisting `preflight_spec_hash`), route `--preflight-wt` in `main.rs` (`cli_requires_doct_scan`), and enforce Pre-Flight receipt check in `run_pre_sign_audit`.
- [ ] Tighten `validate_reviewer_attestation_receipt` (non-empty `maker_role` & `findings_summary`), enforce `ReviewerAttestationReceipt` in `run_complete_seal` (before CI), and fix `--audit-quality` (`lifecycle.rs:976-982`) to resolve `target_git_dir`, collect `req_tests`, and check attestation.

### Checkpoint 2 (`R3` & `R4`): Extract `semantic_gates.rs`, Close Semantic Blind Spots & Fix Worktree Graphify
- [ ] Create `crates/nautilus-rust-harness/src/semantic_gates.rs` (registered in `lib.rs`, full 8-tag `@doct`), implement brace-depth `#[cfg(test)]` tracker, and consolidate `audit_silent_error_and_unbounded_queries` (single SSOT) and `find_latest_transcript` (`learning_release.rs`).
- [ ] Fix `.unwrap()`/`unwrap_or` loophole (`quality_audit.rs:1207`) using string-literal stripping, remove `main.rs`/`quality_audit.rs` self-exemption (`L1166-1171`), implement `[FAIL_OPEN_UNWRAP_OR]` scanner (`semantic_gates.rs`), expand `let _ =` & unbounded SQL scanners, scope `audit_trace_file` footer check, harden `behavioral_acs` & `verify_candidate_diff_and_halt_gates` (`merge-base..HEAD` + inline `#[cfg(test)]`), and fix legacy report log path (`L2068`).
- [ ] Upgrade `inspect_graph_index_freshness` (`universal_gates.rs:1712-1803`) for worktree-safe `.gitignore` handling (merge-base check when pre-code, worktree-local check once `.rs`/`.sql` changed, FM-1 fail-closed when missing on main) and escalate `GRAPH_INDEX_STALE` (`quality_audit.rs:2006-2011`) to `FindingSeverity::Blocked`.

### Checkpoint 3 (`R5` & `R6`): Global SSOT Uniqueness, `pub const fn` Fix, `4+1` Atlas & Sibling Literal Scanner
- [ ] Fix `extract_pub_symbol` (`pub const fn` before `pub const`, plus `type`/`trait`/`static`/`unsafe fn`) and add `impl`/`trait` depth tracking (`is_associated_item`) + clean `#[cfg(test)]` block skip in `doct_scanner.rs`.
- [ ] Implement `semantic_gates::audit_global_ssot_symbol_uniqueness` (`[DUPLICATE_SSOT_SYMBOL]`) wired into `--sync --verify`, `--preflight-wt`, and `--audit-quality`.
- [ ] Update `doct_scanner.rs` Mermaid Atlas generator to `4+1` Pure-Rust (`nautilus-rust-v2`) and Pure-Rust Harness OS (`harness-flow`).
- [ ] Implement `semantic_gates::audit_surviving_sibling_literals` (`[PARTIAL_SITE_FIX_SURVIVING_OCCURRENCE]`), harden `audit_multi_binary_impact_matrix`, switch `required_call_edges` to whole-identifier word-boundary matching, and wire `validate_execution_binding`.

### Checkpoint 4 (`R7`): Bidirectional SQL (Views + Catalogs Safe) & Repo-Scoped `:8089` Runtime Security Probe
- [ ] Expand `extract_rust_sql_table_references` (`INSERT`/`UPDATE`/`DELETE`/`FROM`/`JOIN`), add word-boundary DDL + `CREATE [OR REPLACE] [MATERIALIZED] VIEW` + PG/Timescale system catalog whitelist, and add SQL -> Rust bidirectional coverage (`sql_table_classification.json` + diff-added DDL fail-closed) in `runtime_gates.rs`.
- [ ] Gate `probe_bounded_runtime_status` in `lifecycle.rs:385-390` on `!config.repo.is_harness_flow` and upgrade `probe_bounded_runtime_status` in `runtime_gates.rs` for full-body reads (`<= 64 KB`), `/api/klines`, `/api/health` (`status == "OK"`, `git_sha != "unknown"`), `/api/digest`, and fail-closed unauthenticated `POST /api/cash_flow` (`401`/`403`, never `200 OK`).

### Checkpoint 5 (`R8` & `R9`): Factory In-Flight Hooks, Smart Learning Loop (`Graduate & Compact`) & Adversarial Regression Suite
- [ ] Update `.gitignore` (add `docs/reports/preflight_receipt_*.json` and `docs/reports/rule_graduation_candidates.json`).
- [ ] Upgrade `.agents/hooks/pre_tool_guard.ps1` (Pre-Flight receipt lock for `crates/**`/`sql/**` + Red Line #2 test-assertion guard), `.agents/hooks/post_tool_lint.ps1` (fast `.unwrap()` / fail-open `.unwrap_or` feedback), and convert `.githooks/pre-commit` to 100% Pure-Rust.
- [ ] Extend `learning_release::sync_governance_to_all_projects` to synchronize canonical `.cloud-harness/hooks.json` (`-AntigravityJson`) and `.gitignore` receipt rules across registered repos.
- [ ] Upgrade `pg_store::fetch_jit_lessons` for crate-scoped GIN-backed retrieval excluding `SUPERSEDED`/`DEPRECATED` lessons; implement `--graduate-lessons`, `--mark-lesson-graduated`, and `--audit-rules-entropy` (wired into `--audit-quality`).
- [ ] Remove `universal_gates.rs` exemption in `T7` (`tests/lifecycle_e2e_test.rs:865`), add adversarial RED->GREEN unit & E2E tests for `R1..R9` (including PG JSONB round-trip, worktree Graphify modes, SQL Views/Catalogs, and Rule Graduation), and update `configs/gates/harness_invariants.json`.

---

## 3. Verification & Closure (`G-5` & `G-6`)
1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace -- --test-threads=4`, and `D:\harness-flow\harness-rust.cmd --sync --verify --repo-root <wt41>`.
2. Run `--preflight-wt WT-41`, `--audit-rules-entropy`, `--graduate-lessons`, and verify `git status` stays clean (all ephemeral receipts gitignored).
3. Complete `docs/traces/TRACE_WT41.md` (6 DO-178C blocks + `[ACCOUNTABILITY_FOOTER]`) and commit on `WT-41`.
4. Run independent C3 Arbiter (`Model: pro`, `<= 3` turns, read-only) and commit `docs/reports/reviewer_attestation_wt41.json`.
5. Run `--dbtest-verify WT-41`, `--audit-quality WT-41`, and `--close-prepare WT-41` -> halt cleanly at `🛑 [AWAITING_OWNER_APPROVAL]` for `\vault\sign WT-41`.
6. After Owner signs & `WT-41` merges to `main`: await explicit Owner authorization to run `--build-release-binary --release-id NRH-1.5.0` and `--sync-governance` (updating `D:\nautilus-rust-v2` lockfile, `.cloud-harness/hooks.json`, and Pure-Rust `.githooks/pre-commit`), then execute `WT-67 -> WT-68 -> WT-69`.
