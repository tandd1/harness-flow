---
id: SPEC_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES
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

# SPEC_WT41 — Zero-Defect Pre-Flight Checklist, Semantic Anti-Regression & Bidirectional SSOT Gates (`NRH-1.5.0`)

- **Plan 1:1:** [`PLAN_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md`](../plans/PLAN_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md)
- **Baseline (`G-1 DISCOVER`)**: `D:\harness-flow` `main @ 7082d66` (`NRH-1.4.14`, `WT-40` sealed), cross-audited against `66` completed worktrees (`WT-1..WT-66`) and `9` verified recurring defect classes in `D:\nautilus-rust-v2` (`main @ 49b24ca`).

---

## 1. Problem Statement (Root-Cause Audit Across `WT-1..WT-66` & `NRH-1.4.14`)

Forensic audit of `D:\harness-flow` (`NRH-1.4.14`) revealed **8 concrete systemic blind spots** that allowed recurring defect classes (fail-open safety, synthetic fallbacks, duplicate SSOT structs, partial-site fixes, dead SQL tables, stale Graphify, outdated Atlas topology, and post-prepare TOCTOU) to pass existing gates:

1. **Missing Pre-Flight Gate & Weak Risk-Lane Governance (`main.rs`, `lifecycle.rs`, `pg_store.rs`)**:
   - No `--preflight-wt <WT-ID>` command exists to verify 1:1 SPEC/PLAN, Graphify/CodeGraph freshness, SSOT symbol baseline, `task_contract.json` behavioral ACs, and risk-lane classification **before** `G-4 IMPLEMENT`.
   - `lifecycle.rs:167` defaults `risk_lane` to `"standard"` with zero auto-escalation when touching core safety/SQL/HTTP/Harness files, fails to normalize `"high"` -> `"high_risk"` (while `quality_audit.rs:144` only matches `"high_risk"`), omits `requires_independent_reviewer` in `task_contract.json`, hardcodes `arch_doc_sync.rs` in `forbidden_paths` even inside `harness-flow`, and `lifecycle.rs:155-166` only searches `main_root` for SPEC/PLAN.
2. **Pre-Sign → Owner-Sign TOCTOU & Weak Maker–Checker Enforcement (`domain.rs`, `lifecycle.rs`, `quality_audit.rs`)**:
   - `run_pre_sign_audit` transitions `card.lifecycle_state` to `ReadyForOwnerSign` without binding a `pre_sign_tree_hash` (`lifecycle.rs:477-480`, `domain.rs:384-412`), allowing unaudited commits after `--close-prepare` when `requires_db_test == false`.
   - `validate_reviewer_attestation_receipt` (`quality_audit.rs:85`) skips Maker–Checker role separation when `maker_role` is empty and does not require non-empty `findings_summary`.
   - `--audit-quality` (`lifecycle.rs:976-982`) and `run_complete_seal` do not verify `ReviewerAttestationReceipt` for `high_risk` worktrees.
3. **Semantic Blind Spots, `unwrap_or` Loophole & Mid-File `in_test_mod` Truncation (`quality_audit.rs`, `runtime_gates.rs`, `universal_gates.rs`, `learning_release.rs`)**:
   - `quality_audit.rs:1207` skips any line containing `"unwrap_or"` (letting `.unwrap_or(false)` on kill-switch/auth, `.unwrap_or(0.0)` on SQL row parsers, and `x.unwrap().unwrap_or(0)` pass).
   - `quality_audit.rs:1180, 1848` and `runtime_gates.rs:988, 1039` set `in_test_mod = true` permanently at the first `#[cfg(test)]` attribute, blinding scanners to production code below a mid-file test helper.
   - `let _ =` scanner (`quality_audit.rs:1773-1776`, duplicated at `runtime_gates.rs:1043-1046`) only checks `batch_execute_async`/`Command::`, and unbounded SQL check (`L1779`) only inspects `public.rejected_signals`.
   - `audit_execution_contract_and_evidence` (`L1654-1664`) auto-passes self-referential `AC-BEHAVIOR-*` (`audit_findings_<wt>.json`) and accepts trivial non-test commands (`echo ok`); `audit_trace_file` (`L1329-1337`) matches `SKIPPED`/`UNCHECKED`/`RISKS` outside `## [ACCOUNTABILITY_FOOTER]`; `verify_candidate_diff_and_halt_gates` (`L456-617`) only inspects uncommitted porcelain (missing committed `merge-base..HEAD` drift and inline `#[cfg(test)]` Red Line #2 mutations); `L2068` logs legacy path `reports/{wt_id}/audit_findings.json`.
   - Pre-existing internal duplicates inside `harness-flow`: `audit_silent_error_and_unbounded_queries` (`quality_audit.rs:1742` & `runtime_gates.rs:1012`) and `find_latest_transcript` (`quality_audit.rs:630` & `learning_release.rs:460`).
4. **Warn-Only `GRAPH_INDEX_STALE` (`quality_audit.rs:2006-2011`)**:
   - Prints `⚠️` instead of emitting `FindingSeverity::Blocked` when `graphify-out/GRAPH_REPORT.md` exists and is stale relative to `HEAD`.
5. **Missing Global SSOT Symbol Uniqueness, `pub const fn` Parser Bug & Obsolete 8-Container Python Atlas (`doct_scanner.rs`, `universal_gates.rs`)**:
   - `extract_pub_symbol` (`doct_scanner.rs:1248-1254`) checks `"pub const "` before `"pub fn"`, corrupting `pub const fn` into `const:fn` (`14` corrupted entries in `nautilus-rust-v2`), and lacks `impl`/`trait` depth tracking so top-level duplicate `struct`/`enum`/free `fn` (`RegimeGearSpec`, `RegimeConditionedPolicyMatrix`, `compute_cvd_delta`) go undetected.
   - `doct_scanner.rs:1291-1314, 1382-1398, 1448-1452, 1554-1578` still generates the obsolete Python 8-container topology (`nautilus-v7-live`, `v7-sidecar-workers`, `FastAPI`) instead of `nautilus-rust-v2`'s actual `4+1` Pure-Rust topology (and a dedicated Harness OS topology for `harness-flow`).
6. **No Surviving Sibling Literal Scanner & Weak Matrix/Edge Checks (`universal_gates.rs`)**:
   - Only inspects diff `+` lines (`parse_git_diff_added_lines:484`), missing partial-site fixes where a retired literal (e.g., `"live_production"`) survives in sibling production locations.
   - `audit_multi_binary_impact_matrix` (`L1624-1686`) accepts `"TODO"`/`"SKIPPED"`; `required_call_edges` (`L1379`) uses raw substring `.contains()` instead of word-boundary identifier matching; `validate_execution_binding` (`L1888-2024`) has `0` production callers.
7. **One-Way SQL Check & Shallow `:8089` Runtime Probe (`runtime_gates.rs`)**:
   - `runtime_gates.rs:351-370` checks only Rust `INSERT`/`UPDATE` -> SQL DDL (missing `DELETE`/`FROM`/`JOIN`, missing `0`-writer active tables like `public.tele_reconciliation_events`, and missing newly added unreferenced DDL tables).
   - `probe_bounded_runtime_status` (`L1268-1292`) reads only 512 bytes of `GET /api/klines` — never verifies `/api/health` (`status == "OK"`, `git_sha != "unknown"`), `/api/digest`, or fail-closed unauthenticated `POST /api/cash_flow` (`401`/`403`, never `200 OK`).
8. **Module Size Discipline (`T7` Ceiling)**:
   - `quality_audit.rs` (~2,214 prod lines) and `doct_scanner.rs` (~2,289 prod lines) are close to `T7`'s `2,500`-line limit (`tests/lifecycle_e2e_test.rs:873`). New scanners MUST be cleanly placed in `universal_gates.rs` / `runtime_gates.rs` / `lifecycle.rs` while deduplicating `quality_audit.rs` & `runtime_gates.rs` so every module stays comfortably below `T7`.

---

## 2. Normative Requirements (`L5_FAIL_CLOSED`, Zero New Dependencies)

### R1 — Deterministic `--preflight-wt <WT-ID>` Gate & Risk-Lane Auto-Escalation (`main.rs`, `lifecycle.rs`, `pg_store.rs`)
1. Add `--preflight-wt <WT-ID>` CLI command routed through `lifecycle::run_preflight_wt` that executes a deterministic 6-point Pre-Flight Checklist before `G-4 IMPLEMENT`:
   - (1) Symmetric 1:1 `SPEC_WT<X>_<TOPIC>.md` <-> `PLAN_WT<X>_<TOPIC>.md` presence (searching worktree-first then `main_root`, fixing `lifecycle.rs:155-166`), YAML `target_files`, and `## Impact Analysis` if `> 7` `.rs` files.
   - (2) Graphify freshness (`GRAPH_REPORT.md` == `HEAD` when present) & `.codegraph/` presence.
   - (3) Global SSOT symbol uniqueness baseline across `crates/*/src/`.
   - (4) `task_contract.json` validation: valid `risk_lane` (`standard` | `high_risk`), auto-escalation parity, non-boilerplate `behavioral_acs` (rejecting generic/empty verification commands).
   - (5) Clean git worktree / no unresolved `HARNESS_INBOX_ESCALATIONS` blocking start.
   - (6) Emits machine-readable JSON receipt `docs/reports/preflight_receipt_<wt_lower>.json` (`status: "PASS"` or `"HALT_OWNER_CLARIFICATION_REQUIRED"`).
2. Normalize `risk_lane` (`"high"` -> `"high_risk"`), reject unknown values fail-closed (`standard` | `high_risk`), and **auto-escalate to `"high_risk"`** (+ scaffold `requires_independent_reviewer: true`) whenever `requires_db_test == true` OR SPEC `target_files`/`allowed_paths` match high-risk zones (`sql/`, `crates/common-icd/`, `crates/module-e-risk-recon/`, `crates/nautilus-rust-node/`, `Cargo.toml`, or `crates/nautilus-rust-harness/src/{domain,pg_store,lifecycle,vault_crypto,quality_audit,doct_scanner,universal_gates,runtime_gates}.rs`).
3. Make `pg_store.rs` `forbidden_paths` repo-aware (`["bin/releases/**"]` for `harness-flow`; `["crates/nautilus-rust-node/src/bin/arch_doc_sync.rs"]` for `nautilus-rust-v2`).

### R2 — Eliminate Pre-Sign → Owner-Sign TOCTOU & Enforce Strict Maker–Checker (`domain.rs`, `lifecycle.rs`, `quality_audit.rs`)
1. Add `pre_sign_tree_hash: Option<String>` to `WorktreeHarnessCardState` (serialized with `#[serde(default)]` for backward compatibility with existing PostgreSQL/JSON rows). Set `pre_sign_tree_hash = Some(tree_digest)` inside `run_pre_sign_audit` when transitioning to `ReadyForOwnerSign`.
2. In `domain::evaluate_owner_sign` and `lifecycle::run_owner_sign`, fail closed (`[PRE_SIGN_TREE_DRIFT]`) if `pre_sign_tree_hash` is missing or does not equal current live `HEAD^{tree}`.
3. In `quality_audit::validate_reviewer_attestation_receipt`, fail closed if `maker_role` is empty/whitespace or equals `reviewer_role`, or if `findings_summary` is empty/whitespace.
4. Enforce `ReviewerAttestationReceipt` verification for `high_risk` worktrees inside `run_complete_seal` (before sealing) and surface missing/invalid attestation inside `--audit-quality <WT-ID>` as `Blocked`.

### R3 — Close Semantic Blind Spots, Deduplicate Internal Helpers & Fix `in_test_mod` (`quality_audit.rs`, `universal_gates.rs`, `runtime_gates.rs`, `learning_release.rs`)
1. Remove duplicate `audit_silent_error_and_unbounded_queries` (single SSOT in `universal_gates.rs` or `quality_audit.rs`, delegated by callers) and deduplicate `find_latest_transcript` (single SSOT in `learning_release.rs`, reused by `quality_audit.rs`).
2. Fix mid-file `#[cfg(test)]` truncation in `quality_audit.rs:1180, 1848` and `runtime_gates.rs:988, 1039` using proper brace-depth / `mod tests` tracking so production code after a test helper is never skipped.
3. Fix `quality_audit.rs:1207` so `.unwrap()` is checked after stripping string literals without exempting lines merely containing `"unwrap_or"`.
4. Add **Fail-Open Safety / SQL `.unwrap_or` Scanner** in `universal_gates.rs` (invoked by `execute_quality_audit_with_scope`): emit `FindingSeverity::Blocked` (`[FAIL_OPEN_UNWRAP_OR]`) when non-test production code uses `.unwrap_or(false)` / `.unwrap_or(true)` / `.unwrap_or_default()` on safety/auth/kill-switch/recon expressions (`kill_switch`, `validate_operator_unlock_token`, `reconcil`, `live_stage`, `emergency_halt`) or `.unwrap_or(0.0)` / `.unwrap_or("90005` on SQL row column parsers (`try_get`, `row.get`, `.parse::<f64>()`).
5. Expand `let _ =` scanner to include `pool.execute`, `exec_sql`, `upsert_card`, `fs::write`, `fs::remove_file`, `tokio::spawn`, `reqwest`, `flush`; expand unbounded SQL `SELECT` scanner to `market_bars_1m`, `market_ticks`, `utif_trade_snapshot`, `positioning_snapshots`.
6. Tighten contract & diff audits:
   - Require `behavioral_acs` verification commands to invoke a real verifier (`cargo test`, `pytest`, `psql`, `curl`, `harness-rust`, `arch_doc_sync`), rejecting trivial stubs like `echo ok`; validate `evidence_sha256` whenever present, and stop unconditionally skipping self-referential `AC-BEHAVIOR` without verifying behavioral test command validity.
   - Scope `audit_trace_file` `SKIPPED`/`UNCHECKED`/`RISKS` checks to the `## [ACCOUNTABILITY_FOOTER]` section.
   - Extend `verify_candidate_diff_and_halt_gates` to inspect `merge-base..HEAD` committed diffs (in addition to working tree), detect Red Line #2 mutations inside inline `#[cfg(test)]` blocks, and avoid blanket `docs/*` allow bypasses when excluded by `allowed_paths`.
   - Fix legacy report log path (`quality_audit.rs:2068`) to `docs/reports/audit_findings_{wt_lower}.json`.

### R4 — Hard-Block Stale Graphify Index (`quality_audit.rs`, `universal_gates.rs`)
1. When `graphify-out/GRAPH_REPORT.md` exists in `repo_root` and `inspect_graph_index_freshness` reports `graph_fresh == false`, push `FindingSeverity::Blocked` (`GRAPH_INDEX_STALE`) in `quality_audit.rs:2006-2011` instead of printing a non-blocking warning.

### R5 — Global SSOT Symbol Uniqueness (`[DUPLICATE_SSOT_SYMBOL]`), `pub const fn` Parser Fix & Pure-Rust `4+1` Atlas (`doct_scanner.rs`, `universal_gates.rs`)
1. Fix `extract_pub_symbol` (`doct_scanner.rs:1248-1254`) to check `"pub const fn "` before `"pub const "` and support `pub type`, `pub trait`, `pub static`, `pub unsafe fn`.
2. Track `impl`/`trait` brace depth in `parse_rust_file` so `SymbolMetadata` records `is_associated_item: bool` (`#[serde(default)]`) and ignores `#[cfg(test)]` blocks cleanly.
3. Add `audit_global_ssot_symbol_uniqueness(records, manifest_opt)` in `universal_gates.rs` (wired into `--sync --verify` and `--audit-quality`): fails with `[DUPLICATE_SSOT_SYMBOL]` if any non-associated top-level `struct`, `enum`, `trait`, `type`, or free `fn` name appears in `> 1` production file (`crates/*/src/`, excluding `/tests/` and explicit allowlist `["main", "new", "default", "validate", "from", "try_from", "into", "fmt", "tests"]` + optional `HarnessInvariantManifest::duplicate_symbol_allowlist`).
4. Replace obsolete Python 8-container Mermaid strings in `doct_scanner.rs` (`L1291-1314, 1382-1398, 1448-1452, 1554-1578`) with:
   - `nautilus-rust-v2` **`4+1` Pure-Rust Topology** (`nautilus-rust-live-node` `:8089`, `nautilus-rust-research-worker`, `nautilus-rust-v2-postgres` `:5442`, `nautilus-rust-v2-timescale` `:5443`, `nautilus-rust-v2-redis` `:6389`), and
   - `harness-flow` **Pure-Rust Harness OS Topology** when `repo_ctx.is_harness_flow == true`.

### R6 — Surviving Sibling Literal Scanner & Invariant Tightening (`universal_gates.rs`)
1. Add `audit_surviving_sibling_literals(repo_root, contract_opt, manifest_opt)` in `universal_gates.rs` (wired into `execute_quality_audit_with_scope`):
   - Diffs `resolve_git_branch_base..HEAD` (+ working tree) for `-` removed lines vs `+` added lines in `crates/*/src/`.
   - Identifies retired domain/mode/config string literals (`>= 8` ASCII `[A-Za-z0-9_:/.-]{8,}`, absent from `+` lines, excluding generic HTTP/header/error boilerplate).
   - Scans remaining `!cfg(test)` production files in `crates/*/src/` and emits `FindingSeverity::Blocked` (`[PARTIAL_SITE_FIX_SURVIVING_OCCURRENCE]`) if any retired literal survives unwaived (`task_contract.json::sibling_literal_waivers` / `HarnessInvariantManifest::sibling_literal_ignore`).
2. Harden `audit_multi_binary_impact_matrix` (`L1624-1686`) to reject placeholder strings (`"TODO"`, `"SKIPPED"`, `"TBD"`, `"N/A"`).
3. Upgrade `required_call_edges` (`L1379`) from raw substring `.contains()` to word-boundary `count_identifier_occurrences(...) > 0`.
4. Wire `validate_execution_binding` into `execute_quality_audit_with_scope` when `task_contract.json` declares `execution_binding` (eliminating `0`-caller dead code).

### R7 — Bidirectional SQL ↔ Rust Coverage & `:8089` Security/Truth Runtime Probe (`runtime_gates.rs`)
1. Upgrade `extract_rust_sql_table_references` & `--dbtest-verify` (`runtime_gates.rs:351-370, 967-1009`):
   - Expand Rust -> SQL extraction to `INSERT INTO`, `UPDATE`, `DELETE FROM`, `FROM`, `JOIN` (both `public.<table>` and schema-qualified tables).
   - Add **SQL -> Rust Bidirectional Coverage**: parse `CREATE TABLE [IF NOT EXISTS]` in `sql/`, read optional `configs/gates/sql_table_classification.json` (`ACTIVE_RUST_TABLE`, `TEST_FIXTURE`, `EXTERNAL_WRITER`, `LEGACY_ARCHIVED`). Fail closed if: (a) any `ACTIVE_RUST_TABLE` has `0` Rust production references, OR (b) any newly added `CREATE TABLE` in git diff has `0` Rust references and no classification (zero false positives on legacy archived dump tables when no classification marks them active).
2. Upgrade `probe_bounded_runtime_status` (`runtime_gates.rs:1268-1292`):
   - Read complete HTTP response bodies (respecting `Content-Length` / bounded cap `64 KB` instead of 512 bytes).
   - Verify: (a) `GET /api/klines?symbol=BTCUSDT&interval=1m&limit=2` -> `200 OK`; (b) `GET /api/health` -> `200 OK` + JSON `status == "OK"` + `git_sha` non-empty & `!= "unknown"` (reporting clear `DEGRADED`/`BLOCKED` detail); (c) `GET /api/digest` -> `200 OK` with valid JSON object (or `403` when `DASHBOARD_UI_ENABLED=false`); (d) unauthenticated `POST /api/cash_flow` (`{"cash_flow_id":"PROBE","cash_flow_type":"DEPOSIT","amount_usd":0.0}`, no token) -> MUST return `401` or `403` and NEVER `200 OK` (`[RUNTIME_SECURITY_FAIL_OPEN]`).

---

## 3. Acceptance Criteria
1. `cargo fmt --all -- --check` exits `0`.
2. `cargo clippy --workspace --all-targets -- -D warnings` exits `0` (strict workspace lints: `unwrap_used`, `expect_used`, `panic`, `let_underscore_must_use`, `todo`).
3. `cargo test --workspace -- --test-threads=4` exits `0`, including `T7` module line-budget assertions (`main.rs <= 450`, all modules `<= 2,500` prod lines) and dedicated regression tests for **R1–R7**.
4. `D:\harness-flow\harness-rust.cmd --sync --verify --repo-root D:\harness-flow` exits `0` with `0` duplicate SSOT symbols and `0` broken links.
5. `D:\harness-flow\harness-rust.cmd --preflight-wt WT-41 --repo-root <wt41>` produces a `PASS` pre-flight receipt; `--dbtest-verify WT-41`, `--audit-quality WT-41`, and `--close-prepare WT-41` pass with independent C3 Arbiter (`Model: pro`, `<= 3` turns) attestation `docs/reports/reviewer_attestation_wt41.json`, halting cleanly at `🛑 [AWAITING_OWNER_APPROVAL]` for `\vault\sign WT-41`.
6. **Release Packaging Boundary (`Red Line #1`)**: Packaging `NRH-1.5.0` via `--build-release-binary` runs **ONLY** after `WT-41` is sealed, merged to `main`, and explicitly authorized by Owner.
