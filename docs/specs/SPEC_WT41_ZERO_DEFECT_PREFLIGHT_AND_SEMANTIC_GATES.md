---
id: SPEC_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES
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

# SPEC_WT41 — Closed-Loop Factory Engineering: Pre-Flight/Post-Flight Gates, Deterministic Hooks, Semantic Anti-Regression & Smart Learning Loop (`NRH-1.5.0`)

- **Plan 1:1:** [`PLAN_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md`](../plans/PLAN_WT41_ZERO_DEFECT_PREFLIGHT_AND_SEMANTIC_GATES.md)
- **Baseline (`G-1 DISCOVER` + CodeGraph/Graphify/6-Mode/5-ICD/4-Question Audit)**: `D:\harness-flow` `main @ 7082d66` (`NRH-1.4.14`, `WT-40` sealed), cross-audited against `66` completed worktrees (`WT-1..WT-66`, `119` defects in `D:\nautilus-rust-v2` + `45` in `D:\harness-flow`) and verified directly against live source code via CodeGraph & Graphify.

---

## 1. Problem Statement (Root-Cause Audit Across `WT-1..WT-66`, `NRH-1.4.14` & Factory Lifecycle)

Forensic audit of `D:\harness-flow` (`NRH-1.4.14`) and `D:\nautilus-rust-v2` (`main @ 49b24ca`) identified **10 systemic blind spots** preventing true closed-loop Factory Engineering (`Pre-Flight -> In-Flight Hooks -> Post-Flight -> Graduate & Compact Learning Loop`):

1. **Unenforced Pre-Flight & Static Risk-Lane Trust (`main.rs`, `lifecycle.rs`, `pg_store.rs`, `quality_audit.rs`)**:
   - No `--preflight-wt <WT-ID>` gate exists before `G-4 IMPLEMENT`, and no downstream gate or hook enforces that Pre-Flight passed (`FM-6`).
   - `lifecycle.rs:167` defaults `risk_lane` to `"standard"` without auto-escalation, does not normalize `"high"` -> `"high_risk"`, and `quality_audit.rs:128-147` trusts `task_contract.json` without recomputing high-risk zones from the live `merge-base..HEAD` diff (`FM-4`).
   - `pg_store.rs:1633-1721` hardcodes `nautilus-rust-v2` values (`cargo run --bin arch_doc_sync`, `forbidden_paths: ["crates/nautilus-rust-node/src/bin/arch_doc_sync.rs"]`, empty `impacted_binaries: ""`) into `harness-flow` contracts and omits `requires_independent_reviewer`.
2. **Pre-Sign → Owner-Sign TOCTOU & PostgreSQL Round-Trip Parity (`domain.rs`, `pg_store.rs`, `lifecycle.rs`, `quality_audit.rs`)**:
   - `run_pre_sign_audit` (`lifecycle.rs:477-480`) transitions to `ReadyForOwnerSign` without persisting a tree-bound `pre_sign_tree_hash: Option<TreeDigest>` in both `domain.rs` and PostgreSQL JSONB (`pg_store.rs:597-598, 729-735`), permitting post-audit commits when `requires_db_test == false`.
   - `validate_reviewer_attestation_receipt` (`quality_audit.rs:85`) skips Maker–Checker checks when `maker_role` is empty and allows empty `findings_summary`; `--audit-quality` (`lifecycle.rs:976-982`) fails to resolve `target_git_dir` from the worktree card, passes `req_tests = &[]`, and omits attestation checks; `run_complete_seal` does not enforce attestation prior to CI.
3. **Semantic Blind Spots, Self-Exemption & God-Module Bloat (`lib.rs`, `semantic_gates.rs`, `quality_audit.rs`, `universal_gates.rs`, `runtime_gates.rs`, `learning_release.rs`)**:
   - `quality_audit.rs:1207` skips any line containing `"unwrap_or"`; `L1166-1171` self-exempts `main.rs` and `quality_audit.rs`; mid-file `#[cfg(test)]` helpers (`quality_audit.rs:415, 1180, 1848`; `runtime_gates.rs:988, 1039`) blind production scanners permanently.
   - Internal duplicates exist (`audit_silent_error_and_unbounded_queries` and `find_latest_transcript`), while `universal_gates.rs` is already `3,106` total / `2,277` prod lines and only passes `T7` via a `"frozen legacy"` exemption (`tests/lifecycle_e2e_test.rs:865`). Stuffing new scanners into `universal_gates.rs` violates `Q1 Owner` and creates a `>3,500`-line god-file.
   - `audit_execution_contract_and_evidence` (`L1654-1664`) accepts trivial commands (`echo ok`); `audit_trace_file` (`L1329-1337`) scans outside `## [ACCOUNTABILITY_FOOTER]`; `verify_candidate_diff_and_halt_gates` (`L456-617`) misses committed `merge-base..HEAD` diffs & inline `#[cfg(test)]` Red Line #2 mutations; `L2068` logs legacy path `reports/{wt_id}/audit_findings.json`.
4. **Worktree Graphify Deadlock & FM-1 Fail-Open (`universal_gates.rs:1712-1803`, `quality_audit.rs:2006-2011`, `.gitignore`)**:
   - `.gitignore:37-38` ignores `.codegraph/` and `graphify-out/`. Inside `.worktrees/<wt>`, `inspect_graph_index_freshness` falls back to `main_root/graphify-out/GRAPH_REPORT.md` (main's SHA) and compares it to the worktree branch `HEAD` — causing a 100% false-positive deadlock if hard-blocked naively — while returning `(true, skipped)` when the file is absent (`FM-1` fail-open).
5. **Missing Global SSOT Symbol Uniqueness, `pub const fn` Parser Bug & Obsolete 8-Container Python Atlas (`doct_scanner.rs`, `semantic_gates.rs`)**:
   - `extract_pub_symbol` (`doct_scanner.rs:1247-1254`) matches `"pub const "` before `"pub fn"`, corrupting `pub const fn` (`14` entries in `nautilus-rust-v2`), and lacks `impl`/`trait` depth tracking.
   - `doct_scanner.rs:1291-1314, 1382-1398, 1448-1452, 1554-1578` still emits the obsolete 8-container Python/FastAPI topology instead of `nautilus-rust-v2`'s `4+1` Pure-Rust topology (and Harness OS topology for `harness-flow`).
6. **Partial-Site Fixes & Unwired Gate Helpers (`semantic_gates.rs`, `universal_gates.rs`)**:
   - Diff scanning inspects only `+` lines, missing surviving sibling literals after partial replacements; `audit_multi_binary_impact_matrix` (`L1624-1686`) accepts `"TODO"`/`"SKIPPED"`; `required_call_edges` (`L1379`) uses substring `.contains()`; `validate_execution_binding` (`L1888-2024`) has `0` production callers.
7. **One-Way SQL Check, View/Catalog Fragility & Cross-Repo `:8089` Coupling (`runtime_gates.rs`, `lifecycle.rs`)**:
   - `extract_rust_sql_table_references` (`runtime_gates.rs:351-370, 967-1009`) checks only `INSERT`/`UPDATE` -> `CREATE TABLE` using raw `.contains()` (risking prefix collisions and false positives on `CREATE VIEW`, `information_schema.*`, `pg_catalog.*`, `timescaledb_information.*` once `FROM`/`JOIN` are added).
   - `lifecycle.rs:385-390` runs trading-node `:8089`/`:5443` probes even when auditing `harness-flow`, and `probe_bounded_runtime_status` (`L1268-1292`) reads only 512 bytes of `/api/klines` without verifying `/api/health`, `/api/digest`, or unauthenticated `POST /api/cash_flow` fail-closed (`401`/`403`).
8. **Broken / Drifted In-Flight Hooks Across Repos (`.agents/hooks/*`, `.githooks/pre-commit`, `learning_release.rs`)**:
   - `D:\harness-flow\.githooks\pre-commit` still invokes legacy Python (`python scripts/guards/aerospace_icd_guard.py --git-diff`) and `ruff`.
   - `D:\nautilus-rust-v2\.cloud-harness\hooks.json` is misconfigured with hardcoded static `-FilePath README.md` and `-FilePath crates/common-icd/src/lib.rs` instead of `-AntigravityJson`.
   - `pre_tool_guard.ps1` does not verify Pre-Flight receipt completion before allowing `crates/**`/`sql/**` edits, and `post_tool_lint.ps1` does not flag naked `.unwrap()` / fail-open `.unwrap_or(...)` immediately on save.
9. **Write-Only Learning Loop & Prose Rule Bloat (`pg_store.rs`, `learning_release.rs`, `lifecycle.rs`)**:
   - `ENGINEERING_LESSONS_LEDGER.md` in `nautilus-rust-v2` grew to `62.4 KB` (`L-001..L-066+`), while Always-On rules repeat identical instructions across 3 layers (`<user_rules>`, `AGENTS.md`, `.agents/rules/*.md`) and retain obsolete Python references (`pytest`, `psycopg2`, `harness-cli`).
   - `sql/02_harness_master_schema.sql:20-48` already provides `validity_state`, `deprecation_reason`, and GIN-indexed `lesson_engineering_details.affected_crates`, yet `pg_store::fetch_jit_lessons` ignores `affected_crates` and no mechanism graduates recurring (`>= 2` WT) defect classes into declarative `harness_invariants.json` rules while retiring redundant prose!

---

## 2. Normative Requirements (`L5_FAIL_CLOSED`, Zero New Cargo Dependencies)

### R1 — Mandatory `--preflight-wt <WT-ID>` Gate, Worktree-Safe Contract Bootstrap & Dual-Point Risk-Lane Escalation (`main.rs`, `lifecycle.rs`, `pg_store.rs`, `.gitignore`)
1. Add `--preflight-wt <WT-ID>` routed through `main.rs` (`cli_requires_doct_scan` includes `--preflight-wt`) -> `lifecycle::run_preflight_wt`:
   - **(1) Spec/Plan 1:1 & Ambiguity Check**: Locate symmetric `SPEC_WT<X>_<TOPIC>.md` <-> `PLAN_WT<X>_<TOPIC>.md` (worktree-first, then `main_root`, fixing `lifecycle.rs:155-166`), verify YAML `target_files`, require `## Impact Analysis` if `> 7` `.rs` files, and verify non-empty behavioral ACs. If any contract/spec ambiguity or conflict is detected, emit `status: "HALT_OWNER_CLARIFICATION_REQUIRED"` with explicit `clarification_questions: Vec<String>` and exit with `EXIT_AWAITING_OWNER_INPUT` (`2`).
   - **(2) Worktree-Aware Graphify/CodeGraph Readiness**: Verify graph readiness using the upgraded worktree-aware `inspect_graph_index_freshness` (R4).
   - **(3) Global SSOT Symbol Baseline**: Run `semantic_gates::audit_global_ssot_symbol_uniqueness` (`R5`).
   - **(4) `task_contract.json` & Repo Parity Check**: Validate normalized `risk_lane` (`standard` | `high_risk`), auto-escalation parity, non-boilerplate `behavioral_acs` commands, and repo-appropriate verification commands (rejecting `arch_doc_sync` inside `harness-flow`).
   - **(5) Clean Start & Escalation Inbox Check**: Verify no open blocking `HARNESS_INBOX_ESCALATIONS` preventing start.
   - **(6) Dual Receipt Persistence (Zero Dirty Worktree)**: Emit `docs/reports/preflight_receipt_<wt_lower>.json` (added to `.gitignore` alongside `docs/reports/rule_graduation_candidates.json`) AND persist `preflight_tree_hash: Option<TreeDigest>` (or `preflight_spec_hash: Option<String>`) in `WorktreeHarnessCardState` (`settled_state_card` JSONB via `pg_store.rs`).
2. **Mechanical Pre-Flight Enforcement (`FM-6` Closed)**:
   - `run_pre_sign_audit` (`--close-prepare`) and `pre_tool_guard.ps1` (R8) fail closed (`[PREFLIGHT_REQUIRED]`) if a worktree has not passed `--preflight-wt <WT-ID>` (matching current `wt_id` with `status == "PASS"`).
3. **Dual-Point Risk-Lane Normalization & Auto-Escalation**:
   - Normalize `"high"` -> `"high_risk"`, reject unknown values fail-closed (`standard` | `high_risk`).
   - Define single SSOT helper `is_high_risk_path(rel_path: &str) -> bool` matching: `sql/`, `crates/common-icd/`, `crates/module-e-risk-recon/`, `crates/nautilus-rust-node/`, `configs/symbols/`, `configs/gates/`, `Cargo.toml`, and core Harness modules (`crates/nautilus-rust-harness/src/{domain,pg_store,lifecycle,vault_crypto,quality_audit,doct_scanner,universal_gates,semantic_gates,runtime_gates}.rs`).
   - **Feedforward (`--prepare-wt`)**: Auto-escalate to `"high_risk"` + set `requires_independent_reviewer: true` whenever `requires_db_test == true` OR SPEC `target_files`/`allowed_paths` match `is_high_risk_path`.
   - **Feedback (`--audit-quality`, `--close-prepare`, `--complete-seal`)**: Recompute high-risk status dynamically from the live `git diff merge-base..HEAD` (plus working tree); if ANY touched file matches `is_high_risk_path`, enforce `high_risk` + independent Reviewer attestation regardless of what `task_contract.json` claims (`FM-4` closed!).
4. **Repo-Aware Contract Provisioning (`pg_store.rs`)**:
   - `forbidden_paths`: `["bin/releases/**"]` for `harness-flow`; `["crates/nautilus-rust-node/src/bin/arch_doc_sync.rs"]` for `nautilus-rust-v2`.
   - `AC-DOCT-SSOT`: `D:\harness-flow\harness-rust.cmd --sync --verify` for `harness-flow` (never `cargo run --bin arch_doc_sync`).
   - Scaffold `requires_independent_reviewer` boolean explicitly on every contract.

### R2 — Eliminate Pre-Sign → Owner-Sign TOCTOU (`TreeDigest` + PG JSONB Round-Trip) & Strict Maker–Checker (`domain.rs`, `pg_store.rs`, `lifecycle.rs`, `quality_audit.rs`)
1. Add `pre_sign_tree_hash: Option<TreeDigest>` and `preflight_spec_hash: Option<String>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`) to `WorktreeHarnessCardState` in `domain.rs` — preserving strict 40-char lowercase hex `TreeDigest` validation (`L5_FAIL_CLOSED`).
2. **PostgreSQL `:5442` Persistence Parity (`L3_DB_SCHEMA`)**: Persist and reload `pre_sign_tree_hash` and `preflight_spec_hash` inside `settled_state_card` JSONB in `pg_store.rs` (`load_cards_from_postgres` `L597-598` AND `build_upsert_card_sql` `L729-735`). Verify via dedicated SQL builder / JSONB round-trip tests so PG mode never drops the field.
3. Set `pre_sign_tree_hash = Some(tree_digest.clone())` in `lifecycle::run_pre_sign_audit`; in `domain::evaluate_owner_sign` and `lifecycle::run_owner_sign`, fail closed (`[PRE_SIGN_TREE_DRIFT]`) if `pre_sign_tree_hash.as_ref() != Some(current_tree)`.
4. Harden `quality_audit::validate_reviewer_attestation_receipt`: fail closed if `maker_role` is empty/whitespace, equals `reviewer_role` (case-insensitive), or `findings_summary` is empty/whitespace.
5. Enforce `audit_reviewer_attestation_gate` (with live-diff risk-lane recomputation) in:
   - `lifecycle::run_complete_seal` **BEFORE** invoking `run_post_sign_ci` (preventing wasted CI on unattested `high_risk` worktrees);
   - `--audit-quality <WT-ID>` in `lifecycle.rs:976-982`, which MUST also resolve `target_git_dir` from the worktree card (when present), collect `req_tests`, and emit `FindingSeverity::Blocked` if attestation is missing/invalid/stale.

### R3 — Module Decomposition (`semantic_gates.rs`), Remove `T7` Exemption, Fix `in_test_mod` & Close Semantic Blind Spots (`lib.rs`, `semantic_gates.rs`, `quality_audit.rs`, `universal_gates.rs`, `runtime_gates.rs`, `learning_release.rs`, `tests/lifecycle_e2e_test.rs`)
1. **Clean Module Extraction (`Q1 Owner` & `T7 <= 2,500` Across ALL Modules)**:
   - Create `crates/nautilus-rust-harness/src/semantic_gates.rs` (exported in `lib.rs`, full 8-tag `@doct` header) to own all semantic anti-regression scanners (R3, R5.2, R6.1).
   - Remove the `"frozen legacy universal_gates.rs"` bypass in `tests/lifecycle_e2e_test.rs:865` so **every single `.rs` module under `src/`** strictly satisfies `<= 2,500` production lines (and `main.rs <= 450`).
2. **Eliminate Internal Duplicates**:
   - Consolidate `audit_silent_error_and_unbounded_queries` into `semantic_gates.rs` (delegated by `quality_audit.rs` & `runtime_gates.rs`).
   - Consolidate `find_latest_transcript` into `learning_release.rs` (reused by `quality_audit.rs`).
3. **Brace-Depth `#[cfg(test)]` Tracker**:
   - Implement `semantic_gates::is_production_code_line` / block-scoped `#[cfg(test)]` brace-depth scanner so mid-file test helpers (`quality_audit.rs:415`, etc.) never blind scanners to production code below them.
4. **Close `.unwrap()` / `.unwrap_or` Loophole & Remove Self-Exemption**:
   - Strip Rust string literals & line comments (`runtime_gates::strip_rust_string_literals_line`) before checking `.unwrap()` in `quality_audit.rs:1207`; do NOT exempt lines containing `"unwrap_or"`.
   - Remove self-exemption of `crates/nautilus-rust-harness/src/main.rs` and `quality_audit.rs` at `quality_audit.rs:1166-1171` (safe once string literals are stripped).
   - Implement `semantic_gates::audit_fail_open_unwrap_or` emitting `FindingSeverity::Blocked` (`[FAIL_OPEN_UNWRAP_OR]`) on non-test production code using `.unwrap_or(false)` / `.unwrap_or(true)` / `.unwrap_or_default()` on safety/auth/kill-switch/recon expressions (`kill_switch`, `validate_operator_unlock_token`, `reconcil`, `live_stage`, `emergency_halt`) or `.unwrap_or(0.0)` / `.unwrap_or("90005` on SQL row parsers (`try_get`, `row.get`, `.parse::<f64>()`).
5. **Expand Hygiene, Contract & Diff Audits**:
   - Expand `let _ =` scanner to `pool.execute`, `exec_sql`, `upsert_card`, `fs::write`, `fs::remove_file`, `tokio::spawn`, `reqwest`, `flush`; expand unbounded SQL `SELECT` scanner to `market_bars_1m`, `market_ticks`, `utif_trade_snapshot`, `positioning_snapshots`.
   - Require `behavioral_acs` verification commands to invoke a real verifier (`cargo test`, `pytest`, `psql`, `curl`, `harness-rust`, `arch_doc_sync`), rejecting stubs like `echo ok`; verify `evidence_sha256` whenever non-null; never unconditionally bypass `AC-BEHAVIOR` command validation.
   - Scope `audit_trace_file` `SKIPPED`/`UNCHECKED`/`RISKS` checks to `## [ACCOUNTABILITY_FOOTER]`.
   - Extend `verify_candidate_diff_and_halt_gates` to inspect `merge-base..HEAD` committed diffs + working tree, detect Red Line #2 mutations inside inline `#[cfg(test)]` blocks, and enforce `allowed_paths` without blanket `docs/*` bypasses.
   - Fix legacy report log path (`quality_audit.rs:2068`) to `docs/reports/audit_findings_{wt_lower}.json`.

### R4 — Worktree-Safe Hard-Blocked Graphify Freshness (`universal_gates.rs`, `quality_audit.rs`)
1. Upgrade `universal_gates::inspect_graph_index_freshness(repo_root)`:
   - **On `main_root` (outside `.worktrees/`)**: If `.codegraph/` or `graphify-out/` exists in repo, `graphify-out/GRAPH_REPORT.md` MUST be readable and match `HEAD` (`Built from commit:` == `HEAD` short SHA); missing/unreadable/stale returns `(false, ...)` (`FM-1` closed!).
   - **Inside `.worktrees/<wt>`**:
     - If worktree-local `wt/graphify-out/GRAPH_REPORT.md` exists -> compare against worktree `HEAD`.
     - Else if `main_root/graphify-out/GRAPH_REPORT.md` exists -> check `git diff --name-only <merge-base>..HEAD` (+ working tree) for `.rs`/`.sql` code changes:
       - If **no `.rs`/`.sql` changes yet** (e.g. Pre-Flight before coding): compare `main_root`'s `built_commit` against `git merge-base HEAD main` (passing cleanly without false deadlock when `main`'s graph is fresh at branch point!).
       - If **`.rs`/`.sql` files changed** in the worktree: require worktree-local `graphify-out/GRAPH_REPORT.md` matching worktree `HEAD` (or `built_commit` == worktree `HEAD`) with explicit actionable remediation (`Run graphify build/update inside worktree or sync graphify-out`).
2. In `quality_audit.rs:2006-2011`, push `FindingSeverity::Blocked` (`GRAPH_INDEX_STALE`) whenever `graph_fresh == false` instead of printing a non-blocking `⚠️`.

### R5 — Global SSOT Symbol Uniqueness (`[DUPLICATE_SSOT_SYMBOL]`), `pub const fn` Fix & Pure-Rust `4+1` Atlas (`doct_scanner.rs`, `semantic_gates.rs`)
1. Fix `extract_pub_symbol` (`doct_scanner.rs:1247-1254`) to check `"pub const fn "` before `"pub const "` and support `pub type`, `pub trait`, `pub static`, `pub unsafe fn`.
2. Track `impl`/`trait` brace depth in `parse_rust_file` so `SymbolMetadata` carries `is_associated_item: bool` (`#[serde(default)]`) and skips `#[cfg(test)]` blocks via brace-depth tracking.
3. Implement `semantic_gates::audit_global_ssot_symbol_uniqueness(records, manifest_opt)` wired into `--sync --verify`, `--preflight-wt`, and `--audit-quality`: fails with `[DUPLICATE_SSOT_SYMBOL]` if any non-associated top-level `struct`, `enum`, `trait`, `type`, or free `fn` appears in `> 1` production file (`crates/*/src/`, excluding `/tests/` and explicit allowlist `["main", "new", "default", "validate", "from", "try_from", "into", "fmt", "tests"]` + optional `HarnessInvariantManifest::duplicate_symbol_allowlist`).
4. Replace obsolete 8-container Python/FastAPI Mermaid strings in `doct_scanner.rs` (`L1291-1314, 1382-1398, 1448-1452, 1554-1578`) with:
   - `nautilus-rust-v2` **`4+1` Pure-Rust Topology** (`nautilus-rust-live-node` `:8089`, `nautilus-rust-research-worker`, `nautilus-rust-v2-postgres` `:5442`, `nautilus-rust-v2-timescale` `:5443`, `nautilus-rust-v2-redis` `:6389`), and
   - `harness-flow` **Pure-Rust Harness OS Topology** when `repo_ctx.is_harness_flow == true`.

### R6 — Surviving Sibling Literal Scanner & Invariant Tightening (`semantic_gates.rs`, `universal_gates.rs`)
1. Implement `semantic_gates::audit_surviving_sibling_literals(repo_root, contract_opt, manifest_opt)` wired into `execute_quality_audit_with_scope`:
   - Diffs `resolve_git_branch_base..HEAD` (+ working tree) in `crates/*/src/` to identify retired domain/mode/config string literals (`[A-Za-z0-9_:/.-]{8,}`, removed from `-` and absent from `+`, excluding generic HTTP/header/error boilerplate).
   - Scans remaining non-test production code in `crates/*/src/` and emits `FindingSeverity::Blocked` (`[PARTIAL_SITE_FIX_SURVIVING_OCCURRENCE]`) if any retired literal survives unwaived (`task_contract.json::sibling_literal_waivers` / `HarnessInvariantManifest::sibling_literal_ignore`).
2. Harden `audit_multi_binary_impact_matrix` (`universal_gates.rs:1624-1686`) to reject placeholder strings (`"TODO"`, `"SKIPPED"`, `"TBD"`, `"N/A"`, empty).
3. Upgrade `required_call_edges` (`universal_gates.rs:1379`) to whole-identifier word-boundary matching (`count_identifier_occurrences(...) > 0`).
4. Wire `validate_execution_binding` (`universal_gates.rs:1888-2024`) into `execute_quality_audit_with_scope` when `task_contract.json` declares `execution_binding`.

### R7 — Bidirectional SQL ↔ Rust Coverage (Views & Catalogs Safe) & Repo-Scoped `:8089` Security Probe (`runtime_gates.rs`, `lifecycle.rs`)
1. Upgrade `extract_rust_sql_table_references` & `--dbtest-verify` (`runtime_gates.rs:351-370, 967-1009`):
   - Expand Rust -> SQL extraction to `INSERT INTO`, `UPDATE`, `DELETE FROM`, `FROM`, `JOIN` (both `public.<obj>` and schema-qualified `<schema>.<obj>`).
   - **Zero False Positives on Views/Catalogs/Prefixes**:
     - Match DDL with word-boundary validation (never let `orders` match `orders_archive`).
     - Accept BOTH `CREATE TABLE [IF NOT EXISTS]` AND `CREATE [OR REPLACE] [MATERIALIZED] VIEW`.
     - Whitelist built-in PostgreSQL/TimescaleDB catalogs (`information_schema.*`, `pg_catalog.*`, `timescaledb_information.*`).
   - Add **SQL -> Rust Bidirectional Coverage**: parse `CREATE TABLE [IF NOT EXISTS]` in `sql/`, read optional `configs/gates/sql_table_classification.json` (`ACTIVE_RUST_TABLE`, `TEST_FIXTURE`, `EXTERNAL_WRITER`, `LEGACY_ARCHIVED`). Fail closed if: (a) any `ACTIVE_RUST_TABLE` has `0` Rust production references, OR (b) any newly added `CREATE TABLE` in git diff has `0` Rust references and no classification.
2. **Repo-Scoped Runtime Probe (`L2_CONTAINER_ENV`)**:
   - In `lifecycle.rs:385-390`, invoke `probe_bounded_runtime_status` ONLY when `cards[card_idx].requires_db_test && !config.repo.is_harness_flow` (eliminating cross-repo coupling with `nautilus-rust-live-node:8089` while auditing `harness-flow`).
3. Upgrade `probe_bounded_runtime_status` (`runtime_gates.rs:1268-1292`):
   - Read complete HTTP bodies up to bounded `64 KB` cap (replacing 512-byte truncation).
   - Verify: (a) `GET /api/klines?symbol=BTCUSDT&interval=1m&limit=2` -> `200 OK`; (b) `GET /api/health` -> `200 OK` + JSON `status == "OK"` + `git_sha` non-empty & `!= "unknown"`; (c) `GET /api/digest` -> `200 OK` with valid JSON object (or `403` when `DASHBOARD_UI_ENABLED=false`); (d) unauthenticated `POST /api/cash_flow` (`{"cash_flow_id":"PROBE","cash_flow_type":"DEPOSIT","amount_usd":0.0}`, no token) -> MUST return `401` or `403` and NEVER `200 OK` (`[RUNTIME_SECURITY_FAIL_OPEN]`).

### R8 — Closed-Loop Factory Hooks & Cross-Repo Governance Parity (`.agents/hooks/pre_tool_guard.ps1`, `.agents/hooks/post_tool_lint.ps1`, `.githooks/pre-commit`, `learning_release.rs`)
1. **Pre-Tool Guard (`.agents/hooks/pre_tool_guard.ps1`)**:
   - Add **Pre-Flight Receipt Lock**: inside `.worktrees/<wt>/`, when mutating production code or SQL (`crates/**`, `sql/**`), check `docs/reports/preflight_receipt_<wt_slug>.json` (unless `HARNESS_SKIP_PREFLIGHT_HOOK=1` is explicitly set in unit tests); if absent or `status != "PASS"`, **DENY** (`[PREFLIGHT_GATE_REQUIRED]`) with actionable command `D:\harness-flow\harness-rust.cmd --preflight-wt <WT-ID>`.
   - Add **Red Line #2 Fast Guard**: when `edit_file` mutates a file under `tests/**`, check if `Target` contains `assert` macros that are deleted from `Replacement` without a comment waiver, denying or flagging `[RED_LINE_2_TEST_ASSERTION_REMOVAL]`.
2. **Post-Tool Fast Semantic Feedback (`.agents/hooks/post_tool_lint.ps1`)**:
   - Add `<150ms` Rust feedback for naked `.unwrap()` (outside `#[cfg(test)]`/strings) and fail-open `.unwrap_or(false|true|0.0)` on safety/SQL lines with surgical remediation hints, eliminating silent errors before `cargo test` even runs.
3. **100% Pure-Rust `.githooks/pre-commit` (`D:\harness-flow`)**:
   - Remove legacy `python scripts/guards/aerospace_icd_guard.py --git-diff` and `ruff`; invoke `D:\harness-flow\harness-rust.cmd --verify-halt-gates` + `--sync --verify` + incremental `codegraph sync` / `graphify update`.
4. **Cross-Repo Hook & Ignore Sync (`learning_release::sync_governance_to_all_projects`)**:
   - Extend `--sync-governance` to synchronize canonical `.cloud-harness/hooks.json` (`-AntigravityJson`, repairing `D:\nautilus-rust-v2`'s misconfigured static `-FilePath README.md` / `lib.rs` args) and validate ephemeral receipt `.gitignore` entries across all registered projects (excluding frozen read-only `nautilus-v2`).

### R9 — Smart Learning Loop ("Graduate & Compact", Zero Rule Bloat) (`pg_store.rs`, `learning_release.rs`, `lifecycle.rs`, `main.rs`, `configs/gates/harness_invariants.json`)
1. **Crate-Scoped JIT Retrieval (`pg_store::fetch_jit_lessons`)**:
   - Upgrade `fetch_jit_lessons(&self, project_id, allowed_crate_prefix, limit)` to leverage existing `harness.lessons_learned.validity_state = 'VALID'` AND `harness.lesson_engineering_details.affected_crates` (GIN-indexed in `sql/02_harness_master_schema.sql:36,48`): prioritize lessons matching the worktree's target crates (capped at `<= 5`), and **automatically exclude** any `SUPERSEDED`/`DEPRECATED` (graduated) lessons from prompt injection.
2. **Automated Rule Graduation Pipeline (`--graduate-lessons` & `--mark-lesson-graduated`)**:
   - Add `learning_release::analyze_rule_graduation_candidates(repo, store)` (invoked via `--graduate-lessons` and surfaced in `--score-learning`): groups `defect_registry` entries by `failure_signature_hash` / normalized `root_cause` across distinct `wt_id`s. Whenever a defect class recurs in `>= 2` distinct worktrees and is not yet covered in `configs/gates/harness_invariants.json`, emits `docs/reports/rule_graduation_candidates.json` (gitignored) proposing a declarative `harness_invariants.json` rule (`forbidden_patterns` / `required_call_edges` / `config_bounds`) for Owner approval — **stopping prose rule accumulation**.
   - Add `--mark-lesson-graduated <LESSON_ID> --rule-id <RULE_ID>` updating PostgreSQL `harness.lessons_learned` (`validity_state = 'SUPERSEDED'`, `deprecation_reason = 'GRADUATED_TO_GATE:<RULE_ID>'`) so once a rule is enforced mechanically, its prose disappears from JIT prompts (**Graduate & Delete Prose**).
3. **Rule Entropy & Token Ceiling Self-Audit (`--audit-rules-entropy`, wired into `--audit-quality`)**:
   - Scans Always-On governance files (`AGENTS.md` + `.agents/rules/*.md`), enforces hard token ceiling (`<= 6,500` est. tokens; warns above `4,500`), detects duplicate multi-line rule blocks across files, and flags obsolete Python tool commands (`pytest`, `psycopg2`, `harness-cli`, `harness.cmd`) in Pure-Rust repos as `FindingSeverity::Degraded` (or `Blocked` when configured in `harness_invariants.json`).

---

## 3. Acceptance Criteria
1. `cargo fmt --all -- --check` exits `0`.
2. `cargo clippy --workspace --all-targets -- -D warnings` exits `0` (strict workspace lints: `unwrap_used`, `expect_used`, `panic`, `let_underscore_must_use`, `todo`).
3. `cargo test --workspace -- --test-threads=4` exits `0`, including upgraded `T7` enforcing `main.rs <= 450` AND **every module under `src/` (including `universal_gates.rs` & `semantic_gates.rs`) `<= 2,500` prod lines**, plus dedicated adversarial RED->GREEN unit & E2E tests for **R1–R9** (including PG SQL JSONB round-trip for `pre_sign_tree_hash`, worktree `graphify-out` absent/stale/merge-base cases, SQL Views/Catalogs whitelist, and Rule Graduation candidate generation).
4. `D:\harness-flow\harness-rust.cmd --sync --verify --repo-root D:\harness-flow` exits `0` with `0` duplicate SSOT symbols and `0` broken links.
5. `D:\harness-flow\harness-rust.cmd --preflight-wt WT-41 --repo-root <wt41>` produces a `PASS` pre-flight receipt (without dirtying `git status`); `--audit-rules-entropy`, `--graduate-lessons`, `--dbtest-verify WT-41`, `--audit-quality WT-41`, and `--close-prepare WT-41` pass with independent C3 Arbiter (`Model: pro`, `<= 3` turns) attestation `docs/reports/reviewer_attestation_wt41.json`, halting cleanly at `🛑 [AWAITING_OWNER_APPROVAL]` for `\vault\sign WT-41`.
6. **Scope & Release Packaging Boundary (`Red Line #1`)**:
   - Prior to `G-4 IMPLEMENT` editing `.gitignore`, `.githooks/pre-commit`, and `.agents/hooks/*.ps1`, Owner approves extending `WT-41` `task_contract.json.allowed_paths` to include `.gitignore`, `.githooks/**`, and `.agents/hooks/**`.
   - Packaging `NRH-1.5.0` via `--build-release-binary` and executing `--sync-governance` into `D:\nautilus-rust-v2` runs **ONLY** after `WT-41` is sealed, merged to `main`, and explicitly authorized by Owner.
