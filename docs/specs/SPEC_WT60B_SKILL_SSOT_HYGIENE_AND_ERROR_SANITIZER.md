---
wt_id: WT-60B
risk_lane: high_risk
status: READY_AFTER_WT60A
target_files:
  - crates/nautilus-rust-harness/src/error_sanitizer.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/tests/skill_ssot_hygiene_test.rs
  - .config/nextest.toml
  - .cargo/mutants.toml
  - .agents/hooks/post_tool_lint.ps1
  - .agents/catalog.json
  - .agents/governance_command_policy.yaml
  - .agents/plugins/README.md
  - .agents/plugins/platform-engineering-pack/plugin.json
  - .agents/plugins/quant-research-pack/plugin.json
  - .agents/skills/harness-orchestration/SKILL.md
  - .agents/skills/harness-orchestration/references/implementation_change_runbook.md
  - .agents/skills/harness-orchestration/references/phase_evidence_attestation.md
  - .agents/skills/harness-orchestration/references/runtime_fix_procedure.md
  - .agents/skills/learning-hsm8-bridge/SKILL.md
  - .agents/skills/learning-hsm8-bridge/references/taxonomy_and_memory_retrieval.md
  - .agents/skills/learning-hsm8-bridge/references/postmortem_and_closure.md
  - .agents/skills/ops-harness-task-prep/SKILL.md
  - .agents/skills/platform-code-intelligence/SKILL.md
  - .agents/skills/platform-code-intelligence/references/architecture_and_refactoring.md
  - .agents/skills/platform-code-intelligence/references/gkg_and_wiki_intelligence.md
  - .agents/skills/platform-test-audit/SKILL.md
  - .agents/skills/quant-strategy-engine/SKILL.md
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/architecture/01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md
  - docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md
  - docs/specs/SPEC_WT60B_SKILL_SSOT_HYGIENE_AND_ERROR_SANITIZER.md
  - docs/plans/PLAN_WT60B_SKILL_SSOT_HYGIENE_AND_ERROR_SANITIZER.md
  - docs/traces/TRACE_WT60B.md
---

# SPEC_WT60B — 3-Surface Error Sanitizer, Fast Fail-Closed Mutation Engine (Nautilus Engineering & Industry Standard) & Complete `.agents/` SSOT Hygiene

- **Plan**: [`PLAN_WT60B`](../plans/PLAN_WT60B_SKILL_SSOT_HYGIENE_AND_ERROR_SANITIZER.md)
- **Prerequisite**: `WT-59` & `WT-60A` (Stage 2a `learning_release.rs -> learning_loop_engine.rs` consolidation) merged & sealed on `main`.
- **Roadmap**: `WT-59` (Locked) -> `WT-60A` (Stage 2a `learning_loop_engine.rs`) -> **`WT-60B` (Error Sanitizer + Fast Fail-Closed Mutation Engine + `.agents/` SSOT Hygiene)** -> `NRH-1.5.14` / `NRH-2.0.0` (Owner-approved release) -> `WT-60A2` (Stage 2b CLI pruning/Glicko-2/trade-rec) + `WT-61` (Pure-Rust Supply-Chain Cooldown & 2PC Governance Sync ported from `nautechsystems/nautilus_engineering`) -> `D:\nautilus-rust-v2` (`WT-69..WT-72`).
- **Budget & Constraints**:
  - **Governed files (`.rs`/`.sql`/`.json`/`.toml` counted by `evaluate_atomic_scope_cap`)**: `8` `.rs` (`error_sanitizer.rs`, `lib.rs`, `main.rs`, `c3_evaluator.rs`, `pg_store.rs`, `semantic_gates.rs`, `mutation_freeze_gate.rs`, `tests/skill_ssot_hygiene_test.rs`) + `3` `.json` (`.agents/catalog.json`, `platform-engineering-pack/plugin.json`, `quant-research-pack/plugin.json`) + `2` `.toml` (`.config/nextest.toml`, `.cargo/mutants.toml`) = **`13 <= 15` hard cap** (`ATOMIC_SCOPE_ADVISORY` non-blocking, **0 blocking violations, 0 mega-WT waivers**).
  - **T7 Prod Line Ceilings**: `main.rs <= 400` (`180`), `mutation_freeze_gate.rs <= 2,500` (`1,689 -> ~1,790`), `c3_evaluator.rs <= 2,500` (`2,028`), `pg_store.rs <= 2,500` (`2,278`), `semantic_gates.rs <= 2,500` (`1,793`).
  - **Zero edits** to `lifecycle.rs` and `universal_gates.rs`.
  - **Zero new Cargo dependencies** (`Cargo.lock` unchanged; `error_sanitizer.rs` & `mutation_freeze_gate.rs` changes are 100% pure Rust `std` + existing workspace crates).
  - **Zero SQL DDL changes** (`sql/` untouched; `pg_store.rs` changes strictly error-string formatting -> `--prepare-wt WT-60B --risk-lane high_risk --no-db-test`).
  - **C3 Bundle Hygiene (`<= 120 KB`)**: Targeted, surgical edits preserving compact structure and every `SKILL.md <= 150` lines so `build_clean_c3_context_bundle()` stays `0%` truncated.

---

## 1. Normative Requirements (`L1`..`L5_FAIL_CLOSED`)

### R1 — Pure-`std` `error_sanitizer.rs` (`TIER_3_PRODUCTION_VERIFIED`) & Real 3-Surface Production Wiring (`L1`, `L2`, `L5_FAIL_CLOSED`)

1. **R1.1 (`crates/nautilus-rust-harness/src/error_sanitizer.rs`, Pure `std`, `TIER_3`)**:
   - Create `error_sanitizer.rs` (8 column-0 `//! @tag:` headers, `///` doc-comments on all `pub` items, `>= 45` executable lines, `safety_guard_count >= 1`, `>= 2` assertions -> guaranteed `TIER_3_PRODUCTION_VERIFIED`), export `pub mod error_sanitizer;` in `src/lib.rs`, and register `"crates/nautilus-rust-harness/src/error_sanitizer.rs"` in `semantic_gates.rs::core_harness_files` (`L52-68`).
   - Define `pub const DEFAULT_AGENT_ERROR_MAX_CHARS: usize = 800;`, `pub fn try_sanitize_agent_error(raw: &str, max_chars: usize) -> Result<String, String>` (returning `Err("[SANITIZER_INVALID_MAX_CHARS]")` when `max_chars == 0`), and `pub fn sanitize_agent_error(raw: &str, max_chars: usize) -> String` (delegating to `try_sanitize_agent_error`, returning `""` on `max_chars == 0`).
   - Enforce **complete secret & bloat redaction** (matching `pre_tool_guard.ps1::Test-ZeroSecrets` + `quality_audit.rs` + `platform-infra-readiness`):
     - Inline credential DSNs (`postgres://`, `postgresql://`, `redis://`, `mysql://` with `user:<secret>@`) -> redact password segment as `[REDACTED]`.
     - API keys & tokens: Google (`AIza...`, `AQ....`), OAuth/Bearer (`ya29...`, `Bearer <token>`), GitHub/GitLab/OpenAI/AWS (`ghp_...`, `glpat-...`, `sk-...`, `AKIA...`), **Telegram bot tokens** (`bot<digits>:<token>`), and query/kv params (`key=`, `api_key=`, `token=`, `password=`, `secret=`, `signature=`).
     - PEM private-key blocks: `RSA`, `EC`, `DSA`, `OPENSSH`, **AND generic PKCS#8** (`-----BEGIN PRIVATE KEY-----` / `-----BEGIN ENCRYPTED PRIVATE KEY-----`).
     - HTML error pages (`<html` / `<!doctype` / `<body`, case-insensitive): extract `<title>...</title>` (`HTTP Error Response: <title>`) or strip tags cleanly.
     - Whitespace normalization + UTF-8 char-boundary truncation (`" ...[TRUNCATED]"` suffix, zero panic on multi-byte Vietnamese UTF-8).
     - Diagnostic fidelity: MUST preserve structured Harness error codes (`[C3_INCOMPLETE_DIFF_COVERAGE]`, `[PREFLIGHT_GATE_REQUIRED]`, `[MUTATION_TIMEOUT_SATURATION]`, etc.), file paths, and line numbers.
2. **R1.2 (Real 3-Surface Production Wiring — Zero `[UNWIRED_DEAD_ARTIFACT]`)**:
   - **`crates/nautilus-rust-harness/src/main.rs` (`L66-103`)**: Refactor `main()` to run `run_cli(&args)`, format `Err(err)` via `try_sanitize_agent_error(&format!("{err:#}"), DEFAULT_AGENT_ERROR_MAX_CHARS)` to `eprintln!`, exit `1`; sanitize the 3 non-fatal `{err}` warnings (`ensure_runtime_binary_auto_synced`, `reconcile_merged_cards_on_main`, `evaluate_and_save_learning_scorecards` imported from `learning_loop_engine` post-`WT-60A`).
   - **`crates/nautilus-rust-harness/src/c3_evaluator.rs` (`L467-483, L1881-1956`)**: Sanitize external C3 CLI (`claude`, `codex`, `agy`) raw `stderr`/`stdout` (`diag`), `parse_err`, `spawn_err`, `fallback_reasons`, and `run_git_text` `stderr` via `sanitize_agent_error(..., 240)` / `DEFAULT_AGENT_ERROR_MAX_CHARS`.
   - **`crates/nautilus-rust-harness/src/pg_store.rs` (`L73-115, L123-210, L213-295, L411-435`)**: Wrap `docker_err`, `psql_err`, `exec_docker_probe` stderr, `exec_rollback_batch` stderr, and `upsert_card` error logging via `sanitize_agent_error(..., DEFAULT_AGENT_ERROR_MAX_CHARS)`.
3. **R1.3 (`.agents/hooks/post_tool_lint.ps1` Dual-Mode Output Guard + Legacy Cleanup)**:
   - Add `Sanitize-HookMessage` helper applying identical redaction (DSNs, API keys, Bearer, Telegram bot tokens, PKCS#8 + RSA/EC/DSA/OPENSSH PEM) and capping `overwriteResult <= 1,000` chars.
   - Apply `Sanitize-HookMessage` to **BOTH** `-AntigravityJson` (`overwriteResult`, `L290-293`) **AND** CLI mode (`Write-Warning`, `L301-304`), and remove legacy `arch_doc_sync.rs` suffix check (`L237`).
   - Preserve 100% of `Record-SessionDirtyState`, brace-depth `#[cfg(test)]` filtering, DO-178C anti-stub & `@doct` checks, and `{}` on PASS.

### R2 — Complete `.agents/` (18 Files) & Active Architecture Guides (2 Files) SSOT Drift Purge (Zero Intent Loss) (`L1`, `L4`)

Purge **100% of verified active drifts** found on disk (zero omissions, zero hallucinated unimplemented flags):

#### A. Original 7 `.agents/` Skills & Plugins README
1. `.agents/plugins/README.md`: scope to `D:\harness-flow`/`D:\nautilus-rust-v2` Pure-Rust Harness v2; replace `python -m py_compile` description with real `post_tool_lint.ps1` behavior (incl. `Sanitize-HookMessage`).
2. `.agents/skills/harness-orchestration/SKILL.md`: replace `Python 3.10+` with Pure-Rust `D:\harness-flow\harness-rust.cmd (NRH-*)` & PowerShell 5.1+; replace `docs/governance/approvals/<task>_APPROVAL.json` with `\vault\sign <WT-X>` Ed25519 signing.
3. `.agents/skills/learning-hsm8-bridge/SKILL.md`: replace retired `harness-cli`, `Python 3.10+ with psycopg2`, and `hsm8_memory_retriever.py` with **ONLY verified live Rust commands** (`D:\harness-flow\harness-rust.cmd --export-ledger`, `--sync --verify`, `learning_loop_engine.rs` scorecards; explicitly mark Stage 2b flags `--prune-stale-lessons`/`--validate-trade-rec` as `Planned (WT-60A2)` so SSOT never drifts ahead of live CLI).
4. `.agents/skills/ops-harness-task-prep/SKILL.md`: replace ALL `harness-cli`, `.\harness.cmd`, `harness.ps1`, `.venv`, `harness.db`, `runtime_registry.yaml`, `nautilus-harness-runtime.exe`, `context_manifest.yaml`, `command_manifest.yaml`, `pytest tests/`, and hardcoded `D:\nautilus-v2\.worktrees\task-<TASK_ID>` with canonical `D:\harness-flow\harness-rust.cmd --prepare-wt WT-X --repo-root <REPO_ROOT>` & `<REPO_ROOT>\.worktrees\<wt-slug>` (`<= 150` lines).
5. `.agents/skills/platform-code-intelligence/SKILL.md`: replace `src/shared/...`, `src/v11_portfolio/...` with `D:\nautilus-rust-v2` Pure-Rust crates (`crates/module-a-data-plane`, `crates/module-b-strategy-core`, `crates/module-e-risk-recon`), noting `D:\nautilus-v2` strictly as read-only `@python_origin`.
6. `.agents/skills/platform-test-audit/SKILL.md`: replace `Nautilus-V2 Edition`, `@pytest.mark.parametrize`, `python -m pytest`, `python -m py_compile`, `.\harness.cmd score-trace`, and Python `src/v11_portfolio/` paths with Pure-Rust `cargo fmt`, `clippy --all-targets -- -D warnings`, `cargo nextest run`, `cargo-mutants` (including `nautilus_trader`'s **Projection Rule** — matching unit/proptest/mutation depth to module risk) while preserving 100% of the 4 Mandatory Authoring Questions & anti-stub criteria (`<= 150` lines).
7. `.agents/skills/quant-strategy-engine/SKILL.md`: replace 8 broken `file:///d:/nautilus-v2/...` URIs, Python SDK `src.nautilus_sdk.strategy.decorators`, `self.log`, retired skill names, and `check_nautilus_logger.py` with `D:\nautilus-rust-v2` Pure-Rust anchors (`crates/module-b-strategy-core/AGENTS.md`, `docs/architecture/*`) and `harness-rust.cmd --sync --verify` (`<= 150` lines).

#### B. 4 Machine-Parsed `.agents/` Manifests
8. `.agents/catalog.json`: rename `"nautilus-v2-capability-catalog"` -> Pure-Rust Harness OS capability catalog and update glob triggers (`crates/**`, `sql/**`, `configs/**`, `docs/specs/**`, `docs/traces/**`, `.agents/**`).
9. `.agents/governance_command_policy.yaml`: replace retired `python tools/harness/harness_flow.py`, `python scripts/check_*.py`, `python -m pytest` allowlists with canonical Pure-Rust `D:\harness-flow\harness-rust.cmd` & `cargo fmt/clippy/nextest/doc/mutants` commands.
10. `.agents/plugins/platform-engineering-pack/plugin.json`: update scopes to `"crates/**"`, `"sql/**"`, `"configs/**"`, `".agents/**"`.
11. `.agents/plugins/quant-research-pack/plugin.json`: update scopes to `"crates/module-b-strategy-core/**"`, `"crates/module-c-learning-loop/**"`, `"configs/symbols/**"`, `"configs/universe/**"`.

#### C. 7 Active Non-Archive `references/*.md` Files + 2 Active `docs/architecture/*.md` Guides
12. `.agents/skills/harness-orchestration/references/implementation_change_runbook.md`: fix **WRONG DB PORTS (`5432`/`5433` -> `:5442`/`:5443`)**, replace non-existent `ops-aerospace-assurance/SKILL.md` with `platform-aerospace-assurance/SKILL.md`, replace `architecture_guard.py`/`.\harness.cmd`/`pytest`/`approvals/` with Pure-Rust `harness-rust.cmd` + `\vault\sign`.
13. `.agents/skills/harness-orchestration/references/phase_evidence_attestation.md`: replace `verify_phase_evidence.py`, `D:\nautilus-v2\.venv`, `harness.cmd`, `harness-cli.exe`, `nautilus-harness-runtime.exe` with Pure-Rust `harness-rust.cmd` attestation workflow.
14. `.agents/skills/harness-orchestration/references/runtime_fix_procedure.md`: replace `.\harness.cmd`, `py_compile`, `pytest`, `import_trace.py` with Pure-Rust `harness-rust.cmd` + `cargo nextest` + `--export-ledger`.
15. `.agents/skills/learning-hsm8-bridge/references/taxonomy_and_memory_retrieval.md`: replace `harness-cli concepts` & `tools/harness/harness_flow.py` with live `harness-rust.cmd --export-ledger` / `--sync --verify` (marking Stage 2b flags as `Planned (WT-60A2)`).
16. `.agents/skills/learning-hsm8-bridge/references/postmortem_and_closure.md`: replace `anti_patchwork_diff_scanner.py` with `harness-rust.cmd --audit-quality`.
17. `.agents/skills/platform-code-intelligence/references/architecture_and_refactoring.md`: fix **2 BROKEN RELATIVE LINKS** (`../../../docs/STATE_MACHINE_DIAGRAM.md`, `../../../docs/ARCHITECTURE_FLOW_DIAGRAM.md` -> live `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` & `harness/FLOW.md`) and update `src/shared/...`/`src/v11_portfolio/...` examples to Pure-Rust workspace crates.
18. `.agents/skills/platform-code-intelligence/references/gkg_and_wiki_intelligence.md`: replace `scripts/qmd.cmd search` with `codegraph explore` / `graphify query`.
19. `docs/architecture/01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md` & `docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md`: replace `D:\nautilus-v2`, `NRH-1.1.0`, `arch_doc_sync`, and `python main.py` examples with `D:\nautilus-rust-v2`, `harness-rust.cmd`, and Pure-Rust Vault injection.

### R3 — Context Hygiene Guard for 3 Oversized Historical Archives (`> 20 KB`) (`L1`)

- In `harness-orchestration/SKILL.md`, `learning-hsm8-bridge/SKILL.md`, and `platform-code-intelligence/SKILL.md`, add explicit Context Hygiene notices next to every link targeting the 3 historical archives `> 20 KB` (`full_legacy_orchestration.md` 38 KB, `full_code_intelligence_archive.md` 24 KB, `full_hsm8_learning_archive.md` 21 KB): **NEVER dump the full archive into Main Context** — search via `Select-String` or read bounded `StartLine`/`EndLine <= 150` lines.

### R4 — Comprehensive Zero-Intent-Loss, Anti-Drift & Tool-Pin SSOT Proof Suite (`crates/nautilus-rust-harness/tests/skill_ssot_hygiene_test.rs`) (`L4`, `L5_FAIL_CLOSED`)

Create integration test `skill_ssot_hygiene_test.rs` closing `doct_scanner.rs:331-343`'s blind spot on `.agents/` AND enforcing CI/Harness tool-pin parity:
1. **Complete `.agents/` Zero Legacy Drift Check**: Scans ALL `.agents/skills/*/SKILL.md`, ALL active non-archive `.agents/skills/*/references/*.md` (exempting only the 3 `full_*_archive.md` files), `.agents/plugins/README.md`, `.agents/catalog.json`, `.agents/governance_command_policy.yaml`, and `.agents/plugins/*/*.json`. Fails immediately if any active line (excluding lines explicitly marked `Forbidden`/`Retired`/`@python_origin`/`Planned (WT-60A2)`) contains `py_compile`, `psycopg2`, `harness-cli`, `harness.cmd`, `hsm8_memory_retriever.py`, `src/v11_portfolio/`, `src/v7_refactored/`, `check_nautilus_logger.py`, `verify_phase_evidence.py`, `nautilus-harness-runtime.exe`, `file:///d:/nautilus-v2`, or wrong DB port `:5432`/`:5433`.
2. **Lossless Invariant Preservation Check**: Verifies 100% of required governance invariants remain present across `.agents/skills/*/SKILL.md` (`USE WHEN:`, `SKIP WHEN:`, `harness-rust.cmd`, `5442`, `2PC`, `L5_FAIL_CLOSED`, and `StartLine`/`EndLine` Context Hygiene notices for all 3 `full_*_archive.md` archives).
3. **100% Relative Link Integrity Check**: Parses all relative markdown links across EVERY `.agents/skills/*/SKILL.md` AND active non-archive `.agents/skills/*/references/*.md` and asserts every target file exists on disk.
4. **Skill Line-Cap Check**: Asserts every `.agents/skills/*/SKILL.md` stays strictly `<= 150` lines (matching `doct_scanner.rs:2002`).
5. **Tool-Pin SSOT Parity Check (`nautilus_engineering` `check-tool-pins.py` pattern in Pure-Rust)**: Verifies that `.github/workflows/harness_flow_ci.yml` `cargo-nextest@<VER>` matches `mutation_freeze_gate::NAUTILUS_PINNED_NEXTEST_VERSION` (`0.9.150`), and that `.config/nextest.toml` defines `[profile.mutants]` with `fail-fast = true` and `.cargo/mutants.toml` parses cleanly.

### R5 — Fast Fail-Closed Mutation Engine, Nextest Profiles & Google Arid-Node Hygiene (`mutation_freeze_gate.rs`, `.config/nextest.toml`, `.cargo/mutants.toml`) (`L1`, `L2`, `L4`, `L5_FAIL_CLOSED`)

Addresses all 4 production root causes exposed during `WT-60A` (`caught=0, timeout=29` false-green saturation & ~90-minute runtime) using verified standards from `mutants.rs`, Google *Practical Mutation Testing at Scale*, and `nautechsystems/nautilus_trader` + `nautilus_engineering`:

1. **R5.1 (`.config/nextest.toml` — `nautilus_trader` Discipline + Dedicated `[profile.mutants]`)**:
   - Keep `[profile.ci]` (`fail-fast = false`, full CI diagnostics, `test-threads = 2` on CI-equivalent budget or `4` with explicit `slow-timeout = { period = "60s", terminate-after = 2 }`).
   - Set `[profile.default]` `fail-fast = true` (matching `nautilus_trader` `.config/nextest.toml` & `mutants.rs` guidance so local dev & mutation runs stop immediately on first failure).
   - Add `[profile.mutants]` with `retries = 0`, `fail-fast = true`, `slow-timeout = { period = "45s", terminate-after = 2 }`, `status-level = "fail"`, `final-status-level = "fail"`.
   - Add `[test-groups]` `subprocess-tests = { max-threads = 2 }` with an override matching slow subprocess-spawning tests (`test(e2e) | test(run_diff_mutation_gate) | test(lifecycle)`) so Windows process-spawn contention never starves sibling unit tests.
2. **R5.2 (`.cargo/mutants.toml` — Google Arid Nodes & Zero Lint-Induced Unviable Mutants)**:
   - Create `.cargo/mutants.toml` (automatically hashed by `compute_mutation_cache_key_sha256` at `mutation_freeze_gate.rs:863-866`) configuring:
     - `cap_lints = true` (prevents `-D warnings` from turning viable mutants into `Unviable`).
     - `exclude_re` targeting strictly non-safety display/banner/print helpers (`print_doct_report_summary`, `Display::fmt`, `Debug::fmt` — never excluding any `validate_*`, `verify_*`, `audit_*`, `check_*`, `sanitize_*`, or `L5_FAIL_CLOSED` guard function).
     - `timeout_multiplier = 3.0` and `minimum_test_timeout = 60` as repository defaults.
3. **R5.3 (`mutation_freeze_gate.rs` — Canonical `build_cargo_mutants_invocation`, Bounded Thread Budgeting & Relative Timeouts, `RC-0A`)**:
   - **Canonical Signature Update (`RC-0A`, zero parallel wrappers)**: Update `build_cargo_mutants_invocation` directly (and update all in-file unit test call-sites without weakening any existing assertion) to accept `nextest_threads: usize` and `has_mutants_nextest_profile: bool`:
     - Replace hardcoded `--timeout 60` with `--timeout-multiplier 3.0 --minimum-test-timeout 60` (verified flags on `cargo-mutants 27.1.0`).
     - After `--`, always pass `--lib --fail-fast --test-threads <nextest_threads>` (plus `--profile mutants` when `.config/nextest.toml` defines `[profile.mutants]`), followed by `-E <expr>` when `scoped_filter` is `Some`.
   - **Bounded Thread Budgeting (`resolve_nextest_test_threads`)**: Add pure `pub fn resolve_nextest_test_threads(env_override: Option<&str>, cpu_count: usize, jobs: usize) -> Result<usize>` returning `(cpu_count / jobs.max(1)).clamp(1, 4)` by default, or validating `NEXTEST_TEST_THREADS` in `1..=16` (fail-closed `[MUTATION_INVALID_TEST_THREADS]`). Guarantees `jobs * nextest_threads <= cpu_count` on Windows/Linux.
   - **Mutant-File-Driven Scoped Filter (`discover_mutant_files_from_list_json`)**: Before calling `derive_scoped_nextest_filter`, invoke `cargo mutants --in-diff <patch> --list --json` (`< 1s` AST discovery, zero compilation), parse the JSON array's `"file"` fields into sorted deduplicated `mutant_files`, and pass `mutant_files` (falling back fail-closed to `touched_rs` if empty/error) to `derive_scoped_nextest_filter`. A 1-line `use` change in `main.rs` (0 mutants in `main.rs`) no longer disables leaf-module filtering for all remaining mutants, while preserving the monotonic `scoped_needs_full_fallback` safety net (`L1493-1514`).
4. **R5.4 (`mutation_freeze_gate.rs` — Fail-Closed Timeout Saturation Guard & Anchored Tool-Version Gate, `L5_FAIL_CLOSED`)**:
   - **Timeout Saturation Gate (`MAX_MUTATION_TIMEOUT_RATIO = 0.20`)**:
     - Add `pub const MAX_MUTATION_TIMEOUT_RATIO: f64 = 0.20;` and `pub const MIN_TIMEOUT_SATURATION_SAMPLES: usize = 3;`.
     - Add `pub timeout_saturated: bool` to `MutationOutcomeEvaluation` (and `is_timeout_saturated(caught, timeout, total_viable) -> bool`: true iff `timeout >= MIN_TIMEOUT_SATURATION_SAMPLES && (timeout as f64 / total_viable.max(1) as f64) > MAX_MUTATION_TIMEOUT_RATIO`, OR `caught == 0 && timeout >= MIN_TIMEOUT_SATURATION_SAMPLES`).
     - Update `is_mutation_eval_passing` and `validate_mutation_cache_receipt` to **REJECT (`false`)** whenever `timeout_saturated` is true, and emit `FindingSeverity::Blocked` with rule_id `MUTATION_TIMEOUT_SATURATION` (`[MUTATION_TIMEOUT_SATURATION]`). Eliminates false-green timeout passes permanently.
   - **Cache Schema Bump (`MUTATION_CACHE_SCHEMA_VERSION = "1.1.0"`)**: Bump from `"1.0.0"` to `"1.1.0"` and hash `MAX_MUTATION_TIMEOUT_RATIO` in `compute_mutation_cache_key_sha256` so pre-fix false-green cache files are guaranteed invalidated.
   - **Anchored Tool-Version Gate (`nautilus_engineering` `security-audit.py` pattern, hardened)**: Update `check_mutation_tools_available` to parse anchored leading version tokens (`^cargo-nextest <X.Y.Z>`, `^cargo-mutants <X.Y.Z>` — immune to `nautilus_engineering`'s first-match regex bug in preamble warnings) and enforce `installed_nextest >= NAUTILUS_PINNED_NEXTEST_VERSION` (`0.9.150`), failing closed with `MUTATION_TOOL_VERSION_DRIFT` on downgrade/malformed output.

### R6 — Documented `nautilus_engineering` Architecture Adoption & Explicit Non-Fit Boundary (Zero Scope Creep)

Record a concise, verified adoption boundary table inside `TRACE_WT60B.md` (and `docs/architecture/01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md`) from the cloned `nautechsystems/nautilus_engineering` audit so future WTs (`WT-61`) inherit exact decisions without re-researching:
- **Adopted in `WT-60B`**: `.config/nextest.toml` `fail-fast` + `[test-groups]`, anchored tool-version preflight + CI/Rust pin SSOT check (`skill_ssot_hygiene_test.rs`), Projection Rule in `platform-test-audit/SKILL.md`.
- **Deferred to Dedicated `WT-61` (Pure-Rust Supply-Chain & 2PC Governance Sync)**: `harness/tools.toml` central catalog, Pure-Rust `Cargo.lock` release-age cooldown gate (fixing `nautilus_engineering`'s 4 bash/AWK pitfalls: shallow-clone bypass, seed-DB bypass, 3-line unified-diff reset, and stale `mkdir` lock without PID check), GitHub Actions full-SHA + 14-day cooldown verification, and 2PC staging + exclusive marker + `--staged` Git blob checks for `--sync-governance`.
- **Explicitly Rejected (Incompatible with Pure-Rust Windows-First Harness OS)**: Bash/Python/Makefile scripts (`sync.py`, `check-cargo-cooldown.sh`, `security-audit.py`), `cargo-hawk` (`rustc_private` nightly lock-in vs pinned stable `1.88.0`), nightly-only `rustfmt.toml` (`group_imports`/`imports_granularity`, `newline_style = "Unix"`), and `prek`/Node/Docker Python machinery.

---

## 2. 6-Mode Aerospace Hazard Matrix (`FM-1..FM-6`) & 4 Mandatory Authoring Questions

### 6-Mode Hazard Matrix (Verified Pre-Edit)
| Code | Failure Mode | Adversarial Scenario (`WT-60B`) | Mandatory Behavior |
| :---: | :--- | :--- | :---: |
| **FM-1** | Missing | Missing `cargo-nextest`/`cargo-mutants`, missing `outcomes.json`, missing relative link target in `.agents/`, missing `max_chars` (`0`) | `FAIL-CLOSED` (`MUTATION_TOOL_MISSING`, `MUTATION_OUTCOMES_MISSING`, `[SANITIZER_INVALID_MAX_CHARS]`, hygiene test fail) |
| **FM-2** | Empty / Corrupted | Truncated/malformed `outcomes.json` or `--list --json`, empty/corrupt `mutation_cache_*.json`, invalid UTF-8 / multi-byte Vietnamese truncation | `FAIL-CLOSED` (invalid cache deleted & rejected; `--list --json` error falls back to full `touched_rs`; sanitizer never panics) |
| **FM-3** | Identity Mismatch | Cross-WT cache replay (`WT-60A` receipt used on `WT-60B`), `touched_rs` mismatch, stale `1.0.0` cache schema | `FAIL-CLOSED` (`try_load_verified_mutation_cache -> None`, `MUTATION_CACHE_SCHEMA_VERSION = "1.1.0"`) |
| **FM-4** | Tampered / Drift | `.cargo/mutants.toml` or `.config/nextest.toml` edited after cache write; CI `cargo-nextest@VER` drifts from `NAUTILUS_PINNED_NEXTEST_VERSION`; legacy Python/`5432` drifts back into `.agents/` | `FAIL-CLOSED` (SHA-256 cache invalidates on 1-byte diff in `.cargo/*`/`.config/nextest.toml`; `skill_ssot_hygiene_test` blocks CI) |
| **FM-5** | Forged Provenance | Preamble warning containing fake `0.9.999` version string in tool stdout; `.cargo/mutants.toml` trying to exclude `validate_*`/`audit_*` safety guards | `FAIL-CLOSED` (anchored leading-line version parser; explicit audit check forbidding safety-guard exclusions in `.cargo/mutants.toml`) |
| **FM-6** | Signature / Gate Bypass | **CPU thrashing causing `caught=0, timeout=29` false-green mutation pass**; secret leaking through `main.rs`/`c3_evaluator.rs`/`pg_store.rs`/`post_tool_lint.ps1` | `FAIL-CLOSED` (`MUTATION_TIMEOUT_SATURATION` blocks whenever `timeout_ratio > 20%` with `>= 3` timeouts; 3-surface + dual-mode hook redaction) |

### 4 Mandatory Authoring Questions (`platform-test-audit`)
1. **Q1 (Observable Behavior)**:
   - `error_sanitizer`: Given raw DSN/API/Telegram/PKCS#8 PEM/HTML/Vietnamese UTF-8 strings, returns redacted bounded `String` preserving `[ERROR_CODE]` & `file:line`, and returns `Err("[SANITIZER_INVALID_MAX_CHARS]")` for `max_chars == 0`.
   - `mutation_freeze_gate`: Given `outcomes.json` with `timeout_ratio > 20%` (`timeout >= 3`), transitions to `Blocked` (`MUTATION_TIMEOUT_SATURATION`) and clears cache; given `--list --json` emitting mutants only in `learning_loop_engine.rs` despite `main.rs` being in `touched_rs`, derives `test(learning_loop_engine::)` with `--fail-fast`, `--timeout-multiplier 3.0`, and bounded `--test-threads`.
   - `skill_ssot_hygiene_test`: Scans live `.agents/`, `.github/workflows/harness_flow_ci.yml`, `.config/nextest.toml`, and `.cargo/mutants.toml`, failing on any legacy drift, broken link, `> 150`-line skill, or nextest version pin mismatch.
2. **Q2 (Credible Regression)**:
   - Secret/HTML leak in CLI/C3/PG/hook stderr (`main.rs`/`c3_evaluator.rs`/`pg_store.rs`/`post_tool_lint.ps1`); CPU-saturated false-green mutation pass (`caught=0, timeout=29` as observed in `WT-60A` `task-939`); 1-line import edit in `main.rs` silently disabling scoped nextest filtering (causing 90-min runs); stale `WT-60A2` or legacy Python/`5432` instructions re-entering `.agents/`.
3. **Q3 (Existing Coverage Gap)**:
   - `error_sanitizer.rs` is brand new; existing `mutation_freeze_gate.rs` tests never tested `timeout > 20%` saturation, `--fail-fast` CLI flag emission, `--list --json` mutant-file discovery, or anchored version-downgrade rejection; `doct_scanner.rs:331-343` explicitly skips `.agents/` markdown/manifest drift and `harness_flow_ci.yml` tool-pin parity.
4. **Q4 (Wiring & Seam Check — Zero Test-Only Seams)**:
   - `error_sanitizer` is wired directly into production `main.rs`, `c3_evaluator.rs`, and `pg_store.rs` (`0` orphan symbols).
   - `resolve_nextest_test_threads`, `discover_mutant_files_from_list_json`, `is_timeout_saturated`, and updated `build_cargo_mutants_invocation` are all called directly in production `run_diff_mutation_gate_using_programs` (`RC-0A`, zero parallel wrappers, zero `if is_testing` flags).

---

## 3. [ASSUMPTIONS_AND_OPEN_QUESTIONS]

1. **Data Origin**: Audited directly via CodeGraph (`build_cargo_mutants_invocation`, `derive_scoped_nextest_filter`, `evaluate_atomic_scope_cap`, `core_harness_files`), Graphify (`run_diff_mutation_gate_using_programs`), live `cargo mutants 27.1.0` & `cargo nextest 0.9.150` CLI/JSON schema probes, full recursive drift sweep of `D:\harness-flow\.agents\`, and full source inspection of cloned `nautechsystems/nautilus_engineering` (`RESOLVED`).
2. **Bounds & Units**: `DEFAULT_AGENT_ERROR_MAX_CHARS = 800`; `post_tool_lint.ps1` `overwriteResult <= 1,000` chars; `MAX_SKILL_LINES = 150`; `MAX_MUTATION_TIMEOUT_RATIO = 0.20` (`MIN_TIMEOUT_SATURATION_SAMPLES = 3`); `NEXTEST_TEST_THREADS` in `1..=16` (default `(cpu / jobs).clamp(1, 4)`); `timeout_multiplier = 3.0`, `minimum_test_timeout = 60`; governed files `13 <= 15` hard cap (`0` waivers); C3 bundle `<= 120 KB`; `0` new deps (`RESOLVED`).
3. **Failure Behavior (IF)**: `try_sanitize_agent_error(_, 0) -> Err`; `timeout_saturated == true -> Blocked(MUTATION_TIMEOUT_SATURATION)` + cache cleared; `--list --json` failure -> fail-closed fallback to full `touched_rs`; installed `cargo-nextest < 0.9.150` -> `Blocked(MUTATION_TOOL_VERSION_DRIFT)`; any legacy `.agents/` drift, broken link, `> 150`-line `SKILL.md`, or CI pin mismatch -> `skill_ssot_hygiene_test` fails (`RESOLVED`).
4. **Auth / Risk Boundary**: `high_risk` lane (touches `main.rs`, `c3_evaluator.rs`, `pg_store.rs`, `error_sanitizer.rs`, `mutation_freeze_gate.rs`, `post_tool_lint.ps1`); zero weakening of `pre_tool_guard.ps1`, `stop_verify_gate.ps1`, or existing assertions (`Red Line 2`); ALL synthetic secret test fixtures constructed dynamically (`concat!`/runtime assembly) to pass `ZERO_EXCLUSION_CREDENTIAL_SCAN` & `Test-ZeroSecrets` (`RESOLVED`).
5. **Cross-Domain Parity**: `NAUTILUS_PINNED_NEXTEST_VERSION = "0.9.150"` stays 1:1 synced with `harness_flow_ci.yml:38,105` & local host (bump to `0.9.152` deferred until Owner approves CI+host toolchain upgrade in `WT-61`); `learning-hsm8-bridge` documents only live post-`WT-60A` CLI flags (marking Stage 2b flags `Planned (WT-60A2)`); `.config/nextest.toml` & `.cargo/mutants.toml` are automatically hashed in `compute_mutation_cache_key_sha256` (`RESOLVED`).

---

## 4. Acceptance Criteria (Evidence-Backed)

1. **AC-WT60B-01 (`error_sanitizer.rs` `TIER_3` & 3-Surface Production Wiring)**:
   - Dynamically constructed unit tests prove redaction of PostgreSQL/Redis/MySQL DSN passwords, Google/OpenAI/GitHub/GitLab/AWS/Telegram bot tokens, Bearer/query secrets, PKCS#8 + RSA/EC/DSA/OPENSSH PEM blocks, HTML error pages, `try_sanitize_agent_error(_, 0) -> Err`, and UTF-8 multi-byte Vietnamese truncation while preserving `[ERROR_CODE]` & `file:line`.
   - `main.rs`, `c3_evaluator.rs`, and `pg_store.rs` wire `error_sanitizer` in production (`0` `[UNWIRED_DEAD_ARTIFACT]`); `doct_scanner` verifies `error_sanitizer.rs` as `TIER_3_PRODUCTION_VERIFIED`.
2. **AC-WT60B-02 (`post_tool_lint.ps1` Dual-Mode Hook Sanitizer Test)**:
   - PowerShell test proves `post_tool_lint.ps1` redacts dynamically assembled synthetic secrets and caps `overwriteResult <= 1,000` chars in BOTH `-AntigravityJson` and CLI `Write-Warning` modes while returning `{}` on valid files.
3. **AC-WT60B-03 (`skill_ssot_hygiene_test.rs` Complete `.agents/` + Tool-Pin Parity Proof)**:
   - `cargo nextest run --test skill_ssot_hygiene_test` passes 100%, proving `0` active legacy Python/`nautilus-v2`/`5432`/`5433` drifts across all `18` `.agents/` files, `100%` core invariants preserved, `100%` relative links valid, all `SKILL.md <= 150` lines, all 3 `> 20 KB` archives guarded, CI `cargo-nextest` pin == `NAUTILUS_PINNED_NEXTEST_VERSION`, and `.config/nextest.toml` `[profile.mutants]` `fail-fast = true` + `.cargo/mutants.toml` valid (zero safety-guard exclusions).
4. **AC-WT60B-04 (`mutation_freeze_gate.rs` Fast Fail-Closed Mutation Engine Proof)**:
   - Unit + E2E tests in `mutation_freeze_gate.rs` prove: (a) `build_cargo_mutants_invocation` emits `--timeout-multiplier 3.0`, `--minimum-test-timeout 60`, `-- --lib --fail-fast --test-threads <N>` (+ `--profile mutants` when present), (b) `resolve_nextest_test_threads` bounds `jobs * threads <= cpu_count` and rejects invalid overrides (`[MUTATION_INVALID_TEST_THREADS]`), (c) `discover_mutant_files_from_list_json` scopes to `learning_loop_engine.rs` even when `main.rs` is in `touched_rs`, (d) `MUTATION_TIMEOUT_SATURATION` blocks false-green `timeout_ratio > 20%` (`timeout >= 3`) and clears cache while allowing isolated `1/10` infinite-loop timeouts, (e) `MUTATION_CACHE_SCHEMA_VERSION = "1.1.0"` rejects legacy `"1.0.0"` receipts, and (f) anchored version parser rejects downgraded `cargo-nextest` while ignoring dotted triples in warning preambles.
5. **AC-WT60B-05 (Full Governance Closure)**:
   - `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`, `--sync --verify`, `--audit-rules-entropy`, `--preflight-wt WT-60B`, `--audit-quality WT-60B` (`cargo-mutants >= 85%`, `0` safety missed, `0` timeout saturation), `--run-c3-review WT-60B` (`APPROVED`, `0%` truncation), Remote CI GREEN, and `--close-prepare WT-60B` (`ACCEPTED`, `🛑 [AWAITING_OWNER_APPROVAL]`) all PASS with `0` blocking violations and `0` mega-WT waivers.
