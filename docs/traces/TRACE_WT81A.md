# TRACE_WT81A — Two-Layer Aerospace STPA/FMEA Pre-Flight, Thin Harness Eval Suite (`--eval-harness`) & Retention Hygiene (`--prune-releases`)

## [DECISIONS]
- **Two-Layer Aerospace Safety Architecture (`REQ-WT81A-01..06`)**:
  - **Layer 1 (Prospective Stage-0 STPA/FMEA)**: Added `run_stage0_stpa_preflight_checks` in `crates/nautilus-rust-harness/src/harness_eval_suite.rs`, invoked directly from `lifecycle.rs::run_preflight_wt` and serialized into `receipt_json["stpa_stage0"]`. Enforces mandatory `## [STPA_FMEA_HAZARD_MATRIX]` rows (`UCA-1..UCA-4`, Ground-Truth Probe, Fault-Injection Test) on `high_risk` SPECs, and executes two deterministic Ground-Truth Probes: (a) `SPEC.commit_binding` prefix parity against live `git rev-parse HEAD` (fail-closed on stale binding), and (b) every newly introduced `docs/reports/*.json` path declared in SPEC/PLAN against `harness_core_pure::is_release_metadata_only_path` (fail-closed on release-metadata whitelist omission).
  - **Layer 2A (Retrospective Meta-Eval Suite `--eval-harness`)**: Implemented a `12`-case historical regression mini-suite (`EVAL-01..EVAL-12`, spanning `WT-70..WT-80D + WT-81A`) with `100%` pass threshold and `0` false-positive ceiling, deterministic `docs/reports/harness_eval_scorecard.json` emission (whitelisted in `crates/harness-core-pure/src/lib.rs::is_release_metadata_only_path`), `left_catch_ratio_pct` telemetry parsed from `rule_graduation_candidates.json`, live `Graphify`/`CodeGraph`/`Atlas` freshness probes, and advisory-only rule retirement advisor (strictly respecting immutable root invariants: `L5_FAIL_CLOSED`, Ed25519 provenance, secret safety, and zero-silent-assumptions).
  - **Layer 2B (Release Retention Hygiene `--prune-releases`)**: Implemented fail-closed retention cleanup for `bin/releases/NRH-*` with dry-run default (`--apply` required for mutation), bounded `--keep-last` in `[3, 20]` (default `5`), SemVer sorting, active registry + active project lockfile pin protection (reading `harness/config/project_registry.json`, exempting frozen `nautilus-v2`, failing closed if an active pin is missing from disk), and non-semver directory preservation (e.g., `NHR-1.3.38` logged under `Ignored` and never deleted).
- **Structural Anti-Debt Discipline**: Kept `lifecycle.rs` delta at exactly `+15 / -0` lines (`<= 15` cap) via a single dispatcher (`try_handle_eval_and_retention_cli`) and Stage-0 hook (`run_stage0_stpa_preflight_checks`), and kept `harness_eval_suite.rs` at `897` production LOC before `#[cfg(test)]` (`<= 900` cap after `cargo fmt --all`). Zero new Cargo dependencies, zero `unsafe`, zero SQL migrations, zero edits to `main.rs` or pre-existing tests.

## [DEFECTS_AND_BUGS_FIXED]
- `WT81A_EVAL01_REPO_WIDE_MANIFEST_FALSE_POSITIVE`: Initial `EVAL-01-LINT1-FAIL-OPEN` fixture evaluated the full repo-wide `HarnessInvariantManifest` (`required_call_edges`), causing non-target repo edges to fail on a minimal synthetic fixture. Fixed by scoping `EVAL-01` to a dedicated pattern-scoped manifest targeting the Lint 1 fail-open edge (`12/12` pass, `0` false positives).
- `WT81A_RUSTFMT_PROD_LOC_CEILING_DRIFT`: `cargo fmt --all` expanded compact expressions in `harness_eval_suite.rs` above the `900` prod LOC ceiling (`1006 -> 906 -> 903`). Resolved cleanly without sacrificing fail-closed validation by grouping crate imports, packing static metadata, and removing redundant wrapper closures, bringing formatted production LOC to `897 <= 900`.
- `WT81A_CLIPPY_UNINLINED_FORMAT_ARGS`: Resolved `clippy::uninlined_format_args` (`"git failed: {args:?}"`), `clippy::field_reassign_with_default`, and `unused_mut` in `harness_eval_suite.rs` so `cargo clippy --workspace --all-targets -- -D warnings` passes with `0` warnings.
- `C3_R1_FAIL_CLOSED_STPA_MATRIX_ROW_VALIDATION` (`fail_closed_and_auth_boundary`): C3 Round #1 flagged that `audit_stage0_stpa_fmea_grounding` only checked section-wide token presence, allowing empty header-only tables or prose-only mentions to bypass Stage-0 STPA gating. Fixed by adding strict markdown table-row parser (`validate_stpa_matrix_section`) requiring `GROUND-TRUTH` & `FAULT-INJECTION` headers, `>= 1` populated data row with `>= 4` valid non-placeholder cells (`capability`, `UCA-1..4`, ground-truth evidence, `TEST_*` fault-injection ref), all 4 `UCA-1..UCA-4` across rows, and every detected capability covered by a valid row.
- `C3_R1_EVAL12_NEGATIVE_AND_LIVE_SPEC_PARITY` (`spec_and_scope_fidelity`): C3 Round #1 flagged that `EVAL-12` positive/negative fixtures did not exercise populated STPA rows vs. header-only bypasses. Fixed by upgrading `EVAL-12` (`o12` populated capability rows + `b12h` header-only rejection), adding 4 negative unit tests (`header_only`, `prose_only`, `tbd_row`, `missing_test_ref`), and adding a live `SPEC_WT81A` dogfood validation test.
- `C3_R1_IMMUTABLE_RULE_IDS_RETIREMENT_GUARD` (`zero_synthetic_and_fallback_audit`): C3 Round #1 flagged that `is_immutable_protected_rule` missed `HARNESS-NO-HARDCODED-GATE-PASSED-FALSE` / `-TRUE`, causing live `--eval-harness` to emit `ret=1` for an immutable root gate invariant. Fixed by adding explicit `IMMUTABLE_RULE_IDS` covering all 10 manifest rules in `configs/gates/harness_invariants.json` plus `HARDCODED-GATE-PASSED` in `PROTECTED_KEYS` (live `--eval-harness` now emits `ret=0`).

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- **Scope & Diff**: `4` Rust files (`crates/harness-core-pure/src/lib.rs` `+14/-0`, `crates/nautilus-rust-harness/src/lib.rs` `+2/-0`, `crates/nautilus-rust-harness/src/lifecycle.rs` `+15/-0`, `crates/nautilus-rust-harness/src/harness_eval_suite.rs` `897` prod LOC / `1488` total LOC), `SPEC_WT81A`, `PLAN_WT81A`, `TRACE_WT81A.md`.
- **Verification Suite (`cargo fmt`, `clippy`, `test`, `--sync --verify`)**:
  - `cargo fmt --all -- --check`: PASS (`0` diffs).
  - `cargo clippy --workspace --all-targets -- -D warnings`: PASS (`0` warnings, `0` errors).
  - `cargo test --workspace`: **309 passed, 0 failed, 0 ignored** (`28` `harness_core_pure` + `263` `nautilus_rust_harness` lib including all `7` 1:1 `WT-81A` STPA tests + live `SPEC_WT81A` dogfood + 4 negative STPA fixtures + `1` bin + `15` `lifecycle_e2e_test` + `1` `skill_ssot_hygiene_test` + `1` `wt78b_policy_reconcile_test`).
  - `--sync --verify`: PASS (`36` Rust files indexed, `893` public symbols, `258` Markdown links verified, `0` broken).
- **Live CLI Smoke Tests (Debug Binary)**:
  - `--eval-harness --repo-root D:\harness-flow`: `EXIT=0`, `12/12 (100.0%) | fp=0 | tok=2530 | ret=0 | gd=2`, `left_catch_ratio_pct=13.3`, live Graphify fresh (`00f09e87`), CodeGraph/Atlas staleness advisories accurately reported; temporary scorecard removed from `main` after inspection.
  - `--prune-releases --repo-root D:\harness-flow` (dry-run): `EXIT=0`, `apply=false | keep=5 | prot=5 | cand=65 | del=0 | ign=1`, safely ignored `NHR-1.3.38`, protected active `NRH-2.0.16` + project pins, exempted frozen `nautilus-v2`.

## [FRICTION_TAGS]
- `FRICTION-WT81A-01`: `rustfmt` multi-line expansion pushed `harness_eval_suite.rs` slightly over the `900` prod LOC ceiling across iterations; resolved by structural compaction down to `886` prod LOC before `#[cfg(test)]`.
- `FRICTION-WT81A-02`: `EVAL-01` synthetic fixture initially triggered unrelated repo-wide `required_call_edges`; fixed by scoping the test manifest to the exact Lint 1 invariant under test.

## [LESSON_CANDIDATES]
- Measure `PROD_LOC_BEFORE_TESTS` strictly **after** running `cargo fmt --all` when targeting module line ceilings (`<= 900` LOC), leaving at least a 10-15 line buffer against formatter line-wrapping.
- Prospective Stage-0 Ground-Truth Probes (`SPEC.commit_binding` vs. `HEAD` and newly declared `docs/reports/*.json` paths vs. `is_release_metadata_only_path`) eliminate recurring `C3` and release-gate surprises before a single line of code is written.

## [HARNESS_ESCALATION]
- NONE

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-81A
- Lifecycle: IN_PROGRESS
- SKIPPED: NONE (`REQ-WT81A-01..06` and all 7 1:1 STPA fault-injection tests implemented and verified).
- UNCHECKED: C3 Round #2 cross-model re-review (`--run-c3-review WT-81A`), full GHA-mutation `--audit-quality WT-81A`, `--close-prepare WT-81A`, Owner `\vault\sign WT-81A`, and `--complete-seal WT-81A`.
- RISKS: `--eval-harness` live run reported `gd=2` on `main` (`CodeGraph` index older than `00f09e87`, Atlas snapshot `a40a25bc != 00f09e87`); both are advisory graph-freshness indicators refreshed on sync/seal and do not block `WT-81A` correctness.
