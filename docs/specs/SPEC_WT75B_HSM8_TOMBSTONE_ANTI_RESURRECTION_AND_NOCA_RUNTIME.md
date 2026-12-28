---
id: SPEC_WT75B_HSM8_TOMBSTONE_ANTI_RESURRECTION_AND_NOCA_RUNTIME
module: nautilus_rust_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-75B
status: READY_FOR_WT75B
superseded_by: null
target_files:
  - crates/harness-core-pure/src/lib.rs
  - crates/harness-core-pure/src/architecture_ssot.rs
  - crates/nautilus-rust-harness/src/architecture_db_sync.rs
  - crates/nautilus-rust-harness/src/learning_loop_engine.rs
  - crates/nautilus-rust-harness/src/ast_policy_gate.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - docs/specs/SPEC_WT75B_HSM8_TOMBSTONE_ANTI_RESURRECTION_AND_NOCA_RUNTIME.md
  - docs/plans/PLAN_WT75B_HSM8_TOMBSTONE_ANTI_RESURRECTION_AND_NOCA_RUNTIME.md
created_at: 2026-12-26
updated_at: 2026-12-26
commit_binding: 8b988a1
---

# SPEC_WT75B — Unified Living Architecture SSOT Part 2: HSM8 Tombstone Loop, Anti-Resurrection Gate, NOCA Runtime Discipline & `--init-project` Onboarding (`NRH-2.1.0` Micro-WT 2/2)

- **1:1 Implementation Plan**: [`PLAN_WT75B_HSM8_TOMBSTONE_ANTI_RESURRECTION_AND_NOCA_RUNTIME.md`](../plans/PLAN_WT75B_HSM8_TOMBSTONE_ANTI_RESURRECTION_AND_NOCA_RUNTIME.md)
- **Baseline**: `D:\harness-flow` `main` (`8b988a1`, `WT-75A` sealed & reconciled).
- **Two-Stage Split Completion**: Completes Phase 1 (`WP-4` + `WP-5`) of `SPEC_PLAN_UNIFIED_LIVING_SSOT.md` v2.2 on `D:\harness-flow`:
  - **`WP-4` (`REQ-WT75B-01`, `REQ-WT75B-02`)**: HSM8 Tombstone stale-lesson pruning (`v_hsm8_stale_lesson_candidates`) + Station 1 JIT `[ARCHIVED / TOMBSTONE GUARD]` + `Anti-Resurrection Gate` in `ast_policy_gate.rs`.
  - **`WP-5` (`REQ-WT75B-03`, `REQ-WT75B-04`, `REQ-WT75B-05`)**: NOCA runtime discipline (`config_pin_hash` + `monotonic_budget` on `WorktreeHarnessCardState` & `--resume-wt`), C3 raw `observation_id` provenance binding & anti-compacted-summary citation guard, 5-Section Handoff (`failed_approaches` + `archived_tombstones_touched`), `--init-project` 7-path canonical `docs/` onboarding (`6` top-level dirs + `docs/architecture/archive`), and `--sync-governance` 4-marker Atlas scaffolding.

---

## 1. Problem Statement & Live-Measured Root Causes

1. **HSM8 Blindness to Retired DB & Architecture Objects**: `prune_stale_lessons` in `learning_loop_engine.rs` checks only on-disk `.rs` files and Graphify symbols; it ignores `harness.v_hsm8_stale_lesson_candidates` (added in `WT-75A` `sql/08`), leaving `VALID` lessons pointing at `ARCHIVED`/`SUPERSEDED`/`DROPPED` tables or modules. Station 1 `--prepare-wt` does not warn agents about retired tombstones in scope.
2. **Zero Resurrection Prevention**: No deterministic gate in `ast_policy_gate.rs` inspects newly added code/SQL lines in `git diff` against `living_architecture_tombstones.json` to block agents from importing or querying buried tables/modules.
3. **Unpinned Resume Contract & Non-Monotonic Budgets**: `WorktreeHarnessCardState` lacks `config_pin_hash` and `monotonic_budget`, allowing silent `task_contract.json` drift or widened budgets across worktree resumes.
4. **C3 Raw Observation Provenance Gap**: `c3_evaluator.rs` checks `reviewer_transcript_sha256` format, but does not bind a deterministic raw `observation_id` (`obs-<wt_slug>-<sha16>`) to the uncompacted `.harness/c3_transcript_<wt_slug>.log` or reject compacted-summary self-citations (`<CONTEXT_SUMMARY>`) in rubric citations/findings.
5. **Incomplete Handover & Multi-Project Onboarding**: Handover sync does not persist structured `failed_approaches`, `archived_tombstones_touched`, or `config_pin_hash`; onboarding a new satellite repository still requires manual directory creation, 4-marker Atlas boilerplate, and manual registry/DB inserts.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT75B-01` — HSM8 Tombstone Stale-Lesson Pruning & Station 1 JIT Guard (`architecture_ssot.rs`, `architecture_db_sync.rs`, `learning_loop_engine.rs`, `lifecycle.rs`)**:
   - Pure core (`crates/harness-core-pure/src/architecture_ssot.rs`):
     - Define `TombstoneGuardEntry`, `select_tombstone_guards_for_scope` (strictly capped `<= 5` entries, deterministic order, scope-aware across `allowed_crate_prefix` + retired DB objects), `render_jit_tombstone_guard_block`, and `find_tombstone_stale_lessons_offline` (exact parity with `harness.v_hsm8_stale_lesson_candidates` matching `node_key`, `source_path`, and short table/view object names).
   - Adapter (`crates/nautilus-rust-harness/src/architecture_db_sync.rs`):
     - `merge_tombstone_stale_decisions`: in `StateBackend::Postgres`, queries `harness.v_hsm8_stale_lesson_candidates` for `(project_id, 'shared')` fail-closed and merges tombstone hits into `Vec<StaleLessonDecision>` so `--prune-stale-lessons` (and `--reconcile-main` dry-run telemetry) soft-deprecates (`VALID -> SUPERSEDED`) dead lessons across both `ENGINEERING` and `QUANT_STRATEGY` domains without deleting history.
     - `load_and_render_tombstone_guards_for_prepare`: queries `harness.v_archived_tombstones` in `StateBackend::Postgres` (fail-closed on query/parse error) or reads `docs/architecture/living_architecture_tombstones.json` in `StateBackend::FileOnly`, emitting the `[ARCHIVED / TOMBSTONE GUARD]` block (max `5` entries) during `--prepare-wt`.
   - Keep `learning_loop_engine.rs` delta `<= +6` prod lines (`<= 2,496 / 2,500` `T7`).

2. **`REQ-WT75B-02` — Fail-Closed `Anti-Resurrection Gate` (`architecture_ssot.rs`, `ast_policy_gate.rs`)**:
   - Pure core (`architecture_ssot.rs`):
     - `AntiResurrectionViolation`, `extract_tombstone_match_tokens` (canonical Rust module/path tokens + SQL schema/object tokens, rejecting tokens `< 5` chars to prevent false positives), and `scan_added_diff_lines_for_resurrection(diff_text, tombstones)` inspecting added lines (`+...`, excluding `+++`, `docs/architecture/**`, `docs/specs/**`, `docs/plans/**`, `docs/traces/**`, and `@archived` annotations themselves) for imports/queries/references to non-active tombstones.
   - Adapter (`ast_policy_gate.rs`):
     - `load_tombstones_for_anti_resurrection(repo_root)` reads `docs/architecture/living_architecture_tombstones.json` fail-closed on unreadable/corrupt JSON (`Ok(vec![])` only when the file does not exist).
     - `evaluate_anti_resurrection_gate(repo_root, diff_override, findings)` emits `FindingSeverity::Blocked` (`ANTI_RESURRECTION_TOMBSTONE_VIOLATION`) with `retired_wt` and replacement hint on any match, or `FindingSeverity::Verified` (`ANTI_RESURRECTION_GATE_PASSED`) when clean.
     - Wired directly into both `evaluate_ast_policy_rules` (Layer 3 `--audit-quality`) and `verify_ast_rules_stage1_halt_details` (Stage 1 `--verify-halt-gates`).

3. **`REQ-WT75B-03` — NOCA Runtime Discipline: `config_pin_hash` & `monotonic_budget` (`harness-core-pure/src/lib.rs`, `architecture_ssot.rs`, `pg_store.rs`, `lifecycle.rs`)**:
   - Add additive `#[serde(default, skip_serializing_if = "Option::is_none")]` fields `config_pin_hash: Option<String>` and `monotonic_budget: Option<u64>` to `WorktreeHarnessCardState` (`0` breaking deserialization across `WT-0..WT-75A`).
   - Persist and load both fields in `worktree_cards.settled_state_card` JSONB in `pg_store.rs` (`0` signature changes to `StateStore`), merging incoming `Some(...)` keys via `|| EXCLUDED.settled_state_card` without stripping existing `'config_pin_hash'` / `'monotonic_budget'` keys on partial (`None`) upserts so unrelated updates preserve the pinned resume contract.
   - Pure helpers in `architecture_ssot.rs`:
     - `compute_contract_config_pin_hash(contract_json)` -> deterministic canonical sorted-key FNV-1a64 (`16` lowercase hex chars) over contract scope/security pin fields (`wt_id`, `branch_name`, `allowed_paths`, `risk_lane`, `requires_db_test`, `spec_path`, `plan_path`).
     - `verify_resume_config_pin_and_budget(pinned_hash, current_hash, pinned_budget, requested_budget)` -> fails closed with `[RESUME_CONFIG_PIN_DRIFT]` on hash mismatch and `[MONOTONIC_BUDGET_WIDENED]` if `requested_budget > pinned_budget` or `requested_budget == 0` (`FM-4`).
   - Wire into `lifecycle.rs`:
     - `--prepare-wt`: computes and pins `config_pin_hash` and initial `monotonic_budget` (`--max-budget <N>`, default `5800`), preserving monotonic ceiling on re-run without `--force-contract`.
     - `--resume-wt <WT-X> [--budget <N>]`: verifies `config_pin_hash` + `monotonic_budget` fail-closed against live `task_contract.json`, persists tightened budget if lower, and prints deterministic resume status.
     - `--preflight-wt <WT-X>`: verifies pinned `config_pin_hash` if present (fails closed on silent contract tampering).

4. **`REQ-WT75B-04` — C3 Raw `observation_id` Binding & Anti-Compacted-Summary Citation Guard (`c3_evaluator.rs`)**:
   - Define `C3ObservationProvenance` (`observation_id`, `wt_id`, `transcript_rel_path`, `transcript_sha256`, `uncompacted_bytes`, `compaction_markers_found`, `issued_at_utc`) and `build_c3_raw_observation_id(wt_id, transcript_sha256) -> String` (`obs-<wt_slug>-<sha16>`).
   - `execute_c3_adversarial_review` verifies the raw uncompacted transcript contains zero compaction markers (`<CONTEXT_SUMMARY>`, `[COMPACTED_SUMMARY]`) and writes `.harness/c3_observation_<wt_slug>.json`.
   - `validate_reviewer_attestation_receipt_v2` rejects compacted-summary self-citations in any rubric axis citation or finding summary (`[C3_COMPACTED_SELF_CITATION_FORBIDDEN]`, `FM-6`), and `verify_c3_raw_observation_binding` (invoked by `audit_reviewer_attestation_gate_with_vault_root`) verifies raw transcript SHA-256 parity and `.harness/c3_observation_<wt_slug>.json` `observation_id` integrity fail-closed whenever the raw transcript/observation artifact is present (`[C3_RAW_TRANSCRIPT_TAMPERED]` / `[C3_OBSERVATION_ID_MISMATCH]`).
   - Zero mutations to pre-existing test struct literals (`Red Line #2` invariant).

5. **`REQ-WT75B-05` — 5-Section Handoff, `--init-project` 6-Canonical-Dir Onboarding & `--sync-governance` 4-Marker Scaffold (`architecture_ssot.rs`, `architecture_db_sync.rs`, `learning_loop_engine.rs`, `learning_release.rs`, `lifecycle.rs`)**:
   - **5-Section Handoff**: Define `FiveSectionHandoffSummary` (`wt_id`, `config_pin_hash`, `verified_outcomes`, `failed_approaches`, `archived_tombstones_touched`, `next_directives`) in `architecture_ssot.rs`; build and persist `docs/reports/handoff_5section_<wt_slug>.json` and enrich `session_handovers.directives_summary` during `sync_lessons_and_handover_from_trace_in_dir` without breaking existing `NEXT_AGENT_HANDOVER_BRIEF.md` table compatibility.
   - **`--init-project <project_id> <repo_root> [--stack <rust|python|ts|polyglot>]`**:
     - Validates `project_id` (`validate_project_id`), `language_stack` allowlist (`rust`, `python`, `ts`, `polyglot`), and rejects legacy read-only `nautilus-v2` paths (`[INIT_PROJECT_LEGACY_FORBIDDEN]`).
     - Idempotently creates the exact **7 canonical `docs/` paths** (`6` top-level `docs/` directories: `docs/specs`, `docs/plans`, `docs/architecture`, `docs/decisions`, `docs/traces`, `docs/reports`, plus `docs/architecture/archive`) and seeds `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` with all **4 mandatory markers** (`META`, `MINDMAP-AS-CODE`, `DOCT-INVENTORY`, `ARCHIVE-TOMBSTONE`) using `render_canonical_4_marker_atlas_scaffold`.
     - Upserts `<project_id>` into `harness.project_registry` when `StateBackend::Postgres` and registers `<repo_root>` idempotently in `harness/config/rust_runtime_registry.json`.
   - **`--sync-governance` (`learning_release.rs`)**: ensures registered downstream repositories that lack `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` receive the canonical 4-marker scaffold inside the existing 2PC write plan.

---

## 3. Acceptance Criteria

- **`AC-WT75B-01`**: `prune_stale_lessons` merges `v_hsm8_stale_lesson_candidates` / tombstone hits and marks dead lessons `stale = true`; `--prepare-wt` emits `[ARCHIVED / TOMBSTONE GUARD]` capped at `<= 5` entries; `learning_loop_engine.rs` stays `<= 2,500` prod lines.
- **`AC-WT75B-02`**: `evaluate_anti_resurrection_gate` blocks added diff lines referencing retired/dropped Rust modules or SQL tables with `ANTI_RESURRECTION_TOMBSTONE_VIOLATION`, ignores `@archived` annotations and architecture/spec/plan/trace docs, and is wired into both Stage 1 (`--verify-halt-gates`) and Layer 3 (`--audit-quality`).
- **`AC-WT75B-03`**: `--prepare-wt` pins `config_pin_hash` + `monotonic_budget` into `WorktreeHarnessCardState` (`settled_state_card` JSONB in PG + JSON in `FileOnly`); `--resume-wt` fails closed on `config_pin_hash` drift (`[RESUME_CONFIG_PIN_DRIFT]`) or widened/zero budget (`[MONOTONIC_BUDGET_WIDENED]`) and accepts tightened budgets.
- **`AC-WT75B-04`**: C3 evaluation rejects compacted-summary self-citations (`[C3_COMPACTED_SELF_CITATION_FORBIDDEN]`), writes `.harness/c3_observation_<wt_slug>.json` bound to `obs-<wt_slug>-<sha16>`, and fails closed on tampered transcripts or mismatched `observation_id`.
- **`AC-WT75B-05`**: Handover sync emits valid `FiveSectionHandoffSummary` (`failed_approaches` + `archived_tombstones_touched` + `config_pin_hash`); `--init-project` creates the exact 7 canonical `docs/` paths (`6` top-level `docs/` folders + `docs/architecture/archive`) + 4-marker `Atlas.md`, rejects `nautilus-v2`/invalid IDs/stacks, and registers cleanly in `project_registry` & `rust_runtime_registry.json`.
- **`AC-WT75B-06`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`, workspace `--sync --verify`, `--verify-halt-gates`, `--dbtest-verify WT-75B`, `--audit-quality WT-75B`, and C3 Arbiter review all PASS with zero pre-existing test mutations and every module strictly `<= 2,500` prod lines (`T7`).

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Second and final micro-WT (`WT-75B`) of Owner-approved 2-WT split (`WT-75A` -> `WT-75B`) implementing `WP-4` + `WP-5` of `SPEC_PLAN_UNIFIED_LIVING_SSOT.md` v2.2 on `D:\harness-flow`. | `RESOLVED` |
| **2. Units & Bounds** | `9` Rust source files touched (zero new crates, zero SQL DDL changes); `T7 <= 2,500` prod lines on every module (`learning_loop_engine.rs <= +6`, `harness-core-pure/src/lib.rs <= +20`, `pg_store.rs <= +25`); JIT tombstone guard `<= 5` entries; Anti-Resurrection match tokens `>= 5` chars; `monotonic_budget >= 1` and strictly non-increasing. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Missing/corrupt tombstones JSON -> `Err`; resurrected token in added diff -> `Blocked`; drifted `config_pin_hash` or widened budget on `--resume-wt` -> `Err`; compacted-summary self-citation or forged C3 `observation_id` -> `INVALID`; invalid `project_id`/`stack` or `nautilus-v2` target in `--init-project` -> `Err`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` lane (`crates/**`, `docs/**`); requires `--dbtest-verify WT-75B`, `--audit-quality WT-75B`, independent C3 Arbiter review, and Owner 2PC `\vault\sign WT-75B`. No `cargo build --release` or `NRH-2.1.0` packaging without explicit Owner authorization after `WT-75B` seals and merges. | `RESOLVED` |
| **5. Cross-Domain Impact** | All new `WorktreeHarnessCardState` fields use `#[serde(default, skip_serializing_if = "Option::is_none")]`, preserving 100% compatibility with `WT-0..WT-75A` JSON/PG records and `D:\nautilus-rust-v2`; `StateStore` method signatures remain unchanged. | `RESOLVED` |
