---
id: PLAN_WT75B_HSM8_TOMBSTONE_ANTI_RESURRECTION_AND_NOCA_RUNTIME
spec_id: SPEC_WT75B_HSM8_TOMBSTONE_ANTI_RESURRECTION_AND_NOCA_RUNTIME
module: nautilus_rust_harness
milestone: WT-75B
status: READY_FOR_WT75B
created_at: 2026-12-26
updated_at: 2026-12-26
---

# PLAN_WT75B — Unified Living Architecture SSOT Part 2: HSM8 Tombstone Loop, Anti-Resurrection Gate, NOCA Runtime Discipline & `--init-project` Onboarding (`NRH-2.1.0` Micro-WT 2/2)

- **1:1 Authoritative Specification**: [`SPEC_WT75B_HSM8_TOMBSTONE_ANTI_RESURRECTION_AND_NOCA_RUNTIME.md`](../specs/SPEC_WT75B_HSM8_TOMBSTONE_ANTI_RESURRECTION_AND_NOCA_RUNTIME.md)
- **Allowed Paths**: `task_contract.json`, `crates/**`, `docs/**`

---

## 1. Work Packages (`WP-75B.1` .. `WP-75B.4`)

### `WP-75B.1` — Pure Zero-I/O Models & Evaluators (`harness-core-pure/src/lib.rs`, `architecture_ssot.rs`)
1. Add additive `#[serde(default, skip_serializing_if = "Option::is_none")]` fields `config_pin_hash: Option<String>` and `monotonic_budget: Option<u64>` to `WorktreeHarnessCardState` in `crates/harness-core-pure/src/lib.rs` (`<= +15` prod lines).
2. Add pure zero-I/O evaluators to `crates/harness-core-pure/src/architecture_ssot.rs`:
   - `TombstoneGuardEntry`, `select_tombstone_guards_for_scope` (`<= 5`), `render_jit_tombstone_guard_block`, `find_tombstone_stale_lessons_offline`.
   - `AntiResurrectionViolation`, `extract_tombstone_match_tokens` (`>= 5` chars), `scan_added_diff_lines_for_resurrection`.
   - `compute_contract_config_pin_hash`, `verify_resume_config_pin_and_budget` (`FM-4` drift & widening fail-closed).
   - `FiveSectionHandoffSummary` + builder/validator (`failed_approaches`, `archived_tombstones_touched`, `config_pin_hash`).
   - `validate_init_project_stack` + `CANONICAL_DOCS_SUBDIRS` (exact 7 paths: 6 top-level `docs/` dirs + `docs/architecture/archive`) + `render_canonical_4_marker_atlas_scaffold`.
3. Add comprehensive table-driven unit tests covering `FM-1..FM-6` across all new pure functions.

### `WP-75B.2` — `WP-4`: HSM8 Tombstone Loop & `Anti-Resurrection Gate` (`architecture_db_sync.rs`, `learning_loop_engine.rs`, `ast_policy_gate.rs`)
1. In `architecture_db_sync.rs`: implement `merge_tombstone_stale_decisions` (querying `harness.v_hsm8_stale_lesson_candidates` in `Postgres` mode and local snapshot fallback in `FileOnly` mode) and `load_and_render_tombstone_guards_for_prepare` (querying `harness.v_archived_tombstones` in `Postgres` mode and local snapshot in `FileOnly` mode).
2. In `learning_loop_engine.rs` (`<= +6` prod lines): wire `merge_tombstone_stale_decisions` inside `prune_stale_lessons`.
3. In `ast_policy_gate.rs`: implement `load_tombstones_for_anti_resurrection` and `evaluate_anti_resurrection_gate`, and wire into both `evaluate_ast_policy_rules` (Layer 3) and `verify_ast_rules_stage1_halt_details` (Stage 1).
4. Add Real-Boundary tests for tombstone stale-lesson merging, JIT guard capping (`<= 5`), and Anti-Resurrection blocking/allowing rules.

### `WP-75B.3` — `WP-5`: NOCA Runtime Discipline, C3 `observation_id`, 5-Section Handoff & `--init-project` (`pg_store.rs`, `c3_evaluator.rs`, `lifecycle.rs`, `learning_release.rs`, `architecture_db_sync.rs`)
1. In `pg_store.rs` (`<= +25` prod lines, `0` `StateStore` signature edits): persist/load `config_pin_hash` & `monotonic_budget` in `worktree_cards.settled_state_card` JSONB, preserving persisted pin/budget keys across partial (`None`) upserts without stripping them.
2. In `lifecycle.rs`: pin `config_pin_hash` & `monotonic_budget` + print `[ARCHIVED / TOMBSTONE GUARD]` during `--prepare-wt`, verify `config_pin_hash` during `--preflight-wt`, add `--resume-wt <WT-X> [--budget <N>]`, and dispatch `--init-project <project_id> <repo_root> [--stack <stack>]`.
3. In `c3_evaluator.rs`: implement `C3ObservationProvenance`, `build_c3_raw_observation_id`, compacted-summary self-citation rejection in `validate_reviewer_attestation_receipt_v2`, raw `.harness/c3_observation_<wt_slug>.json` emission in `execute_c3_adversarial_review`, and `verify_c3_raw_observation_binding` in `audit_reviewer_attestation_gate_with_vault_root`.
4. In `architecture_db_sync.rs`, `learning_loop_engine.rs`, & `learning_release.rs`: emit `docs/reports/handoff_5section_<wt_slug>.json` + enriched handover summary, implement `execute_init_project` (7 canonical `docs/` paths: 6 top-level dirs + `docs/architecture/archive`, 4-marker Atlas, PG `project_registry`, `rust_runtime_registry.json`), and add 4-marker Atlas scaffolding to `sync_governance_to_all_projects`.
5. Add Real-Boundary tests for `config_pin_hash`/`monotonic_budget` resume drift/widening, C3 `observation_id`/compaction rejection, 5-Section Handoff, and `--init-project` idempotency + `nautilus-v2` rejection.

### `WP-75B.4` — Full Verification, Mutation, C3 Review & Pre-Sign Closeout
1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace`, `cargo nextest run --workspace --profile ci`.
2. Run workspace `--sync --verify`, `NRH --verify`, `--verify-halt-gates`, `--dbtest-verify WT-75B`, `--audit-quality WT-75B`, `--run-c3-review WT-75B`, and `--close-prepare WT-75B`, halting at `[AWAITING_OWNER_APPROVAL]` for Owner `\vault\sign WT-75B`.

---

## Impact Analysis

- **Blast Radius**: `9` Rust source files strictly within `crates/**` (`0` SQL DDL edits, `0` new external crates, `0` edits to `universal_gates.rs` / `mutation_freeze_gate.rs`, `0` signature changes to `StateStore`).
- **Line Budget (`T7 <= 2,500` Prod Lines)**:
  - `crates/harness-core-pure/src/lib.rs`: `2,440 -> ~2,452` (`<= 2,500`)
  - `crates/harness-core-pure/src/architecture_ssot.rs`: `1,481 -> ~1,900` (`76%`)
  - `crates/nautilus-rust-harness/src/architecture_db_sync.rs`: `596 -> ~950` (`38%`)
  - `crates/nautilus-rust-harness/src/learning_loop_engine.rs`: `2,490 -> ~2,496` (`<= 2,500`)
  - `crates/nautilus-rust-harness/src/ast_policy_gate.rs`: `1,330 -> ~1,440` (`58%`)
  - `crates/nautilus-rust-harness/src/c3_evaluator.rs`: `2,289 -> ~2,375` (`95%`)
  - `crates/nautilus-rust-harness/src/lifecycle.rs`: `2,116 -> ~2,210` (`88%`)
  - `crates/nautilus-rust-harness/src/learning_release.rs`: `2,039 -> ~2,075` (`83%`)
  - `crates/nautilus-rust-harness/src/pg_store.rs`: `2,382 -> ~2,405` (`96%`)
- **STPA Fail-Closed Hazards (`FM-1..FM-6`)**:
  - `FM-1 (Missing)`: Missing required contract pin fields / missing `observation_id` artifact mismatch / missing 4 Atlas markers -> `Err`.
  - `FM-2 (Empty/Corrupt)`: Corrupt `living_architecture_tombstones.json`, empty `project_id`/`stack`, zero `monotonic_budget` -> `Err`.
  - `FM-3 (Identity Mismatch)`: Cross-project tombstone/lesson leaks -> filtered strictly by `project_id` (`+ 'shared'` for lessons).
  - `FM-4 (Tampered/Drift)`: Mutated `task_contract.json` or widened `monotonic_budget` on `--resume-wt` -> `[RESUME_CONFIG_PIN_DRIFT]` / `[MONOTONIC_BUDGET_WIDENED]`.
  - `FM-5 (Forged Provenance)`: `--init-project` targeting read-only `nautilus-v2` or path traversal -> rejected fail-closed.
  - `FM-6 (Bypass)`: C3 citing `<CONTEXT_SUMMARY>` or tampered raw transcript -> `[C3_COMPACTED_SELF_CITATION_FORBIDDEN]` / `[C3_RAW_TRANSCRIPT_TAMPERED]`.
- **Rollback Strategy**: Isolated worktree `feat/wt75B-task`; all new JSON/JSONB fields are strictly additive (`#[serde(default)]`) with zero database schema changes.

---

## 2. Acceptance Verification

```powershell
$env:CARGO_TARGET_DIR='D:\harness-flow\target'; $env:CARGO_BUILD_JOBS='4'; $env:NEXTEST_TEST_THREADS='4'; $env:RUST_TEST_THREADS='2'
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS='-D warnings'; cargo doc --no-deps --workspace
cargo nextest run --workspace --profile ci
cargo run --bin nautilus-rust-harness -- --sync --verify --repo-root D:\harness-flow\.worktrees\wt75B-task
D:\harness-flow\harness-rust.cmd --verify --repo-root D:\harness-flow\.worktrees\wt75B-task
D:\harness-flow\harness-rust.cmd --verify-halt-gates --repo-root D:\harness-flow\.worktrees\wt75B-task
D:\harness-flow\harness-rust.cmd --dbtest-verify WT-75B --repo-root D:\harness-flow\.worktrees\wt75B-task
D:\harness-flow\harness-rust.cmd --audit-quality WT-75B --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --run-c3-review WT-75B --repo-root D:\harness-flow
D:\harness-flow\harness-rust.cmd --close-prepare WT-75B --repo-root D:\harness-flow
```
