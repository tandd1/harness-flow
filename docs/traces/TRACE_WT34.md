# TRACE_WT34 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- **D-01 (PostgreSQL `:5442` Composite Project Isolation — `RC-5`)**: Added `project_id VARCHAR(32) NOT NULL DEFAULT 'nautilus-rust-v2'` (checked in `('harness-flow', 'nautilus-rust-v2', 'shared')`) to `harness.worktree_cards`, `harness.defect_registry`, `harness.security_audit_events`, and `harness.otel_trace_summaries`; upgraded PK to `(project_id, wt_id)` and all 3 child FKs to `(project_id, wt_id) ON DELETE CASCADE`, with `project_id` exposed in view `harness.trace_registry` and migrated live on `:5442` inside an atomic transaction preserving all `24` `defect_registry` rows (`nautilus-rust-v2`) and `1` `otel_trace_summaries` row (`harness-flow` `WT-33`).
- **D-02 (Zero Parallel Flows — Unified Single `NRH` SSOT Path)**: Rejected adding detached manual CLI flags (`--record-merge`, `--export-trace-registry`) or updating redundant Python seeders; wired `WorktreeHarnessCardState` 7-column `SPEC_16` hydration (`epoch`, `topic`, `spec_path`, `plan_path`, `trace_path`, `rubric_score`, `decisions_count`), `harness.task_execution_ledger`, `harness.session_handovers`, `harness.defect_registry`, and `docs/traces/TRACE_REGISTRY.md` export directly into existing `NRH` lifecycle hooks (`--prepare-wt`, `finalize_worktree_closure_persistence` shared by `--pipeline` Pass 2 and `--complete-seal`, `export-ledger`, and `--sync` on root `main`).
- **D-03 (Post-Merge `merged_main_sha` Auto-Reconciliation — `RC-2`)**: Wired `reconcile_sealed_merged_cards_on_main` inside `if do_sync` guarded strictly to root `main`/`master` outside `.worktrees/` using `git merge-base --is-ancestor`, updating JSON, DB `:5442` (`worktree_cards` + `task_execution_ledger`), and `TRACE_REGISTRY.md` automatically during normal post-merge `--sync --verify` while keeping `--verify`-only CI completely read-only.
- **D-04 (Project-Aware `required_sql_objects` Provisioning)**: Updated `provision_worktree_contract_and_git_dir` to emit `harness.*` canonical SQL objects when `project_id == "harness-flow"` instead of hardcoding `utif_trade_snapshot` / `canonical_position_state`.

## [DEFECTS_AND_BUGS_FIXED]
- Fixed `provision_worktree_contract_and_git_dir` defaulting `harness-flow` DB worktrees to `nautilus-rust-v2` table names (`utif_trade_snapshot`, `canonical_position_state`), which previously blocked `--dbtest-verify` inside `D:\harness-flow`.
- Fixed initial `E0425` (nested helper placement) and `E0502` (borrow conflict in `--complete-seal`) plus `clippy::if-same-then-else` during `WT-34` development.
- Eliminated cross-repo overwrites in `harness.worktree_cards` (`WT-28`, `WT-29`, `WT-31..WT-34`) and fixed `NRH` DB upsert dropping `epoch`, `topic`, `spec_path`, `plan_path`, `trace_path`, `rubric_score`, and `decisions_count`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Batched targeted `rg` searches and bounded `read_file` slices (`<= 160` lines) across `D:\harness-flow` and `:5442` introspection queries.
- `cargo fmt --all -- --check`: PASS.
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS (`0` warnings).
- `cargo test --workspace`: PASS (`54 passed; 0 failed; 0 ignored`).

## [FRICTION_TAGS]
- `FRICTION_CROSS_REPO_SHARED_PK`: Shared `harness.worktree_cards` lacked `project_id`, causing `WT-28..WT-34` across `harness-flow` and `nautilus-rust-v2` to overwrite each other until migrated to `PRIMARY KEY (project_id, wt_id)`.
- `FRICTION_HARNESS_CONTRACT_SQL_DEFAULT`: Initial `--prepare-wt WT-34` generated `utif_trade_snapshot` in `task_contract.json`; resolved by updating `provision_worktree_contract_and_git_dir` and re-running `--prepare-wt WT-34 --force-contract`.

## [LESSON_CANDIDATES]
- `[ALL]` When two repositories share a governance PostgreSQL schema (`harness.*`), every primary/foreign key (`worktree_cards`, `defect_registry`, `security_audit_events`, `otel_trace_summaries`) must include `project_id` so `ON CONFLICT` upserts can never overwrite peer repository state.
- `[ALL]` Attach ledger/registry exports and post-merge SHA reconciliation inside existing `--complete-seal`, `export-ledger`, and `--sync` entrypoints rather than adding separate optional flags that operators skip.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-34
- Lifecycle: READY_FOR_AUDIT_AND_OWNER_SIGN
- SKIPPED: `cargo build --release --bin nautilus-rust-harness` (`NRH-1.4.7` release binary packaging) and post-release `D:\nautilus-rust-v2` backfill are intentionally skipped until Owner approves release build after `WT-34` seals and merges (`Red Line #1`).
- UNCHECKED: Runtime verification of packaged `NRH-1.4.7` syncing `WT-0..WT-40` inside `D:\nautilus-rust-v2` awaits release packaging authorization after `WT-34` merge.
- RISKS: PostgreSQL `:5442` live schema has already been migrated atomically to `PRIMARY KEY (project_id, wt_id)`; legacy binaries older than `WT-34` (`NRH-1.4.6`) that still execute `ON CONFLICT (wt_id)` will fail SQL upsert on `:5442` until `NRH-1.4.7` is packaged and pinned.
