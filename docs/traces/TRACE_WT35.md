# TRACE_WT35 — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- `D-01`: Removed 4 fully-merged stale worktrees (`wt31`..`wt34`) after verifying `ahead_of_main=0` and zero content diff against `main`.
- `D-02`: Enabled `harness-flow` self-audit inside `crates/nautilus-rust-harness/src/main.rs` (`verify_workspace_directory_and_file_placement`, `audit_context_and_skill_taxonomy`, `audit_code_hygiene_and_safety_boundaries`) using dynamic `repo_root` links and auto-discovered crates instead of forcing `nautilus-rust-v2`'s 5-root-folder and 7-trading-crate layout.
- `D-03`: Replaced N sequential `docker exec psql` spawns in `save_worktree_states` with a single atomic stdin-piped SQL transaction (`execute_harness_sql_batch` + `build_batch_sync_worktree_cards_sql` + `sync_worktree_cards_batch_to_db`), preserving `sync_worktree_card_to_db` for backward compatibility.
- `D-04`: Added Fail-Closed Independent Reviewer / C3 Arbiter attestation gate (`ReviewerAttestationReceipt`, `validate_reviewer_attestation_receipt`, `audit_reviewer_attestation_gate`) wired into both `execute_pipeline_ssot` (Pass 1) and `--close-prepare` for `high_risk` lanes.
- `D-05`: Hardened `.agents/hooks/pre_tool_guard.ps1` (dynamic `$ManagedRoots` from `rust_runtime_registry.json` + `Edits[].Replacement` extraction) and `.agents/hooks/post_tool_lint.ps1` (`-AntigravityJson` fast `.rs`/`.ps1`/`.json` lint), wired `post-tool-lint-guard` into `.cloud-harness/hooks.json`, updated `CLAUDE.md` & `README.md`, trimmed 4 editable Always-On rules, and offloaded 5 oversized `SKILL.md` files into `references/*.md` (`13/13` skills `<= 150` lines).
- `D-06`: With explicit Owner authorization (`Red Line #2`), isolated `test_living_atlas_and_dossiers_file_size_limits` to inspect `Path::new(".")` rather than cross-reading `D:\nautilus-rust-v2`.

## [DEFECTS_AND_BUGS_FIXED]
- `BUG-01`: `audit_context_and_skill_taxonomy` previously hardcoded `file:///D:/nautilus-rust-v2/` links and 7 trading crates, while `main()` blindly bypassed self-audit for `project_id == "harness-flow"`. Fixed with dynamic `repo_root` URLs and project-aware crate discovery.
- `BUG-02`: `save_worktree_states` spawned N sequential `docker exec psql` processes (~115s for 35 cards). Fixed by batching all upserts into one `BEGIN..COMMIT` stdin pipe transaction.
- `BUG-03`: `pre_tool_guard.ps1` ignored `edit_file(Edits=[...])`, causing `Test-ZeroSecrets` to scan entire files on disk. Fixed by collecting `Edits[].Replacement` fragments and verified with smoke test (`{"decision":"allow"}`).
- `BUG-04`: `test_living_atlas_and_dossiers_file_size_limits` coupled `harness-flow` CI to external `D:\nautilus-rust-v2\docs\architecture\dossiers\MODULE_A_DATA_PLANE_DOSSIER.md` (`50,836 > 45,000` bytes). Isolated to current repo with Owner approval (`55/55` unit tests PASS).

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Batch reads `<= 800` lines; targeted `Select-String` symbol discovery before editing `11,609`-line `main.rs`.
- Trimmed 4 editable `.agents/rules/*.md` + 5 oversized skills (`13/13 <= 150` lines); Always-On tokens dropped from `~17,871` -> `~11,981` (drops to `~5,725 / 8,000` once Owner applies the 2 immutable drafts `AGENTS.md` + `ssot-and-atlas-governance.md`).
- Verification: `cargo fmt --check` (`exit 0`), `cargo clippy --all-targets -- -D warnings` (`exit 0`), `cargo test` (`55/55` PASS), PowerShell AST parse (`0` errors on both hooks), JSON validation (`hooks.json` valid), and functional hook smoke tests (`allow` / `exit 0`).

## [FRICTION_TAGS]
- `IMMUTABLE_ROOT_BOUNDARY`: Root `AGENTS.md` and `.agents/rules/ssot-and-atlas-governance.md` require Owner execution of `apply_owner_immutable.ps1` (safeguard respected; zero hook bypass).
- `RED_LINE_2_CROSS_REPO_TEST`: `test_living_atlas_and_dossiers_file_size_limits` halted and resolved cleanly after explicit Owner choice.

## [LESSON_CANDIDATES]
- `LC-01`: Always batch multi-row PostgreSQL SSOT syncs over a single `psql` stdin transaction (`BEGIN..COMMIT`) instead of spawning per-row `docker exec` processes.
- `LC-02`: Harness self-audit must parameterize repo-specific invariants while enforcing universal invariants (Always-On token ceiling, 6 `docs/` folders, skill line limits) everywhere.
- `LC-03`: Unit tests inside `D:\harness-flow` must never hardcode absolute paths into sibling repositories (`D:\nautilus-rust-v2`), or sibling doc growth breaks Harness CI.

## [ACCOUNTABILITY_FOOTER]
- SKIPPED: No `cargo build --release` or `NRH-*` release packaging (Red Line #1); no agent bypass of `IMMUTABLE_ROOT_BOUNDARY`.
- UNCHECKED: Final `WT-35` `--verify` PASS (`< 8,000` tokens) pending Owner execution of `apply_owner_immutable.ps1` to write the 2 immutable files on disk.
- RISKS: `high_risk` closeout requires Owner immutable update + independent reviewer attestation (if enforced by active `NRH-1.4.7` or newly promoted binary).
