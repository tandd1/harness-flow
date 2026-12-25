# TRACE_WT74A — Worktree Execution Trace & Verification Receipt

## [DECISIONS]
- Scoped `WT-74A` exclusively to GHA Mutation Matrix Sharding, Per-File CI Cache, Docs/Attestation Fast-Skip, and Learning Loop Telemetry (`3` Rust files + `harness/tools.toml` + `.github/workflows/harness_flow_mutation_offload.yml`), preserving `WT-74` (`WP-74.1..74.5`) untouched for `SPEC_PLAN_UNIFIED_LIVING_SSOT.md`.
- Verified `cargo-mutants 27.1.0` uses 0-indexed `--shard k/N` (`0 <= k < N`) with `--sharding round-robin`, and pinned verified 40-hex commit SHAs (`> 14` days cooldown) for `actions/download-artifact@v4` and `actions/cache@v4`.

## [DEFECTS_AND_BUGS_FIXED]
- Fixed `MutationInvocationOptions` missing `shard: None` at `mutation_freeze_gate.rs:2186` and 6 `clippy -D warnings` pedantic lints (`redundant_clone`, `manual_let_else`, `type_complexity`, `if_same_then_else`).
- Local pre-push mutation sanity check on `harness-core-pure` caught 10 provenance `||`-chain survivors in `merge_mutation_shard_receipts` (`lines 429..446`); added per-field single-tamper killers covering all 12 provenance invariants before pushing to GitHub Actions.
- Caught real-boundary `is_shared_crate_root_module` fail-closed invalidation in `test_wt74a_matrix_sharding_cache_fast_skip_and_telemetry` (modifying `lib.rs` conservatively invalidates sibling modules); updated the new test to use independent non-root modules `alpha.rs`/`beta.rs`.
- Live GHA 6-shard E2E Run #1 (`#51789009427`, commit `40c126c`) verified `plan` (1m 19s, 192 mutants -> 6 shards) and all 6 parallel `mutate-shard` jobs (0 missed across `mutation_offload_gate.rs` and `mutation_freeze_gate.rs`), and exposed 3 exact defects fixed immediately before Run #2:
  1. `merge-receipt` job lacked `Install Fast LLD Linker (Ubuntu)` despite global `RUSTFLAGS=-C link-arg=-fuse-ld=lld` -> added `lld` install step.
  2. `crates/harness-core-pure/src/mutation_offload.rs:387` (`shard_total == 0 || shard_total > MAX_MUTATION_SHARDS`) had 3 surviving safety-branch mutants (`&&`, `==`, `>=`) -> added exact boundary killers (`0`, `MAX`, `MAX + 1`) in `test_wt74a_shard_planner_and_merger_invariants`.
  3. `run_ci_diff_mutation_eval` Pass-2 in sharded mode passed coarse `file:line:` `--re` with `shard: None`, causing cross-shard mutant re-testing (duplicating line 387 across shards 0/2/4, triggering an unfiltered 3rd pass on shard 3 at `19m 23s`, and leaving conservative `missed > 0` in `per_file_counts`) -> added `build_exact_missed_mutants_regex` / `read_exact_missed_mutants_regex_from_out_dir` reading Pass-1 `mutants.out/missed.txt` verbatim `^...$` anchors so sharded Pass-2 re-tests strictly 1-to-1 ONLY that shard's missed mutants with zero cross-shard overlap.
- Live GHA 6-shard E2E Run #2 (`#51793085659`, commit `36e2652`): `Canary CI` (`#51793085607`) passed 3/3 jobs; `Plan` passed in `55s`; ALL 6 parallel `mutate-shard` jobs (`0/6..5/6`) passed in `9m56s–12m22s` (slowest shard `685s` vs `60m` local = ~5x wall-clock speedup); merging all 6 real GHA shard receipts proved `182/189` (`96.3%`) kill rate with `0` `safety_branch_missed` (`100%` killed on `mutation_offload.rs` and `mutation_freeze_gate.rs`). Only the final `merge-receipt` job was blocked by GitHub private-repo monthly free-tier minutes quota, so Owner selected local audit closure.
- Local Pass-1 mutation audit (`task-5868`) hit `MUTATION_PASS2_BUDGET_EXCEEDED` (35 missed > 30 cap in `mutation_offload_gate.rs`); added `test_wt74a_pass1_local_mutation_killers` covering `raw_counts_to_shard_map`, `assemble_incremental_diff`, `applicable == false`, and every per-field checkout/cache tamper guard so Pass-1 alone kills >95% without Pass-2, and logged all defects via `--log-defect WT-74A`.
- C3 Arbiter V2 Round #1 (`codex-c3`) flagged 1 legitimate P1 (`mutation_offload_gate.rs:635`): ancestor fast-skip fell back to `"main"` when `resolve_git_branch_base` returned `None`. Fixed fail-closed by stopping ancestor lookup immediately (refusing `"main"` substitution) and reporting `git branch merge-base unresolved` on the blocked `MUTATION_OFFLOAD_RUN_MISSING` finding, with an orphan-branch regression test in `test_wt74a_pass1_local_mutation_killers`.
- C3 Arbiter V2 Round #2 (`codex-c3`) flagged 2 linked P1 findings (`mutation_offload.rs:486` & `:1380`): `merge_mutation_shard_receipts` used `per_file_counts` keys only for overlap detection without verifying per-file count conservation, rejecting out-of-scope live paths, or requiring `live ∪ cached == touched_rs`. Enforced all three conservation/partition invariants fail-closed in `merge_mutation_shard_receipts`, seeded `active_files` entries in `emit_mutation_shard_receipt`, and added adversarial tests for omitted `per_file_counts`, single-field count tampering (`caught`/`timeout`/`missed`/`unviable`), out-of-scope live files, and incomplete coverage.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Reused existing `ast_policy_gate` (`compute_workspace_env_fingerprint_sha256`, `load_per_file_mutation_cache`, `save_per_file_mutation_cache`, `extract_per_file_counts_from_mutants_out`) and `harness_core_pure::policy_graduation` (`select_reusable_per_file_entries`, `split_unified_diff_by_file`) with zero duplicate structs (Ponytail Ladder Rung 2).
- Preserved T7 headroom cleanly: `universal_gates.rs` untouched (`2,500/2,500`), `learning_loop_engine.rs` untouched (`2,490/2,500`), `mutation_freeze_gate.rs` `2,477/2,500`, `mutation_offload_gate.rs` `2,086/2,500` prod lines.
- Local verification: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo doc --no-deps --workspace` (`RUSTDOCFLAGS=-D warnings`), `cargo nextest` (`206/206` PASS), `--verify-supply-chain --offline` (`0` new crates, `30` GHA refs pinned), `--sync --verify` (`239/239` links), `--verify-halt-gates` PASS.

## [FRICTION_TAGS]
- `MUTATION_PROVENANCE_OR_CHAIN_SURVIVORS`: Caught early via local `harness-core-pure` mutation pre-check before GHA push.

## [LESSON_CANDIDATES]
- Running a 5-minute local `cargo mutants` check strictly on pure zero-I/O `harness-core-pure` before pushing heavy multi-crate diffs catches `||`-chain provenance survivors on Round #1 without waiting for a full workspace CI cycle.

## [ACCOUNTABILITY_FOOTER]
- Worktree: WT-74A
- Lifecycle: IMPLEMENTED_VERIFYING_GHA_E2E
- SKIPPED: `--build-release-binary` deferred to Owner terminal after `WT-74A` seals (`Red Line #1`).
- UNCHECKED: Pending live GitHub Actions 6-shard matrix E2E run, `--audit-quality WT-74A` with `HARNESS_MUTATION_OFFLOAD=github_actions`, C3 cross-model review, and live attestation fast-skip proof.
- RISKS: First live run of the 3-job matrix workflow (`plan -> mutate-shard -> merge-receipt`) requires verifying artifact download/merge parity and wall-clock speedup on `ubuntu-latest`.
