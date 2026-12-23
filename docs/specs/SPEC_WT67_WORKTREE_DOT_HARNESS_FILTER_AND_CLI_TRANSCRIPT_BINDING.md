---
id: SPEC_WT67_WORKTREE_DOT_HARNESS_FILTER_AND_CLI_TRANSCRIPT_BINDING
module: nautilus_rust_harness
pillar: P2_DOMAIN_MODELS_AND_STATE_MACHINES, P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-67
status: READY_FOR_WT67
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/git_worktree.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - docs/specs/SPEC_WT67_WORKTREE_DOT_HARNESS_FILTER_AND_CLI_TRANSCRIPT_BINDING.md
  - docs/plans/PLAN_WT67_WORKTREE_DOT_HARNESS_FILTER_AND_CLI_TRANSCRIPT_BINDING.md
created_at: 2026-12-23
updated_at: 2026-12-23
commit_binding: df8c105
---

# SPEC_WT67 — Untracked `.harness/` Filter in `list_dirty_non_receipt_files` & Antigravity CLI Transcript Binding (`NRH-2.0.4`)

- **1:1 Implementation Plan**: [`PLAN_WT67_WORKTREE_DOT_HARNESS_FILTER_AND_CLI_TRANSCRIPT_BINDING.md`](../plans/PLAN_WT67_WORKTREE_DOT_HARNESS_FILTER_AND_CLI_TRANSCRIPT_BINDING.md)
- **Baseline**: `D:\harness-flow` `main` (`df8c105`, `NRH-2.0.3`), targeting patch release **`NRH-2.0.4`**.
- **Atomic Scope**: `3` Rust source files + `2` SPEC/PLAN docs (`5 <= 10` governed files, `0` waivers, `0` new external crates, `0` pre-existing test mutations).

---

## 1. Empirical Root Causes Observed in `WT-69` (Machine-Verified)

1. **`R1` — Untracked `.harness/` False `DIRTY_WORKTREE` Gate Failure (`git_worktree.rs`)**:
   - During `--close-prepare WT-69` on `D:\nautilus-rust-v2`, `assert_worktree_ready_for_gate` invoked `list_dirty_non_receipt_files`, which only filtered `is_ephemeral_harness_receipt_path(path_part)` and did **not** call `is_untracked_ephemeral_harness_artifact(path_part, is_untracked)` (even though `universal_gates.rs:605` already uses it).
   - **Impact**: Any untracked `.harness/session_verify_state.json` or `.harness/mutation_cache_*.json` triggered `[GATE_BLOCKED: DIRTY_WORKTREE]`, forcing manual `.git/info/exclude` workarounds.
2. **`R2` — `DEGRADED: TRANSCRIPT_UNBOUND` Under Antigravity CLI (`telemetry_soak_gate.rs`, `learning_release.rs`)**:
   - During `--audit-quality WT-69` and `--close-prepare WT-69` inside Antigravity CLI (`agy`), `WatchdogCognitiveReport` reported `verdict = "DEGRADED: TRANSCRIPT_UNBOUND"` (`transcript_path = "NONE_DETECTED"`).
   - **Root Cause**:
     - `resolve_active_conversation_id` (`telemetry_soak_gate.rs:480`) checked `HARNESS_CONVERSATION_ID` and session files (`.harness/session_verify_state.json`, `task_contract.json`), but never fell back to Antigravity's native runtime env vars (`ANTIGRAVITY_CONVERSATION_ID`, `ANTIGRAVITY_ROOT_CONVERSATION_ID`).
     - `find_session_transcript` (`learning_release.rs:196`) checked `%USERPROFILE%\.gemini\antigravity-cli\brain` and `%APPDATA%\antigravity-cli\brain`, but did not check `ANTIGRAVITY_APP_DATA_DIR/brain` (the authoritative app data path exported by Antigravity CLI/IDE) or `%USERPROFILE%\.gemini\antigravity\brain` fallback.

---

## 2. Requirements & Physical Bounds (`L1_AST` .. `L5_FAIL_CLOSED`)

1. **`REQ-WT67-01` (`crates/nautilus-rust-harness/src/git_worktree.rs`)**:
   - `list_dirty_non_receipt_files` MUST inspect each raw `git status --porcelain --untracked-files=all` line before trimming (`let is_untracked = l.starts_with("??");`), extract `path_part`, and exclude the line only when `is_ephemeral_harness_receipt_path(path_part) || is_untracked_ephemeral_harness_artifact(path_part, is_untracked)`.
   - Tracked/modified `.harness/**` files (`is_untracked == false`) and any untracked non-harness files MUST remain fail-closed (`L5_FAIL_CLOSED`).
2. **`REQ-WT67-02` (`crates/nautilus-rust-harness/src/telemetry_soak_gate.rs`)**:
   - `resolve_active_conversation_id(r, m)` MUST resolve with strict precedence:
     1. `HARNESS_CONVERSATION_ID` env override (if non-empty and not in blocklist `cli-direct`/`maker-unspecified`/`unknown`),
     2. `resolve_cid_from_files(r, m)` (preserving pre-existing unit test contract `Red Line #2`),
     3. `ANTIGRAVITY_CONVERSATION_ID` then `ANTIGRAVITY_ROOT_CONVERSATION_ID` (filtered via `clean_cid`).
3. **`REQ-WT67-03` (`crates/nautilus-rust-harness/src/learning_release.rs`)**:
   - `find_session_transcript(conversation_id)` MUST preserve all existing fail-closed path-traversal / `:` / `cli-direct` guards and check candidate brain bases in order:
     1. `ANTIGRAVITY_APP_DATA_DIR/brain` (if env var is set and non-empty),
     2. `%USERPROFILE%/.gemini/antigravity-cli/brain`,
     3. `%USERPROFILE%/.gemini/antigravity/brain`,
     4. `%APPDATA%/antigravity-cli/brain`.

---

## 3. Acceptance Criteria

- **`AC-WT67-01`**: Unit test in `git_worktree.rs` proves `list_dirty_non_receipt_files` ignores untracked `.harness/session_verify_state.json`, still reports untracked non-harness files, and still reports tracked modified `.harness/session_verify_state.json`.
- **`AC-WT67-02`**: Unit tests in `telemetry_soak_gate.rs` / `learning_release.rs` prove `resolve_active_conversation_id` respects `HARNESS_CONVERSATION_ID > session files > ANTIGRAVITY_CONVERSATION_ID > ANTIGRAVITY_ROOT_CONVERSATION_ID` and `find_session_transcript` resolves `ANTIGRAVITY_APP_DATA_DIR/brain/<cid>/.system_generated/logs/transcript.jsonl` while rejecting traversal inputs.
- **`AC-WT67-03`**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --no-fail-fast`, `--sync --verify`, `--verify-lint-ssot`, `--audit-quality WT-67`, and C3 review all PASS (`0` pre-existing assertions modified).

---

## 4. `[ASSUMPTIONS_AND_OPEN_QUESTIONS]`

| Axis | Fixed Declaration | Status |
| :--- | :--- | :---: |
| **1. Origin** | Owner-authorized `NRH-2.0.4` backlog from `WT-69` closeout evidence (`git_worktree.rs:121`, `telemetry_soak_gate.rs:480`, `learning_release.rs:196`). | `RESOLVED` |
| **2. Units & Bounds** | Strictly `3` Rust files (`5` total with SPEC/PLAN `<= 10`); `0` new external crates; `0` pre-existing test mutations (`Red Line #2`). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Tracked `.harness/` edits fail closed; malformed/traversal `conversation_id` returns `None`; missing `transcript.jsonl` still degrades safely to `TRANSCRIPT_UNBOUND` rather than fabricating metrics. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `high_risk` Harness lane (`crates/nautilus-rust-harness/**`); `0` secret exposure; `NRH-2.0.4` release packaging (`--build-release-binary`) remains strictly Owner-authorized (`Red Line #1`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Eliminates manual `.git/info/exclude` workarounds and `DEGRADED: TRANSCRIPT_UNBOUND` across all downstream repos (`D:\nautilus-rust-v2`) running under Antigravity CLI/IDE. | `RESOLVED` |
