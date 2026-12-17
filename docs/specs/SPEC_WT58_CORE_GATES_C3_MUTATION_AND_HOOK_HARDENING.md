---
wt_id: WT-58
risk_lane: high_risk
target_files:
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - crates/nautilus-rust-harness/src/learning_release.rs
  - crates/nautilus-rust-harness/src/telemetry_soak_gate.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - crates/nautilus-rust-harness/templates/c3_adversarial_prompt.md
  - .agents/hooks/post_tool_lint.ps1
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/specs/SPEC_WT58_CORE_GATES_C3_MUTATION_AND_HOOK_HARDENING.md
  - docs/plans/PLAN_WT58_CORE_GATES_C3_MUTATION_AND_HOOK_HARDENING.md
  - docs/traces/TRACE_WT58.md
---

# SPEC_WT58 — Core Gates, C3 Codex JSONL, Mutation Speed & Hook Hardening

- **Plan**: [`PLAN_WT58`](../plans/PLAN_WT58_CORE_GATES_C3_MUTATION_AND_HOOK_HARDENING.md) | Roadmap: `WT-58 (G-01..G-09)` -> `WT-58B (G-10 R1 Soak Gate)` -> `WT-59 (nautilus_engineering)` -> `NRH-2.0.0` (Owner-approved).
- **Budget**: `8` `.rs` files (6 prod + 2 test struct-literal updates) + `1` `.ps1` hook (`8 + 5` auto JSONs = `13 <= 15` Atomic Cap under `NRH-1.5.11`, zero waiver); `lifecycle.rs` prod lines `<= 2,495 / 2,500`; C3 bundle `< 120 KB` (`0%` truncation); zero new Cargo dependencies.

## 1. Requirements

- **R1 — C3 Codex Isolation, JSONL Parsing & Bundle Priority (`G-01`, `G-02`, `G-03`)**:
  1. `C3Provider::Codex.command_spec()` MUST emit `("codex", &["exec", "--ignore-user-config", "--ephemeral", "--json", "-s", "read-only", "-"], "codex-c3")`.
  2. `extract_c3_json_from_provider_output()` and `extract_provider_session_id()` MUST support Codex `--json` JSONL event streams line-by-line (extracting final assistant message payload and `thread_id`/`session_id`/`conversation_id`) while preserving existing single-JSON/envelope/fenced parsing.
  3. `build_clean_c3_context_bundle()` MUST: (a) insert all paths emitted into `SSOT_CONTEXT` into `already_inlined_rel` so zero files duplicate in `GIT_DIFF`; (b) allocate diff bytes via **priority-weighted tier water-fill** (`.rs` -> `tests/*.rs` -> `.sql` -> `.json`/`.toml` -> `.ps1`/`.yml`/`.yaml` -> `.agents/**/*.md` & `AGENTS.md` -> `docs/`) so code/SQL/TOML are never starved by Markdown.
  4. `is_required_c3_diff_path()` MUST include `.ps1`, `.yml`, and `.yaml` (parity with `.agents/hooks/stop_verify_gate.ps1`).

- **R2 — Cross-Model Family Enforcement on `high_risk` (`G-04`)**:
  1. Add `#[serde(default, skip_serializing_if = "is_false")] pub same_family_fallback_approved: bool` to `ReviewerAttestationReceiptV2` and matching `#[serde(skip_serializing_if = "is_false")]` field to `SignableReceiptV2` so historical V2 HMAC signatures remain 100% byte-identical while explicit overrides are cryptographically HMAC-bound.
  2. Add CLI flag `--allow-same-family-fallback` to `--run-c3-review` (wired into `C3ReviewOptions.allow_same_family_fallback`).
  3. Enforce `check_high_risk_cross_model_policy()` inside `audit_reviewer_attestation_gate_with_vault_root()`: when `high_risk` (`requires_reviewer == true`) and `!cross_model_family && !same_family_fallback_approved`, MUST fail closed with `[C3_SAME_FAMILY_FORBIDDEN_ON_HIGH_RISK]`.

- **R3 — Fast Isolated Mutation Gate & Receipt Scope Exemption (`G-05`, `G-06`)**:
  1. `build_cargo_mutants_invocation()` / `run_diff_mutation_gate_using_programs()` MUST pass `"--", "--lib"` to `cargo mutants` AND set per-invocation isolated `CARGO_TARGET_DIR = out_dir.join("target")` (cleaned up after parsing `outcomes.json`), eliminating shared `%TEMP%\harness-mutants-target` `.pdb` lock races and stale `CARGO_MANIFEST_DIR`.
  2. `universal_gates::is_permitted_system_artifact()` MUST exempt valid machine-generated governance/receipt JSONs when `allowed` matches `rel` and file parses as valid JSON:
     - `docs/reports/reviewer_attestation_*.json` (single filename under `docs/reports/`, no nested `/`)
     - `docs/reports/audit_findings_*.json` (single filename under `docs/reports/`, no nested `/`)
     - `docs/reports/defect_and_bug_registry.json`
     - `docs/architecture/living_atlas_status.json`
     - `docs/reports/living_architecture_snapshot_prev.json`
     - `docs/reports/migration_audit_summary.json`

- **R4 — Self-Repo Escalation Guard & Phantom Stop-Gate Fix (`G-07`, `G-08`, `G-09`)**:
  1. `learning_release::should_auto_escalate_harness_lesson()` MUST skip auto-escalating `[HARNESS_OS]` lesson candidates into `docs/traces/HARNESS_INBOX_ESCALATIONS.md` when `config.repo.is_harness_flow == true`.
  2. `.agents/hooks/post_tool_lint.ps1` `Record-SessionDirtyState` MUST ignore files outside `$RepoRoot` so `Temp/`/`scratch/` writes never poison `.harness/session_verify_state.json`.
  3. Add `telemetry_soak_gate::clear_session_verify_state` + `clear_session_verify_state_best_effort` and call it in `lifecycle.rs` on `--audit-quality` PASS and `--reconcile-main` (keeping `lifecycle.rs` prod lines `<= 2,495`).
  4. Post-merge `main` cleanup (Option 1 — Owner-approved): untrack `task_contract.json` on `main` via `git rm --cached task_contract.json` ONLY (NOT `.gitignore`d).

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS]

1. **Data Origin**: Verified via CodeGraph, Graphify (`4,292` nodes), direct source inspection, and `codex-cli 0.177.4 --help` (`RESOLVED`).
2. **Bounds & Units**: `C3_CLEAN_BUNDLE_MAX_BYTES = 122,880 B`; Atomic Cap `<= 15`; `lifecycle.rs` prod `<= 2,500`; mutation kill rate `>= 85%` core / `0` safety missed (`RESOLVED`).
3. **Failure Behavior (IF)**: Malformed Codex JSONL -> `Err([C3_MALFORMED_PROVIDER_JSON])`; same-family C3 on `high_risk` without `--allow-same-family-fallback` -> `BLOCKED ([C3_SAME_FAMILY_FORBIDDEN_ON_HIGH_RISK])`; corrupt exempt JSON or out-of-scope `allowed_paths` -> `false` (fail-closed) (`RESOLVED`).
4. **Auth / Risk Boundary**: `R1` Soak Gate deferred to `WT-58B` (Owner Option A); `task_contract.json` untracked on `main` only (Owner Option 1); `NRH-2.0.0` awaits Owner approval after `WT-59` (`RESOLVED`).
5. **Cross-Domain Parity**: `.ps1`/`.yml`/`.yaml` parity between `c3_evaluator.rs` and `stop_verify_gate.ps1`; backward-compatible V2 HMAC canonical bytes (`RESOLVED`).

## 3. Acceptance Criteria

1. **AC-WT58-01**: Unit tests prove Codex `command_spec()`, Codex JSONL payload + `thread_id` extraction, SSOT/GIT_DIFF zero-duplication, priority-weighted water-fill (`.rs` before `.md`), `.ps1/.yml/.yaml` in `is_required_c3_diff_path`, and `cross_model_family == false` fail-closed vs `--allow-same-family-fallback` HMAC-bound pass + historical V2 HMAC byte parity.
2. **AC-WT58-02**: Unit tests prove `build_cargo_mutants_invocation` passes `-- --lib` and isolated `out_dir/target`; `is_permitted_system_artifact` exempts all 6 valid JSON artifacts only when `allowed_paths` permits `docs/**` and rejects corrupt JSON or nested paths.
3. **AC-WT58-03**: Unit tests prove `is_harness_flow == true` skips auto-escalating `[HARNESS_OS]` lessons; `clear_session_verify_state` clears `.harness/session_verify_state.json`; `post_tool_lint.ps1` ignores out-of-repo paths.
4. **AC-WT58-04**: `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest`, `--sync --verify`, `cargo-mutants` (`>= 85%`, `0` safety missed), C3 (`0%` truncation, `APPROVED`), Remote CI 3/3 GREEN, `--close-prepare WT-58` `ACCEPTED`.
