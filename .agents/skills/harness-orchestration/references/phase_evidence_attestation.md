## Section: Source `ops-phase-evidence-attestation`

# Nautilus Phase Evidence Attestation (`ops-phase-evidence-attestation` v2.2.0)

Standardizes aerospace-grade, zero-drift acceptance evidence generation, independent Checker verification, and Antigravity IDE lifecycle hook enforcement (`PreToolUse` / `Stop`) in a **single canonical in-repo Python engine (`.agents/skills/ops-phase-evidence-attestation/scripts/verify_phase_evidence.py`)** so that **Maker** (Antigravity) and **Checker** (CloudHarness / Independent Verifier) share a 100% traceable, fail-closed chain of custody:

`Task Contract → Command Manifest → Read-Verified Instructions → Deterministic Execution (P0-B) → Computed Evidence Bundle (Point C) → Independent Verification (P0-A) → PreToolUse Gate (P0-C & Point B) → Phase Closure`

## Single True SSOT Architecture (`scripts/verify_phase_evidence.py` v2.2.0 — Point B)

The canonical source of truth is version-controlled in Git at `.agents/skills/ops-phase-evidence-attestation/scripts/verify_phase_evidence.py`:
- **Global Hook Dispatcher (`antigravity-evidence-hook.cmd`)**: Routes `--hook PreToolUse` and `--hook Stop` directly to the canonical in-repo script first, falling back to the global mirror only when outside the worktree.
- **Automated SHA-256 Drift Lock (`verify_skill_script_ssot_parity`)**: On every CLI and Hook invocation, compares the SHA-256 of `.agents/skills/ops-phase-evidence-attestation/scripts/verify_phase_evidence.py` with `C:\Users\daodu\.gemini\config\skills\ops-phase-evidence-attestation\scripts\verify_phase_evidence.py`. If the two hashes ever diverge, execution fails closed immediately with `SKILL_SCRIPT_DRIFT_BLOCKED`.

## Core Invariants Enforced (`v2.2.0`)

1. **P0-A — Strict Verifier Lock & Git-Ignored Guard Receipt Immutability (`evaluate_live_vs_receipt_strict`)**:
   - Rejects (`FAIL_CLOSED`, exit code `2`) if `task_id`, `phase_id`, `head_commit`, `gitnexus_last_commit`, `manifest_sha256`, or `contract_sha256` in the receipt do not match the live repository state.
   - Rejects (`FAIL_CLOSED`) if **any** command in `task_contract.json["verification_command_ids"]` is missing, has a non-zero `exit_code`, or fails to match the receipt's `exit_code`, `argv_sha256`, `stdout_sha256`, or `stderr_sha256`.
   - **Pre-Audit vs Post-Audit Cryptographic Snapshot Proof (`capture_full_audit_state_snapshot`)**: In `--read-only` mode, snapshots `HEAD`, `git status --porcelain -uall`, `.gitnexus/meta.json`, `command_manifest.yaml`, `task_contract.json`, the acceptance receipt, **and** git-ignored `reports/checklist_guard_receipt.json` + `reports/architecture_guard_receipt.json` **before** and **after** running all commands and self-tests, proving mathematically (`overall_snapshot_sha256` equality) that zero disk mutations occurred.

2. **P0-B — Deterministic Windows Python Subprocess Resolution (`resolve_deterministic_python_env`)**:
   - Explicitly verifies and binds `executable=str(venv_python)` (`D:\nautilus-v2\.venv\Scripts\python.exe`), `VIRTUAL_ENV`, `PYTHONPATH` (`D:\nautilus-v2\.venv\Lib\site-packages`), and `PYTHONDONTWRITEBYTECODE=1` while keeping `cmd_argv[0] == "python"` unchanged (preserving 100% `argv_sha256` compatibility with `command_manifest.yaml`).

3. **P0-C — Fail-Closed `PreToolUse` Closure Gate (`handle_pre_tool_use`)**:
   - Intercepts all 4 Harness entrypoints (`harness.cmd`, `harness.ps1`, `scripts/harness_pipeline.ps1`, `harness-cli.exe` / `nautilus-harness-runtime.exe`) and all task flag variants (`--task`, `-TaskId`, `-task`, `--task=`).
   - Dynamically discovers active worktrees via `toolCall.args.Cwd` and `git worktree list --porcelain`. If `matched_wt is None` for any closure command, fails closed immediately (`decision: "deny"`, `UNVERIFIABLE_TASK_OR_WORKTREE`).

4. **Point C — Computed, Non-Boilerplate `evidence_bundle` (`load_and_verify_instructions` & `compute_evidence_bundle`)**:
   - `instructions_loaded`: Only marks `read_verified: true` after opening, reading, decoding UTF-8, parsing structure, and computing SHA-256 of `AGENTS.md`, `task_contract.json`, `command_manifest.yaml`, `.gitnexus/meta.json`, and `SKILL.md`.
   - `checks`: Populated directly from live command execution and mandatory gate evaluations.
   - `decision`: Deterministically computed without any default `PASS` branch (`BLOCKED`, `NOT_VERIFIED`, `FAIL`, `PASS_WITH_DISCLOSED_WAIVERS` when `waived_count > 0`, or `PASS` only when `waived_count == 0` and all gates pass).
   - **8 Built-in Negative Self-Tests (`run_fail_closed_self_tests`)**: Verifies P0-A (tampered hash, wrong type), P0-B (isolated missing PyYAML, invalid interpreter), P0-C (tampered receipt, unknown task/direct binary), Point B (`SKILL_SCRIPT_DRIFT_BLOCKED`), and Point C (`BLOCKED`, `NOT_VERIFIED`, `FAIL`, `PASS_WITH_DISCLOSED_WAIVERS`, `PASS` decision matrix).

## One-Command Usage

### 1. Checker Read-Only Full Audit & Safety Case (0 Disk Writes, Works Directly in `cloud-harness` MCP `exec_run`)
```json
{
  "workspaceId": "ws_local_cw_JZ_7q0JJZDwsQ3G4vXHuMOKxKdVdV",
  "cwd": ".",
  "command": "python D:/nautilus-v2/.agents/skills/ops-phase-evidence-attestation/scripts/verify_phase_evidence.py --worktree D:/nautilus-v2/.worktrees/task-<TASK_ID> --root D:/nautilus-v2 --task <TASK_ID> --read-only"
}
```

### 2. Maker Evidence Receipt Generation (Inside Canonical Task Worktree Before Requesting Checker Review)
```powershell
python D:\nautilus-v2\.agents\skills\ops-phase-evidence-attestation\scripts\verify_phase_evidence.py `
  --worktree D:\nautilus-v2\.worktrees\task-<TASK_ID> `
  --root D:\nautilus-v2 `
  --task <TASK_ID>
```

---
