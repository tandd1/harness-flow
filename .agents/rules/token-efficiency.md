# Token & Execution Efficiency Policy (`token-efficiency.md`)

This rule enforces strict token, turn-budget, and model-tier efficiency across all Antigravity v2 sessions and Harness OS workflows in `nautilus-v2`.

## 1. Subagent Model Pinning (No Unintended Heavy Inheritance)

- **`invoke_subagent` Default Override**: Because `invoke_subagent` defaults to `Model: "inherit"`, invoking a subagent while the parent session is set to a heavy reasoning model (`Gemini 4 Argon (High)`, `Claude Opus`) causes every subagent turn to bill at the highest tier.
- **Mandatory Pinning**:
  - **Discovery / Research / Log Triage (`C1`)**: MUST explicitly pass `Model: "flash"` (or `Model: "flash_lite"`).
  - **Bounded Worker Implementation (`C2`)**: MUST explicitly pass `Model: "flash"` when specifications and `allowed_paths` are already locked in `SPEC.md` and `task_contract.json`.
  - **Independent Code Arbiter (`C3`)**: Uses `Model: "pro"` (or `Model: "flash"` for $R_1$ single-agent checks) under a strict **$\le 3$ Turn Budget**.
- Never leave `Model` omitted or set to `"inherit"` unless the User explicitly requests the subagent to use the parent model.

## 2. C3 Arbiter Turn Budget ($\le 3$ LLM Turns)

When spawned in Phase 4 of `ops-harness-orchestrate`, the C3 Arbiter MUST complete its audit within **at most 3 LLM turns**:
1. **Turn 1 (Parallel Evidence Read)**: Call `read_file` on `SPEC.md` and `task_contract.json` in parallel alongside a single `run_command` executing `git diff main...HEAD` (or `git status --short; git diff HEAD~1..HEAD`) inside the task worktree. Do NOT read files one-by-one across dozens of turns.
2. **Turn 2 (Verdict Return)**: Evaluate `AC-01`..`AC-N`, `GAP-08`, Zero Secrets, and write-set boundaries from the consolidated diff, and immediately return `STATUS: APPROVED` or `STATUS: REJECTED` with concise findings.

## 3. Parallel & Structural File Reading (Anti-Slicing + Large Data/Schema Guard)

- **Parallel Tool Calls**: Whenever inspecting multiple files (`SPEC.md`, `task_contract.json`, `command_manifest.yaml`, source files, test files), invoke multiple `read_file` calls **in a single turn** rather than sequentially across separate turns.
- **Full-Window Code Reads**: For normal source code (`.rs`, `.py`, `.toml`), `read_file` supports up to 800 lines per call. Never read code in small 50–100 line increments across multiple turns when a single 400–800 line read covers the target module or class.
- **Large Data/Schema/Doc Guard (`.sql`, `.json`, `.jsonl`, `.yaml`, `.csv`, `.lock` > 16 KB)**:
  - NEVER read entire large `.sql`, `.json`, or `.yaml` files (>250 lines, or >150 lines when Context $\ge 60\%$) directly into the Main Context (enforced by `context-meter-and-file-guard` in `~/.gemini/config/hooks.json`).
  - Use structural skeleton queries (`Select-String -Pattern "^CREATE (TABLE|VIEW)"` for SQL, top-level keys/`[0]` sample for JSON, or `^#{1,3} ` headings for Markdown), pass bounded `StartLine`/`EndLine` ($\le 150$ lines), or delegate broad file scans to `invoke_subagent(TypeName="research", Model="flash")`.
- **Live Database Inspection & Anti-Freeze Guard (Metadata-Only)**:
  - NEVER execute unconstrained full-table queries (`SELECT *` without narrow `WHERE` or `LIMIT <= 5`) against live DBs (Postgres, Timescale, SQLite).
  - When inspecting databases, ONLY query schema delta/metadata (`information_schema.columns`, `information_schema.table_constraints`, `pg_catalog`, `PRAGMA table_info`) or take minimal samples (`LIMIT <= 5`) with a strict `statement_timeout <= 3s` to prevent process hangs, lock contention, and context explosions.
- **CodeGraph First**: Use `codegraph_explore` to retrieve symbol definitions and call paths in one call instead of iterative `grep` + `read_file` chains.

## 4. Command Batching & Pipeline-First Execution

Each `run_command` call costs one full LLM turn (re-sending the entire conversation context).
- **Batch Phase 3 Verification**: Combine `pytest`, `orchestrator_guard.py --run-layer1-checks`, `verify_candidate_diff.py`, and `architecture_guard.py --verify` into **a single batched PowerShell `run_command`** instead of 4–5 separate turns.
- **Batch Phase 5 Receipts & Attestation**: Combine `orchestrator_guard.py --generate-receipt`, `--verify-receipt`, `git add/commit`, and `verify_phase_evidence.py` into **1–2 batched commands**.
- **Pipeline-First**: Always execute `.\harness.cmd pipeline -TaskId <TASK_ID>` instead of running `doctor`, `prepare`, `cycle`, and `close --action prepare` as separate interactive turns.

## 5. Zero-Poll & Phase-Boundary Context Compaction (`/compact`)

- **Zero-Poll Enforcement**: Never call `manage_task(status)`, `manage_subagents(list)`, or short `schedule` timers in a loop to wait for a command or subagent. End the turn immediately and rely on reactive wakeup.
- **Mandatory Checkpoint Prompt**:
  - Immediately after locking a Specification (`SPEC.md`) and before starting Sub-Gate 1 (Implementation), or
  - Immediately after completing a Work Package (`Pass 2 Complete`) or exceeding ~150 conversation steps:
  The Agent MUST append a concise reminder at the end of its response:
  > 💡 **Quota Checkpoint**: Hãy chạy `/compact` (hoặc mở luồng chat mới) và chuyển Model về `Flash` / `Argon (Medium)` trước khi bắt đầu bước Implementation tiếp theo để tránh phình context $O(N^2)$.

## 6. Shell, Worktree & Guardrail Execution Rules (Anti-Friction Protocol)

1. **Service Port & Credentials SSOT**:
   - Control Plane PostgreSQL: strictly port `:5442`, user `nautilus_user`, db `nautilus_trading_v2_clean`, pass from `POSTGRES_PASSWORD` env or Docker hash `c0361d009a2fdffba625312e825f304d`. Cấm tuyệt đối thử cổng `5432` hoặc default user `postgres`.
   - Data Plane TimescaleDB: strictly port `:5443`, user `nautilus_user`, db `nautilus_timescale`.
   - Redis: strictly port `:6389`.
2. **Anti-Hook-Rejection Heuristics**:
   - Cấm `except: pass` (bắt buộc `except Exception as exc: logger.warning(...)` hoặc `raise`).
   - Cấm biến 1 ký tự (`l`, `c`, `i`...) ở phạm vi module/comprehension vi phạm ruff/flake8.
   - Bắt buộc chạy `uv run ruff check <files>` trước khi commit.
3. **Living Doct Link-Preservation**:
   - Khi dọn dẹp hoặc xóa file JSON/tài liệu tham khảo, PHẢI kiểm tra các liên kết markdown trong living atlas/docts. Chuyển link sang dạng code literal backtick (ví dụ `` `docs/specs/...` ``) thay vì để markdown link trỏ vào file đã xóa (`[Link](file.md)`), chống đứt gãy Living Architecture Doct.
4. **Scratch Script First (No Complex Inline Scripts in PowerShell)**:
   - Cấm nhúng inline script phức tạp qua `powershell -Command "python -c '...'"` trên Windows (gây `SyntaxError: unterminated string literal`, quote truncation và `ParameterBindingException`).
   - 100% logic script nhiều dòng phải ghi thành file sạch trong `<artifact-dir>/scratch/*.py` rồi gọi trực tiếp `python <path>`.
5. **Monolithic File Read Prohibition**:
   - Cấm đọc lặp lại toàn văn các file lớn > 500 dòng nhiều lần trong phiên. Bắt buộc dùng `codegraph explore`, `Select-String`, hoặc truyền `StartLine`/`EndLine` cụ thể.
6. **Worktree-First Mutation Boundary**:
   - NEVER call `edit_file` or `write_file` on production source files while on `main`. Verify `git branch --show-current` is on a dedicated worktree branch before making code edits.
7. **Read-Before-Call (Zero Blind Introspection)**:
   - NEVER guess internal function/method names in `scripts/` or `harness/src/` via `python -c "import ...; inspect.getsource(...)"`. Always use `read_file` or `codegraph_explore` first.
8. **Pre-Commit 1-Turn Quality Triad**:
   - Before committing candidate code or invoking `.\harness.cmd pipeline -TaskId <TASK_ID>`, execute the 3 mandatory static gates in a single batched command:
     ```powershell
     python -m ruff check --fix <modified_files> ; python scripts/checklist_guard.py --base main ; python scripts/architecture_guard.py --verify
     ```

## 7. Endless Loop & Handoff Circuit Breaker (Leak 5 Elimination)

- **Hard-Capped Handoff Budget ($\le 2$ Handoffs)**:
  - An Orchestrator and Worker/Arbiter or pair of collaborating subagents must NOT exchange critique/re-attempt handoffs more than **2 times** for the same failure signature.
  - If a discrepancy or disagreement is not resolved after 2 rounds with new machine evidence (`pytest`, `architecture_guard.py`), STOP immediately and report:
    `AMBIGUOUS_PEER_CONFLICT: Handoff limit (2 rounds) reached without machine evidence convergence.`
  - Hand over directly to Human Owner for arbitration. Never enter indefinite rhetorical debates.


