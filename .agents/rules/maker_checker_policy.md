# Maker – Checker Role Separation Policy (Antigravity + CloudHarness)

## 1. Principles & Division of Labor
This project enforces a strict **Maker – Checker** architecture between Antigravity and CloudHarness MCP:
- **Maker (Antigravity v2)**: The sole code crafter and implementation specialist.
- **Checker (CloudHarness MCP)**: The independent auditor, AST analyzer, spec builder, and sandbox verifier.

## 2. CloudHarness MCP Tool Restrictions (Read & Audit Only)
When Antigravity invokes `cloud-harness` MCP tools, it must strictly observe tool-level boundaries:

### Permitted CloudHarness Tools:
- **Pre-Implementation & AST Discovery**:
  - `symbols_search`: Look up class, function, struct definitions across the codebase.
  - `symbols_references`: Locate all direct callers, usages, and downstream consumers of a symbol.
  - `grep_search`: Fast regex/text scanning.
  - `files_read`, `files_list`: Read-only inspection of source files.
- **Verification & Testing**:
  - `git_status`, `git_diff`: Inspect change diffs and blast radius against the Task Contract.
  - `exec_run`: Execute test suites (`pytest`, `cargo test`), linters, and `architecture_guard.py --verify`.

### Strictly Prohibited CloudHarness Tools (Zero Mutation):
- `files_write`, `files_write_batch`, `files_apply_patch`, `files_delete`, `files_move`.
- CloudHarness must **NEVER** modify, overwrite, or delete project files. All code edits are exclusively performed by Antigravity.

## 3. Antigravity Coding Invariants (The Maker)
- Antigravity uses its native file editing tools (`replace_file_content`, `write_to_file`) to apply changes.
- **No Self-Grading**: Antigravity must never declare a task passed based on internal reasoning alone. It must receive explicit verification output (exit code 0, test counts) from the Checker.
- If CloudHarness verification fails, Antigravity reviews the failure output, patches the code, and requests a re-verification.

## 4. Canonical 4-Step Maker – Checker Cycle
```text
Step 1: CloudHarness scans symbols & dependencies -> Establishes Spec & Allowed Paths
Step 2: Antigravity writes code adhering to Spec
Step 3: CloudHarness runs verification tests & audits diff blast-radius
Step 4: Once verified (Exit code 0), Antigravity summarizes evidence for Owner review
```

## 5. Independent C3 Arbiter Review (Zero-Collusion Review)
- In addition to CloudHarness tool checks, every implementation diff ($R_1$/$R_2$) must pass through an independent C3 Arbiter subagent.
- The C3 Arbiter is initialized with a completely clean context, evaluating only `SPEC.md`, `task_contract.json`, and `git diff`.
- It verifies that all requirements are met, zero orphan symbols or test seams are added, and the Floor-Raising Invariant has been respected.
- Output is crystallized into `reports/<TASK_ID>/orchestration_receipt.json`.

## 6. Interactive Halt Gate & The 4 Red Lines (Zero Silent Self-Healing)

To preserve token budget, context hygiene, and architectural integrity, the Maker (Antigravity) is strictly prohibited from silent trial-and-error loops ("silent self-healing"). When reaching any of the 4 Red Lines below, the Maker MUST halt and invoke `ask_question` or terminate the turn to consult the Owner, attaching a standardized **Friction Log**:

### The 4 Red Lines:
1. **Scope Expansion**:
   - *Forbidden*: Silently running `cargo build --release`, packaging release binaries (`NRH-*`), or touching files outside `task_contract.json.allowed_paths`.
   - *Mandatory*: STOP. Query Owner via `ask_question` or direct prompt: *"Release binary build required for testing. Do you want to build now?"*
2. **Test Mutation**:
   - *Forbidden*: Silently editing assertions, mock URLs, or test expectations in pre-existing test suites to force tests green.
   - *Mandatory*: STOP. Pre-existing tests are immutable invariants. Report: *"Test [Name] is failing due to conflict between [Factor A] and [Factor B]. Would you like to fix business logic, adjust mock configuration, or update test expectations?"*
3. **Gate/Doct Architecture Violation**:
   - *Forbidden*: Repeatedly moving directories, renaming files, or trial-and-error edits when rejected by `arch_doc_sync` or DO-178C taxonomy.
   - *Mandatory*: STOP on the FIRST failure. Analyze root cause and offer 2 valid structural/naming choices via `ask_question`.
4. **1-Fail Rule on Compilation/Testing**:
   - *Forbidden*: Looping through 2–3 borrow checker or complex logic edits without user alignment.
   - *Mandatory*: Allow at most 1 quick basic syntax patch. If the second attempt fails or the error is architectural, STOP turn, output Friction Log, and await user direction.

### Standard Friction Log Schema:
```markdown
### ⚠️ [FRICTION_LOG_INTERACTIVE_HALT]
- **Target File / Line**: `<path>:<line>`
- **Error Signature**: `<compiler_or_test_error>`
- **Retry Count**: `1/1` (1-Fail Rule Reached)
- **Root Cause**: `<concise_analysis>`
- **Proposed Options**:
  1. `<Option 1>`
  2. `<Option 2>`
- **Awaiting Guidance**: `<explicit_question_for_owner>`
```


