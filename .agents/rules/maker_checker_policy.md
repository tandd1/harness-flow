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

