# PLAN_WT54 — Antigravity Native Lifecycle Hooks (`Stop`/`PreToolUse`/`PostToolUse`), Ambiguity-Zero EARS Lock & Real Layer 2/4 AC Execution

- **Đặc tả kỹ thuật 1:1**: [`SPEC_WT54_HARNESS_V2_NATIVE_HOOKS_AND_REAL_AC_GATES.md`](../specs/SPEC_WT54_HARNESS_V2_NATIVE_HOOKS_AND_REAL_AC_GATES.md)
- **Worktree dự kiến**: `D:\harness-flow\.worktrees\wt54-harness-v2-native-hooks-and-real-ac-gates` (`feat/wt54-harness-v2-native-hooks-and-real-ac-gates`, `high_risk`)
- **Phạm vi nguyên tử (Atomic Scope)**: `4` Rust source files + `4` hook/config files + `3` docs (`<= 12` files, `0` crate ngoài mới).

---

## 1. Impact Analysis (`L1 .. L5`)
- **L1 (AST / Rust)**: Mở rộng `quality_audit.rs`, `lifecycle.rs`, `pg_store.rs`, `universal_gates.rs` (0 import ngược mới vào SCC 7-module; cập nhật đúng `@q2_coupling` & `@q3_bounds` trên cả 4 file). Bảo toàn 100% pre-existing tests (Red Line #2) bằng cách tách `worktree_binding` khỏi `ExecutionBinding` 26 trường, và phân biệt chế độ thực thi lệnh thật (`execute_commands = true` ở production CLI) vs kiểm tra tĩnh ở fixture unit test cũ.
- **L2 (Hooks Runtime)**: `.agents/hooks.json` chạy trên Windows `cmd /c` gọi PowerShell `-NoProfile -ExecutionPolicy Bypass -File ./hooks/...` (CWD của hook là `.agents/`, nên phải lấy `repo_root` từ `stdin.cwd` / `stdin.workspacePaths[0]`). Cung cấp thêm subcommand Rust `--stop-gate` (`< 300ms`) và script `stop_verify_gate.ps1` (`< 1500ms` thực tế do PowerShell 5.1 cold-start `~296ms`). Sau khi seal `WT-54`, báo Owner gộp/tắt 2 hook global trùng tại `C:\Users\daodu\.gemini\config\hooks.json`.
- **L3 (PostgreSQL `:5442`)**: `pg_store.rs` chỉ bổ sung khối JSON `worktree_binding` trong `task_contract.json`, chưa đổi DDL bảng.
- **L5 (Fail-Closed)**: Chặn hoàn toàn bypass env/comment, chặn `allowed_paths` rỗng đối xứng cả `universal_gates.rs` & `quality_audit.rs`, chống shell metachar & path traversal `evidence_path`, dùng 2-thread pipe drain tránh deadlock Windows khi timeout command `120s`.

---

## 2. Lộ Trình Thực Thi Từng Bước

### Checkpoint 1: Antigravity Native Hooks (`.agents/hooks.json` + 3 PowerShell Scripts)
- [x] Tạo `.agents/hooks.json` chuẩn Antigravity (`PreToolUse`, `PostToolUse`, `Stop`).
- [x] Cứng hóa `.agents/hooks/pre_tool_guard.ps1`: xóa `HARNESS_SKIP_PREFLIGHT_HOOK` & `RED_LINE_2_WAIVER:`, thêm `ReplacementContent`, khóa `reviewer_attestation_*.json`/`frozen_test_hashes`, thêm kiểm tra `run_command` (`--no-verify`, `cargo build --release`, shell write file bảo vệ), thêm brace-depth inline `#[cfg(test)]` guard, siết sửa `docs/` trực tiếp trên `main`, lấy `repo_root` từ `stdin.cwd`/`workspacePaths`.
- [x] Nâng cấp `.agents/hooks/post_tool_lint.ps1`: ghi `.harness/session_verify_state.json`, đồng bộ brace-depth `.unwrap()` parser, chỉ trả `{"overwriteResult": ...}` khi có lỗi thật và in `{}` khi PASS.
- [x] Tạo mới `.agents/hooks/stop_verify_gate.ps1`: tính `tree_digest` (`< 1500ms` hoặc ủy quyền `--stop-gate` `< 300ms`), đối chiếu `.harness/last_verify_receipt.json`, cài khóa chống lặp `continuationActive && executionNum >= 2`, tự bỏ qua phiên chỉ đọc.

### Checkpoint 2: Ambiguity-Zero EARS Lock, Preflight Hardening & `--stop-gate` / `--verify-acs` (`lifecycle.rs`)
- [x] Thêm `audit_spec_ambiguity_zero_ears(spec_text)` trong `lifecycle.rs` kiểm tra mục `## [ASSUMPTIONS_AND_OPEN_QUESTIONS]` (5 trục bắt buộc + `0` mục `TBD`/`UNKNOWN`/`OPEN_QUESTION` chưa `RESOLVED`).
- [x] Nối vào `run_preflight_wt` (`lifecycle.rs:315-552`): đọc SPEC/PLAN fail-closed, **không ghi (và xóa nếu có)** `preflight_receipt_<wt>.json` khi fail; khóa `run_pre_sign_audit` (`L587-608`) xác minh `preflight_receipt.status == "PASS"` + khớp `spec_hash`.
- [x] Định tuyến `--stop-gate` (`< 300ms`) và `--verify-acs <WT-X>` trong `lifecycle::try_handle_fast_cli_command`, và ghi `.harness/last_verify_receipt.json` **sau** khi có đủ Layer 1–5 + `audit_reviewer_attestation_gate`.

### Checkpoint 3: Real Layer 2 AC Runner, `worktree_binding`, Symmetric `allowed_paths` & `cargo fmt` (`quality_audit.rs`, `pg_store.rs`, `universal_gates.rs`)
- [x] Bổ sung `expected_exit_code` & `status` (`#[serde(default)]`) vào `AcceptanceCriterion`; thêm `run_command_with_timeout` (2 thread đọc `stdout`/`stderr`, timeout `120s`, tokenize + allowlist binary, cấm metachar & self-recursion) và path-traversal guard cho `evidence_path`.
- [x] Nâng cấp `audit_execution_contract_and_evidence_executing` (`quality_audit.rs`) & `execute_behavioral_ac_to_evidence` (`pg_store.rs`) chạy thật `behavioral_acs.verification_command` khi `execute_commands = true`, ghi log vào `evidence_path`, tự tính và bắt buộc `evidence_sha256` không rỗng; trả verdict + `head_tree_oid` lên `lifecycle.rs`.
- [x] Sửa `provision_worktree_contract_and_git_dir` (`pg_store.rs:1600-1879`) tự sinh khối `worktree_binding` (`worktree_root`, `branch_name`, `base_commit_sha`) + quét binary từ `&target_contract_dir`; thêm `validate_worktree_binding` ở Layer 4 (`quality_audit.rs`) giữ nguyên `ExecutionBinding` 26 trường.
- [x] Sửa đối xứng cấm `allowed_paths: []` ở cả `universal_gates.rs:990-991` VÀ `quality_audit.rs:582`; nâng cấp `audit_multi_binary_impact_matrix_with_cargo_check` (`universal_gates.rs`) chạy `cargo check --bin <name>` ở chế độ production (cô lập `CARGO_TARGET_DIR`); sửa `cargo fmt --check` (`L2170`) nhận diện cả `.nautilus-engineering/rustfmt.toml` và chạy mặc định nếu repo có `Cargo.toml`; làm mới `@q2_coupling` & `@q3_bounds` cả 4 file.

### Checkpoint 4: Verification & Closeout (`WT-54`)
- [x] Bổ sung bộ unit/integration tests cho `AC-WT54-01..05` (kể cả test subprocess PowerShell cho 3 hook script và `--stop-gate` timing).
- [x] Chạy `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `harness-rust.cmd --sync --verify`, `--audit-quality WT-54`, C3 review, `--close-prepare WT-54`, Remote CI 3/3 GREEN, trình Owner `\vault\sign WT-54`.
