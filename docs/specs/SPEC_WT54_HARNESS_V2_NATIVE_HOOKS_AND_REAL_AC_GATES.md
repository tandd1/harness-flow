---
wt_id: WT-54
risk_lane: high_risk
target_files:
  - .agents/hooks.json
  - .agents/hooks/pre_tool_guard.ps1
  - .agents/hooks/post_tool_lint.ps1
  - .agents/hooks/stop_verify_gate.ps1
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - docs/specs/SPEC_WT54_HARNESS_V2_NATIVE_HOOKS_AND_REAL_AC_GATES.md
  - docs/plans/PLAN_WT54_HARNESS_V2_NATIVE_HOOKS_AND_REAL_AC_GATES.md
  - docs/traces/TRACE_WT54.md
---

# SPEC_WT54 — Antigravity Native Lifecycle Hooks (`Stop`/`PreToolUse`/`PostToolUse`), Ambiguity-Zero EARS Pre-Flight Lock & Real Layer 2/4 AC Execution (`GAP-H2`, `GAP-H3`, `GAP-H6`, `GAP-H8`)

- **Kế hoạch triển khai 1:1**: [`PLAN_WT54_HARNESS_V2_NATIVE_HOOKS_AND_REAL_AC_GATES.md`](../plans/PLAN_WT54_HARNESS_V2_NATIVE_HOOKS_AND_REAL_AC_GATES.md)
- **Báo cáo nguyên nhân gốc**: [`REPORT_HARNESS_V1_ROOT_CAUSE_AUDIT.md`](../reports/REPORT_HARNESS_V1_ROOT_CAUSE_AUDIT.md)
- **Chuỗi Micro-WT**: `1/4` trên `D:\harness-flow` (`WT-54 -> WT-55 -> WT-56 -> WT-57 -> NRH-2.0.0`).

---

## 1. Yêu Cầu Theo Cú Pháp EARS (`R1 .. R5`)

### R1 — Antigravity Native Lifecycle Hooks (`.agents/hooks.json`) & `Stop` Gate Chống Báo Xong Sớm (`GAP-H2`)
- **UBIQUITOUS**: Hệ thống PHẢI cung cấp `.agents/hooks.json` chuẩn protojson camelCase của Antigravity khai báo 3 sự kiện: `PreToolUse`, `PostToolUse`, và `Stop` (flat array handler). Lưu ý theo Antigravity `hooks.md`, CWD của tiến trình hook là thư mục chứa `hooks.json` (`.agents/`), nên các script hook PHẢI resolve `repo_root` từ `stdin.cwd` / `stdin.workspacePaths[0]` thay vì giả định CWD là gốc repo.
- **WHEN** Agent gọi `PreToolUse` với `matcher = "edit_file|write_file|replace_file_content|multi_replace_file_content|delete_file|run_command"`:
  - `pre_tool_guard.ps1` PHẢI phân tích cả `run_command` (`toolCall.args.CommandLine`) và trả `{"decision": "deny", "reason": "..."}` (exit `0`) khi phát hiện:
    1. Lệnh `cargo build --release` hoặc `--build-release-binary` chưa được Owner ủy quyền.
    2. Lệnh `git commit --no-verify` hoặc `git merge --no-verify`.
    3. Lệnh shell ghi đè (`Set-Content`, `Out-File`, `>`) vào file bảo vệ (`AGENTS.md`, `migration_ssot_registry.json`, `reviewer_attestation_*.json`, hoặc file thuộc `frozen_test_hashes`).
  - `pre_tool_guard.ps1` PHẢI **xóa vĩnh viễn** cửa hậu `$env:HARNESS_SKIP_PREFLIGHT_HOOK` (`L507`) và cửa hậu comment `RED_LINE_2_WAIVER:` (`L536`), đồng thời bổ sung key top-level `ReplacementContent` (`L332`, cho `replace_file_content`) và khóa `reviewer_attestation_*.json` / `frozen_test_hashes` trong `$immutablePatterns`.
  - `pre_tool_guard.ps1` PHẢI chặn sửa `docs/` trực tiếp trên nhánh `main` (trừ khi đang authoring/cập nhật `SPEC`/`PLAN` chưa vào worktree hoặc chạy bởi `--prepare-wt`, không cho sửa tùy tiện code/trace/report trên `main`).
  - `pre_tool_guard.ps1` PHẢI dùng bộ đếm brace-depth quét inline `#[cfg(test)] mod tests` trong `src/*.rs` (không chỉ `tests/*.rs`) để chặn xóa `assert!`/`assert_eq!`/`assert_ne!` (bảo toàn Red Line #2 thực thụ, nhưng vẫn cho phép cập nhật call-site signature khi không giảm số lượng `assert!` theo `RC-0A`).
- **WHEN** Agent hoàn tất `PostToolUse` (`edit_file|write_file|replace_file_content|multi_replace_file_content`):
  - `post_tool_lint.ps1` PHẢI ghi dấu dirty-unverified vào `.harness/session_verify_state.json` (keyed by `conversationId` + `last_mutated_path` + `mutated_at_utc`).
  - **IF** phát hiện stub (`todo!()`, `unimplemented!()`, `// STUB`), `.unwrap()` ngoài `#[cfg(test)]` (dùng brace-depth parser đồng nhất với `semantic_gates.rs`), thiếu 8 thẻ `//! @doct`, hoặc JSON lỗi cú pháp: `post_tool_lint.ps1` PHẢI trả `{"overwriteResult": "<cảnh báo chặn có file:line>"}` thay vì im lặng `exit 0`. **IF** không có vi phạm: PHẢI in `{}` (tuyệt đối không phát `overwriteResult` khi PASS vì Antigravity thay thế toàn bộ kết quả tool gốc bằng `overwriteResult`).
- **WHEN** vòng thực thi chạm sự kiện `Stop`:
  - Hệ thống PHẢI cung cấp subcommand Rust siêu nhẹ `--stop-gate` (xử lý qua `lifecycle::try_handle_fast_cli_command`, thời gian thực thi **`< 300ms`** khi gọi trực tiếp binary) VÀ script `.agents/hooks/stop_verify_gate.ps1` (ngưỡng thực tế `< 1500ms` do Windows PowerShell 5.1 cold-start `~296ms`, timeout `10s`), luôn thoát `0` với JSON camelCase hợp lệ.
  - **IF** `terminationReason != "NO_TOOL_CALL"` HOẶC (`continuationActive == true` VÀ `executionNum >= 2`) HOẶC phiên này chỉ đọc (không có file code/config/sql `.rs/.sql/.json/.toml/.ps1/.yml` nào bị sửa trong `git status --porcelain` & `session_verify_state.json`): trả `{"decision": "allow"}`.
  - **IF** có thay đổi code/config/sql chưa được xác thực trên `tree_digest` hiện tại (file `.harness/last_verify_receipt.json` vắng mặt, lệch `tree_digest`, hoặc `overall_verdict` không thuộc `ACCEPTED` / `ACCEPTED_WITH_DEFERRED_FINDINGS`): trả `{"decision": "continue", "reason": "STOP_GATE_BLOCKED: Tree hiện tại (<digest>) chưa có biên lai verify ACCEPTED. Chạy `D:\\harness-flow\\harness-rust.cmd --audit-quality <WT>` trước khi báo hoàn thành."}`.

### R2 — Cổng Tiền Kiểm Mờ Nhạt `Ambiguity-Zero EARS Lock` & Khóa Bypass Preflight (`--preflight-wt`, `--close-prepare`)
- **WHEN** chạy `harness-rust.cmd --preflight-wt <WT-X>` (`lifecycle.rs:315-552`):
  - Hệ thống PHẢI đọc SPEC/PLAN theo cơ chế fail-closed (không nuốt lỗi I/O bằng `unwrap_or_default()` / `if let Ok`).
  - Hệ thống PHẢI kiểm tra `SPEC_WT<X>_*.md` có mục `## [ASSUMPTIONS_AND_OPEN_QUESTIONS]` khai báo đủ **5 trục khóa mơ hồ**: `(1) Origin`, `(2) Units & Bounds`, `(3) Failure Behavior (IF)`, `(4) Auth/Risk Boundary`, `(5) Cross-Domain Impact`.
  - **IF** trong mục này còn bất kỳ dòng trạng thái `TBD` / `UNKNOWN` / `OPEN_QUESTION` nào chưa có `Owner Resolution` (trừ khi đã đóng `RESOLVED`): `--preflight-wt` PHẢI trả **BLOCKED (`UNRESOLVED_SPEC_AMBIGUITY`)**, **KHÔNG ghi mới (và xóa nếu có file cũ)** `preflight_receipt_<wt>.json` $\to$ `PreToolUse` tự động khóa `edit_file`/`write_file` trên code production, ép Agent hỏi Owner thay vì tự suy luận!
- **WHEN** chạy `--close-prepare <WT-X>` (`run_pre_sign_audit`, `lifecycle.rs:587-608`):
  - Hệ thống PHẢI xác minh `preflight_receipt_<wt>.json` tồn tại, `status == "PASS"`, và `spec_hash` khớp với nội dung SPEC hiện tại (đóng lỗ hổng bypass khi xóa receipt hoặc sửa SPEC sau preflight).

### R3 — Thực Thi AC Thật Ở Layer 2, Chống Shell Injection/Deadlock & Bắt Buộc `evidence_sha256` (`GAP-H3`)
- **WHEN** chạy `--audit-quality <WT-X>` hoặc `--verify-acs <WT-X>` (định tuyến qua `lifecycle::try_handle_fast_cli_command` — không cần sửa `main.rs`):
  - `AcceptanceCriterion` (`quality_audit.rs:378-392`) PHẢI bổ sung 2 trường tương thích ngược `#[serde(default)] pub expected_exit_code: i32` và `#[serde(default)] pub status: Option<String>`.
  - `audit_execution_contract_and_evidence_with_opts` (`quality_audit.rs:1539-1796`) PHẢI hỗ trợ thực thi thật `verification_command` trong `behavioral_acs` khi chế độ thực thi production được bật (`execute_commands = true`, bảo toàn 100% pre-existing unit tests theo Red Line #2 khi gọi helper kiểm tra tĩnh ở chế độ mặc định):
    - Dùng helper `run_command_with_timeout` thuần `std` (timeout mặc định `120s`/AC) với **2 thread đọc `stdout`/`stderr` song song** (chống pipe buffer deadlock trên Windows) và `try_wait()` + `kill()`.
    - Tokenize command an toàn + allowlist binary gốc (`cargo`, `psql`, `curl`, `harness-rust.cmd`, `powershell`, `git`, `arch_doc_sync`), **cấm shell metacharacter** (`;`, `&`, `|`, `>`, `<`, `$()`), và **cấm self-recursion** (`--audit-quality`, `--close-prepare`, `--verify-acs`).
    - Kiểm tra `evidence_path` chống path traversal (cấm rỗng, cấm absolute/drive `:`, cấm `..`), tách `evidence_path` log AC khỏi `docs/reports/audit_findings_<wt>.json` (tránh bị `defer_self_audit_finding_ac` bỏ qua và bị Layer 5 ghi đè), ghi `stdout`/`stderr` vào `evidence_path`, tự tính và đối chiếu `evidence_sha256`.
  - **IF** `verification_command` thoát khác `expected_exit_code` (mặc định `0`) HOẶC `evidence_sha256` là `None`/rỗng cho bất kỳ AC nào cần verify (trừ self-audit finding deferred hợp lệ): PHẢI **BLOCKED (`AC_COMMAND_FAILED` / `AC_EVIDENCE_HASH_MISSING`)**.
  - Khi `--audit-quality <WT-X>` hoàn tất **CẢ Layer 1–5 LẪN `audit_reviewer_attestation_gate`** trong `lifecycle.rs`: hệ thống PHẢI ghi biên lai máy `.harness/last_verify_receipt.json` chứa `{ wt_id, tree_digest, overall_verdict, c3_verified, issued_at_utc }` để `Stop` hook kiểm tra tức thời.

### R4 — Tự Động Sinh `worktree_binding`, Cấm `allowed_paths` Rỗng Đối Xứng & Xác Thực Thật `impacted_binaries` (`GAP-H3`)
- **WHEN** `provision_worktree_contract_and_git_dir` (`pg_store.rs:1600-1879`) tạo `task_contract.json`: PHẢI tự động sinh khối **`worktree_binding`** (`{ worktree_root, branch_name, base_commit_sha }`) để Layer 4 `validate_worktree_binding` (`quality_audit.rs`) **luôn chạy** trên mọi WT — đồng thời **giữ nguyên vẹn** struct `ExecutionBinding` 26 trường RFC-8785 (`universal_gates.rs:210-239`) cho các WT có binary attestation (không gây `EXECUTION_BINDING_MALFORMED`).
- **IF** `task_contract.json.allowed_paths` rỗng: PHẢI trả **BLOCKED (`EMPTY_ALLOWED_PATHS_FORBIDDEN`)** **đối xứng ở CẢ 2 nơi** — `universal_gates.rs:990-991` VÀ `quality_audit.rs:582` (thay vì mở toàn quyền).
- **WHEN** `audit_multi_binary_impact_matrix` (`universal_gates.rs:1644-1713`) chạy ở chế độ xác thực production (`run_cargo_check = true`) trên workspace đa-binary: PHẢI xác minh từng binary có `cargo check --bin <name>` thật (cô lập `CARGO_TARGET_DIR` để không tranh chấp Cargo lock; giữ tương thích với test fixture tối giản gọi hàm kiểm tra ma trận tĩnh), và sửa `pg_store.rs:1827` quét `&target_contract_dir` thay vì `&main_root`.

### R5 — Sửa Lỗi Skip Âm Thầm `cargo fmt --check` (`GAP-H6`) & Làm Mới `@q2_coupling`
- **WHEN** `execute_local_rust_verification_suite` (`universal_gates.rs:2150-2362`) kiểm tra định dạng mã nguồn:
  - Hệ thống PHẢI tìm `rustfmt.toml` tại `repo_root/rustfmt.toml` **VÀ** `repo_root/.nautilus-engineering/rustfmt.toml` (truyền `-- --check --config-path <path>` khi nằm trong `.nautilus-engineering/`).
  - **IF** không tìm thấy file cấu hình nhưng repo có `Cargo.toml`: vẫn PHẢI chạy `cargo fmt --all -- --check` với chuẩn Rust mặc định — **tuyệt đối không skip âm thầm**.
- **UBIQUITOUS**: Cập nhật chính xác thẻ `//! @q2_coupling` và `//! @q3_bounds` trên cả 4 file Rust mục tiêu (`lifecycle.rs`, `quality_audit.rs`, `pg_store.rs`, `universal_gates.rs`) mà không tạo thêm import ngược vào SCC cycle.

---

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS] (5 Trục Khóa Mờ Nhạt — Đã Chốt)

| Trục | Khai Báo Cố Định | Trạng Thái |
| :--- | :--- | :---: |
| **1. Origin** | Chuẩn JSON hooks lấy từ Antigravity `agy-customizations/docs/hooks.md`; các đường dẫn lỗi và 8 mục SSOT lock (`G1..G8`) đã xác minh trực tiếp trên `D:\harness-flow @ 770b618`. | `RESOLVED` |
| **2. Units & Bounds** | Timeout `PreToolUse = 10s`, `PostToolUse = 10s`, `Stop = 10s` (`--stop-gate` Rust `< 300ms`, `stop_verify_gate.ps1` thực tế `< 1500ms` do PS 5.1 cold-start `~296ms`); timeout per-AC = `120s`; max `Stop` continue = `2` lần (`executionNum < 2`). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Hook lỗi bất thường phải vẫn in JSON hợp lệ và fail-safe theo quy định Antigravity (không treo CLI); `PostToolUse` chỉ phát `overwriteResult` khi có lỗi thật (PASS in `{}`); Layer 2/4 lỗi command, shell metachar, path traversal, thiếu SHA-256 hoặc `allowed_paths` rỗng PHẢI fail-closed `BLOCKED`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | Xóa bỏ env bypass `HARNESS_SKIP_PREFLIGHT_HOOK` và comment bypass `RED_LINE_2_WAIVER:`; chặn `run_command` ghi đè file bảo vệ hoặc `--no-verify`; chặn `ReplacementContent` sửa file bảo vệ; không sửa `C:\Users\daodu\.gemini\config\hooks.json` trong phạm vi Git `WT-54` (thông báo Owner gộp/tắt hook global trùng sau khi seal). | `RESOLVED` |
| **5. Cross-Domain Impact** | Ảnh hưởng `D:\harness-flow` (hooks + harness binary); đồng bộ `.agents/hooks.json` trong `learning_release.rs` sang các repo khác giữ ngoài scope `WT-54` (chuyển sang `WT-57`/`WT-70` để bảo toàn Atomic Scope `<= 12` files). | `RESOLVED` |

---

## 3. Tiêu Chí Nghiệm Thu (`Acceptance Criteria`)

1. **AC-WT54-01 (`AC-V2-01`)**: Test tích hợp mô phỏng stdin/stdout JSON của Antigravity xác nhận `--stop-gate` (`< 300ms`) và `stop_verify_gate.ps1` (`< 1500ms`) trả `{"decision": "continue"}` khi có file `.rs` sửa chưa verify, trả `{"decision": "allow"}` khi có `.harness/last_verify_receipt.json` khớp `tree_digest`, và trả `{"decision": "allow"}` khi `continuationActive == true && executionNum >= 2`.
2. **AC-WT54-02**: Test `pre_tool_guard.ps1` xác nhận `decision == "deny"` trên `run_command` chứa `git commit --no-verify`, `cargo build --release`, `Set-Content AGENTS.md`, `replace_file_content` (`ReplacementContent`), xóa `assert!` trong inline `#[cfg(test)]`, và xác nhận `$env:HARNESS_SKIP_PREFLIGHT_HOOK = "1"` **không còn bypass được**; test `post_tool_lint.ps1` xác nhận PASS in `{}` và vi phạm in `{"overwriteResult": ...}` + ghi `.harness/session_verify_state.json`.
3. **AC-WT54-03**: Test `--preflight-wt` xác nhận SPEC còn mục `OPEN_QUESTION` / `TBD` chưa `RESOLVED` bị **BLOCKED (`UNRESOLVED_SPEC_AMBIGUITY`)** và **không tạo** `preflight_receipt_<wt>.json`.
4. **AC-WT54-04 (`AC-V2-04`)**: Test Layer 2/4 xác nhận `behavioral_acs.verification_command` được chạy thật có timeout + chống shell metachar/traversal (lệnh sai exit `!= 0` bị `BLOCKED`), `evidence_sha256: null` bị `BLOCKED`, `allowed_paths: []` bị `BLOCKED` ở cả `universal_gates.rs` & `quality_audit.rs`, `worktree_binding` được sinh & xác thực không xung đột `ExecutionBinding`, và `cargo fmt --check` chạy thật cả khi `rustfmt.toml` nằm trong `.nautilus-engineering/`.
5. **AC-WT54-05**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `harness-rust.cmd --sync --verify` PASS 100% (bảo toàn 100% pre-existing tests).
