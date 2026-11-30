---
id: PLAN_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES
module: enterprise_agent_harness
pillar: P1_THROUGH_P6_FULL_ENTERPRISE_STACK
milestone: NRH-1.4.0
status: PROPOSED_FOR_OWNER_APPROVAL
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/Cargo.toml
  - Cargo.toml
  - harness/config/rust_runtime_registry.json
  - AGENTS.md
  - docs/specs/SPEC_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES.md
  - docs/plans/PLAN_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES.md
created_at: 2026-11-29
updated_at: 2026-11-29
commit_binding: pending
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_20` / `NRH-1.4.0`): BỘ MÁY KIỂM TOÁN PHỔ QUÁT THUẦN RUST (`0` PYTHON)

- **Mã định danh**: `PLAN_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES`
- **Đặc tả kỹ thuật 1:1**: [`SPEC_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES.md`](../specs/SPEC_20_PURE_RUST_FAIL_CLOSED_QUALITY_AND_BEHAVIORAL_GATES.md)
- **Điều kiện tiên quyết (`Red Line #1`)**: Chỉ sửa `crates/nautilus-rust-harness/` và phát hành `NRH-1.4.0` sau khi Owner phê duyệt `SPEC_20` & `PLAN_20` và mở contract công việc bên `D:\harness-flow`.

---

## 1. Luồng Phụ Thuộc (`WP-01` $\to$ `WP-05`)

```mermaid
flowchart LR
    WP1["WP-01: 4-State Finding Ledger + Honest TRACE + Remove Fail-Open/Fallback"]
    WP2["WP-02: Pure-Rust Clippy AST Guards + Remove 100% Python Subprocesses"]
    WP3["WP-03: Universal Invariant Manifest Engine (Patterns, Call-Edges, Config Bounds)"]
    WP4["WP-04: Multi-Binary Matrix, Unwired Check & HEAD^{tree}-Bound Behavioral Execution"]
    WP5["WP-05: Pure-Rust ExecutionBinding, Honest --cicd-verify, Linter & Negative Tests (NRH-1.4.0)"]

    WP1 --> WP2 --> WP3 --> WP4 --> WP5
```

---

## 2. Ma Trận Thực Thi Chi Tiết (`WP-01` $\to$ `WP-05`)

| Gói Việc | Phạm Vi File (`D:\harness-flow`) | Hành Động Kỹ Thuật Thuần Rust (`0` Python) | Tiêu Chuẩn Nghiệm Thu & Negative Canary Test |
| :--- | :--- | :--- | :--- |
| **`WP-01`**<br>*(4-State Findings, No Fallback & Honest TRACE)* | `crates/nautilus-rust-harness/src/main.rs` (`execute_quality_audit`, `audit_execution_contract_and_evidence`, `audit_worktree_maturity_and_trace`) | 1. Xây struct thống nhất `AuditFinding { severity: Verified \| Degraded \| Unverified \| Blocked, rule_id, location, message, waiver_ticket }`, ghi ra `reports/<WT-X>/audit_findings.json` và in rõ trên Bảng 4 mục trước `\vault\sign`.<br>2. Chặn cứng khi `BLOCKED > 0 \|\| UNVERIFIED > 0`; nếu `DEGRADED > 0` được waive thì ép kết thúc `ACCEPTED_WITH_DEFERRED_FINDINGS` (cấm `PASS`/`ACCEPTED`).<br>3. Nâng `.unwrap()`, `.expect()`, `silent_error_risks`, Layer 5 untracked violations thành `BLOCKED`; xóa fallback `WP-19`/`WT-29` (`L5465-5466`).<br>4. Parse có cấu trúc `SKIPPED`/`UNCHECKED`/`RISKS` & `DEFECTS` trong `TRACE_WT*.md`: cấm ghi `None`/`0` khi thực tế có `UNVERIFIED`/`DEGRADED`/lỗi test. | • Test chứng minh: thiếu contract $\to$ `BLOCKED`; có `.unwrap()` hoặc skip check $\to$ `BLOCKED`; `TRACE` ghi `UNCHECKED: None` khi còn finding $\to$ `[DISHONEST_TRACE_RECONCILIATION]`. |
| **`WP-02`**<br>*(Pure-Rust Clippy AST & Scope Guards — 0 Python)* | `crates/nautilus-rust-harness/src/main.rs` (`L5700-5756`), `Cargo.toml` | 1. Xóa hoàn toàn gọi `python` (`dead_code_ast_guard.py`, `anti_patchwork_diff_scanner.py`, `ast_blast_radius_guard.py`).<br>2. Viết Pure-Rust JSON AST parser cho `cargo clippy --workspace --all-targets --message-format=json` giao với `git diff -U0 HEAD` để bắt dead code/unused mới thêm (kèm tôn trọng `clippy.toml` `disallowed-methods` và `let_underscore_must_use`).<br>3. Viết Pure-Rust Scope & Surgical Blast Radius checker trên `git status` + `git diff` đối chiếu `allowed_paths`/`forbidden_paths` và ngưỡng `7` source files cần `## Impact Analysis`. | • Negative test với diff chứa dead code mới hoặc chạm ngoài `allowed_paths` $\to$ `BLOCKED`.<br>• Kiểm tra `0` `Command::new("python")` trong `crates/nautilus-rust-harness/`. |
| **`WP-03`**<br>*(Universal Invariant Manifest Engine)* | `crates/nautilus-rust-harness/src/main.rs` *(tách helper module thuần Rust trong `src/`)* | 1. Xóa dần hardcode riêng lẻ của dự án con; xây bộ **Universal Manifest Runner** đọc `configs/gates/harness_invariants.json` (hoặc `harness_invariants.json`) ở bất kỳ repo target nào.<br>2. Hỗ trợ 3 loại rule tổng quát: (a) `forbidden_patterns` (scoped `production_only`, `sql_only`, `config_only`), (b) `required_call_edges` (`source_glob -> required_symbol` ở `!cfg(test)`), (c) `config_invariants` (`lhs >= rhs * factor`, bắt buộc key/override).<br>3. Mọi vi phạm manifest tự động tạo `AuditFinding(BLOCKED)` ghi đúng `rule_id`, `file:line`. | • Test tổng hợp với 1 manifest giả định cho repo bất kỳ: bắt đủ vi phạm pattern, đứt call-edge, và lệch invariant config mà không cần sửa code Harness. |
| **`WP-04`**<br>*(Multi-Binary Matrix, Unwired Check & `HEAD^{tree}` Behavioral Execution)* | `crates/nautilus-rust-harness/src/main.rs` (`--prepare-wt`, `verify_protecting_test`, `--close-prepare`) | 1. Parse `Cargo.toml` workspace của repo target để liệt kê toàn bộ `[[bin]]` targets: khi diff chạm shared crate hoặc `configs/`, bắt buộc contract có `impacted_binaries` phủ đủ `100%` binary targets.<br>2. Bắt mọi `pub` symbol/config mới trong diff có `0` production callers (`[UNWIRED_DEAD_ARTIFACT]`).<br>3. Cấm contract chỉ có 3 AC boilerplate khi chạm code/config; bắt buộc khai báo `wt_kind` (`bugfix`/`parity` phải có `regression_or_parity_test`) + tối thiểu 1 Behavioral AC chạy lệnh thật.<br>4. `--close-prepare` chạy thật (hoặc xác minh receipt gắn `HEAD^{tree}` SHA) `cargo test` cho mọi `@q4_test` & Behavioral AC (`0 failed`, `0` unwaived `#[ignore]`). | • Multi-binary test thiếu 1 binary trong checklist $\to$ `BLOCKED`.<br>• Symbol mới `0` caller $\to$ `BLOCKED`.<br>• WT `bugfix` thiếu regression test hoặc test fail $\to$ `BLOCKED`. |
| **`WP-05`**<br>*(Pure-Rust `ExecutionBinding`, Honest `--cicd-verify`, Linter & `NRH-1.4.0`)* | `crates/nautilus-rust-harness/src/main.rs`, `Cargo.toml`, `harness/config/rust_runtime_registry.json` | 1. Port 26-field `ExecutionBinding` verifier (OIDs, SHA-256, path-traversal safety) sang thuần Rust.<br>2. Sửa `--cicd-verify` (`L6558`): bắt buộc chạy và pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, và `cargo test --workspace` trên đúng `HEAD` SHA; tách `LOCAL_GATES_PASSED_AWAITING_REMOTE_CI` khỏi `REMOTE_CI_PASSED`.<br>3. Nâng cấp `[workspace.lints.clippy]` của chính `D:\harness-flow\Cargo.toml` (`unwrap_used`, `expect_used`, `let_underscore_must_use`, `panic` = `"deny"`).<br>4. Chạy `cargo clippy` + `cargo test` toàn bộ Negative Canary Suite; khi Owner ký duyệt thì build & phân phối `NRH-1.4.0`. | • `cargo clippy --all-targets -- -D warnings` & `cargo test` pass 100% với 0 Python.<br>• Thực nghiệm trên `D:\nautilus-rust-v2` (đã có `harness_invariants.json`) chặn được lỗi giả lập bất kỳ mà không sửa code Harness. |
