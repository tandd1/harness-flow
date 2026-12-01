---
id: SPEC_WT31_CLASS_A_EXECUTION_WIRING
module: enterprise_agent_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-31
status: PROPOSED_CLASS_A_WIRING
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - .agents/hooks/pre_tool_guard.ps1
  - .cloud-harness/hooks.json
  - docs/specs/SPEC_WT31_CLASS_A_EXECUTION_WIRING.md
  - docs/plans/PLAN_WT31_CLASS_A_EXECUTION_WIRING.md
created_at: 2026-12-01
updated_at: 2026-12-01
commit_binding: pending
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`WT-31` / `SPEC_WT31_CLASS_A_EXECUTION_WIRING.md`)
## Nối Các Invariant Class A Của Nautilus Vào Đúng Đường Thực Thi Của Harness Flow (`WP-A1`..`WP-A3`)

- **Kế hoạch thực thi 1:1**: [`PLAN_WT31_CLASS_A_EXECUTION_WIRING.md`](../plans/PLAN_WT31_CLASS_A_EXECUTION_WIRING.md)
- **Kho đối tác (`Rule Owner / SSOT`)**: `D:\nautilus-rust-v2` (`WT-39` / `SPEC_WT39_CLASS_A_INVARIANT_WIRING.md`)
- **Phạm vi**: **CHỈ** sửa các lỗ hổng thực thi **Class A** đã xác minh: (1) chạy thật `cargo fmt --check` trong `universal_gates.rs`, (2) vá `LDD-A01` & nối `PreToolUse` mutation boundary enforcement, (3) đóng fail-open `P4` khi container dừng & nâng cấp `--dbtest-verify` lên behavioral SQL verification. **Không** tái cấu trúc Harness, **không** gộp `deny.toml`/`cargo audit` (tách WP bảo mật riêng), **không** mở rộng sang Class B/C.

---

## 1. Lỗ Hổng Thực Thi Class A Đã Xác Minh Trong `D:\harness-flow`

1. **`HF-CA-01` (`universal_gates.rs:1618-1689`)**:
   - Doc comment tại `L1618` ghi kiểm tra `cargo fmt --check`, nhưng `execute_local_rust_verification_suite` chỉ chạy `cargo clippy --workspace --all-targets -- -D warnings` và `cargo test --workspace`, bỏ qua `cargo fmt --check` trên `--repo-root`.
2. **`HF-CA-02` (`PreToolUse` Mutation Boundary — `.agents/hooks/pre_tool_guard.ps1` & Hook Wiring)**:
   - `pre_tool_guard.ps1:70-80` dùng `StartsWith` và `-like "*$normAllowed*"`, cho phép lọt path kiểu `crates/module-a-evil/file.rs` khi contract chỉ cho `crates/module-a/**`; chưa chặn `..` traversal / symlink escape; chỉ đọc file cũ trên đĩa thay vì nội dung đề xuất; và chưa được nối vào Antigravity `PreToolUse` (`C:\Users\daodu\.gemini\config\hooks.json` hiện chỉ chạy `large-file-guard-pre-tool.cmd` trả `ask` cho mọi file ngoài worktree `task_contract.json`).
   - `.cloud-harness/hooks.json` đang truyền path tĩnh `README.md` / `scripts/sync_spec_worktree.py`.
3. **`HF-CA-03` (`P4` Fail-Open & `P1` DB Behavioral Evidence — `main.rs:5796-5808, 6563, 6633-6645, 8008-8021`)**:
   - Trong `--audit-quality`, nhánh `execute_bounded_runtime_verification` tự trả `Ok(true)` (`PASS`) khi Docker không khả dụng hoặc `nautilus-rust-live-node` dừng.
   - Trong `--dbtest-verify`, câu SQL canary (`L6563`) chỉ truy vấn `information_schema.tables` trong `BEGIN; ... ROLLBACK;`, và rơi về `PASS_STATIC_SCHEMA_ONLY` khi `requires_db_test == false`.

---

## 2. Yêu Cầu Kỹ Thuật Đích (`WT-31`)

1. **`WP-A1` — Thực thi `cargo fmt --check` trên đúng `--repo-root` (Nautilus)**:
   - Bổ sung bước `cargo fmt --check` trong `execute_local_rust_verification_suite` (`universal_gates.rs`) áp dụng cho `--repo-root` khi target repo có `rustfmt.toml` (tránh báo sai khi repo khác không cấu hình).
2. **`WP-A2` — Harden `pre_tool_guard.ps1` & Chuẩn Bị Adapter `PreToolUse` Antigravity**:
   - Sửa `pre_tool_guard.ps1`: hỗ trợ đọc JSON `stdin` của Antigravity CLI (`toolCall.name`, `toolCall.args`), canonical path containment nghiêm ngặt (`..`, symlink/junction, ranh giới thư mục `/` chính xác, cấm fallback cross-worktree, fail-closed khi thiếu contract), và quét Zero Secrets trên nội dung đề xuất trước khi ghi.
   - Làm sạch `.cloud-harness/hooks.json` (gỡ tham số tĩnh `README.md` / `sync_spec_worktree.py`).
   - Chuẩn bị entrypoint adapter trong `.agents/hooks/` tương thích `C:\Users\daodu\.gemini\config\hooks.json` (`stdout`: `{"decision":"deny","reason":"..."}`). *(Lưu ý: Việc đăng ký vào `C:\Users\daodu\.gemini\config\hooks.json` ngoài repo cần Owner xác nhận rõ ở bước thực thi).*
3. **`WP-A3` — Đóng `P4` Fail-Open & Nâng Cấp `--dbtest-verify`**:
   - Khi chạy `--audit-quality`, nếu Docker/container `nautilus-rust-live-node` tắt, ghi nhận Finding mức **`UNVERIFIED`** (hoặc `BLOCKED` nếu yêu cầu runtime gate), chấm dứt silent `PASS`.
   - Mở rộng `--dbtest-verify` hỗ trợ chạy danh sách behavioral SQL canary queries (read-only / `BEGIN; ...; ROLLBACK;`) khai báo từ target contract/manifest bên Nautilus, phân biệt rõ `SCHEMA_ONLY_CHECK` vs `BEHAVIORAL_SQL_VERIFIED`.
