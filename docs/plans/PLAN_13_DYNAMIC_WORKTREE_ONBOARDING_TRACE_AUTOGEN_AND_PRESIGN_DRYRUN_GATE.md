---
id: PLAN_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: ESC-011
status: COMPLETED_VERIFIED
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - Cargo.toml
  - docs/traces/HARNESS_INBOX_ESCALATIONS.md
  - docs/traces/ENGINEERING_LESSONS_LEDGER.md
  - AGENTS.md
  - .agents/rules/maker_checker_policy.md
  - .agents/rules/ssot-and-atlas-governance.md
  - .agents/skills/ops-harness-task-prep/SKILL.md
  - .agents/skills/harness-orchestration/SKILL.md
  - docs/specs/SPEC_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md
  - docs/plans/PLAN_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md
created_at: 2026-11-18
commit_binding: null
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_13` / `ESC-011` / `NRH-1.2.12`): LỘ TRÌNH 4 WORK PACKAGES TRIỂN KHAI 4 NGUYÊN TẮC BẤT BIẾN, DYNAMIC ONBOARDING, TỰ ĐỘNG SINH TRACE & CỔNG BẢO VỆ PRE-SIGN DRY-RUN

- **Tài liệu Đặc tả (`1:1 Symmetric Pairing`)**: [`docs/specs/SPEC_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md`](file:///D:/harness-flow/docs/specs/SPEC_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md)
- **Kế hoạch Thực thi (`1:1 Symmetric Pairing`)**: [`docs/plans/PLAN_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md`](file:///D:/harness-flow/docs/plans/PLAN_13_DYNAMIC_WORKTREE_ONBOARDING_TRACE_AUTOGEN_AND_PRESIGN_DRYRUN_GATE.md)
- **Phiếu Bàn Giao (`HARNESS_INBOX_ESCALATIONS.md`)**: [`ESC-011`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md#L27)
- **Kho thực thi**: `D:\harness-flow`, `D:\nautilus-rust-v2`
- **Phiên bản Binary Đích**: `NRH-1.2.12` (Kế thừa và thay thế `NRH-1.2.11`)
- **Trạng thái**: `IMPLEMENTED_AWAITING_VERIFICATION`

---

## 1. Phân Rã Các Gói Công Việc (`Work Packages Breakdown`)

Lộ trình thực hiện được chia thành 4 Work Packages độc lập và đối soát chéo:

```mermaid
flowchart TD
    WP1["WP-01: Chuẩn Hóa Hiến Pháp & Sổ Cái Bài Học (AGENTS.md, Rules, L-062)"]
    WP2["WP-02: Nâng Cấp main.rs Cho NRH-1.2.12 (Dynamic Card, Trace Autogen, Pre-Sign Guard)"]
    WP3["WP-03: Đóng Gói Nhị Phân & Đăng Ký Runtime NRH-1.2.12"]
    WP4["WP-04: Kiểm Chứng Thực Địa & Cập Nhật Hộp Thư Bàn Giao (ESC-011)"]

    WP1 --> WP2
    WP2 --> WP3
    WP3 --> WP4
```

### WP-01: Chuẩn Hóa Quy Tắc Quản Trị, Cẩm Nang & Sổ Cái Kỹ Thuật
1. Ghi nhận bài học `L-062` vào `docs/traces/ENGINEERING_LESSONS_LEDGER.md` (cả ở `D:\harness-flow` và đồng bộ sang `D:\nautilus-rust-v2`).
2. Cập nhật `AGENTS.md` (Mục 1, 4, 7) ghi rõ 4 nguyên tắc bất biến:
   - Nguyên tắc 1: Đăng ký Card tại G-1 PREPARE.
   - Nguyên tắc 2: Quy chuẩn đặt tên đối xứng 1:1 (`SPEC_WT<X>`, `PLAN_WT<X>`, cú pháp ngắn `TRACE_WT<X>.md`).
   - Nguyên tắc 3: Tự động hóa qua `NRH-1.2.12`.
   - Nguyên tắc 4: Pre-Sign Dry-Run qua `--close-prepare` hiển thị `🛑 [AWAITING_OWNER_APPROVAL]`.
3. Cập nhật `.agents/rules/maker_checker_policy.md`, `.agents/rules/ssot-and-atlas-governance.md`, `.agents/skills/ops-harness-task-prep/SKILL.md`.

### WP-02: Nâng Cấp Logic Mã Nguồn `crates/nautilus-rust-harness/src/main.rs`
1. Sửa hàm `load_or_init_worktree_states`:
   - Ưu tiên đọc từ `repo_root/docs/reports/worktree_harness_state.json`.
   - Nếu không có, đọc từ `resolve_project_main_root(repo_root)/docs/reports/worktree_harness_state.json`.
   - Không ghi đè làm mất các thẻ `WT-7..WT-N` khi đọc thành công.
2. Nâng cấp xử lý `--prepare-wt <wt_id>`:
   - Nếu tìm thấy card: chuyển sang `PREPARED_LESSONS_INJECTED`.
   - Nếu KHÔNG tìm thấy card: tự động phát hiện nhánh git và thư mục worktree trong `.worktrees/`, đọc `task_contract.json` nếu có, khởi tạo struct `WorktreeHarnessCardState` chuẩn và thêm vào mảng `states`.
   - Lưu lại vào toàn bộ `collect_intra_project_targets`.
3. Tự động sinh template `docs/traces/TRACE_WT<X>.md` nếu chưa có:
   - Viết sẵn 6 tiêu đề cấp 2 chuẩn DO-178C.
   - Cảnh báo nếu file đã có nhưng thiếu 1 trong 6 tiêu đề.
4. Gia cố cổng bảo vệ Pre-Sign Dry-Run trong `--owner-sign`:
   - Nếu `card.lifecycle_state != "READY_FOR_OWNER_SIGN"` và `!= "OWNER_SIGNED"`, lập tức fail-closed với thông báo lỗi giải thích rõ ràng và yêu cầu chạy `--close-prepare {wt_id}` trước.

### WP-03: Biên Dịch, Kiểm Thử & Đóng Gói Nhị Phân `NRH-1.2.12`
1. Tăng phiên bản `Cargo.toml` từ `1.2.11` lên `1.2.12`.
2. Chạy `cargo test --manifest-path crates/nautilus-rust-harness/Cargo.toml` bảo đảm 100% tests pass.
3. Chạy `cargo clippy --manifest-path crates/nautilus-rust-harness/Cargo.toml --all-targets -- -D warnings` bảo đảm 0 warnings.
4. Biên dịch release: `cargo build --release --manifest-path crates/nautilus-rust-harness/Cargo.toml`.
5. Tạo thư mục `bin/releases/NRH-1.2.12/` và sao chép file nhị phân `nautilus-rust-harness.exe`.
6. Tính mã băm FNV1a-64, sinh `runtime_manifest.json` và file `.fnv1a64`.
7. Đăng ký runtime mới vào `harness/config/rust_runtime_registry.json`.
8. Tự động đồng bộ runtime lock sang `D:\nautilus-rust-v2\.agents\harness_runtime_lock.json`.

### WP-04: Thử Nghiệm Kiểm Chứng Thực Tế & Đóng Phiếu Bàn Giao
1. Chạy lệnh `--wt-status` từ binary mới trên `D:\nautilus-rust-v2` để kiểm tra danh sách worktree toàn vẹn.
2. Thử nghiệm Dynamic Onboarding trên một Worktree giả lập để xác minh sinh card và trace tự động.
3. Thử nghiệm cổng Pre-Sign Dry-Run để xác minh bị chặn đúng như thiết kế khi chưa chạy `--close-prepare`.
4. Cập nhật phiếu bàn giao `ESC-011` trong `docs/traces/HARNESS_INBOX_ESCALATIONS.md` thành `RESOLVED_BY_NRH-1.2.12`.
5. Bàn giao cho Chủ sở hữu.

---

## 2. Tiêu Chí Nghiệm Thu Từng Trạm (`Gate Verification Matrix`)

| Trạm | Điều Kiện Vượt Qua | Công Cụ Kiểm Chứng |
| :---: | :--- | :--- |
| **G-1 (Spec & Governance)** | `SPEC_13` và `PLAN_13` đối xứng 1:1; `L-062` được ghi trong Sổ Cái; `AGENTS.md` cập nhật 4 nguyên tắc. | Git diff, file check |
| **G-2 (Code Implementation)** | `main.rs` có hàm Dynamic Onboarding, Autogen Trace, và Pre-Sign Dry-Run guard. | `cargo check` |
| **G-3 (Unit & Quality Tests)** | Tất cả test trong `nautilus-rust-harness` pass; clippy sạch 0 cảnh báo. | `cargo test`, `cargo clippy` |
| **G-4 (Packaging & Delivery)** | Nhị phân `NRH-1.2.12` được tạo, manifest và FNV1a hash hợp lệ; lock file `nautilus-rust-v2` trỏ vào `NRH-1.2.12`. | `Test-Path`, FNV1a verify |
| **G-5 (End-to-End Live Audit)** | Kiểm chứng thành công các cờ `--prepare-wt` và `--owner-sign` hoạt động theo hành vi mới. | Binary execution run |
