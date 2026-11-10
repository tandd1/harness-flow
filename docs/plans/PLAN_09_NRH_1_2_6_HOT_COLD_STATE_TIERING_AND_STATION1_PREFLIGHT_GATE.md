---
id: PLAN_09_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: NRH-1.2.6
status: READY_FOR_EXECUTION
superseded_by: null
target_files:
  - D:\harness-flow\crates\nautilus-rust-harness\src\main.rs
  - D:\harness-flow\docs\traces\HARNESS_INBOX_ESCALATIONS.md
  - D:\harness-flow\docs\traces\HARNESS_OS_LESSONS_LEDGER.md
created_at: 2026-11-10
commit_binding: null
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_09`): NÂNG CẤP PHIÊN BẢN `NRH-1.2.6` — PHÂN TẦNG STATE NÓNG/LẠNH, DYNAMIC ONBOARDING & CHỐT CHẶN TIỀN ĐIỀU KIỆN TRẠM 1

- **Tài liệu Kế hoạch**: [`docs/plans/PLAN_09_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE.md`](file:///D:/harness-flow/docs/plans/PLAN_09_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE.md)
- **Đặc tả Kỹ thuật Đối chiếu**: [`docs/specs/SPEC_07_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE.md`](file:///D:/harness-flow/docs/specs/SPEC_07_NRH_1_2_6_HOT_COLD_STATE_TIERING_AND_STATION1_PREFLIGHT_GATE.md)
- **Hộp thư tiếp nhận**: [`docs/traces/HARNESS_INBOX_ESCALATIONS.md`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md) (`ESC-008`)
- **Kho thực thi**: `D:\harness-flow`
- **Phiên bản nâng cấp**: `NRH-1.2.5` $\longrightarrow$ **`NRH-1.2.6`**
- **Trạng thái**: `READY_FOR_EXECUTION`

---

## 1. Bản Đồ 4 Pha Thực Thi Nâng Cấp Harness OS

```mermaid
flowchart TD
    subgraph PHASE1 ["Pha 1: Kiến Trúc Phân Tầng Trạng Thái Nóng/Lạnh"]
        P1_1["Tách worktree_active_state.json (Active O(1) <= 2KB)\nvà worktree_archive_ledger.jsonl (Cold Ledger)"]
        P1_2["Viết hàm archive_settled_worktree_card\nkhi Trạm 6 --complete-seal hoàn tất"]
        P1_3["Bảo toàn lớp tương thích ngược\n(Virtual Union đọc hợp nhất cả 2 vùng)"]
        P1_1 --> P1_2 --> P1_3
    end

    subgraph PHASE2 ["Pha 2: Dynamic Onboarding Hook & Bỏ Giới Hạn Cứng"]
        P2_1["Bỏ thông báo lỗi cứng: expected WT-1..WT-6"]
        P2_2["Triển khai detect_or_onboard_worktree:\ntự đọc git branch & git worktree list"]
        P2_3["Hỗ trợ mọi định danh: WT-7, WT-8, HOTFIX, PHASE2"]
        P2_1 --> P2_2 --> P2_3
    end

    subgraph PHASE3 ["Pha 3: Chốt Chặn Tiền Điều Kiện Trạm 1 (Prepare Gate)"]
        P3_1["Station 1 Pre-Flight Lock:\nChặn biên dịch/test nếu chưa chạy --prepare-wt"]
        P3_2["Dual-Artifact Invariant Gate:\nBắt buộc có SPEC_<WT> và PLAN_<WT> trước khi code"]
        P3_3["Auto-Chaining Close-Prepare:\nTự động kích hoạt thông báo Trạm Ký khi test pass 100%"]
        P3_1 --> P3_2 --> P3_3
    end

    subgraph PHASE4 ["Pha 4: Kiểm Thử, Đóng Gói Binary NRH-1.2.6 & Auto-Sync"]
        P4_1["Viết Unit Test Suite kiểm chứng 3 phân hệ mới"]
        P4_2["Chạy cargo test & cargo clippy trong D:\harness-flow"]
        P4_3["Đóng gói Binary Vault NRH-1.2.6"]
        P4_4["Cập nhật .agents/harness_runtime_lock.json sang dự án con"]
        P4_1 --> P4_2 --> P4_3 --> P4_4
    end

    PHASE1 --> PHASE2 --> PHASE3 --> PHASE4
```

---

## 2. Hướng Dẫn Thực Hiện Từng Bước Chi Tiết

### Bước 1: Hiện thực hóa Phân tầng Hot-Cold trong `crates/nautilus-rust-harness/src/main.rs`
1. Sửa hàm `load_or_init_worktree_states`:
   - Ưu tiên đọc [`docs/reports/worktree_active_state.json`](file:///D:/nautilus-rust-v2/docs/reports/). Nếu chưa có, nạp từ `worktree_harness_state.json` và lọc các thẻ có `lifecycle_state != "CLOSED_WITH_EVIDENCE"`.
   - Các thẻ `CLOSED_WITH_EVIDENCE` được lưu vào [`docs/reports/worktree_archive_ledger.jsonl`](file:///D:/nautilus-rust-v2/docs/reports/).
2. Sửa hàm `save_worktree_states`:
   - Ghi thẻ active vào `worktree_active_state.json`.
   - Ghi thẻ đã seal vào `worktree_archive_ledger.jsonl`.
   - Ghi bản hợp nhất vào `worktree_harness_state.json` để giữ 100% khả năng tương thích ngược.

### Bước 2: Bỏ giới hạn cứng và hỗ trợ Dynamic Onboarding
1. Trong khối xử lý `--prepare-wt`:
   - Tìm kiếm `card` theo `wt_id`.
   - Nếu không tìm thấy trong active states: Gọi hàm `detect_or_onboard_worktree(&repo_root, &wt_id)`.
   - Hàm này chạy lệnh `git branch --show-current` và `git worktree list`, tự động lấy đường dẫn và nhánh Git của worktree hiện tại, khởi tạo thẻ mới với `lifecycle_state: "PREPARED_LESSONS_INJECTED"`.

### Bước 3: Thêm Station 1 Pre-Flight Lock
1. Thêm hàm kiểm tra `verify_worktree_station1_lock(&repo_root)` vào trước quy trình quét `parse_rust_file`:
   - Xác định worktree hiện tại thông qua `git rev-parse --show-toplevel`.
   - Nếu worktree này chưa có trạng thái $\ge \text{PREPARED\_LESSONS\_INJECTED}$, lập tức trả về `Err(...)` với mã thoát `2` và hướng dẫn chạy `--prepare-wt`.
2. Kiểm tra sự tồn tại của `docs/specs/SPEC_<WT>_*.md` và `docs/plans/PLAN_<WT>_*.md`. Nếu thiếu, in cờ cảnh báo bắt buộc tạo Spec/Plan trước khi bắt đầu code.

### Bước 4: Kiểm thử, Build Release Binary `NRH-1.2.6` và Đồng bộ
1. Chạy test xác nhận:
   ```powershell
   cargo test --manifest-path D:\harness-flow\Cargo.toml
   cargo clippy --manifest-path D:\harness-flow\Cargo.toml --all-targets -- -D warnings
   ```
2. Đóng gói Binary Vault:
   ```powershell
   cargo run --manifest-path D:\harness-flow\Cargo.toml --bin nautilus-rust-harness -- --repo-root D:\harness-flow --build-release-binary --release-id NRH-1.2.6
   ```
3. Chạy đồng bộ quản trị sang dự án:
   ```powershell
   D:\harness-flow\harness-rust.cmd --repo-root D:\nautilus-rust-v2 --sync-governance
   ```
4. Đóng phiếu `ESC-008` trong [`D:\harness-flow\docs\traces\HARNESS_INBOX_ESCALATIONS.md`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md) thành `RESOLVED_BY_NRH-1.2.6`.
