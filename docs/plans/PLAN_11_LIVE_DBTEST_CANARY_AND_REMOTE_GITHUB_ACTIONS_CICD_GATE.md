---
id: PLAN_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: ESC-009
status: READY_FOR_EXECUTION
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - docs/traces/HARNESS_INBOX_ESCALATIONS.md
  - docs/specs/SPEC_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md
  - docs/plans/PLAN_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md
created_at: 2026-11-15
commit_binding: null
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_11` / `ESC-009` / `NRH-1.2.10`): HIỆN THỰC HÓA LIVE DBTEST CANARY (`5442`/`5433`) & ĐỐI SOÁT 2-TIER CI/CD TRONG HARNESS FLOW

- **Tài liệu Đặc tả (`1:1 Symmetric Pairing`)**: [`docs/specs/SPEC_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md`](file:///D:/harness-flow/docs/specs/SPEC_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md)
- **Kế hoạch Thực thi (`1:1 Symmetric Pairing`)**: [`docs/plans/PLAN_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md`](file:///D:/harness-flow/docs/plans/PLAN_11_LIVE_DBTEST_CANARY_AND_REMOTE_GITHUB_ACTIONS_CICD_GATE.md)
- **Phiếu Bàn Giao (`HARNESS_INBOX_ESCALATIONS.md`)**: [`ESC-009`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md)
- **Kho thực thi**: `D:\harness-flow`
- **Phiên bản Binary Đích**: `NRH-1.2.10` (Kế thừa và thay thế `NRH-1.2.9`)

---

## 1. Sơ Đồ Luồng Thực Thi 6 Bước (`T001`..`T006`)

```mermaid
flowchart TD
    T001["T001: Mở rộng bảng ánh xạ SQL Objects & Canary Queries cho WT-2..WT-21\n(Bao gồm portfolio_cash_flows, portfolio_state, portfolio_state_log cho WT-19)"] --> T002["T002: Nâng cấp execute_dbtest_verification trong main.rs\n(Khám phá cổng 5433/5442, chạy BEGIN..INSERT/UPSERT..SELECT..ROLLBACK qua psql/docker exec)"]
    T002 --> T003["T003: Xóa bỏ nhánh lùi tĩnh PASS_STATIC_SCHEMA_ONLY\n(Fail-Closed nếu requires_db_test=true nhưng DB không phản hồi hoặc SQL lỗi)"]
    T003 --> T004["T004: Tích hợp 2-Tier CI/CD Gate vào execute_pipeline_ssot & execute_cicd_verification\n(Tier 1: Local CI Parity trước khi Owner ký; Tier 2: Remote gh run list sau khi push)"]
    T004 --> T005["T005: Kiểm chứng kịch bản không nghẽn luồng và hiển thị Báo cáo CI/CD cho User\n(Hỗ trợ push hướng dẫn và gh run watch khi status in_progress)"]
    T005 --> T006["T006: Chạy cargo test tại D:\\harness-flow & đóng gói NRH-1.2.10 khi Owner phê duyệt"]
```

---

## 2. Chi Tiết Các Task Thực Thi (`T001`..`T006`)

| Mã Task | File Mục Tiêu | Nội Dung Thực Hiện Cụ Thể | Tiêu Chí Nghiệm Thu (`AC`) |
| :---: | :--- | :--- | :--- |
| **`T001`** | `crates/nautilus-rust-harness/src/main.rs` | Cập nhật `required_objects` trong `execute_dbtest_verification` bao phủ đầy đủ `WT-2`, `WT-4`, `WT-6`, `WT-7..WT-21` (ví dụ `WT-19` $\to$ `portfolio_cash_flows`, `portfolio_state`, `portfolio_state_log`, `allocations`). | Không còn Worktree DB nào bị rơi vào nhánh mặc định thiếu bảng mục tiêu. |
| **`T002`** | `crates/nautilus-rust-harness/src/main.rs` | Viết hàm `run_live_postgres_rollback_canary(wt_id)` hỗ trợ cả `127.0.0.1:5433` (GitHub Actions service container) và `docker exec nautilus-rust-v2-postgres psql -p 5442` (Local Docker container), thực thi `BEGIN; <INSERT/UPSERT>; <SELECT READ-BACK>; ROLLBACK;` với `-v ON_ERROR_STOP=1`. | Thực thi SQL thật trên PostgreSQL 16, xác nhận `0` dòng rò rỉ sau `ROLLBACK`. |
| **`T003`** | `crates/nautilus-rust-harness/src/main.rs` | Loại bỏ nhánh `else { ("STATIC_SCHEMA_DDL_RECEIPT", "PASS_STATIC_SCHEMA_ONLY") }` khi `card.requires_db_test == true`. Nếu DB không sống hoặc câu lệnh SQL lỗi $\to$ `anyhow::bail!("[DBTEST_LIVE_CANARY_FAILED] ...")`. | `dbtest_verified` chỉ bằng `true` khi chạy thành công trên Postgres thật. |
| **`T004`** | `crates/nautilus-rust-harness/src/main.rs` | Tích hợp **Tier 1 Local CI Parity** vào Pass 1 của `execute_pipeline_ssot` (chạy test, clippy, verify, hiển thị trong Bảng Giám Sát User trước khi Owner ký). Nâng cấp `execute_cicd_verification` để kiểm tra **Tier 2 Remote CI** qua `gh run list --commit <HEAD_SHA>`. | Không cho phép bỏ qua kiểm chứng CI/CD trong luồng flow; xóa bỏ hoàn toàn pass tĩnh ngầm. |
| **`T005`** | `crates/nautilus-rust-harness/src/main.rs` | Trong `execute_cicd_verification`, nếu commit chưa push hoặc đang chạy (`in_progress`), xuất hướng dẫn rõ ràng (`git push origin <branch>` / `gh run watch <run_id>`) thay vì crash ngẫu nhiên hoặc pass giả. | Luồng `harness flow` minh bạch, hướng dẫn chi tiết bước tiếp theo cho Agent/User. |
| **`T006`** | `crates/nautilus-rust-harness/` | Chạy `cargo test` và `cargo clippy -- -D warnings` trên `D:\harness-flow`, sau đó đóng gói release binary `NRH-1.2.10` khi có lệnh của Owner. | Phiếu `ESC-009` chuyển sang `RESOLVED_BY_NRH-1.2.10`. |

---

## 3. Danh Sách Kiểm Tra Nghiệm Thu (`Acceptance Criteria`)

- [ ] `AC-1`: `ESC-009` được ghi nhận trong [`docs/traces/HARNESS_INBOX_ESCALATIONS.md`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md) với phiên bản đích `NRH-1.2.10`.
- [ ] `AC-2`: `--dbtest-verify WT-19` thực thi `BEGIN; INSERT/UPSERT ...; SELECT ...; ROLLBACK;` trực tiếp trên PostgreSQL `5442`/`5433` và thất bại ngay (`Fail-Closed`) nếu không có DB thật hoặc sai tên cột.
- [ ] `AC-3`: Pass 1 của `execute_pipeline_ssot` cưỡng chế kiểm tra Local CI Parity và hiển thị mục CI/CD trong `📊 BẢNG GIÁM SÁT TOÀN DIỆN CHO USER` trước khi dừng chờ Owner ký.
- [ ] `AC-4`: `--cicd-verify <WT-X>` truy vấn trạng thái GitHub Actions thật qua `gh run list --commit <SHA>` và ghi `remote_run_id` + `remote_run_url` vào `ci_attestation_receipt_<wt>.json`.
- [ ] `AC-5`: Toàn bộ unit/integration tests trong `D:\harness-flow` đạt `100% PASS` với `0` cảnh báo Clippy, đóng gói thành công `NRH-1.2.10`.
