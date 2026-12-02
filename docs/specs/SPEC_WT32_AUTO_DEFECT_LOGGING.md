---
id: SPEC_WT32_AUTO_DEFECT_LOGGING
module: enterprise_agent_harness
pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES
milestone: WT-32
status: APPROVED_FOR_EXECUTION
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - docs/specs/SPEC_WT32_AUTO_DEFECT_LOGGING.md
  - docs/plans/PLAN_WT32_AUTO_DEFECT_LOGGING.md
  - docs/traces/TRACE_WT32.md
created_at: 2026-12-02
updated_at: 2026-12-02
commit_binding: pending
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`WT-32` / `SPEC_WT32_AUTO_DEFECT_LOGGING.md`)
## Tự Động Ghi Nhận Lỗi, Khắc Phục Và Rà Soát Hai Chiều Cho Mọi Worktree Sau

- **Kế hoạch thực thi 1:1**: [`PLAN_WT32_AUTO_DEFECT_LOGGING.md`](../plans/PLAN_WT32_AUTO_DEFECT_LOGGING.md)
- **Phạm vi**: Khắc phục lỗ hổng `NRH-1.4.4` khiến bảng giám sát các WT mặc định báo `0 lỗi đã ghi nhận` khi từng gặp lỗi/blocker trước khi pass.

## 1. Lỗ Hổng Đã Xác Minh
1. **`HF-DF-01` (`main.rs` — `execute_quality_audit_with_options`, `--close-prepare`, `--pipeline`)**: Khi gate gặp `Blocked` / `AUDIT_FAIL`, Harness chỉ in lỗi và thoát mà không tự ghi vào `docs/reports/defect_and_bug_registry.json`, và khi lần chạy sau PASS cũng không đánh dấu cách sửa.
2. **`HF-DF-02` (`main.rs` — Thứ tự in Bảng Giám Sát `--close-prepare` & `--pipeline`)**: `--close-prepare` in Bảng Giám Sát trước khi chạy `execute_quality_audit_with_options` và `audit_trace_honesty`, còn `--pipeline` không liệt kê chi tiết `Symptom | Cause | Fix`.
3. **`HF-DF-03` (`universal_gates.rs` — `audit_trace_honesty`)**: Chỉ kiểm tra 1 chiều (khi `TRACE` ghi `zero defects` nhưng registry > 0), bỏ lọt trường hợp `TRACE` liệt kê bug đã sửa nhưng `defect_and_bug_registry.json` = 0.

## 2. Yêu Cầu Đích (`WT-32`)
1. Tự động ghi `PENDING_FIX` vào `defect_and_bug_registry.json` khi gặp `Blocked` / unwaived `Unverified` / `AUDIT_FAIL`, và tự chuyển sang `RESOLVED_ON_REVERIFY` khi lần chạy sau PASS (đồng bộ `defects_logged` an toàn, không ghi DB khi chạy unit test trên thư mục tạm).
2. Kiểm tra 2 chiều trong `audit_trace_honesty`: chặn fail-closed nếu `## [DEFECTS_AND_BUGS_FIXED]` ghi nhận lỗi nhưng `defect_registry == 0`.
3. In Bảng Giám Sát sau khi chạy đủ audit và hiển thị từng dòng `Symptom | Cause | Fix` thống nhất giữa `--close-prepare` và `--pipeline`.
4. Cập nhật quy chế `sync_governance_to_all_projects` / `AGENTS.md` (yêu cầu `--log-defect` cho mọi lỗi build/test thủ công trước `--close-prepare`) và đóng gói release binary `NRH-1.4.5`.
