---
id: PLAN_WT32_AUTO_DEFECT_LOGGING
spec_id: SPEC_WT32_AUTO_DEFECT_LOGGING
milestone: WT-32
status: IN_PROGRESS
---

# KẾ HOẠCH THỰC THI `WT-32` (`PLAN_WT32_AUTO_DEFECT_LOGGING.md`)

1. **Hạng mục A (`universal_gates.rs`)**:
   - Bổ sung kiểm tra 2 chiều trong `audit_trace_honesty` + 2 unit test mới (reverse dishonesty fail-closed & clean zero-defect pass).
2. **Hạng mục B (`main.rs`)**:
   - Thêm helper `sync_audit_defects_to_registry` (`DefectAuditScope::QualityAudit` vs `GateAudit`) và `print_wt_defect_lines`.
   - Gọi trong `execute_quality_audit_with_options`, `--pipeline`, `--close-prepare`; dời Bảng Giám Sát `--close-prepare` xuống sau khi chạy đủ audit và sync `defects_logged`.
   - Bổ sung unit test cho auto-log `PENDING_FIX` $\to$ `RESOLVED_ON_REVERIFY`.
3. **Hạng mục C (Verification & Packaging)**:
   - Chạy `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace`, `--audit-quality WT-32`, `--close-prepare WT-32`.
   - Sau khi Owner ký `\vault\sign WT-32` (hoặc CI/seal nếu cấu hình) và `--build-release-binary`, phát hành `NRH-1.4.5` đồng bộ sang `D:\nautilus-rust-v2`.
