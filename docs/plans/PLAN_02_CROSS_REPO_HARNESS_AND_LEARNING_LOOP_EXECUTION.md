# KẾ HOẠCH THỰC THI KHUNG SẮT 5 BƯỚC & VÒNG LẶP BÀI HỌC LIÊN KHO (`PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md`)

- **Tài liệu**: [`docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md`](file:///D:/harness-flow/docs/plans/PLAN_02_CROSS_REPO_HARNESS_AND_LEARNING_LOOP_EXECUTION.md)
- **Đặc tả tham chiếu**: [`docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md`](file:///D:/harness-flow/docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md)
- **Sổ cái bài học HSM8**: [`docs/traces/ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md)

---

## 1. Checklist Triển Khai Khung Cứng 5 Bước (`5-Stage Deterministic State Machine`)

- [x] **Bước 1**: Chuẩn hóa 6 thư mục con trong `D:\harness-flow\docs\` (`architecture/`, `specs/`, `plans/`, `decisions/`, `traces/`, `reports/`) đồng bộ 100% với `D:\nautilus-rust-v2\docs\`.
- [x] **Bước 2**: Xuất bản đặc tả [`SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md`](file:///D:/harness-flow/docs/specs/SPEC_02_AGENTIC_HARNESS_ENGINEERING_AND_CROSS_REPO_LIFECYCLE.md) và [`00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md) kèm sơ đồ `Mindmap-as-Code`.
- [x] **Bước 3**: Khởi tạo Sổ Cái Bài Học Kỹ Thuật [`ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md) (`L-001..L-008`) cho toàn bộ 6 gói Worktree (`WT-1..WT-6`).
- [ ] **Bước 4**: Nâng cấp Binary [`arch_doc_sync.rs`](file:///D:/nautilus-rust-v2/crates/nautilus-rust-node/src/bin/arch_doc_sync.rs) trên `D:\nautilus-rust-v2` tích hợp 4 lệnh điều khiển Máy Trạng Thái Cứng:
  1. `--prepare-wt <WT-1..WT-6>`: Đồng bộ nhánh `main`, nạp bài học từ `ENGINEERING_LESSONS_LEDGER.md`, mở khóa trạng thái `PREPARED_LESSONS_INJECTED`.
  2. `--close-prepare <WT-1..WT-6>`: Kiểm tra `0` vi phạm `allowed_paths`, `100% TIER_3_PRODUCTION_VERIFIED`, chấm điểm `TRACE_WT<X>` đạt `score-trace >= 3/3` (`[DECISIONS]`, `[FRICTION_TAGS]`, `[LESSON_CANDIDATES]`), chuyển sang `READY_FOR_OWNER_SIGN` và bắt buộc **DỪNG (`[AWAITING_OWNER_APPROVAL]`)**.
  3. `--owner-sign <WT-1..WT-6>`: Cấp chữ ký phê duyệt của Chủ sở hữu (`OWNER_SIGNED`).
  4. `--complete-seal <WT-1..WT-6>`: Tự động trích xuất bài học mới từ `TRACE_WT<X>` ghi nối vào `ENGINEERING_LESSONS_LEDGER.md`, gộp nhánh vào `main` và khóa trạng thái `COMPLETED_AND_LEARNED`.
