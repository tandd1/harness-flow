---
trigger: always_on
description: Quy tắc cưỡng chế Hệ thống Tài liệu Kiến trúc Sống (Living Doct Atlas), CodeGraph & Graphify, 6 Thành phần Kiến trúc (P1-P6), 5 Tầng ICD Hàng không Vũ trụ (L1-L5), 4 Câu hỏi Thẩm định (Q1-Q4), ánh xạ 1:1 Python-to-Rust, Ma trận Nghiệm thu 7 Miền và Lộ trình Đọc Tài liệu theo Giai đoạn (Progressive Disclosure).
---

# Quy Tắc Cưỡng Chế Hệ Thống Tài Liệu Kiến Trúc Sống (`living-architecture-doct.md`)

Quy tắc cưỡng chế (`trigger: always_on`) nạp vào mọi phiên làm việc trên **`D:\nautilus-rust-v2`** và **`D:\harness-flow`**.

---

## 1. Quy Trình 6 Giai Đoạn (`G-1..G-6`) & Tra Cứu Trước Khi Sửa Code (`Pre-Edit Lookup`)

Tuân thủ 6 giai đoạn: **`G-1 DISCOVER` $\to$ `G-2 SPECIFY` $\to$ `G-3 PLAN` $\to$ `OWNER GATE APPROVE` $\to$ `G-4 IMPLEMENT` $\to$ `G-5 VERIFY` $\to$ `G-6 CLOSE`**. Tách biệt **`Discovery Scope`** (read-only toàn hệ thống) với **`Approved Mutation Scope`** (`allowed_paths`), và phân biệt **Giả thuyết của Agent** với **Sự thật Kỹ thuật đã chứng minh** (ghi `NOT_OBSERVED` nếu chưa đo thực tế). Trước khi lập Spec/Plan hoặc sửa code, **BẮT BUỘC** tra cứu 4 bước và lập **Architecture Impact Map 7 Miền** (Runtime, Container, DB, API, Dashboard, Tests, Worktree):
1. **Bản đồ Kiến trúc Sống**: `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` & `docs/architecture/living_atlas_status.json`.
2. **Đối chiếu 1:1 Python $\leftrightarrow$ Rust**: `docs/architecture/01_PYTHON_TO_RUST_MIGRATION_PARITY_MAP.md` (khớp file `.py` gốc ở `D:\nautilus-v2` với `.rs` đích, cấm tạo file/struct trùng).
3. **Hồ sơ Dossier**: `docs/architecture/dossiers/<MODULE>_DOSSIER.md` & `docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md`.
4. **Phân Định 4 Công Cụ & Freshness Gate (`Cấm Đồng Nhất Bằng Chứng`)**:
   - **L1 AST (`cargo check`)**: Cú pháp/kiểu dữ liệu (mù ngữ nghĩa kinh tế).
   - **CodeGraph (`codegraph explore`)**: Call-Paths, Callers, Callees, Dynamic Dispatch.
   - **Graphify (`graphify-out/graph.json`)**: Phụ thuộc liên module.
   - **Archy (`arch_doc_sync`)**: 8 thẻ `@doct`, link Markdown, cấu trúc SSOT (không thay thế kiểm thử hành vi).
   - Nếu thay đổi làm gãy hàm gọi Upstream (`d=1 WILL BREAK`), **DỪNG NGAY (`HALT`)** báo Owner.

---

## 2. Liên Kết Bắt Buộc: 6 Thành Phần (`P1..P6`) $\times$ 5 Tầng ICD (`L1..L5`) $\times$ 4 Câu Hỏi (`Q1..Q4`)

Mọi file `.rs` trong `crates/*/src/` bắt buộc mở đầu bằng **8 thẻ chuẩn hóa**:
```rust
//! @module: <COMMON_ICD | MODULE_A_DATA_PLANE | MODULE_B_STRATEGY_CORE | MODULE_C_LEARNING_LOOP | MODULE_D_TELEMETRY | MODULE_E_RISK_RECON | NAUTILUS_RUST_NODE>
//! @pillar: <P1_DATABASE_SCHEMA_AND_STORAGE | P2_DOMAIN_MODELS_AND_STATE_MACHINES | P3_STRATEGY_AND_GATE_LOGIC | P4_API_CONTRACTS_AND_REDIS_EVENTS | P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES | P6_RUNTIME_CONTAINERS_AND_WORKERS>
//! @icd_layers: <L1_AST, L2_CONTAINER_ENV / L2_HOT_RELOAD, L3_DB_SCHEMA, L4_JSON_WIRE, L5_FAIL_CLOSED>
//! @python_origin: <Đường dẫn file Python tương ứng bên D:\nautilus-v2>
//! @q1_owner: <Câu hỏi 1 (Ownership): File này là gì, sở hữu nghiệp vụ gì và làm gì?>
//! @q2_coupling: <Câu hỏi 2 (Coupling): Upstream ai gọi nó -> Downstream nó gọi crate / bảng SQL / file config nào?>
//! @q3_bounds: <Câu hỏi 3 (Bounds): Đơn vị vật lý và dải biên [min, max] của các thông số là gì? Vi phạm thì Fail-Closed thế nào?>
//! @q4_test: <Câu hỏi 4 (Tests): Đường dẫn và tên hàm #[test] bảo vệ trực tiếp file này>
```

---

## 3. Xử Lý Cảnh Báo `🚨 [AGENT_DOCT_ACTION_REQUIRED]` & Cập Nhật Phase/Task

Sau khi sửa code, chạy `cargo run --manifest-path crates/nautilus-rust-harness/Cargo.toml --bin arch_doc_sync -- --sync --verify`:
- `[MISSING_DOCT_HEADER_TAGS]`: Thêm đủ 8 thẻ `//! @...` vào đầu file `.rs`.
- `[UNDOCUMENTED_SYMBOL]`: Thêm `///` (chức năng, đơn vị, biên `[min, max]`) trên `pub` symbol tại dòng `#L`.
- `[BROKEN_FILE_LINK]`: Sửa đường dẫn link Markdown trỏ đúng file.

---

## 4. Ma Trận Nghiệm Thu 7 Miền Theo Loại Hình Work Package (`7-Domain Acceptance Matrix`)

Để triệt tiêu việc viết test giả lập hoặc bỏ sót kiểm chứng thực tế, mọi Work Package bắt buộc áp dụng phương thức kiểm chứng tương ứng với miền nghiệp vụ:

| Miền Nghiệp Vụ | Loại Thay Đổi | Phương Pháp Kiểm Chứng Bắt Buộc | Lệnh Kiểm Chứng Mẫu | Tiêu Chuẩn Pass |
| :--- | :--- | :--- | :--- | :--- |
| **1. Behavioral Logic** | Thuật toán, Trailing Stop, Risk Gate | Unit Test / Property Test (`#[test]`) | `cargo test -p <crate> -- <fn_name>` | Exit code 0, 100% assertions pass |
| **2. Bug Fix** | Khắc phục lỗi, phục hồi bất biến | Reproducing Regression Test | `cargo test --test <regression_suite>` | Test chứng minh lỗi đã biến mất |
| **3. API & Wire** | JSON/YAML wire schema, Redis Events | Contract Validation Test | `python -m pytest tests/test_api_contract.py` | Schema khớp 100% không gãy wire |
| **4. Database / SQL** | DDL migration, Index, Views | DB Transactional Rollback & Readback | `psql -c "\d <table>" && psql -c "SELECT ..."` | Bảng/cột khởi tạo thành công, rollback sạch |
| **5. Dashboard / UI** | HTML, Chart, Presentation Switcher | Static Template Render / Headless Lint | `python scripts/guards/ui_render_guard.py` | 0 syntax errors, 0 broken script links |
| **6. Architecture / Config** | Naming, Scope, Taxonomy, Living Doct | Living Doct Sync & Scope Containment | `arch_doc_sync -- --verify` | 0 broken links, 0 taxonomy violations |
| **7. Governance / Rules** | AGENTS.md, Sách lược, Policies | Token Hygiene & Structural Parser | `python scripts/guards/plan_quality_guard.py` | Tuân thủ 100% quy chế token & Red Lines |

---

## 5. Lộ Trình Đọc Tài Liệu Theo Giai Đoạn (`Progressive Disclosure Matrix`)

Để kiểm soát trần token TTFT (< 150,000 tokens) và tối ưu hóa chi phí ngữ cảnh, Agent TUÂN THỦ NGHIÊM NGẶT thứ tự nạp tài liệu:

| Giai Đoạn | Tài Liệu Được Phép Đọc | Tài Liệu BỊ CẤM Đọc (Quá Sớm / Token Waste) | Mục Tiêu Ngữ Cảnh |
| :--- | :--- | :--- | :--- |
| **G-1: DISCOVER** | `task_contract.json`, `TASK_STATE_CARD.txt`, CodeGraph search | Toàn bộ các file `.rs` trong `crates/`, full SQL dumps | Định vị nhanh điểm va chạm kiến trúc |
| **G-2: SPECIFY** | `SPEC_*.md` hiện hành, `living_atlas_status.json` | Test suites cũ, mã nguồn các crate không liên quan | Khóa chặt ranh giới đột phá và 5 tầng ICD |
| **G-3: PLAN** | `SPEC_*.md`, `PLAN_*.md`, target file outlines | Full database records, git log toàn bộ lịch sử | Thiết lập ma trận AC -> Verify liên kết thực tế |
| **G-4: IMPLEMENT** | Target files trong `allowed_paths`, `///` doc headers | Files ngoài scope, governance archive, old traces | Thực thi vi phẫu chính xác với shortest diff |
| **G-5: VERIFY** | File test trực tiếp, lệnh test, script guards | Monolithic documentation, full diffs không cần thiết | Bằng chứng vật lý thực tế (physical evidence) |
| **G-6: CLOSE** | `TRACE_WT*.md`, `--audit-quality`, `--close-prepare` | Re-reading all code files | Xác thực 2PC và ký duyệt đóng gói |
