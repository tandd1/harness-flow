---
id: PLAN_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: NRH-1.2.15
status: APPROVED_AND_FROZEN
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - sql/01_harness_os_services_live_schema.sql
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/architecture/02_PHASE_TASK_EVOLUTION_LEDGER.md
  - docs/traces/NEXT_AGENT_HANDOVER_BRIEF.md
  - docs/traces/ENGINEERING_LESSONS_LEDGER.md
  - docs/traces/archive/
  - docs/specs/archive/
  - docs/plans/archive/
  - AGENTS.md
  - .agents/rules/ssot-and-atlas-governance.md
  - .agents/rules/token-efficiency.md
  - docs/specs/SPEC_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING.md
  - docs/plans/PLAN_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING.md
created_at: 2026-11-18
commit_binding: null
---

# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_16` / `NRH-1.2.15`): LỘ TRÌNH 5 GÓI CÔNG VIỆC TRIỂN KHAI LƯU TRỮ PHÂN TẦNG TÀI LIỆU SỐNG, THU GỌN MASTER ATLAS, ĐÁNH CHỈ MỤC VẾT THẨM ĐỊNH VÀ ĐỊNH TUYẾN MICRO-DOSSIER

- **Mã định danh**: `PLAN_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING`
- **Tài liệu Đặc tả Đối ngẫu 1:1**: [`docs/specs/SPEC_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING.md`](file:///D:/harness-flow/docs/specs/SPEC_16_TIERED_DOCUMENTATION_ARCHIVAL_SLIM_ATLAS_AND_TRACE_INDEXING.md)
- **Kho thực thi**: `D:\harness-flow` & `D:\nautilus-rust-v2`
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.2.15`
- **Trạng thái**: `APPROVED_AND_FROZEN`

---

## 1. Phân Rã Các Gói Công Việc (`Work Packages Breakdown`)

Lộ trình thực thi được phân rã thành 5 gói công việc độc lập và bổ trợ lẫn nhau, giải quyết dứt điểm tình trạng phình to tài liệu Markdown, loại bỏ nguy cơ xung đột Git Merge khi chạy nhiều Worktree song song, và tiết kiệm $> 85\%$ chi phí token khi Agent đọc ngữ cảnh kiến trúc:

```mermaid
flowchart TD
    WP1["WP-01: Khởi Tạo Bảng Task Ledger, Trace Registry & Handovers Trên Postgres :5442"]
    WP2["WP-02: Tinh Gọn Master Living Architecture Atlas (<= 20 KB) & Hoàn Thiện 7 Micro-Dossiers"]
    WP3["WP-03: Triển Khai Cơ Chế Cửa Sổ Trượt (Rolling Window <= 5 Tasks) Cho Evolution Ledger & Handover"]
    WP4["WP-04: Triển Khai Epoch-Based Archival Cho Worktree Artifacts & Tích Hợp Vào harness-cli"]
    WP5["WP-05: Kiểm Thử Đơn Vị (Q1-Q4), Cổng Rà Soát Cuối, Đóng Gói NRH-1.2.15 & Thẩm Định Thực Địa"]

    WP1 --> WP2
    WP2 --> WP3
    WP3 --> WP4
    WP4 --> WP5
```

---

### WP-01: Khởi Tạo Bảng Task Ledger, Trace Registry & Handovers Trên Postgres :5442
1. **Thiết lập kết nối PostgreSQL SSOT**:
   - Kết nối vào container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`.
2. **Khởi tạo DDL bảng cơ sở dữ liệu**:
   - **Tạo bảng `harness.task_execution_ledger`**: Lưu trữ toàn bộ lịch sử tiến hóa của từng task/phase/worktree (gồm: `task_id`, `wt_id`, `epoch`, `milestone`, `commit_sha`, `title`, `summary`, `decisions`, `friction_tags`, `lessons_produced`, `rubric_score`).
   - **Tạo bảng `harness.trace_registry`**: Chỉ mục hóa toàn bộ các file `TRACE_WT*.md` để truy vấn $O(1)$ (gồm: `wt_id`, `epoch`, `topic`, `spec_path`, `plan_path`, `trace_path`, `rubric_score`, `decisions_count`, `owner_signature`, `merged_sha`).
   - **Tạo bảng `harness.session_handovers`**: Lưu trữ biên bản bàn giao ca giữa các phiên Agent.
   - Tạo các chỉ mục tối ưu: `idx_task_ledger_epoch`, `idx_task_ledger_wt`, `idx_trace_registry_topic` (GIN text search), `idx_trace_registry_epoch`.
3. **Di trú dữ liệu hiện tại (Initial Backfill)**:
   - Viết kịch bản `tools/harness/migrate_legacy_traces_to_db.py` đọc toàn bộ 25 file `TRACE_WT1.md` đến `TRACE_WT25.md` và 25 Worktree Cards từ `harness.worktree_cards`.
   - Nạp đầy đủ 25 bản ghi vào bảng `harness.trace_registry` và bảng `harness.task_execution_ledger`.
   - **Đối soát tính toàn vẹn**: Chạy truy vấn SQL xác nhận đủ 25 bản ghi khớp 100% với danh sách worktree trên Git.

---

### WP-02: Tinh Gọn Master Living Architecture Atlas ($\le 20$ KB) & Tái Cấu Trúc Doct Generator (`main.rs`) Cho 7 Micro-Dossiers
1. **Tái cấu trúc bộ sinh tài liệu tự động trong `crates/nautilus-rust-harness/src/main.rs` (Root Cause Fix)**:
   - Sửa hàm `build_auto_inventory_markdown(&records)` (dòng 1677) và `run_arch_doc_sync_pass` (dòng 5650):
     - Không tiêm toàn bộ bảng inventory khổng lồ 133 KB vào `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`.
     - Phân rã 34+ records theo `@module` / `crates/` thành 7 lát cắt nhỏ và tiêm vào khối `<!-- AUTO-GENERATED-DOCT-INVENTORY:START -->` của 7 file tương ứng trong `docs/architecture/dossiers/MODULE_*_DOSSIER.md`.
     - Tạo hàm mới `build_master_atlas_sitemap_markdown(&records)` chỉ sinh ra bảng tổng kết Sitemap siêu gọn ($< 3$ KB) để tiêm vào Master Atlas.
2. **Rà soát và Phân tách nội dung `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` (187 KB)**:
   - Tách toàn bộ các phần mô tả chi tiết về hàm, struct, call flow của từng module và chuyển vào đúng 7 hồ sơ có sẵn trong `docs/architecture/dossiers/`:
     - Module A $\rightarrow$ `MODULE_A_DATA_PLANE_DOSSIER.md` (giữ $\le 15$ KB).
     - Module B $\rightarrow$ `MODULE_B_STRATEGY_CORE_DOSSIER.md` (giữ $\le 10$ KB).
     - Module C $\rightarrow$ `MODULE_C_LEARNING_LOOP_DOSSIER.md` (giữ $\le 13$ KB).
     - Module D $\rightarrow$ `MODULE_D_TELEMETRY_DOSSIER.md` (giữ $\le 10$ KB).
     - Module E $\rightarrow$ `MODULE_E_RISK_RECON_DOSSIER.md` (giữ $\le 12$ KB).
     - Common ICD $\rightarrow$ `COMMON_ICD_DOSSIER.md` (giữ $\le 11$ KB).
     - Assembly / Docker $\rightarrow$ `MASTER_SYSTEM_ASSEMBLY_DOSSIER.md` (giữ $\le 14$ KB).
3. **Viết lại Master Atlas thành Hiến Pháp & Mục Lục Điều Hướng ($\le 20$ KB)**:
   - Cấu trúc lại file [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/nautilus-rust-v2/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md):
     - Mục 1: Tôn chỉ 6 Trụ Cột Kiến Trúc (`P1..P6`).
     - Mục 2: Hợp đồng 5 Tầng ICD Hàng Không Vũ Trụ (`L1..L5`).
     - Mục 3: Sơ đồ Topology Hệ Thống Tổng Thể (Mermaid).
     - Mục 4: Bảng Mục Lục Điều Hướng Siêu Liên Kết (Dossier Hyperlink Index & Sitemap).
   - Kiểm tra kích thước file: Cam kết kích thước strictly $\le 20$ KB.
4. **Cập nhật quy tắc định tuyến ngữ cảnh trong `.agents/rules/token-efficiency.md`**:
   - Bổ sung quy định: Agent cấm đọc file Master Atlas toàn bộ; chỉ được phép đọc Dossier tương ứng với module của task được giao; tra cứu liên module bắt buộc dùng CodeGraph / Graphify.

---

### WP-03: Triển Khai Cơ Chế Cửa Sổ Trượt (Rolling Window $\le 5$ Tasks) Cho Evolution Ledger & Handover
1. **Di trú dữ liệu cũ của `02_PHASE_TASK_EVOLUTION_LEDGER.md` (66 KB)**:
   - Trích xuất toàn bộ lịch sử các task cũ từ file này vào bảng `harness.task_execution_ledger`.
2. **Cắt tỉa file trên Git về Cửa Sổ Trượt**:
   - Cắt tỉa `02_PHASE_TASK_EVOLUTION_LEDGER.md` chỉ giữ lại **5 task gần nhất** (WT21..WT25).
   - Bổ sung ghi chú ở đầu file: *"Master SSOT lưu trữ tại PostgreSQL cổng 5442 (bảng harness.task_execution_ledger). Tệp tin này chỉ lưu cửa sổ trượt 5 task gần nhất phục vụ tra cứu nhanh. Để xem toàn bộ lịch sử, chạy 'harness-cli export-history'"*.
   - Kích thước file giảm từ 66 KB xuống **$< 10$ KB**.
3. **Cắt tỉa `NEXT_AGENT_HANDOVER_BRIEF.md` (32 KB) & Nâng cấp `sync_lessons_and_handover_from_trace`**:
   - Sửa hàm `sync_lessons_and_handover_from_trace` tại dòng 3910 trong `crates/nautilus-rust-harness/src/main.rs`: Thay vì nối dài vô tận, tự động lưu biên bản cũ vào bảng `harness.session_handovers` trên Postgres :5442.
   - Giữ lại đúng 1 biên bản bàn giao active của phiên gần nhất trong file markdown. Kích thước file giảm xuống **$< 5$ KB**.

---

### WP-04: Triển Khai Epoch-Based Archival Cho Worktree Artifacts & Tích Hợp Vào `harness-cli`
1. **Khởi tạo cấu trúc thư mục lưu trữ Kỷ Nguyên (Epoch Archival Structure)**:
   - Tạo thư mục:
     - `docs/traces/archive/epoch_01_wt01_wt20/`
     - `docs/specs/archive/epoch_01_wt01_wt20/`
     - `docs/plans/archive/epoch_01_wt01_wt20/`
2. **Thực hiện di chuyển các Worktree Kỷ nguyên 1 (WT-1 đến WT-20) theo giao thức `ATOMIC_ARCHIVE_OR_FAIL`**:
   - Kiểm tra mã băm SHA-256 và trạng thái `SEALED & OWNER_SIGNED` của từng worktree.
   - Ghi nhận thông tin vào `harness.trace_registry` thành công rồi mới thực hiện lệnh `git mv` / `fs::rename` di chuyển file `TRACE_WT1.md`..`TRACE_WT20.md`, `SPEC_WT1.md`..`SPEC_WT20.md`, `PLAN_WT1.md`..`PLAN_WT20.md` vào thư mục archive tương ứng.
   - Thư mục gốc `docs/specs/`, `docs/plans/`, `docs/traces/` chỉ còn lại các worktree active (WT-21..WT-25).
   - Cập nhật lại đường dẫn `spec_path`, `plan_path`, `trace_path` trong bảng `harness.trace_registry`.
3. **Nâng cấp mã nguồn `crates/nautilus-rust-harness/src/main.rs`**:
   - Tích hợp vào lệnh `harness-cli --complete-seal <wt_id>`:
     - Tự động ghi bản ghi vào `harness.trace_registry` và `harness.task_execution_ledger`.
     - Tự động duy trì Rolling Window $\le 5$ tasks trong `02_PHASE_TASK_EVOLUTION_LEDGER.md`.
     - Tự động đếm số lượng worktree trong thư mục active; nếu $> 20$, tự động đóng gói kỷ nguyên tiếp theo (`epoch_02_wt21_wt40`).
   - Bổ sung lệnh CLI mới:
     - `harness-cli archive-epoch`: Kích hoạt lưu trữ thủ công khi cần.
     - `harness-cli export-history`: Xuất báo cáo lịch sử từ DB ra Markdown.
     - `harness-cli query-trace <keyword>`: Tra cứu nhanh các quyết định và bài học quá khứ từ DB.

---

### WP-05: Biên Dịch, Test Theo 4 Câu Hỏi Tác Giả, Cổng Rà Soát Cuối & Đóng Gói `NRH-1.2.15`
1. **Bộ Kiểm Thử Đơn Vị Mới Dựa Trên 4 Câu Hỏi Tác Giả (Exhaustive & Anti-Vacuous)**:
   - `test_master_atlas_size_ceiling`: Xác minh `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` có kích thước $\le 20,000$ bytes (Q1, Q2).
   - `test_evolution_ledger_rolling_window`: Xác minh `02_PHASE_TASK_EVOLUTION_LEDGER.md` không bao giờ chứa quá 5 tasks và dung lượng $\le 10,000$ bytes (Q1, Q2).
   - `test_trace_registry_query_performance`: Xác minh câu lệnh truy vấn tra soát vết trên DB cổng :5442 thực thi $< 10$ ms (Q1).
   - `test_epoch_archival_fail_closed_on_db_disconnect`: Xác minh khi ngắt DB, lệnh archive lập tức ném lỗi và không di chuyển bất kỳ file nào trên đĩa (Q2, Q3).
   - `test_epoch_archival_path_integrity`: Xác minh không làm gãy đường dẫn tra cứu khi di chuyển file vào `archive/epoch_*` (Q1, Q3).
   - `test_in_codebase_reuse_doc_routing`: Xác minh Agent chỉ nạp đúng Dossier chuyên biệt của module thay vì nạp file Master (Q1, Q4).
2. **Kích hoạt Cổng Rà Soát Cuối Hậu Thực Thi (Post-Execution Quality, Token & Anti-Slop Audit Gate)**:
   - Kiểm tra 5 lớp: 0 lỗi/warning clippy, 0 đoạn văn bản trùng lặp giữa Atlas và Dossiers, 100% chuẩn danh pháp SSOT, 0 vòng lặp lãng phí token, 100% file tuân thủ cấu trúc lưu trữ.
3. **Biên Dịch & Đóng Gói Nhị Phân `NRH-1.2.15`**:
   - Tăng phiên bản `Cargo.toml` lên `1.2.15`.
   - Chạy `cargo test` (100% pass) và `cargo clippy` (0 warnings).
   - Biên dịch release: `cargo build --release`.
   - Đóng gói vào `bin/releases/NRH-1.2.15/`, sinh mã băm FNV1a-64 và `runtime_manifest.json`.
   - Cập nhật runtime registry và đồng bộ runtime lock sang `D:\nautilus-rust-v2\.agents\harness_runtime_lock.json`.
4. **Đo Lường Định Lượng Hiệu Quả Tiết Kiệm Token**:
   - Đo lường dung lượng context trung bình nạp vào Agent khi thực hiện 1 task mới: Xác nhận giảm từ $\sim 45,000$ tokens xuống $< 3,500$ tokens (tiết kiệm $> 85\%$).

---

## 2. Ma Trận Kiểm Chứng Cổng Chặn Toàn Diện (`Gate Verification Matrix`)

| Trạm Kiểm Soát | Điều Kiện Vượt Qua | Công Cụ & Tín Hiệu Xác Minh |
| :---: | :--- | :--- |
| **G-1 (DB Registry Gate)** | Bảng `harness.task_execution_ledger` và `harness.trace_registry` được khởi tạo đầy đủ; nạp đủ 25 bản ghi WT1..WT25 từ dữ liệu thực tế. | `psql` query trên cổng 5442, count = 25 |
| **G-2 (Slim Atlas & Dossier Gate)** | File Master Atlas $\le 20$ KB; cả 7 Micro-Dossiers có đầy đủ thông tin chi tiết, dung lượng mỗi file $\le 15$ KB. | File size check script, markdown link linter |
| **G-3 (Rolling Window Gate)** | `02_PHASE_TASK_EVOLUTION_LEDGER.md` có kích thước $\le 10$ KB, chứa đúng 5 tasks gần nhất. | File size & line count check |
| **G-4 (Epoch Archival Gate)** | 20 worktrees cũ (WT1..WT20) được di chuyển an toàn vào `docs/{traces,specs,plans}/archive/epoch_01_wt01_wt20/`; đường dẫn trong DB cập nhật chính xác. | Directory scan & DB path parity check |
| **G-5 (CLI & Post-Audit Gate)** | Lệnh `harness-cli --complete-seal` tự động duy trì Rolling Window và Trace Registry; vượt qua 5/5 lớp Cổng Rà Soát Cuối Hậu Thực Thi. | `cargo test`, `cargo clippy`, `harness-cli --version` |
| **G-6 (Token Efficiency Proof Gate)** | Chi phí token đọc tài liệu kiến trúc cho mỗi task giảm $> 85\%$; không còn bất kỳ file Markdown nào trong hệ thống vượt quá $20$ KB ngoại trừ tài liệu lưu trữ. | Token Meter & File size audit script |
