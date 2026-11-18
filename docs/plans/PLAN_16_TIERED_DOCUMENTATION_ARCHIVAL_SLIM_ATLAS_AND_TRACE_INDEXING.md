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

### WP-01: Mở Rộng Bảng Chủ `worktree_cards`, Khởi Tạo Task Ledger & Handovers, Tạo View `trace_registry` Trên Postgres :5442
1. **Thiết lập kết nối PostgreSQL SSOT**:
   - Kết nối vào container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`.
2. **Khởi tạo DDL cơ sở dữ liệu bảo toàn SSOT (Triệt tiêu 100% Duplicate Table)**:
   - **Mở rộng bảng chủ `harness.worktree_cards`**: Thêm các cột metadata chỉ mục vết: `epoch`, `topic`, `spec_path`, `plan_path`, `trace_path`, `rubric_score`, `decisions_count`. Giữ nguyên `owner_signature_hash`, `merged_main_sha`, `defects_logged` đã có sẵn.
   - **Tạo View `harness.trace_registry`**: Phản chiếu trực tiếp từ `worktree_cards` để hỗ trợ tra cứu $O(1)$, tuyệt đối không tạo bảng vật lý trùng lặp gây nguy cơ rẽ nhánh dữ liệu (`split-brain`).
   - **Tạo bảng `harness.task_execution_ledger`**: Lưu trữ lịch sử tiến hóa chi tiết của từng task/worktree, ràng buộc chặt bằng khóa ngoại `wt_id REFERENCES harness.worktree_cards(wt_id) ON DELETE CASCADE`.
   - **Tạo bảng `harness.session_handovers`**: Lưu trữ các biên bản bàn giao ca, ràng buộc chặt bằng khóa ngoại `wt_id REFERENCES harness.worktree_cards(wt_id) ON DELETE CASCADE`.
   - Tạo các chỉ mục tối ưu: `idx_worktree_cards_epoch`, `idx_worktree_cards_topic` (GIN text search), `idx_task_ledger_epoch`, `idx_task_ledger_wt`, `idx_session_handovers_wt`.
3. **Di trú dữ liệu hiện tại (Initial Backfill)**:
   - Viết kịch bản `tools/harness/migrate_legacy_traces_to_db.py` đọc toàn bộ 25 file `TRACE_WT1.md` đến `TRACE_WT25.md` và cập nhật trực tiếp vào 25 Worktree Cards trong `harness.worktree_cards`.
   - Nạp đầy đủ 25 bản ghi vào bảng `harness.task_execution_ledger` từ lịch sử task.
   - **Đối soát tính toàn vẹn**: Chạy truy vấn SQL xác nhận đủ 25 bản ghi khớp 100% với danh sách worktree trên Git qua View `harness.trace_registry`.

---

### WP-02: Tinh Gọn Master Living Architecture Atlas ($\le 20$ KB) & Tái Cấu Trúc Doct Generator (`main.rs`) Cho 7 Micro-Dossiers
1. **Tái cấu trúc bộ sinh tài liệu tự động trong `crates/nautilus-rust-harness/src/main.rs` (Root Cause Fix)**:
   - Tái cấu trúc hàm `build_auto_inventory_markdown(&records)` (dòng 1677) và `run_arch_doc_sync_pass` (dòng 5650):
     - Chấm dứt tiêm toàn bộ bảng inventory 133 KB vào `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`.
     - Phân rã 34+ records theo `@module` / `crates/` thành 7 lát cắt nhỏ qua hàm `build_scoped_inventory_markdown(records, module_name)` và tiêm vào khối `<!-- AUTO-GENERATED-DOCT-INVENTORY:START -->` của 7 file tương ứng trong `docs/architecture/dossiers/MODULE_*_DOSSIER.md`.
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
   - Cập nhật thông tin đường dẫn vào `harness.worktree_cards` thành công (COMMIT) rồi mới thực hiện lệnh `git mv` / `fs::rename` di chuyển file `TRACE_WT1.md`..`TRACE_WT20.md`, `SPEC_WT1.md`..`SPEC_WT20.md`, `PLAN_WT1.md`..`PLAN_WT20.md` vào thư mục archive tương ứng.
   - Thư mục gốc `docs/specs/`, `docs/plans/`, `docs/traces/` chỉ còn lại các worktree active (WT-21..WT-25).
   - Đường dẫn mới được phản chiếu tức thì qua View `harness.trace_registry`.
3. **Nâng cấp mã nguồn `crates/nautilus-rust-harness/src/main.rs`**:
   - Tích hợp vào lệnh `harness-cli --complete-seal <wt_id>`:
     - Tự động cập nhật `harness.worktree_cards` và ghi `harness.task_execution_ledger`.
     - Tự động duy trì Rolling Window $\le 5$ tasks trong `02_PHASE_TASK_EVOLUTION_LEDGER.md`.
     - Tự động đếm số lượng worktree trong thư mục active; nếu $> 20$, tự động đóng gói kỷ nguyên tiếp theo (`epoch_02_wt21_wt40`).
   - Bổ sung lệnh CLI mới:
     - `harness-cli archive-epoch`: Kích hoạt lưu trữ thủ công khi cần.
     - `harness-cli export-history`: Xuất báo cáo lịch sử từ DB ra Markdown.
     - `harness-cli query-trace <keyword>`: Tra cứu nhanh các quyết định và bài học quá khứ từ DB qua View `harness.trace_registry`.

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
| **G-1 (DB Registry Gate)** | Bảng chủ `harness.worktree_cards` được mở rộng 7 trường; View `harness.trace_registry`, bảng `harness.task_execution_ledger` và `harness.session_handovers` khởi tạo chuẩn xác; nạp đủ 25 bản ghi WT1..WT25 từ dữ liệu thực tế. | `psql` query trên cổng 5442, count = 25, 0 duplicate tables |
| **G-2 (Slim Atlas & Dossier Gate)** | File Master Atlas $\le 20$ KB; cả 7 Micro-Dossiers có đầy đủ thông tin chi tiết, dung lượng mỗi file $\le 15$ KB; doct generator trong `main.rs` tự động phân bổ theo module. | File size check script, markdown link linter |
| **G-3 (Rolling Window Gate)** | `02_PHASE_TASK_EVOLUTION_LEDGER.md` có kích thước $\le 10$ KB, chứa đúng 5 tasks gần nhất. Lịch sử cũ nằm an toàn trong `task_execution_ledger`. | File size & line count check |
| **G-4 (Epoch Archival Gate)** | 20 worktrees cũ (WT1..WT20) được di chuyển an toàn vào `docs/{traces,specs,plans}/archive/epoch_01_wt01_wt20/`; đường dẫn trong DB cập nhật chính xác qua View `harness.trace_registry`. | Directory scan & DB path parity check |
| **G-5 (CLI & Post-Audit Gate)** | Lệnh `harness-cli --complete-seal` tự động duy trì Rolling Window và Trace Registry; vượt qua 5/5 lớp Cổng Rà Soát Cuối Hậu Thực Thi. | `cargo test`, `cargo clippy`, `harness-cli --version` |
| **G-6 (Token Efficiency Proof Gate)** | Chi phí token đọc tài liệu kiến trúc cho mỗi task giảm $> 85\%$; không còn bất kỳ file Markdown nào trong hệ thống vượt quá $20$ KB ngoại trừ tài liệu lưu trữ. | Token Meter & File size audit script |

---

## 3. Ma Trận 6 Thành Phần Kiểm Soát Kiến Trúc SSOT (`Architecture Control Components`)

| STT | Thành Phần | Hiện Thực Trong Kế Hoạch PLAN_16 | Biện Pháp Bảo Toàn SSOT & Chống Trùng Lặp |
| :---: | :--- | :--- | :--- |
| **1** | **Database Schema & Migrations** | `sql/02_harness_master_schema.sql` (bổ sung migration script `03_tiered_archival_and_trace_indexing.sql`). | • Bảng chủ `harness.worktree_cards` làm SSOT duy nhất.<br>• View `harness.trace_registry` phản chiếu trực tiếp, **cấm tạo bảng vật lý thứ 2** lưu trùng `owner_signature` hay `merged_sha`.<br>• Ràng buộc FK `ON DELETE CASCADE` cho `task_execution_ledger` và `session_handovers`. |
| **2** | **Domain Models & State Machines** | Cấu trúc Rust `WorktreeHarnessCardState` trong `crates/nautilus-rust-harness/src/main.rs`. | Thêm các trường metadata vào struct; trạng thái lưu trữ (`epoch`) được quản lý trong cùng một cỗ máy trạng thái FSM của Worktree. |
| **3** | **Business Service & Gate Logic** | `harness-cli --complete-seal`, `harness-cli --archive-epoch`, `harness-cli export-history`, `harness-cli query-trace`. | Tập trung logic trong binary canonical `nautilus-rust-harness`, không tạo script mồ côi hay luồng chạy song song. |
| **4** | **API Contracts & Micro-Dossiers** | 7 Micro-Dossiers ($\le 15$ KB/file) tại `docs/architecture/dossiers/` và Master Atlas ($\le 20$ KB). | Chấm dứt triệt để việc nhồi nhét bảng 133 KB vào Master Atlas; mỗi phân hệ chỉ sở hữu dữ liệu của chính mình. |
| **5** | **Security, Auth & Boundary Isolation** | Ed25519 signature verification, AK Vault, atomic file rename. | Không di chuyển file khi DB chưa commit (`ATOMIC_ARCHIVE_OR_FAIL`); cô lập đường dẫn trong thư mục `docs/`. |
| **6** | **Runtime Containers & Topology** | PostgreSQL container `nautilus-rust-v2-postgres` (:5442) & Host CLI. | Ranh giới 2 repo rõ ràng: `D:\harness-flow` (quản trị, schema, CLI) $\leftrightarrow$ `D:\nautilus-rust-v2` (tài liệu thực địa, crates). |

---

## 4. Ma Trận 5 Tầng ICD Hàng Không Vũ Trụ (`NASA SP-2016-6105`)

| Tầng ICD | Thành Phần Phân Định | Hợp Đồng Kỹ Thuật | Cơ Chế Kiểm Chứng & Chế Tài |
| :---: | :--- | :--- | :--- |
| **L1: AST Call-Graph** | CLI Binary $\leftrightarrow$ Doct Engine | `build_scoped_inventory_markdown` nạp vào 7 Dossiers; `build_master_atlas_sitemap_markdown` nạp vào Master Atlas; không dùng unwrap/panic. | CodeGraph AST exploration, 0 clippy warnings. |
| **L2: Process & Storage** | Host Process $\leftrightarrow$ Container :5442 | Giao tiếp qua loopback `127.0.0.1:5442`; atomic write qua temp file rồi rename trên Windows NTFS. | Kiểm tra socket TCP reachable; atomic rename guard. |
| **L3: Live DB Schema** | Postgres :5442 (`harness`) | Bảng `worktree_cards` (SSOT), View `trace_registry`, bảng `task_execution_ledger` (FK), bảng `session_handovers` (FK). | Migration script đối chiếu `information_schema.columns`. |
| **L4: Serialization** | JSONB & Frontmatter | Frontmatter YAML chuẩn; RFC 8785 deterministic JSON cho decisions & friction tags. | Phân tích cú pháp schema trước khi nạp; JSON schema check. |
| **L5: Fail-Closed Boundary** | An Toàn Vết Thẩm Định | `ATOMIC_ARCHIVE_OR_FAIL`: DB commit thành công mới di chuyển file; rollback nếu lỗi; directory traversal guard. | Transactional rollback; SHA-256 pre/post move check. |

---

## 5. Bộ 4 Câu Hỏi Tự Vấn Đối Soát Chéo (DO-178C §6.4.4.2 Cross-Check)

1. **Q1: Tính Đối Xứng (Symmetry)**:
   - Tra cứu vết cũ (Archived) và vết mới (Active) đều trả về đầy đủ metadata qua cùng một View `harness.trace_registry` và lệnh `harness-cli query-trace`.
   - Lịch sử bị cắt tỉa khỏi Markdown có thể xuất lại nguyên vẹn 100% bằng lệnh `harness-cli export-history`.
2. **Q2: Tính Chắp Vá & Chống Luồng Song Song (Anti-Patchwork & Zero Redundant Streams)**:
   - Không tạo thêm bảng `trace_registry` độc lập trùng lặp các cột chữ ký và SHA của `worktree_cards`.
   - Không dùng cờ che triệu chứng hay bỏ qua kiểm tra dung lượng; sửa tận gốc bộ sinh tài liệu tự động.
3. **Q3: Bảo Toàn Luồng (Control Flow Integrity & Canonical Layer Purity)**:
   - Mọi thao tác cắt tỉa, lưu trữ, sinh tài liệu đều do binary canonical `nautilus-rust-harness` đảm nhiệm.
   - DB là nguồn chân lý bền vững duy nhất; Markdown là các bản trình chiếu có giới hạn trần dung lượng.
4. **Q4: Nợ Kỹ Thuật (Future Technical Debt)**:
   - Hệ thống sẵn sàng mở rộng đến hàng trăm worktrees mà không gây phình to context window.
   - Không tạo test-only seam hay mock giả tạo; 100% test chạy trên PostgreSQL container và file thực tế.
