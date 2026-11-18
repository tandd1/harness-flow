# KẾ HOẠCH THỰC THI HARNESS OS (`PLAN_15`): LỘ TRÌNH 5 GÓI CÔNG VIỆC TỰ ĐỘNG CHẤM ĐIỂM TÍN NHIỆM, CỔNG KÍCH HOẠT AN TOÀN & MẶT BẰNG DỮ LIỆU ĐỊNH LƯỢNG

> **Mã định danh**: `PLAN_15_AUTONOMOUS_CREDIT_SCORING_SAFE_ACTUATION_GATE_AND_DATA_PLANE`  
> **Trạng thái**: `APPROVED_AND_FROZEN` | **Cơ quan ban hành**: Antigravity Platform Core / Harness Architecture  
> **Áp dụng cho**: `D:\harness-flow` & `D:\nautilus-rust-v2`  
> **Tài liệu đối ngẫu đặc tả 1:1**: [`docs/specs/SPEC_15_AUTONOMOUS_CREDIT_SCORING_SAFE_ACTUATION_GATE_AND_DATA_PLANE.md`](file:///D:/harness-flow/docs/specs/SPEC_15_AUTONOMOUS_CREDIT_SCORING_SAFE_ACTUATION_GATE_AND_DATA_PLANE.md)

---

## 1. Phân Rã Các Gói Công Việc (`Work Packages Breakdown`)

### WP-01: Thiết Lập TimescaleDB (:5443), Chuyển Đổi Dữ Liệu Nến 1m (540 MB) & Đối Soát Tính Toàn Vẹn (Two-Tier Data Plane)
1. **Khởi tạo TimescaleDB Hypertable**:
   - Kết nối cổng `5443`, tạo bảng `public.market_bars_1m` với đầy đủ 25 cột nến và vi cấu trúc (CVD, OBI, Hawkes, ATR, ADX, Vol).
   - Thiết lập phân vùng `chunk_time_interval => INTERVAL '7 days'` và kích hoạt nén theo cột (Columnar Compression policy sau 14 ngày).
2. **Kịch bản chuyển đổi dữ liệu toàn diện (Full Data Synchronization ETL)**:
   - Viết kịch bản `tools/data/migrate_colab_ssot_to_timescale.py` đọc 4 tệp `data/catalog_v2/colab_ssot_*_120d.json` và chèn vào TimescaleDB theo các batch 5,000 dòng.
   - Xuất bản sao lưu nén sâu Parquet Snappy/ZSTD (`data/catalog_v2/*.parquet`) phục vụ huấn luyện Colab/DuckDB ngoại tuyến, giảm dung lượng từ 540 MB JSON xuống ~24 MB Parquet (nén gấp 22 lần).
   - **Đối soát tính toàn vẹn (Data Parity Check)**: Kiểm toán đối chiếu số lượng dòng (`COUNT(*)`), min/max timestamp, và tính hợp lệ vi cấu trúc giữa file JSON gốc, TimescaleDB và tệp Parquet.
3. **Cập nhật Worker Huấn Luyện**:
   - Cập nhật `crates/module-c-learning-loop/src/bin/shared_sim2real_onboarding_worker.rs` chuyển từ đọc file JSON sang đọc trực tiếp từ TimescaleDB hoặc nạp file Parquet qua cơ chế zero-deserialization.
4. **Phạm vi Mutation Boundary (`allowed_paths`)**:
   - `crates/module-a-data-plane/src/shared_timescale_tick_bar_writer.rs`
   - `crates/module-c-learning-loop/src/bin/shared_sim2real_onboarding_worker.rs`
   - `tools/data/migrate_colab_ssot_to_timescale.py`

---

### WP-02: Thiết Kế Bảng Master Ma Trận Hiệu Chuẩn, Cache Nhị Phân O(1) Cho Node Rust & Dọn Dẹp Bản Copy Thừa
1. **Khởi tạo DDL bảng `harness.calibration_snapshots` trên cổng 5442**:
   - Tạo bảng với các trường `matrix_kind`, `audit_hash`, `sharpe_projected`, `matrix_payload` (JSONB) và cờ `is_active`.
2. **Nạp dữ liệu hiện tại vào DB (Full Data Sync)**:
   - Chuyển đổi toàn bộ nội dung của `market_state_probability_matrix.json` (612 KB) và `microstructure_180_matrix.json` (606 KB) thành bản ghi active đầu tiên trong bảng.
3. **Triển khai cơ chế O(1) In-Memory Cache (Bincode + ArcSwap) & Dọn Dẹp Bản Sao**:
   - Cập nhật `crates/module-c-learning-loop/src/shared_win_prob_180_calibrator.rs` đọc ma trận từ cache nhị phân `runtime_cache.bin` (Bincode với header SHA256 32-byte, nạp trong $< 8\text{ ms}$) và hỗ trợ hot-reload nguyên tử qua con trỏ `ArcSwap` mà không dừng luồng giao dịch.
   - Xóa bỏ toàn bộ các bản sao thừa của ma trận hiệu chuẩn trong 25 thư mục `.worktrees/wt*`.
   - Thêm đường dẫn `configs/calibration/runtime_cache.bin` vào `.gitignore`.
4. **Phạm vi Mutation Boundary (`allowed_paths`)**:
   - `crates/module-c-learning-loop/src/shared_win_prob_180_calibrator.rs`
   - `configs/calibration/.gitignore`
   - `sql/os_services/`

---

### WP-03: Xây Dựng Cổng Kích Hoạt An Toàn Đa Chiều (Safe Actuation Gate) & Cập Nhật Doct-as-Code
1. **Tạo bảng `harness.safe_actuation_audit` trên PostgreSQL :5442**:
   - Lưu trữ lịch sử mọi lần đề xuất thay đổi tham số, kèm độ trôi dạt ($\Delta \theta$), Jensen-Shannon Divergence ($D_{JS}$), kết quả replay, hệ số Canary Ramp ($k_{\text{ramp}}$), và quyết định (`ACTUATED` / `REJECTED`).
2. **Triển khai Logic Cổng Kích Hoạt An Toàn Đa Chiều trong Rust**:
   - Viết module `crates/module-c-learning-loop/src/safe_actuation_gate.rs`:
     - Kiểm tra trôi dạt thành phần: $|\Delta \theta| \le 15\%$.
     - Kiểm tra trôi dạt phân phối thông tin: **Jensen-Shannon Divergence** $D_{JS}(P_{\text{old}} \parallel P_{\text{new}}) \le 0.05$ trên 180 trạng thái vi cấu trúc.
     - Chạy Counterfactual Replay trên 1,000 lệnh quá khứ từ `public.utif_trade_snapshot`, yêu cầu $WFER \ge 65\%$ và Max Drawdown $\le 1.25 \times \text{Baseline}$.
     - Cơ chế Canary Sizing: Cấp bậc thang quy mô vốn $k_{\text{ramp}} \in [0.25, 1.0]$ qua 50 lệnh đầu tiên.
     - Nếu thỏa mãn: Ghi nhận chứng thư kích hoạt và tự động commit GitOps cập nhật file `configs/symbols/{SYM}.json`.
     - Nếu vi phạm: Báo lỗi fail-closed `L5_FAIL_CLOSED` và kích hoạt `PASSIVE_SAFE_HOLD`.
3. **Đồng bộ hóa Doct-as-Code & Architecture-as-Code**:
   - Thực thi `cargo run --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync -- --sync --verify` để đồng bộ 8 thẻ `@doct` trên các crate `module-a-data-plane`, `module-c-learning-loop`, và `nautilus-rust-node`.
   - Cập nhật `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` phản ánh TimescaleDB `:5443` (P1) và Redis Pub/Sub `:6389` (P4, hỗ trợ biến môi trường `TELEMETRY_REDIS_PORT`).
   - Chạy `graphify update .` trên cả hai kho mã để cập nhật đồ thị kiến trúc.
4. **Phạm vi Mutation Boundary (`allowed_paths`)**:
   - `crates/module-c-learning-loop/src/safe_actuation_gate.rs`
   - `crates/module-c-learning-loop/src/lib.rs`
   - `configs/symbols/**`

---

### WP-04: Triển Khai Động Cơ Chấm Điểm Tín Nhiệm Bayesian TrueSkill / Glicko-2
1. **Thiết lập thuật toán cập nhật Bayesian TrueSkill / Glicko-2**:
   - Mở rộng các trường trong `harness.lessons_learned`: `bayesian_skill_mu` (mặc định 1,500.0), `bayesian_uncertainty_sigma` (mặc định 350.0), `volatility_decay` (0.06), `last_scored_at`.
2. **Viết worker định kỳ (hoặc trigger hậu giao dịch)**:
   - Khi một lệnh mới xuất hiện trong `public.utif_trade_snapshot`, worker tự động đối chiếu các bài học/quy tắc đã tham gia kích hoạt lệnh đó.
   - Cập nhật tỷ lệ thưởng phạt theo **Sigmoid R-Multiple** thực tế thay vì nhị phân Thắng/Thua: $S = \frac{1}{1 + e^{-k_R \cdot R_{\text{trade}}}}$.
   - Tự động cập nhật thứ hạng bài học: Điều kiện kích hoạt quy tắc thận trọng là $\mu - 2\sigma \ge 1,200.0$. Nếu $\mu - 2\sigma < 1,200.0$, tự động giáng cấp xuống `TIER_C_CANDIDATE`.
3. **Phạm vi Mutation Boundary (`allowed_paths`)**:
   - `crates/module-c-learning-loop/src/shared_hsm8_post_trade_learner.rs`
   - `tools/harness/score_lessons_elo.py`

---

### WP-05: Chuyển Đổi Streaming Quan Trắc, Cổng Rà Soát Cuối & Dọn Dẹp Mã Nguồn Kỹ Thuật
1. **Chuyển đổi `live_learning_loop_digest.json`**:
   - Sửa logic trong `crates/nautilus-rust-node/src/main.rs` (dòng 4182, 4538, 9934) chuyển từ việc ghi đè file đĩa liên tục sang xuất thông điệp qua Redis Pub/Sub (`:6389`, `TELEMETRY_REDIS_PORT`) hoặc bảng `harness.node_heartbeats`.
2. **Cài Đặt Cổng Rà Soát Cuối Hậu Thực Thi Cho Data Plane & Quant Engine (Post-Execution Quality, Token & Anti-Slop Audit Gate)**:
   - Triển khai bước kiểm toán tự động 5 lớp trước khi nghiệm thu:
     - **Lớp 1 (Quant Defect & Latent Bug Audit)**: Quét sạch division by zero, float NaN/Inf, và kiểm tra unbuffered memory leak khi xử lý tick/bar stream.
     - **Lớp 2 (Anti-Slop & Duplicate Data Plane Audit)**: Chặn đứng việc viết trùng lặp hàm tính nến/chỉ báo giữa các crate; gỡ bỏ toàn bộ synthetic mock slop.
     - **Lớp 3 (SSOT Architecture Taxonomy Audit)**: Khớp chuẩn 100% tên trường vi cấu trúc giữa SQL Hypertable DDL, Parquet schema, Rust structs, và YAML configs.
     - **Lớp 4 (Token Waste Elimination)**: Cấm dump raw JSON nến vào ngữ cảnh; bắt buộc dùng truy vấn SQL aggregate và batch command khi kiểm thử.
     - **Lớp 5 (New File Audit & In-Codebase Reuse Gate)**: Quét `git status --porcelain` đối chiếu với codebase hiện hữu; cưỡng chế tối ưu hóa và tái sử dụng mã nguồn sẵn có trong `crates/module-a-data-plane` hoặc `tools/data/` trước khi cho phép tạo file mới (Ponytail Minimalist Ladder Rung 2: In-Codebase Reuse First & DRY).
3. **Dọn dẹp nợ kỹ thuật trên kho mã**:
   - Xóa bỏ các file JSON nến 540 MB và các bản sao thừa của ma trận hiệu chuẩn trong các thư mục worktree.
   - Cập nhật `.gitignore` chặn vĩnh viễn các file Parquet, cache `.bin`, và telemetry digest.
4. **Biên Dịch & Kiểm Thử Toàn Diện**:
   - Chạy kiểm thử tích hợp E2E (`shared_e2e_pipeline_integration.rs`).
   - Đảm bảo 100% tests pass và không còn hiện tượng rò rỉ file JSON phình to trên đĩa.
5. **Phạm vi Mutation Boundary (`allowed_paths`)**:
   - `crates/nautilus-rust-node/src/main.rs`
   - `.gitignore`
   - `tests/**`

---

## 2. Kế Hoạch Kiểm Soát 6 Chiều Toàn Vẹn Atlas & Giao Diện 5 Tầng ICD

### 2.1 Rà Soát 6 Chiều Kiến Trúc Atlas (Atlas 6D Alignment)
- **Topological Graph (Containers)**: Kiểm tra cấu hình `docker-compose-postgres.yml` khởi động 3 service: `os_services_v2_clean` (5442), `nautilus_ticks_v2_clean` (5443), `redis_broker` (6389, hoặc biến môi trường `TELEMETRY_REDIS_PORT`).
- **Data Lineage & Primary SSOT**: Đối chiếu luồng dữ liệu `Colab JSON -> TimescaleDB/Parquet -> In-Memory Cache -> Actuation Audit -> GitOps Declarative`.
- **Dynamic Flow**: Xác minh state machine chuyển đổi tham số không nhảy cóc qua bất kỳ bước kiểm định an toàn nào.
- **Gate Inspector**: Xác minh máy tự động chặn đúng ngưỡng $|\Delta \theta| > 15\%$ và $WFER < 65\%$.
- **Interface Fault-Containment**: Kiểm tra mọi hàm parse I/O đều trả về `Result` và kích hoạt `PASSIVE_SAFE_HOLD` khi lỗi, không nuốt ngoại lệ.
- **Mutation Boundary**: Đảm bảo toàn bộ thay đổi nằm trong `task_contract.json.allowed_paths`.

### 2.2 Kế Hoạch Xác Minh 5 Tầng ICD Hàng Không Vũ Trụ (NASA SP-2016-6105)
- **Layer 1 (AST)**: Đối chiếu chữ ký Rust struct giữa `common-icd`, `module-a`, và `module-c`.
- **Layer 2 (Process/RAM/Env)**: Kiểm tra cơ chế reload `runtime_cache.bin` qua SHA-256 hash và biến môi trường.
- **Layer 3 (Database Schema)**: Chạy test đối soát schema DDL thực tế với thông tin `information_schema` và các dải biên `[min, max]`.
- **Layer 4 (Wire/Envelope)**: Kiểm thử serialization của Parquet, JSONB RFC 8785, và Redis events.
- **Layer 5 (Fail-Closed Boundary)**: Viết test đối kháng chứng minh hệ thống chuyển sang `PASSIVE_SAFE_HOLD` khi gặp dữ liệu biến dạng hoặc mất kết nối.

---

## 3. Kế Hoạch Kiểm Thử Tác Giả & Đối Xứng (Anti-Patchwork & Test Audit Plan)

### 3.1 Bốn Tiêu Chí Anti-Patchwork
1. **Tính Đối Xứng (Symmetry)**: Viết unit tests kiểm tra cả 2 chiều: tham số tăng $+14\%$ (Pass), tăng $+16\%$ (Reject); tham số giảm $-14\%$ (Pass), giảm $-16\%$ (Reject); lệnh Long thắng/thua $\leftrightarrow$ Lệnh Short thắng/thua trong Bayesian ELO.
2. **Sửa Tận Gốc (Root Cause)**: Xác thực xóa bỏ triệt để file JSON 540 MB và ma trận 1.2 MB khỏi Git history và worktree, thay bằng storage engine chuyên dụng.
3. **Bảo Toàn Luồng (Control Flow)**: Kiểm tra module-a không chứa logic hiệu chuẩn; module-c không trực tiếp đặt lệnh; và state machine không tự ý override tín hiệu.
4. **Triệt Tiêu Phân Mảnh (Zero Dual-SSOT)**: Xác nhận không còn tình trạng hai nguồn dữ liệu cùng tồn tại cạnh nhau (split-brain).

### 3.2 Bốn Câu Hỏi Tác Giả Kiểm Thử (Platform Test Audit)
1. **Hành vi kiểm thử**: Chặn trôi dạt $|\Delta \theta| > 15\%$, Counterfactual Replay $WFER \ge 65\%$, giáng cấp ELO $< 1,200$, và sub-50ms query latency.
2. **Chống pass rỗng (Anti-Vacuous)**: Nạp 1,000 lệnh thật từ `public.utif_trade_snapshot`; assert trực tiếp cột `decision` trong `harness.safe_actuation_audit`.
3. **Kịch bản gãy vỡ (Credible Failure Mode)**: Thử nghiệm cố ý nạp tham số trôi dạt $25\%$ $\rightarrow$ Bắt buộc ném `L5_FAIL_CLOSED`.
4. **Biến đổi quan sát được**: Bản ghi mới xuất hiện trong bảng audit, cờ `is_active = FALSE`, và trạng thái bot chuyển sang Safe Hold.

---

## 4. Ma Trận Kiểm Chứng Cổng Chặn (`Gate Verification Matrix`)

| Cổng | Mục Tiêu Kiểm Định | Tiêu Chuẩn Vượt Qua (Machine Evidence) | Trách Nhiệm Thẩm Định |
| :--- | :--- | :--- | :--- |
| **G-1** | **TimescaleDB Ingestion & Parity** | 540 MB dữ liệu được nạp vào `market_bars_1m`, query 10,000 thanh nến $< 50$ ms, 100% data parity check pass. | Machine SQL Query Benchmark |
| **G-2** | **Parquet Offline Proof** | File Parquet đọc nhanh gấp $\ge 10$ lần và dung lượng $\le 20$ MB mỗi symbol. | Benchmark Script Receipt |
| **G-3** | **Matrix Cache O(1) & Purge** | Node nạp ma trận vào RAM trong $< 10$ ms; xóa sạch bản copy thừa trong 25 worktrees. | Startup Telemetry Log & Git Check |
| **G-4** | **Safe Actuation Gate** | Thử nghiệm đề xuất tham số lệch $20\% \rightarrow$ Bị chặn ngay lập tức (`REJECTED_DRIFT`). | Anti-Vacuous Unit Test |
| **G-5** | **Bayesian ELO Scoring** | Cập nhật điểm ELO chính xác sau 10 lệnh mô phỏng, giáng cấp quy tắc lỗ $< 1,200$. | Unit & Property Test Suite |
| **G-6** | **Zero File Churn & Post-Audit Clearance** | Git status sạch sẽ, 0 file JSON lớn bị biến động; vượt qua 5/5 lớp Cổng Rà Soát Cuối Hậu Thực Thi; `arch_doc_sync` 0 action required. | Git Status Machine Check & Archy Sync |
| **G-7** | **Aerospace ICD Guard Automated Clearance** | `python scripts/guards/aerospace_icd_guard.py --spec docs/specs/SPEC_15_*.md --full-audit` đạt 100% PASS [DECISION: READY_FOR_PREPARE]. | Automated Spec Audit Guard |

---

## 5. Chân Trang Trách Nhiệm (`Accountability Footer`)

### [ACCOUNTABILITY FOOTER]
- **SKIPPED**: Chủ động không thay đổi logic tính toán alpha cốt lõi trong `module-b-strategy-core` vì tính năng này thuộc phạm vi chiến lược độc lập; chủ động không tạo thêm bảng cấu hình mới mà dùng Declarative GitOps.
- **UNCHECKED**: Chưa chạy tải đa luồng 1,000 kết nối đồng thời lên TimescaleDB trong môi trường production cluster vật lý phân tán (mới benchmark trên cụm container cục bộ cổng :5443).
- **RISKS**: Khi di trú 540 MB nến vào TimescaleDB, cần đảm bảo phân vùng chunk 7 ngày được kích hoạt đúng để tránh phình to chỉ mục bộ nhớ trong RAM container.
