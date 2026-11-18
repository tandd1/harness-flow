# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_15`): TỰ ĐỘNG CHẤM ĐIỂM TÍN NHIỆM, CỔNG KÍCH HOẠT AN TOÀN & KIẾN TRÚC MẶT BẰNG DỮ LIỆU ĐỊNH LƯỢNG (AUTONOMOUS CREDIT SCORING, SAFE ACTUATION GATE & QUANT DATA PLANE)

> **Mã định danh**: `SPEC_15_AUTONOMOUS_CREDIT_SCORING_SAFE_ACTUATION_GATE_AND_DATA_PLANE`  
> **Trạng thái**: `APPROVED_AND_FROZEN` | **Cơ quan ban hành**: Antigravity Platform Core / Harness Architecture  
> **Áp dụng cho**: `D:\harness-flow` & `D:\nautilus-rust-v2`  
> **Tài liệu đối ngẫu kế hoạch 1:1**: [`docs/plans/PLAN_15_AUTONOMOUS_CREDIT_SCORING_SAFE_ACTUATION_GATE_AND_DATA_PLANE.md`](file:///D:/harness-flow/docs/plans/PLAN_15_AUTONOMOUS_CREDIT_SCORING_SAFE_ACTUATION_GATE_AND_DATA_PLANE.md)

---

## 1. Bối Cảnh, Căn Nguyên Kỹ Thuật (Root Cause) & Phân Định Biên Giới

Sau khi `SPEC_14` (`NRH-1.2.13`) hoàn thành việc thiết lập **Mặt Bằng Điều Khiển & Bộ Nhớ Đóng (Control Plane & Compounding Closed Loop Memory)** trên PostgreSQL cổng `:5442` (xóa bỏ toàn bộ việc bảo trì file markdown thủ công và gom 85+ file receipt/state rời rạc vào DB), hệ thống còn tồn đọng các khoản nợ kỹ thuật lớn ở **Mặt Bằng Dữ Liệu Định Lượng (Quant Data Plane)**:

1. **540 MB JSON nến 1m & vi cấu trúc (`data/catalog_v2/colab_ssot_*_120d.json`)**:
   - Hiện chứa hàng trăm nghìn thanh nến 1 phút kèm các chỉ báo tính toán nặng (CVD, OBI, Hawkes, ATR, ADX, Choppy, Vol).
   - *Hậu quả*: Tốn RAM khi nạp DOM JSON, không thể đánh chỉ mục truy vấn theo khoảng thời gian (`WHERE ts >= ...`), và làm phình to ổ đĩa khi checkout các worktree song song.
2. **1.2 MB Ma trận Markov xác suất & vi cấu trúc (`configs/calibration/*.json`)**:
   - Gồm `market_state_probability_matrix.json` (612 KB) và `microstructure_180_matrix.json` (606 KB) đang được track trực tiếp trong Git.
   - *Hậu quả*: Khi Module C Calibrator chạy lại trên dữ liệu mới, file JSON bị thay đổi liên tục gây ô nhiễm Git diff (file churn) và mất dấu vết phiên bản lịch sử (historical versioning).
3. **Phân bổ danh mục động (`v11_portfolio_allocation.json`) & Hợp đồng cổng (`v7_gate_activation_contract.json`)**:
   - Hiện đang lưu dưới dạng file JSON tĩnh trong Git. Khi bot tự động tối ưu hóa trọng số (allocation weights), thiếu một cơ chế chốt chặn an toàn (Safe Actuation Gate) để ngăn ngừa hiện tượng quá khớp (overfitting) hoặc trôi dạt tham số quá nhanh (parameter drift).
4. **Trạng thái quan trắc streaming của Bot (`live_learning_loop_digest.json` - 26.4 KB)**:
   - Được ghi đè định kỳ ra đĩa bởi `nautilus-rust-node` mỗi nhịp quan trắc (heartbeat/flush) thay vì đưa vào pipeline streaming thời gian thực (Redis / TimescaleDB).
5. **Vòng lặp học tập thiếu bộ máy tự động gán tín nhiệm (Autonomous Credit Scoring Engine)**:
   - Các bài học và quy tắc lọc trong `harness.lessons_learned` hiện mới có điểm sơ bộ (`effectiveness_score`) nhưng chưa được cập nhật liên tục thông qua thuật toán Bayesian ELO phản hồi từ PnL thực tế của từng lệnh.

`SPEC_15` sinh ra để giải quyết triệt để 5 vấn đề trên theo mô hình hàng không vũ trụ DO-178C, bảo đảm hệ thống tự động học và tự động kích hoạt tham số một cách an toàn tuyệt đối.

---

## 2. Thiết Kế Kiến Trúc Mặt Bằng Dữ Liệu (Quant Data Plane Architecture)

### 2.1 Di Trú Dữ Liệu Chuỗi Thời Gian Sang TimescaleDB (:5443) & Định Dạng Parquet

Toàn bộ dữ liệu 540 MB nến 1m và vi cấu trúc từ `data/catalog_v2/colab_ssot_*.json` được chuyển đổi thành 2 tầng lưu trữ chuyên dụng:

1. **TimescaleDB Hypertable (Cổng :5443 - Online Real-time & Backtest Query)**:
   ```sql
   CREATE TABLE IF NOT EXISTS public.market_bars_1m (
       ts                  TIMESTAMPTZ NOT NULL,
       symbol              VARCHAR(16) NOT NULL,
       open                NUMERIC(18, 8) NOT NULL,
       high                NUMERIC(18, 8) NOT NULL,
       low                 NUMERIC(18, 8) NOT NULL,
       close               NUMERIC(18, 8) NOT NULL,
       volume              NUMERIC(24, 8) NOT NULL,
       taker_buy_volume    NUMERIC(24, 8) NOT NULL,
       atr_14              NUMERIC(18, 8),
       adx_14              NUMERIC(10, 4),
       rsi_14              NUMERIC(10, 4),
       obi_l5              NUMERIC(10, 6),
       cvd_delta           NUMERIC(24, 8),
       hawkes_intensity    NUMERIC(12, 6),
       PRIMARY KEY (ts, symbol)
   );

   -- Chuyển đổi thành hypertable phân vùng theo thời gian 7 ngày
   SELECT create_hypertable('public.market_bars_1m', 'ts', chunk_time_interval => INTERVAL '7 days', if_not_exists => TRUE);

   -- Bật nén theo cột (Columnar Compression) giúp giảm 90% dung lượng đĩa
   ALTER TABLE public.market_bars_1m SET (
       timescaledb.compress,
       timescaledb.compress_segmentby = 'symbol',
       timescaledb.compress_orderby = 'ts DESC'
   );
   ```

2. **Định dạng Parquet Ngoại Tuyến (Offline Colab / Deep Research)**:
   - Các tác vụ huấn luyện Colab / Sim2Real xuất dữ liệu nén dưới dạng Apache Parquet (`.parquet`) sử dụng chuẩn mã hóa Snappy/ZSTD.
   - Tệp Parquet đọc nhanh gấp 50 lần so với JSON DOM, dung lượng giảm từ 135 MB xuống ~12 MB mỗi symbol.
   - Thư mục `data/catalog_v2/*.parquet` được đưa vào `.gitignore`, không bao giờ được commit vào Git.

### 2.2 Mô Hình Lai Cho Ma Trận Xác Suất (Hybrid Matrix Architecture)

Để giải quyết mâu thuẫn giữa nhu cầu **Lưu vết lịch sử (Auditability/Versioning)** và **Tốc độ đọc O(1) in-memory cực nhanh khi bot khởi động**:

1. **Bảng Master & History trong Database (:5442)**:
   ```sql
   CREATE TABLE IF NOT EXISTS harness.calibration_snapshots (
       snapshot_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
       matrix_kind         VARCHAR(64) NOT NULL, -- 'MARKET_STATE_HMM', 'MICROSTRUCTURE_180'
       calibrated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
       sample_start_ts     TIMESTAMPTZ NOT NULL,
       sample_end_ts       TIMESTAMPTZ NOT NULL,
       sample_bar_count    BIGINT NOT NULL,
       audit_hash          VARCHAR(64) NOT NULL,
       sharpe_projected    NUMERIC(8, 4),
       matrix_payload      JSONB NOT NULL,
       is_active           BOOLEAN NOT NULL DEFAULT FALSE
   );

   CREATE INDEX IF NOT EXISTS idx_calib_active ON harness.calibration_snapshots(matrix_kind, is_active);
   ```

2. **Bộ Nhớ Đệm Khởi Động Không Độ Trễ (Runtime O(1) In-Memory Cache)**:
   - Khi `nautilus-rust-node` khởi động, nó kiểm tra file cache nhị phân hoặc JSON cục bộ tại `configs/calibration/runtime_cache.bin` (được đưa vào `.gitignore`).
   - Nếu cache vắng mặt hoặc hết hạn, node truy vấn bản ghi `is_active = TRUE` mới nhất từ bảng `harness.calibration_snapshots` qua cổng `:5442` và nạp thẳng vào RAM (zero-allocation deserialization).
   - Xóa bỏ việc nhân bản file 1.2 MB vào 25 thư mục `.worktrees/wt*`.

---

## 3. Cổng Kích Hoạt An Toàn (Safe Actuation Gate) & Bộ Chấm Điểm Tín Nhiệm (Credit Scoring Engine)

### 3.1 Cổng Kích Hoạt An Toàn (Safe Actuation Gate)

> [!IMPORTANT]
> **Triết lý Chống Tự Sát Thuật Toán (Anti-Algorithmic Suicide)**:
> Không một bot hay mô hình tối ưu hóa nào được phép trực tiếp sửa đổi file cấu hình giao dịch hoặc tham số live nếu chưa vượt qua Cổng Kích Hoạt An Toàn (Safe Actuation Gate).

```mermaid
flowchart TD
    Optimizer["Module C Optimizer\n(Sinh tham số mới theta_new)"] --> DriftCheck{"1. Kiểm tra Độ Trôi Dạt\n|delta theta| <= 15%?"}
    DriftCheck -- "VƯỢT NGƯỠNG (>15%)" --> Halt["🚨 L5_FAIL_CLOSED:\nTừ chối kích hoạt & Báo động"]
    DriftCheck -- "HỢP LỆ (<=15%)" --> ReplayCheck{"2. Counterfactual Replay\n(Chạy lại 1,000 lệnh quá khứ)"}
    ReplayCheck -- "Sharpe suy giảm hoặc MDD tăng" --> Reject["🛑 TỪ CHỐI THAM SỐ:\nKhông cải thiện kỳ vọng toán học"]
    ReplayCheck -- "PASS (WFER >= 65%, PnL tăng)" --> Approver["3. Cấp Chứng Thư Kích Hoạt\n(Actuation Token)"]
    Approver --> GitCommit["4. GitOps Commit\nCập nhật configs/symbols/{SYM}.json"]
```

Quy tắc bất biến của Safe Actuation Gate:
1. **Ngưỡng trôi dạt tối đa (Parameter Drift Clamping)**: $|\Delta \theta| = \left|\frac{\theta_{\text{new}} - \theta_{\text{current}}}{\theta_{\text{current}}}\right| \le 15\%$. Bất kỳ thay đổi nào vượt quá 15% trong một chu kỳ phải bị chặn lại (`DRIFT_LIMIT_EXCEEDED`).
2. **Kiểm chứng phản sự thật (Counterfactual Replay Verification)**: Tham số mới phải được chạy backtest tự động trên 1,000 giao dịch lịch sử gần nhất từ `public.utif_trade_snapshot`. Tỷ lệ thắng kỳ vọng (WFER) phải $\ge 65\%$ và Drawdown không được vượt quá mức tối đa lịch sử.
3. **Lưu vết kiểm toán kích hoạt**:
   ```sql
   CREATE TABLE IF NOT EXISTS harness.safe_actuation_audit (
       actuation_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
       symbol              VARCHAR(16) NOT NULL,
       strategy_id         VARCHAR(32) NOT NULL,
       parameter_name      VARCHAR(64) NOT NULL,
       old_value           NUMERIC(18, 8) NOT NULL,
       new_value           NUMERIC(18, 8) NOT NULL,
       drift_pct           NUMERIC(8, 4) NOT NULL,
       replay_sharpe       NUMERIC(8, 4) NOT NULL,
       replay_wfer         NUMERIC(8, 4) NOT NULL,
       decision            VARCHAR(32) NOT NULL, -- 'ACTUATED', 'REJECTED_DRIFT', 'REJECTED_PERFORMANCE'
       actuated_by         VARCHAR(64) NOT NULL,
       created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
   );
   ```

### 3.2 Bộ Chấm Điểm Tín Nhiệm Bayesian ELO / TrueSkill (Autonomous Credit Scoring Engine)

Mỗi bài học trong `harness.lessons_learned` và mỗi bộ lọc/gate trong `v7_gate_activation_contract` được đối xử như một người chơi trong hệ thống xếp hạng Elo cập nhật theo công thức Bayes:

$$\text{ELO}_{\text{new}} = \text{ELO}_{\text{old}} + K \times (S - E)$$

Trong đó:
- $S$: Kết quả thực tế của lệnh áp dụng bài học ($S = 1.0$ nếu PnL $\ge +1.5R$, $S = 0.5$ nếu hòa vốn, $S = 0.0$ nếu chạm Stop Loss $-1.0R$).
- $E$: Kỳ vọng thắng trước khi vào lệnh dựa trên chế độ thị trường (Regime Win Probability).
- $K$: Hệ số biến thiên thích ứng theo số lượng mẫu ($K = 32$ cho bài học mới, $K = 10$ cho bài học đã được tôi luyện $\ge 50$ lệnh).

Khi ELO của một bài học tụt xuống dưới ngưỡng $1,200$ (tương đương win rate kỳ vọng $< 40\%$), hệ thống tự động giáng cấp bài học từ `TIER_A_HARDENED` xuống `TIER_C_CANDIDATE` hoặc chuyển sang `validity_state = 'SUPERSEDED'`.

### 3.3 Đột Phá Kiến Trúc Định Lượng Toàn Cầu (SOTA Quant Institutional Patterns)

Nhằm nâng cấp độ tinh vi và tiệm cận tiêu chuẩn của các quỹ định lượng hàng đầu thế giới (Citadel, Two Sigma, Jane Street, AQR) cùng lý thuyết Safe Reinforcement Learning, hệ thống bổ sung 4 mẫu hình kỹ thuật tiên tiến:

```mermaid
graph LR
    subgraph DataPlane["1. Two-Tier Data Plane"]
        W["TimescaleDB :5443<br/>Warm Sliding Window"]
        C["Apache Arrow Parquet<br/>Deep Zero-Copy Archive"]
    end
    subgraph MatrixCache["2. O(1) Binary Cache"]
        DB["PostgreSQL :5442<br/>Snapshots SSOT"] --> BIN["runtime_cache.bin<br/>Bincode + SHA256"]
        BIN --> AS["ArcSwap Atomic Hot-Reload<br/>Zero Lock Contention"]
    end
    subgraph SafetyGate["3. Multi-Dim Safe Actuation"]
        EUC["Component Drift: |Δθ| <= 15%"]
        JSD["Jensen-Shannon: D_JS <= 0.05"]
        CAN["Canary Sizing: k_ramp in [0.25, 1.0]"]
    end
    subgraph CreditEngine["4. Bayesian TrueSkill / Glicko-2"]
        MS["Belief State: N(μ, σ^2)"]
        SIG["Payoff Sigmoid R-Multiple"]
    end
```

1. **Quant Data Plane Hai Tầng (Two-Tier Hybrid Architecture)**:
   - *Tầng Nóng/Ấm (Online Warm Plane)*: TimescaleDB Hypertable `:5443` cho các truy vấn sliding-window thời gian thực sub-50ms và quan hệ bảng SQL.
   - *Tầng Lạnh/Sâu (Offline Deep Archive Plane)*: **Apache Arrow / Snappy-Parquet** kết hợp **DuckDB / mmap (Memory-Mapped I/O)** cho quá trình huấn luyện Sim2Real Walk-Forward, giảm dung lượng từ 540 MB JSON xuống ~24 MB Parquet (nén gấp 22 lần), đọc cột zero-deserialization.
2. **Bộ Nhớ Đệm Ma Trận Vi Cấu Trúc O(1) & CAS (Content-Addressable Storage)**:
   - Lưu trữ SSOT trong bảng `harness.calibration_snapshots` (PostgreSQL `:5442`).
   - Nạp vào RAM Node thông qua định dạng nhị phân siêu tốc `Bincode` có header SHA256 checksum 32-byte, nạp trong $< 8\text{ ms}$ (thay vì 450ms JSON), hỗ trợ hot-reload nguyên tử qua con trỏ `ArcSwap` mà không dừng luồng giao dịch.
   - Xóa bỏ triệt để 25 bản copy file JSON thừa trên các nhánh worktree.
3. **Cổng Kích Hoạt An Toàn Đa Chiều (Multi-Dimensional Safe Actuation Gate)**:
   - *Kiểm tra khoảng cách thông tin (Information-Theoretic Drift Check)*: Bổ sung chỉ số **Jensen-Shannon Divergence** ($D_{JS}(P_{\text{old}} \parallel P_{\text{new}}) \le 0.05$) trên phân phối xác suất 180 trạng thái vi cấu trúc, kết hợp kẹp biên thành phần $|\Delta \theta_i / \theta_i| \le 15\%$.
   - *Canary Deployment & Kích Thước Vị Thế Bậc Thang (Graduated Position Sizing)*: Khi kích hoạt tham số mới, áp dụng hệ số scale $k_{\text{ramp}} \in [0.25, 1.0]$ qua 50 lệnh đầu tiên.
4. **Động Cơ Chấm Điểm Tín Nhiệm Bayesian Glicko-2 / TrueSkill**:
   - Theo dõi cặp thông số: Điểm năng lực kỳ vọng ($\mu$) và Độ bất định/sai số thống kê ($\sigma$).
   - Quy tắc kích hoạt thận trọng: $\mu - 2\sigma \ge 1,200.0$.
   - Cập nhật tỷ lệ thưởng phạt theo **Sigmoid R-Multiple** thực tế thay vì nhị phân Thắng/Thua: $S = \frac{1}{1 + e^{-k_R \cdot R_{\text{trade}}}}$.

---

## 4. Kiến Trúc 6 Chiều Toàn Vẹn Atlas (Atlas 6-Dimension Integrity Framework)

Hệ thống tuân thủ 6 chiều kiến trúc chuẩn tắc (Atlas 6D) để đảm bảo không có điểm mù:

1. **Topological Graph (Containers, Services & Network Ports)**:
   - Các dịch vụ được đóng gói độc lập trong `docker-compose` (`docker-compose-postgres.yml`):
     - `os_services_v2_clean` (PostgreSQL 16, Cổng `:5442`): Quản lý Control Plane, Governance, Calibration Master, Actuation Audit, HSM8.
     - `nautilus_ticks_v2_clean` (TimescaleDB, Cổng `:5443`): Quản lý Data Plane, hypertables `market_bars_1m`, ticks và vi cấu trúc.
     - `redis_broker` (Redis 7, Cổng `:6380`): Vận chuyển event streaming, telemetry bus và digest pub/sub.
     - `nautilus-rust-node`: Tiến trình thực thi nhị phân kết nối độc lập qua network interface chuyên dụng.
2. **Data Lineage & Primary SSOT**:
   - Time-series SSOT: Hypertable `public.market_bars_1m` trên TimescaleDB (:5443) cho online query, và Snappy Parquet cho offline deep research.
   - Calibration SSOT: Bảng `harness.calibration_snapshots` (:5442) thay thế hoàn toàn file JSON tĩnh trong Git.
   - Actuation SSOT: Bảng `harness.safe_actuation_audit` (:5442) lưu trữ bằng chứng máy học và quyết định kích hoạt.
   - Declarative Config SSOT: Các file `configs/symbols/{SYM}.json` và `configs/universe/trading_universe.yaml` lưu trong GitOps.
3. **Dynamic Execution Flow & Lifecycle State Transitions**:
   - Vòng đời kích hoạt tham số (Parameter Actuation Lifecycle):
     `PROPOSED` $\to$ `DRIFT_EVALUATION` ($\le 15\%$) $\to$ `COUNTERFACTUAL_REPLAY` ($WFER \ge 65\%$) $\to$ `ACTUATION_TOKEN_ISSUED` $\to$ `GITOPS_COMMITTED` $\to$ `RUNTIME_NOTIFIED` (hoặc ngắt `L5_FAIL_CLOSED_REJECTED`).
   - Vòng đời nạp ma trận (Calibration Lifecycle):
     `CALIBRATED` $\to$ `AUDIT_HASH_COMPUTED` $\to$ `DB_SNAPSHOT_SEALED` $\to$ `IS_ACTIVE_PROMOTED` $\to$ `CACHE_INVALIDATED` $\to$ `NODE_RAM_RELOADED`.
4. **Gate Inspector & Thresholds**:
   - Cổng trôi dạt tham số: $|\Delta \theta| \le 15.0\%$ (Kẹp chặt ngưỡng cứng, sai số $0.0\%$).
   - Cổng kiểm chứng lịch sử: Counterfactual Replay $\ge 1,000$ lệnh thật, Win-Rate $WFER \ge 65.0\%$, Drawdown không gia tăng.
   - Cổng hiệu năng truy vấn: Sub-50ms latency cho 10,000 bars trên TimescaleDB :5443.
   - Cổng khởi động node: O(1) in-memory cache load $< 10$ ms.
   - Cổng tín nhiệm Bayesian: Hạ cấp bài học khi ELO $< 1,200$.
5. **Interface Fault-Containment & Zero Silent Fallback**:
   - Bất kỳ vi phạm schema, out-of-bounds dữ liệu, hoặc mất kết nối mạng đều kích hoạt ngắt an toàn `L5_FAIL_CLOSED`.
   - Khi TimescaleDB hoặc PostgreSQL ngắt kết nối, bot chuyển ngay sang trạng thái `PASSIVE_SAFE_HOLD`, từ chối nhận lệnh mới.
6. **Mutation Boundary (`allowed_paths`)**:
   - Ranh giới ghi mã nguồn được giới hạn nghiêm ngặt trong `task_contract.json.allowed_paths`:
     - `crates/module-a-data-plane/**`
     - `crates/module-c-learning-loop/**`
     - `crates/nautilus-rust-node/**`
     - `tools/data/**`
     - `configs/symbols/**`
   - Cấm tuyệt đối chạm vào `docs/governance/**`, cấm build release nhị phân không phép.

---

## 5. Ma Trận Tác Động Xuyên Phân Hệ Chuẩn Tắc (Cross-Module Impact Declaration / Module A-E Blast Radius Matrix)

Bảng ma trận đánh giá tác động chi tiết trên toàn bộ 7 canonical domains kiến trúc của hệ thống:

| Phân Hệ / Miền Chuẩn Tắc (Canonical Domain) | Trạng Thái Đánh Giá | Giải Trình Kỹ Thuật (Technical Rationale $\ge 20$ chars) |
| :--- | :--- | :--- |
| **market_data** (`module a`) | `[AFFECTED]` | Di trú 540 MB JSON nến 1m vào TimescaleDB hypertable :5443 và tệp Parquet; cập nhật `shared_timescale_tick_bar_writer.rs`. |
| **strategy_runtime** (`module b`) | `[UNCHANGED]` | Logic tính toán alpha tín hiệu giữ nguyên; nhận dữ liệu nến chuẩn qua wire structs từ Data Plane. |
| **portfolio** (`module e`) | `[AFFECTED]` | Trọng số phân bổ danh mục trong `v11_portfolio_allocation.json` chịu sự kiểm soát bắt buộc của Safe Actuation Gate. |
| **execution** (`module e`) | `[UNCHANGED]` | Cơ chế khớp lệnh và OMS giữ nguyên; chỉ nhận các tham số đã được cấp chứng thư kích hoạt an toàn. |
| **research** (`module c`) | `[AFFECTED]` | Calibrator đọc nến từ TimescaleDB/Parquet; lưu ma trận vào `harness.calibration_snapshots` và cập nhật Bayesian ELO. |
| **governance** (`module d`) | `[AFFECTED]` | Bổ sung 2 bảng audit `harness.calibration_snapshots` và `harness.safe_actuation_audit` vào schema governance :5442. |
| **dashboard** (`presentation`) | `[AFFECTED]` | Đổi nguồn đọc streaming digest từ tệp đĩa `live_learning_loop_digest.json` sang Redis Pub/Sub kênh `:6380`. |

---

## 6. Ma Trận Hợp Đồng Giao Diện 5 Tầng (NASA SP-2016-6105 5-Layer ICD)

## 5-Layer ICD (NASA/SP-2016-6105 Interface Control Document)

Bảng hợp đồng giao diện 5 tầng đối soát giữa Producer và Consumer qua các ranh giới phân hệ:

| Tầng ICD | Ranh Giới Giao Diện | Thành Phần Tham Gia | Hợp Đồng Chuẩn Hóa Bắt Buộc | Hành Vi Fail-Closed (L5_FAIL_CLOSED) |
| :--- | :--- | :--- | :--- | :--- |
| **Layer 1: AST Call-Graph** | `Producer` $\to$ `Consumer` | `shared_sim2real_onboarding_worker` $\to$ `shared_win_prob_180_calibrator` | Chữ ký hàm nhận slice nến `&[MarketBar1m]` hoặc kết nối guarded pool; type safety 100%. | Trả về `Result<T, QuantDataError>`; cấm dùng panic hoặc unwrap. |
| **Layer 2: Container, Volume & Env** | `docker-compose` Network | `nautilus-rust-node` $\leftrightarrow$ `os_services_v2_clean` (:5442) & `nautilus_ticks_v2_clean` (:5443) & `redis_broker` (:6389) | Phân tách 3 cổng độc lập; RAM cache nhị phân `configs/calibration/runtime_cache.bin` hot-reload theo SHA-256 hash. Biến môi trường `TELEMETRY_REDIS_PORT` mặc định `6389`. | Nếu đứt kết nối mạng hoặc hash không khớp, bot lập tức chuyển `PASSIVE_SAFE_HOLD`. |
| **Layer 3: Live Database Schema & Types** | `PostgreSQL / TimescaleDB` | `public.market_bars_1m` (:5443) & `harness.calibration_snapshots` (:5442) & `harness.safe_actuation_audit` (:5442) | Schema DDL chặt chẽ; `ts` TIMESTAMPTZ, `open/high/low/close` NUMERIC(18,8), `volume` NUMERIC(24,8), `obi_l5` NUMERIC(10,6). | Từ chối bản ghi nếu `open <= 0`, `high < low`, hoặc `taker_buy_volume > volume`. |
| **Layer 4: Data Format & Envelope** | Serialization & Wire | Parquet Snappy/ZSTD & RFC 8785 JSONB & Redis JSON Stream | Schema Parquet cột khớp 100% với DDL; JSONB `matrix_payload` sắp xếp keys tất định; Redis envelope chuẩn. | Bắt lỗi parse envelope ngay tại ranh giới deserializer; ném `EnvelopeCorruptError`. |
| **Layer 5: Fault Containment & Safe Hold** | Error Handling Boundary | Toàn bộ các điểm giao diện dữ liệu | Cấm dùng `except Exception: pass` hoặc gán fallback `0.0`/`True` ngầm; bắt buộc ghi log và Safe Hold. | Kích hoạt Safe Hold ngắt luồng lệnh, giữ nguyên cấu hình cũ đã được kiểm chứng an toàn. |

### DO-178C Data & Control Coupling Invariants

#### 6.1 Bất Biến Khớp Nối Dữ Liệu (Data Coupling Invariants - §6.4.4.2)
| Tên Trường (Field) | Đơn Vị Vật Lý (Unit) | Dải Hợp Lệ [Min, Max] | Quy Tắc Xử Lý Khi Vi Phạm (Out-of-Bounds / NaN / Null) |
| :--- | :--- | :--- | :--- |
| `ts` | UTC Timestamp (ns) | `[1,600,000,000_000_000_000, 2,000,000,000_000_000_000]` | Đơn điệu tăng; reject nếu thời gian nhảy lùi hoặc lệch đồng hồ $> 5$ s. |
| `open, high, low, close` | USD (Fixed Point) | `[0.0001, 1,000,000.0]` | Reject nếu $\le 0.0$, `NaN`, hoặc `high < low`. Safe Hold. |
| `volume` | Base Asset Quantity | `[0.0, 100,000,000.0]` | Reject nếu âm hoặc rỗng. |
| `obi_l5` | Dimensionless Imbalance | `[-1.0, 1.0]` | Kẹp dải `[-1.0, 1.0]`; reject nếu `NaN` hoặc ngoài dải. |
| `hawkes_intensity` | Dimensionless Rate | `[0.0, 1,000.0]` | Reject nếu âm hoặc vô cực. |
| `drift_pct` ($\Delta \theta$) | Percentage (%) | `[-100.0, 100.0]` | Kẹp trần ngưỡng cứng $15.0\%$; reject ngay lập tức nếu $|\Delta \theta| > 15.0\%$. |
| `js_divergence` ($D_{JS}$) | Divergence $[0, 1]$ | `[0.0, 1.0]` | Kẹp trần ngưỡng cứng $0.05$; reject ngay nếu phân phối xác suất trôi dạt $> 0.05$. |
| `canary_ramp_factor` ($k_{\text{ramp}}$) | Multiplier | `[0.25, 1.0]` | Tăng dần từ $0.25$ lên $1.0$ trong 50 lệnh đầu tiên sau kích hoạt. |
| `bayesian_elo_score` | ELO Rating Points | `[800.0, 3,000.0]` | Giáng cấp xuống `TIER_C_CANDIDATE` khi ELO $< 1,200.0$. |
| `bayesian_uncertainty_sigma` | Rating Deviation | `[10.0, 500.0]` | Giảm dần khi số lượng mẫu giao dịch tăng; kích hoạt khi $\mu - 2\sigma \ge 1,200.0$. |

#### 6.2 Bất Biến Khớp Nối Điều Khiển (Control Coupling Invariants - §6.4.4.2)
- **Cờ Điều Khiển**: Biến môi trường `SAFE_ACTUATION_GATE_ENABLED=true` (mặc định fail-closed).
- **Chu Kỳ Đồng Bộ**: Calibrator daemon quét định kỳ 24h một lần; node reload cache trong vòng $< 10$ ms sau khi nhận tín hiệu invalidate.
- **Tuần Tự Chuyển Trạng Thái**: `PROPOSED` $\to$ `DRIFT_CHECKED` $\to$ `REPLAY_CHECKED` $\to$ `ACTUATION_SEALED` $\to$ `CONFIG_COMMITTED`. Không có bước nhảy cóc.

### Zero Silent Fallback & Fail-Closed Guarantee (L5_FAIL_CLOSED)
- Tuyệt đối nghiêm cấm việc dùng `try...except:` để gán giá trị giả `0.0` hoặc âm thầm bỏ qua (`pass`) khi câu lệnh SQL hoặc deserialization gặp lỗi.
- Mọi exception tại tầng ranh giới phân hệ đều được chuyển thành `L5_FAIL_CLOSED` fault containment: ngừng kích hoạt, giữ nguyên tham số cũ, và phát đi cảnh báo tới kênh giám sát.

---

## 7. Bốn Câu Hỏi Tự Vấn Đa Chiều & Kiểm Toán Kiến Trúc (4 Questions Framework)

Hệ thống được đối soát qua 2 bộ 4 câu hỏi: Anti-Patchwork Policy và Platform Test Audit.

### 7.1 Bộ 4 Câu Hỏi Anti-Patchwork (Symmetry, Root Cause, Control Flow, Zero Dual-SSOT)

1. **Câu hỏi 1: Tính Đối Xứng (Symmetry)?**
   - *Đánh giá*: Logic kiểm tra độ trôi dạt $|\Delta \theta| \le 15\%$ được thiết kế đối xứng tuyệt đối theo cả 2 chiều: không phân biệt tham số điều chỉnh tăng hay giảm, không thiên vị vị thế Long hay Short. Bộ chấm điểm Bayesian ELO thưởng và phạt điểm công bằng dựa trên tỷ lệ R-multiple thực tế so với kỳ vọng xác suất của chế độ thị trường.
2. **Câu hỏi 2: Sửa Tận Gốc Tại Canonical Owner (Root Cause vs Patchwork)?**
   - *Đánh giá*: Giải quyết tận gốc vấn đề 540 MB nến JSON và 1.2 MB ma trận làm phình to ổ đĩa và gây ô nhiễm Git bằng cách di trú sang TimescaleDB và PostgreSQL với bảng lưu trữ chuyên dụng. Không dùng các giải pháp chắp vá tạm thời như viết script nén zip hay định kỳ xóa cache thủ công.
3. **Câu hỏi 3: Bảo Toàn Luồng Điều Khiển (Control Flow Integrity)?**
   - *Đánh giá*: Phân định rạch ròi 3 tầng trách nhiệm: Data Plane (Module A) chỉ lo lưu trữ và truy vấn chuỗi thời gian; Learning Loop (Module C) lo tính toán xác suất và hiệu chuẩn; Safe Actuation Gate là chốt chặn độc lập bảo vệ các file cấu hình GitOps; và Node Rust (Execution) chỉ đọc tham số an toàn để vào lệnh. Không có hiện tượng tầng này làm thay nhiệm vụ của tầng khác.
4. **Câu hỏi 4: Triệt Tiêu Nguy Cơ Phân Mảnh Dữ Liệu (Zero Dual-SSOT / Split-Brain)?**
   - *Đánh giá*: Xóa bỏ hoàn toàn 25 bản copy file JSON thừa trong 25 worktree `.worktrees/wt*`. Thiết lập nguyên tắc SSOT duy nhất: TimescaleDB là SSOT cho Time-series; PostgreSQL `:5442` là SSOT cho Calibration Snapshots & Actuation Audit; và Git repository là SSOT duy nhất cho cấu hình khai báo (Declarative GitOps). Triệt tiêu 100% nguy cơ split-brain.

### 7.2 Bộ 4 Câu Hỏi Tác Giả Kiểm Thử (Platform Test Audit)

1. **Q1 (Hành vi chính xác được chứng minh là gì?)**:
   - Chứng minh dữ liệu nến 1m (540 MB) được truy vấn với độ trễ $< 50$ ms trên TimescaleDB :5443; chứng minh bot nạp ma trận xác suất O(1) in-memory mà không phụ thuộc file JSON tĩnh trong Git; chứng minh Safe Actuation Gate ngăn chặn thành công 100% các biến động tham số vượt quá $15\%$.
2. **Q2 (Có nguy cơ pass rỗng / vacuous pass không?)**:
   - Không. Mọi bài test kích hoạt tham số đều phải nạp dữ liệu thị trường thực tế từ 4,592 trade của `public.utif_trade_snapshot`, chạy qua hàm replay thực thi và kiểm tra đối chiếu trực tiếp trên bảng `harness.safe_actuation_audit`.
3. **Q3 (Kịch bản gãy vỡ và phạm vi ảnh hưởng là gì?)**:
   - Nếu Safe Actuation Gate bị vô hiệu hóa, bot có thể nhận tham số overfitting dẫn đến drawdown tài khoản trên live. Nếu TimescaleDB sập, bot tạm dừng giao dịch thay vì giao dịch mù (blind trading).
4. **Q4 (Dữ liệu kiểm chứng là sự thật máy móc hay dữ liệu giả tạo?)**:
   - Sử dụng 100% dữ liệu nến thật và trade snapshot thật của BTCUSDT, ETHUSDT, SOLUSDT, BNBUSDT trong PostgreSQL `:5442` và TimescaleDB `:5443`. Tuyệt đối không dùng dữ liệu mock nhân tạo.

---

## 8. Kế Hoạch Xử Lý Nợ Kỹ Thuật, Dọn Rác & Cập Nhật Doct-as-Code / Architecture-as-Code

### 8.1 Đồng Bộ Toàn Bộ Dữ Liệu Thực Tế & Đối Soát Tính Toàn Vẹn (Full Data Synchronization & Data Parity)
1. **Di trú chuỗi thời gian nến 1m vào TimescaleDB (:5443)**:
   - Chạy kịch bản `tools/data/migrate_colab_ssot_to_timescale.py` nạp toàn bộ hàng trăm ngàn thanh nến 1m kèm chỉ báo vi cấu trúc (CVD, OBI, Hawkes, ATR, ADX, Choppy, Vol) từ 4 file 540 MB JSON vào hypertable `public.market_bars_1m`.
   - Xuất bản sao lưu nén Parquet (`data/catalog_v2/*.parquet`) phục vụ nghiên cứu ngoại tuyến, giảm dung lượng từ 540 MB xuống ~48 MB.
   - Chạy truy vấn đối soát: Kiểm tra `COUNT(*)`, min/max timestamp, và tính hợp lệ vi cấu trúc.
2. **Di trú ma trận xác suất vào Database (:5442)**:
   - Nạp toàn bộ nội dung của `market_state_probability_matrix.json` (612 KB) và `microstructure_180_matrix.json` (606 KB) thành các bản ghi master trong bảng `harness.calibration_snapshots`.

### 8.2 Dọn Dẹp & Xóa Bỏ Triệt Để Các Tệp Tin Rác (Legacy File Purge)
1. **Xóa bỏ các file JSON lớn khỏi Git tracking**:
   - `data/catalog_v2/colab_ssot_*.json` (xác nhận xóa bỏ hoàn toàn các bản copy thừa trong 25 thư mục `.worktrees/wt*`).
   - `configs/calibration/market_state_probability_matrix.json` và `microstructure_180_matrix.json`: chuyển sang DB, xóa bản copy thừa trong worktrees.
2. **Cập nhật `.gitignore` phòng ngừa tái phát**:
   ```gitignore
   # TimescaleDB & Parquet Offline Artifacts
   data/catalog_v2/*.parquet
   data/catalog_v2/colab_ssot_*.json
   
   # Calibration Runtime In-Memory Cache
   configs/calibration/runtime_cache.bin
   
   # Streaming Node Telemetry
   data/catalog_v2/live_learning_loop_digest.json
   ```
3. **Dọn dẹp code sinh file tĩnh trong node**:
   - Chuyển logic trong `nautilus-rust-node` (dòng 4182, 4538, 9934) từ ghi đè `live_learning_loop_digest.json` trên đĩa sang xuất kênh Redis pub/sub hoặc bảng `harness.node_heartbeats`.
4. **Bảo tồn GitOps cho cấu hình khai báo**:
   - Giữ nguyên `configs/symbols/{SYM}.json` và `configs/universe/trading_universe.yaml` trong Git vì đây là cấu hình khai báo (Declarative GitOps), phục vụ việc review qua PR và chạy test offline.

### 8.3 Cập Nhật "Doct-as-Code" và "Architecture-as-Code" (Living Architecture Parity)
1. **Đồng bộ hóa tài liệu kiến trúc sống (`arch_doc_sync`)**:
   - Chạy `cargo run --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync -- --sync --verify` để cập nhật các thẻ `@doct` trên các crate `module-a-data-plane`, `module-c-learning-loop`, và `nautilus-rust-node`.
   - Cập nhật [`00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/nautilus-rust-v2/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md) và [`living_atlas_status.json`](file:///D:/nautilus-rust-v2/docs/architecture/living_atlas_status.json) đồng bộ Pillar P1 (Database Schema & Storage) với TimescaleDB cổng 5443 và Pillar P4 (API Contracts & Redis Events) với Redis cổng 6380.
2. **Cập nhật Đồ thị Tri thức CodeGraph / Graphify**:
   - Chạy `graphify update .` trên cả hai kho mã để cập nhật lại đồ thị phụ thuộc module, loại bỏ các nút dead-code của file JSON cũ.

---

## 9. Cổng Rà Soát Cuối Hậu Thực Thi Cho Mặt Bằng Dữ Liệu & Chiến Lược Quant (Post-Execution Quality, Token & Anti-Slop Audit Gate)

> [!IMPORTANT]
> **Quy Tắc Chốt Chặn Bắt Buộc Sau Khi Code Xong Cho Data Plane & Quant Engine**:
> Khi Agent hoàn thành xong công việc lập trình cho các module dữ liệu, hiệu chuẩn, hoặc cổng kích hoạt, hệ thống **BẮT BUỘC** kích hoạt Cổng Rà Soát Cuối 5 lớp:

```mermaid
flowchart TD
    FinishCode["Agent Hoàn Thành Lập Trình Data Plane / Quant\n(Candidate Code Ready)"] --> Gate1{"1. Quant Defect & Bug Audit\n(NaN/Inf, div by 0, float, memory)"}
    Gate1 -- "Lỗi toán học / Panic" --> Halt1["🚨 HALT: Sửa triệt để bug toán học & fail-closed"]
    Gate1 -- "PASS" --> Gate2{"2. Anti-Slop & Duplicate Data Plane Audit\n(Trùng hàm tính nến/chỉ báo giữa các crate)"}
    Gate2 -- "Trùng logic / Mock slop" --> Halt2["🚨 HALT: Tái sử dụng module-a, gỡ mock rác"]
    Gate2 -- "PASS" --> Gate3{"3. SSOT Architecture Taxonomy Audit\n(Khớp chuẩn tên vi cấu trúc SQL-Parquet-Rust)"}
    Gate3 -- "Sai lệch danh pháp" --> Halt3["🚨 HALT: Chuẩn hóa tên trường vi cấu trúc"]
    Gate3 -- "PASS" --> Gate4{"4. Token Waste Elimination\n(Cấm dump raw JSON nến vào prompt)"}
    Gate4 -- "Lãng phí token" --> Halt4["🚨 HALT: Dùng SQL aggregate & batch command"]
    Gate4 -- "PASS" --> Gate5{"5. New File & In-Codebase Reuse Gate\n(Quét git status: File mới có trùng thừa?)"}
    Gate5 -- "Tạo script/struct trùng chức năng" --> Halt5["🚨 HALT: Tận dụng & mở rộng module hiện hữu"]
    Gate5 -- "PASS: Tận dụng triệt để mã nguồn sẵn có" --> SignReady["✅ VƯỢT QUA CỔNG RÀ SOÁT CUỐI\nSẵn sàng nghiệm thu & kích hoạt"]
```

#### 1. Lớp 1: Kiểm Tra Khiếm Khuyết & Lỗi Tiềm Ẩn Trong Xử Lý Số Liệu (Quant Defect & Latent Bug Audit)
- Kiểm tra các lỗi toán học định lượng: Chặn đứng chia cho 0 (`division by zero`), tràn số, giá trị trôi dạt vô hạn/không xác định (`is_nan()`, `is_infinite()`) trong các chỉ báo vi cấu trúc (CVD, OBI, Hawkes, Vol).
- Kiểm tra bộ nhớ unbuffered: Chặn đứng việc nạp toàn bộ mảng nến lớn vào RAM gây tràn bộ nhớ (OOM); bắt buộc sử dụng cơ chế streaming hoặc chunking.
- Cưỡng chế `L5_FAIL_CLOSED`: Cấm tuyệt đối `.unwrap()` khi parse dữ liệu thị trường; nếu dữ liệu lỗi phải chuyển trạng thái sang `PASSIVE_SAFE_HOLD`.

#### 2. Lớp 2: Kiểm Tra Trùng Code & Thừa Code Giữa Các Crate Dữ Liệu (Anti-Slop & Duplicate Data Plane Audit)
- **Chống nhân bản hàm tính toán**: Cấm tuyệt đối việc `module-b-strategy-core` hoặc `module-c-learning-loop` tự viết lại các hàm tính nến, ATR, ADX, OBI đã được cài đặt tập trung trong `crates/module-a-data-plane`.
- **Gỡ bỏ Synthetic Mock Slop**: Xóa bỏ toàn bộ các bộ sinh nến giả lập nhân tạo (`Math.sin()`), bắt buộc kiểm thử trên 100% dữ liệu thị trường thực tế từ TimescaleDB.

#### 3. Lớp 3: Kiểm Tra Đồng Bộ Danh Pháp Kiến Trúc SSOT (Taxonomy & Architecture SSOT Naming Audit)
- Đồng bộ danh pháp vi cấu trúc 100%: Các trường dữ liệu (`obi_l5`, `cvd_delta`, `hawkes_intensity`, `taker_buy_volume`) phải khớp tên chính xác giữa:
  1. SQL Hypertable DDL trên TimescaleDB (`:5443`).
  2. Metadata schema của tệp Parquet.
  3. Wire Structs trong `crates/common-icd`.
  4. Cấu hình khai báo YAML/JSON trong `configs/`.

#### 4. Lớp 4: Tối Ưu Hóa & Triệt Tiêu Lãng Phí Token (Token Waste Elimination)
- Cấm Agent đọc hoặc in toàn bộ file JSON nến hàng trăm megabyte vào ngữ cảnh trò chuyện; bắt buộc sử dụng câu lệnh truy vấn có giới hạn (`LIMIT`, `COUNT(*)`, aggregation).
- Batch các câu lệnh kiểm thử và truy vấn cơ sở dữ liệu để tối thiểu hóa số turn chat, giữ Context Meter luôn dưới mức trần an toàn **$150,000$ tokens**.

#### 5. Lớp 5: Kiểm Tra Phát Sinh File Mới & Tận Dụng Triệt Để Chức Năng Sẵn Có (New File Audit & In-Codebase Reuse Gate)
- **Quét tệp tin mới phát sinh qua `git status --porcelain`**:
  - Đối chiếu danh sách file mới với các module sẵn có trong `crates/module-a-data-plane`, `crates/module-c-learning-loop`, và `tools/data/`.
- **Quy tắc Tái Sử Dụng Mã Nguồn Sẵn Có (In-Codebase Reuse First — Ponytail Minimalist Ladder Rung 2)**:
  - **Nhiệm vụ tối cao là TỐI ƯU VÀ TẬN DỤNG TRIỆT ĐỂ những file và chức năng đã có sẵn trong codebase**, hoặc sửa đổi/bổ sung (modify/extend) vào file hiện hữu để đáp ứng nghiệp vụ mới, thay vì tạo thêm file mới bừa bãi.
  - Tuyệt đối cấm tạo file script Python ETL rời rạc hoặc crate dữ liệu mới nếu logic có thể tích hợp trực tiếp vào worker hiện hữu (`shared_sim2real_onboarding_worker.rs`).
  - Mọi đề xuất tạo file mới phải chứng minh không có bất kỳ cấu trúc sẵn có nào trong codebase có thể thay thế được.

---

## 10. Tiêu Chuẩn Nghiệm Thu Đo Lường Được (`Acceptance Criteria`)

1. **Full Time-Series Data Synchronization & Parity**: 100% nến 1m từ 540 MB JSON được di trú vào TimescaleDB :5443 và sao lưu Parquet. Đối soát số lượng thanh nến và timestamp bounds đạt 100% parity.
2. **Sub-50ms Query Latency**: Truy vấn 10,000 thanh nến 1m trên TimescaleDB đạt độ trễ $< 50$ ms.
3. **O(1) Matrix Boot Latency**: `nautilus-rust-node` nạp ma trận xác suất vào RAM trong $< 10$ ms từ cache hoặc DB.
4. **100% Safe Actuation Gate Enforcement**: Chặn đứng 100% các đề xuất biến động tham số $|\Delta \theta| > 15\%$ hoặc làm suy giảm kết quả replay 1,000 lệnh.
5. **Bayesian ELO Scoring Dynamic Update**: Điểm ELO cập nhật chính xác theo kết quả PnL thực tế của từng trade; giáng cấp bài học có win rate thấp.
6. **Legacy File Purge & Zero File Churn**: Toàn bộ file JSON 540 MB và bản copy thừa trong 25 worktree được xóa bỏ; Git status sạch sẽ 0 file churn sau chu kỳ giao dịch.
7. **Doct-as-Code & Architecture-as-Code Synchronization**: `arch_doc_sync --sync --verify` đạt 100% sạch (0 action required); Graphify cập nhật đồ thị kiến trúc chuẩn xác.
8. **Post-Execution Quality, Token & Anti-Slop Audit Gate Clearance**: Máy tự động kiểm toán đạt 5/5 lớp chốt chặn: 0 lỗi/warning compiler, 0 đoạn code trùng lặp/mock slop giữa các nhánh song song, 100% chuẩn danh pháp SSOT, 0 vòng lặp lãng phí token, và 100% file mới được kiểm tra tái sử dụng mã nguồn sẵn có trước khi tạo mới.
9. **Aerospace ICD Guard Automated Clearance**: Đạt 100% PASS trên lệnh kiểm toán `python scripts/guards/aerospace_icd_guard.py --spec docs/specs/SPEC_15_AUTONOMOUS_CREDIT_SCORING_SAFE_ACTUATION_GATE_AND_DATA_PLANE.md --full-audit` với phán quyết `[DECISION]: READY_FOR_PREPARE`.
