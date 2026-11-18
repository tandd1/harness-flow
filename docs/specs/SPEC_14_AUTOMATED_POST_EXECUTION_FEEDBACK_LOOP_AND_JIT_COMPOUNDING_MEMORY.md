---
id: SPEC_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY
module: harness_os_core
pillar: P6_RUNTIME_CONTAINERS_AND_WORKERS
milestone: NRH-1.2.13
status: COMPLETED_VERIFIED
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - Cargo.toml
  - tools/harness/hsm8_memory_retriever.py
  - tools/harness/import_trace.py
  - sql/01_harness_os_services_live_schema.sql
  - docs/traces/ENGINEERING_LESSONS_LEDGER.md
  - docs/traces/HARNESS_OS_LESSONS_LEDGER.md
  - AGENTS.md
  - .agents/rules/maker_checker_policy.md
  - .agents/rules/ssot-and-atlas-governance.md
  - .agents/skills/learning-hsm8-bridge/SKILL.md
  - .agents/skills/learning-hsm8-bridge/references/taxonomy_and_memory_retrieval.md
  - .agents/skills/ops-harness-task-prep/SKILL.md
  - docs/specs/SPEC_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md
  - docs/plans/PLAN_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md
created_at: 2026-11-18
commit_binding: null
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`SPEC_14` / `NRH-1.2.13`): HỆ THỐNG VÒNG LẶP HỌC TẬP KHÉP KÍN DỰA TRÊN DATABASE (DATABASE-DRIVEN CLOSED-LOOP LEARNING ENGINE), CHUẨN HÓA SCHEMA QUAN HỆ 3 BẢNG SSOT (FULL PROVENANCE CONTRACT), 2 VÒNG LẶP CODE & QUANT TRADE (BOT V7 & V11), VÀ KHUNG ĐÁNH GIÁ ĐỊNH LƯỢNG

- **Tài liệu Đặc tả (`1:1 Symmetric Pairing`)**: [`docs/specs/SPEC_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md`](file:///D:/harness-flow/docs/specs/SPEC_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md)
- **Kế hoạch Thực thi (`1:1 Symmetric Pairing`)**: [`docs/plans/PLAN_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md`](file:///D:/harness-flow/docs/plans/PLAN_14_AUTOMATED_POST_EXECUTION_FEEDBACK_LOOP_AND_JIT_COMPOUNDING_MEMORY.md)
- **Kho thực thi**: `D:\harness-flow`, `D:\nautilus-rust-v2`
- **Cơ sở dữ liệu SSOT**: PostgreSQL container `nautilus-rust-v2-postgres` tại `127.0.0.1:5442`, database `nautilus_trading_v2_clean`, schema `harness`
- **Phiên bản Binary Đích**: `NRH-1.2.13` (Kế thừa và hoàn thiện từ `NRH-1.2.12`)
- **Trạng thái**: `DRAFT_READY_FOR_ANALYSIS`

---

## 1. Triết Lý Căn Nguyên (Root-Cause First): Chống Vá Lỗi Chắp Vá & Chống Code Bừa

### 1.1 Nguyên Tắc "Xử Lý Tận Gốc (Root-Cause First) & Tra Soát 100% Nguồn Gốc (Full Provenance)"
Hệ thống kiên quyết nói **KHÔNG với các giải pháp vá tạm bợ (patchwork/hacky wrappers)**:
* Tuyệt đối không viết các script adapter mapping lỏng lẻo hay các câu lệnh gán tạm để "chữa cháy" khiến dữ liệu về sau không thể tra soát được nguồn gốc (untraceable mapping slop).
* Mọi bài học kỹ thuật hay bài học chiến lược giao dịch lưu vào Database **BẮT BUỘC PHẢI CÓ ĐẦY ĐỦ CHỨNG TỪ NGUỒN GỐC (FULL PROVENANCE)**:
  - Nếu là bài học phát sinh từ quá trình viết code: Phải liên kết tường minh với `trace_id` (ví dụ `TRACE_WT25.md`), `story_id`, commit SHA, danh sách crate chịu tác động (`affected_crates`), mã lỗi compiler và công thức giải pháp (`remedy_recipe`).
  - Nếu là bài học phát sinh từ lệnh giao dịch thực tế: Phải liên kết tường minh với `source_trade_id` (trỏ tới `public.utif_trade_snapshot.source_trade_id`), `source_recommendation_id` (trong `public.hsm8_recommendations`), `source_signal_id` (trong `public.rejected_signals`), danh sách cặp tiền (`symbol`), bot thực thi (`V7-RUST` vs `V11-RUST`), và đường dẫn tham số cụ thể (`parameter_path`).

### 1.2 Triết Lý Thẩm Định Độc Lập: "The Agent That Does The Work Never Judges It"
Tham chiếu từ các kiến trúc điều khiển tác tử AI tiên tiến trên thế giới (Anthropic Evaluator-Optimizer, Cognition Devin, SWE-agent và **starci-harness**):
* Agent thực hiện công việc (Maker) không bao giờ được phép tự đánh giá hay tự chấm điểm kết quả của chính mình.
* Toàn bộ việc kiểm tra chống nới lỏng test (`Anti-Loosening Gate`), kiểm toán 6 khối Trace DO-178C, chấm điểm Rubric 4x25, và lưu bài học vào Database phải do **Harness Runtime (Checker độc lập)** thực thi cơ học bằng máy.

### 1.3 Chấm Dứt Duy Trì File `.md` Thủ Công — Chuyển Sang Database SSOT 100%
* File `ENGINEERING_LESSONS_LEDGER.md` tại `nautilus-rust-v2` hiện đã dài **41 KB (~10,000 tokens)**, gây lãng phí token và nguy cơ xung đột Git Merge khi nhiều Worktree chạy song song.
* **Quy chuẩn mới**:
  - **PostgreSQL Database cổng `5442` (schema `harness`) là NGUỒN SỰ THẬT DUY NHẤT (SSOT 100%)**.
  - Cả Agent lẫn User **tuyệt đối không bao giờ phải mở file `.md` ra gõ bằng tay nữa**!
  - File Markdown trở thành **Bản Xuất Đọc (Generated Read-Only View)** được kết xuất tự động qua lệnh `harness-cli export-ledger --project <id>` khi người dùng cần xem trên Obsidian/GitHub.

---

## 2. Thiết Kế Kiến Trúc Cơ Sở Dữ Liệu SSOT: Mô Hình Quan Hệ 3 Bảng Chuẩn Hóa

Nhằm đảm bảo nguyên tắc **Root Cause First**, ngăn chặn tình trạng bảng đơn phẳng (flat table) bị rỗng 70% cột và mất ràng buộc toàn vẹn, hệ thống thiết kế mô hình 3 bảng quan hệ:

```
                    ┌─────────────────────────────────────────┐
                    │       harness.lessons_learned           │
                    │  (Identity, Domain, Project, 3-Tier     │
                    │   Lifecycle, Effectiveness Score)       │
                    └────────────┬───────────────────┬────────┘
                                 │ 1:1               │ 1:1
        ┌────────────────────────┴────────┐         ┌┴─────────────────────────────────┐
        │ harness.lesson_engineering_     │         │ harness.lesson_trade_contexts    │
        │ details                         │         │ (Trade Snapshot V7 & V11 at      │
        │ (Crates, Commit, Trace, AST,    │         │  Entry & Exit, Microstructure,   │
        │  Compiler Error, Remedy Recipe) │         │  HSM8 Regret & Param Path)       │
        └─────────────────────────────────┘         └─────────────────┬────────────────┘
                                                                      │ FK references
                                            ┌─────────────────────────┴────────────────┐
                                            │ public.utif_trade_snapshot (4,592 trades)│
                                            │ public.hsm8_recommendations (27 recs)   │
                                            │ public.rejected_signals (16,695 signals) │
                                            └──────────────────────────────────────────┘
```

### 2.1 Bảng 1: `harness.lessons_learned` (Bảng Gốc Định Danh & Vòng Đời)
Lưu trữ thông tin định danh toàn cục, phân vùng dự án, phân vùng nghiệp vụ, và quản lý vòng đời bài học 3 tầng:

| Tên Cột | Kiểu Dữ Liệu | Ràng Buộc / Nullable | Ý Nghĩa Thực Tế & Mô Tả |
| :--- | :--- | :--- | :--- |
| **`lesson_id`** | `VARCHAR(32)` | **PRIMARY KEY** | Mã định danh duy nhất (VD: `L-062`, `L-TRD-V11-001`, `REC-WIN-001`). |
| **`domain`** | `VARCHAR(20)` | `NOT NULL`, `CHECK IN ('ENGINEERING', 'QUANT_STRATEGY')` | Phân vùng bài học: Kỹ thuật phần mềm hay Chiến lược giao dịch. |
| **`project_id`** | `VARCHAR(32)` | `NOT NULL`, `CHECK IN ('harness-flow', 'nautilus-rust-v2', 'shared')` | Thuộc về repo nào để JIT injector chỉ nạp đúng bài học của dự án đó. |
| **`category`** | `VARCHAR(32)` | `NOT NULL` | Phân loại nghiệp vụ (VD: `LIFECYCLE`, `COMPILER`, `GATE_OVERBLOCKING`, `EXIT_TRAILING`, `RISK_SIZING`). |
| **`severity`** | `VARCHAR(16)` | `NOT NULL DEFAULT 'MEDIUM'` | Mức độ nghiêm trọng (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`). |
| **`title`** | `VARCHAR(255)` | `NOT NULL` | Tiêu đề bài học ngắn gọn, rõ ràng. |
| **`summary`** | `TEXT` | `NOT NULL` | Tóm tắt sự cố, hiện tượng hoặc cơ hội bị bỏ lỡ. |
| **`rule_text`** | `TEXT` | `NOT NULL` | **Quy tắc hành động (Actionable Rule)**: Câu mệnh lệnh mà Agent phải tuân thủ hoặc bot phải áp dụng. |
| **`validity_state`** | `VARCHAR(16)` | `NOT NULL DEFAULT 'VALID'`, `CHECK IN ('VALID', 'SUPERSEDED', 'DEPRECATED')` | **Vòng đời 3 tầng**: `VALID` (đang có hiệu lực), `SUPERSEDED` (đã có bài học mới thay thế), `DEPRECATED` (luật cũ thời Python/Cython không dùng nữa). |
| **`superseded_by`** | `VARCHAR(32)` | `REFERENCES harness.lessons_learned(lesson_id)` | Trỏ đến ID của bài học mới hơn nếu bài học này bị thay thế. |
| **`deprecation_reason`**| `TEXT` | `NULL` | Lý do loại bỏ (VD: *"Đã chuyển từ Cython sang Pure-Rust WT25"*). |
| **`effectiveness_score`**| `DOUBLE PRECISION`| `NOT NULL DEFAULT 1.0`, `CHECK (score >= 0.0 AND score <= 1.0)` | Điểm tín nhiệm/hiệu quả thực tế của bài học (tự động cập nhật dựa trên kết quả nghiệm thu). |
| **`hit_count`** | `INTEGER` | `NOT NULL DEFAULT 1` | Số lần bài học này được kích hoạt hoặc cứu nguy thành công. |
| **`created_at`** | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Thời điểm ghi nhận bài học. |
| **`updated_at`** | `TIMESTAMPTZ` | `NOT NULL DEFAULT NOW()` | Thời điểm cập nhật cuối cùng. |

### 2.2 Bảng 2: `harness.lesson_engineering_details` (Chi Tiết Nâng Cấp Mã Nguồn)
Lưu toàn bộ ngữ cảnh kỹ thuật khi nâng cấp mã nguồn, sửa lỗi bug, AST và biên dịch:

| Tên Cột | Kiểu Dữ Liệu | Ràng Buộc / Nullable | Ý Nghĩa Thực Tế & Mô Tả |
| :--- | :--- | :--- | :--- |
| **`lesson_id`** | `VARCHAR(32)` | **PK, FK** `-> harness.lessons_learned(lesson_id)` | Khóa chính và khóa ngoại trỏ 1:1 sang bảng gốc. |
| **`affected_crates`** | `TEXT[]` | `NOT NULL` | Danh sách crate bị ảnh hưởng (VD: `ARRAY['common-icd', 'module-b-strategy-core']`). |
| **`task_id`** | `VARCHAR(32)` | `NULL` | Mã nhiệm vụ hoặc worktree phát sinh (VD: `WT-19`, `TASK-014`). |
| **`trace_id`** | `VARCHAR(64)` | `NULL` | Trỏ đến file vết thẩm định DO-178C (VD: `docs/traces/TRACE_WT25.md`). |
| **`commit_sha`** | `VARCHAR(40)` | `NULL` | Mã băm Git Commit nơi bài học được kiểm chứng máy thành công. |
| **`root_cause_class`**| `VARCHAR(48)` | `NOT NULL` | Phân loại nguyên nhân gốc (`COMPILER_TYPE_ERROR`, `BOUNDS_BREACH_L5`, `FLAKY_ASYNC_TIMING`, `SCHEMA_DRIFT`, `UNSLOP_LINT_VIOLATION`, `GATE_BYPASS`). |
| **`failing_signature`**| `TEXT` | `NULL` | Đoạn log lỗi biên dịch, panic stack trace hoặc assertion test thất bại nguyên thủy. |
| **`remedy_recipe`** | `TEXT` | `NOT NULL` | **Công thức code giải pháp (Solution Recipe)**: Hướng dẫn kỹ thuật cụ thể để code không bao giờ tái phạm lỗi. |
| **`anti_pattern_ast`** | `JSONB` | `NULL` | Mẫu AST hoặc regex signature để linter/guard tự động chặn đứng code bẩn từ pre-commit. |

### 2.3 Bảng 3: `harness.lesson_trade_contexts` (Chi Tiết Bài Học Giao Dịch Bot V7 & V11)
Lưu trữ đầy đủ thông số thực tế của 2 bot tại thời điểm VÀO LỆNH và THOÁT LỆNH, liên kết trực tiếp với dữ liệu `public.utif_trade_snapshot` và `public.hsm8_recommendations`:

| Nhóm Thông Tin | Tên Cột | Kiểu Dữ Liệu | Ý Nghĩa Thực Tế & Mô Tả |
| :--- | :--- | :--- | :--- |
| **Định danh & Liên kết** | **`lesson_id`** | `VARCHAR(32)` **PK, FK** | Trỏ 1:1 sang `harness.lessons_learned(lesson_id)`. |
| | **`strategy_id`** | `VARCHAR(32) NOT NULL` | Bot thực thi: `'V7-RUST'` hoặc `'V11-RUST'`. |
| | **`symbol`** | `VARCHAR(32) NOT NULL` | Cặp giao dịch (VD: `'BTCUSDT'`, `'ETHUSDT'`, `'SOLUSDT'`). |
| | **`source_trade_id`** | `VARCHAR(64) NULL` | Khóa liên kết trực tiếp sang `public.utif_trade_snapshot.source_trade_id`. |
| | **`source_recommendation_id`** | `VARCHAR(64) NULL` | Khóa liên kết sang `public.hsm8_recommendations.recommendation_id`. |
| | **`source_signal_id`** | `VARCHAR(64) NULL` | Khóa liên kết sang `public.rejected_signals.id` (nếu là bài học từ tín hiệu bị chặn sai). |
| **Ngữ cảnh VÀO LỆNH (Entry)** | **`entry_ts`** | `TIMESTAMPTZ NOT NULL` | Thời điểm khớp lệnh vào vị thế (`entry_time`). |
| | **`entry_price`** | `NUMERIC(18, 8) NOT NULL` | Mức giá khớp vào lệnh thực tế (USD). |
| | **`direction`** | `VARCHAR(10) NOT NULL` | Chiều vị thế: `'LONG'` hoặc `'SHORT'`. |
| | **`quantity`** | `NUMERIC(18, 8) NOT NULL` | Khối lượng vào vị thế (base asset). |
| | **`notional_usd`** | `NUMERIC(18, 2) NOT NULL` | Giá trị danh nghĩa lệnh vào (USD). |
| | **`entry_reason`** | `VARCHAR(64) NOT NULL` | Tín hiệu kích hoạt (VD: `CANDLE_BREAKOUT`, `HAWKES_MOMENTUM`, `SIGNAL`). |
| | **`entry_regime`** | `VARCHAR(32) NOT NULL` | Chế độ thị trường khi vào (`TrendingBull`, `TrendingBear`, `MeanReverting`, `HighVolStress`, `ChoppyNoise`). |
| | **`entry_indicators`** | `JSONB NOT NULL` | **Ảnh chụp vi cấu trúc SOTA tại lúc vào lệnh**: Chứa đầy đủ: `adx_14`, `choppy_index`, `obi_l5`, `cvd_delta`, `cvd_zscore`, `spread_bps`, `hawkes_intensity`, `realized_vol`, `ker_14`, `hurst_vr`, `absorption_score`. |
| | **`entry_gates_passed`** | `JSONB NULL` | Điểm số và biên an toàn của 8 cổng vào lệnh (`margin_to_threshold`, `confluence_score`, `canary_cleared`). |
| **Ngữ cảnh THOÁT LỆNH (Exit)** | **`exit_ts`** | `TIMESTAMPTZ NOT NULL` | Thời điểm thoát lệnh và đóng vị thế (`exit_time`). |
| | **`exit_price`** | `NUMERIC(18, 8) NOT NULL` | Mức giá khớp thoát lệnh thực tế (USD). |
| | **`hold_duration_seconds`**| `BIGINT NOT NULL` | Tổng thời gian nắm giữ vị thế (giây). |
| | **`exit_reason`** | `VARCHAR(32) NOT NULL` | Lý do thoát lệnh thuộc từ điển 6 giá trị: `SL_HIT`, `TP_HIT`, `TRAILING_STOP`, `TIMEOUT_4H`, `STRUCTURE_EXIT`, `EMERGENCY_HOLD`. |
| | **`exit_regime`** | `VARCHAR(32) NOT NULL` | Chế độ thị trường tại thời điểm thoát lệnh. |
| | **`exit_indicators`** | `JSONB NULL` | Ảnh chụp vi cấu trúc tại thời điểm thoát lệnh. |
| **Chất lượng thực thi & Lợi nhuận** | **`realized_pnl_usd`** | `NUMERIC(18, 4) NOT NULL` | Lợi nhuận ròng thực tế thu về (USD). |
| | **`realized_pnl_r`** | `DOUBLE PRECISION NOT NULL` | Tỷ suất lợi nhuận quy chuẩn theo đơn vị rủi ro ($R$-multiples). |
| | **`mfe_r`** | `DOUBLE PRECISION NOT NULL` | Mức lãi tối đa đạt được trong kỳ nắm giữ (Maximum Favorable Excursion). |
| | **`mae_r`** | `DOUBLE PRECISION NOT NULL` | Mức lỗ tạm thời sâu nhất trong kỳ nắm giữ (Maximum Adverse Excursion). |
| | **`slippage_usd`** | `NUMERIC(18, 4) NULL` | Độ trượt giá thực thi so với giá dự kiến (USD). |
| | **`commission_usd`** | `NUMERIC(18, 4) NOT NULL` | Phí giao dịch sàn đã trả (USD). |
| **Hối tiếc HSM8 & Tối ưu hóa tham số** | **`regret_lesson_kind`** | `VARCHAR(32) NOT NULL` | Phân loại hối tiếc: `PREMATURE_TAKE_PROFIT`, `CHOP_STOP_LOSS_NOISE`, `ADVERSE_EXCURSION_EXCEEDED`, `OVERBLOCKING_REGRET`. |
| | **`regret_score`** | `DOUBLE PRECISION NOT NULL` | Điểm hối tiếc chuẩn hóa trong đoạn `[0.0, 1.0]`. |
| | **`parameter_path`** | `VARCHAR(128) NOT NULL` | Đường dẫn tham số cấu hình cần điều chỉnh (VD: `v11.cells.SOLUSDT.trailing_ratchet_activation` hoặc `v7.gates.choppy.threshold`). |
| | **`current_param_value`** | `JSONB NOT NULL` | Giá trị tham số cũ đang áp dụng tại thời điểm xảy ra lệnh. |
| | **`suggested_param_value`**| `JSONB NOT NULL` | Giá trị tham số mới được HSM8 khuyến nghị điều chỉnh. |
| | **`evidence_math`** | `TEXT NOT NULL` | Bằng chứng toán học chứng minh cơ sở điều chỉnh. |

### 2.4 DDL Chuẩn Hóa Thực Thi Trên PostgreSQL 5442

```sql
CREATE SCHEMA IF NOT EXISTS harness;

-- 1. BẢNG GỐC: harness.lessons_learned
CREATE TABLE IF NOT EXISTS harness.lessons_learned (
    lesson_id VARCHAR(32) PRIMARY KEY,
    domain VARCHAR(20) NOT NULL CHECK (domain IN ('ENGINEERING', 'QUANT_STRATEGY')),
    project_id VARCHAR(32) NOT NULL CHECK (project_id IN ('harness-flow', 'nautilus-rust-v2', 'shared')),
    category VARCHAR(32) NOT NULL,
    severity VARCHAR(16) NOT NULL DEFAULT 'MEDIUM' CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    title VARCHAR(255) NOT NULL,
    summary TEXT NOT NULL,
    rule_text TEXT NOT NULL,
    validity_state VARCHAR(16) NOT NULL DEFAULT 'VALID' CHECK (validity_state IN ('VALID', 'SUPERSEDED', 'DEPRECATED')),
    superseded_by VARCHAR(32) REFERENCES harness.lessons_learned(lesson_id),
    deprecation_reason TEXT,
    effectiveness_score DOUBLE PRECISION NOT NULL DEFAULT 1.0 CHECK (effectiveness_score >= 0.0 AND effectiveness_score <= 1.0),
    hit_count INTEGER NOT NULL DEFAULT 1 CHECK (hit_count >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_harness_lessons_jit 
ON harness.lessons_learned (project_id, domain, validity_state, effectiveness_score DESC);

-- 2. BẢNG MỞ RỘNG CODE: harness.lesson_engineering_details
CREATE TABLE IF NOT EXISTS harness.lesson_engineering_details (
    lesson_id VARCHAR(32) PRIMARY KEY REFERENCES harness.lessons_learned(lesson_id) ON DELETE CASCADE,
    affected_crates TEXT[] NOT NULL DEFAULT '{}',
    task_id VARCHAR(32),
    trace_id VARCHAR(64),
    commit_sha VARCHAR(40),
    root_cause_class VARCHAR(48) NOT NULL,
    failing_signature TEXT,
    remedy_recipe TEXT NOT NULL,
    anti_pattern_ast JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_harness_eng_crates 
ON harness.lesson_engineering_details USING GIN (affected_crates);

-- 3. BẢNG MỞ RỘNG TRADE: harness.lesson_trade_contexts
CREATE TABLE IF NOT EXISTS harness.lesson_trade_contexts (
    lesson_id VARCHAR(32) PRIMARY KEY REFERENCES harness.lessons_learned(lesson_id) ON DELETE CASCADE,
    strategy_id VARCHAR(32) NOT NULL,
    symbol VARCHAR(32) NOT NULL,
    source_trade_id VARCHAR(64),
    source_recommendation_id VARCHAR(64),
    source_signal_id VARCHAR(64),
    
    -- Ngữ cảnh lúc vào lệnh (Entry)
    entry_ts TIMESTAMPTZ NOT NULL,
    entry_price NUMERIC(18, 8) NOT NULL CHECK (entry_price > 0),
    direction VARCHAR(10) NOT NULL CHECK (direction IN ('LONG', 'SHORT')),
    quantity NUMERIC(18, 8) NOT NULL CHECK (quantity >= 0),
    notional_usd NUMERIC(18, 2) NOT NULL CHECK (notional_usd >= 0),
    entry_reason VARCHAR(64) NOT NULL,
    entry_regime VARCHAR(32) NOT NULL,
    entry_indicators JSONB NOT NULL DEFAULT '{}'::jsonb,
    entry_gates_passed JSONB DEFAULT '{}'::jsonb,
    
    -- Ngữ cảnh lúc thoát lệnh (Exit)
    exit_ts TIMESTAMPTZ NOT NULL,
    exit_price NUMERIC(18, 8) NOT NULL CHECK (exit_price > 0),
    hold_duration_seconds BIGINT NOT NULL CHECK (hold_duration_seconds >= 0),
    exit_reason VARCHAR(32) NOT NULL,
    exit_regime VARCHAR(32) NOT NULL,
    exit_indicators JSONB DEFAULT '{}'::jsonb,
    
    -- Lợi nhuận & Vi cấu trúc thực thi
    realized_pnl_usd NUMERIC(18, 4) NOT NULL,
    realized_pnl_r DOUBLE PRECISION NOT NULL,
    mfe_r DOUBLE PRECISION NOT NULL,
    mae_r DOUBLE PRECISION NOT NULL,
    slippage_usd NUMERIC(18, 4) DEFAULT 0.0,
    commission_usd NUMERIC(18, 4) NOT NULL DEFAULT 0.0,
    
    -- Phân tích tối ưu hóa HSM8 Regret
    regret_lesson_kind VARCHAR(32) NOT NULL,
    regret_score DOUBLE PRECISION NOT NULL CHECK (regret_score >= 0.0 AND regret_score <= 1.0),
    parameter_path VARCHAR(128) NOT NULL,
    current_param_value JSONB NOT NULL DEFAULT '{}'::jsonb,
    suggested_param_value JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence_math TEXT NOT NULL,
    
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_harness_trade_lookup 
ON harness.lesson_trade_contexts (strategy_id, symbol, regret_lesson_kind);

CREATE INDEX IF NOT EXISTS idx_harness_trade_indicators 
ON harness.lesson_trade_contexts USING GIN (entry_indicators);

-- 4. VIEW TỔNG HỢP CHO JIT AGENT INJECTION: harness.v_active_lessons
CREATE OR REPLACE VIEW harness.v_active_lessons AS
SELECT 
    l.lesson_id,
    l.domain,
    l.project_id,
    l.category,
    l.severity,
    l.title,
    l.summary,
    l.rule_text,
    l.effectiveness_score,
    l.hit_count,
    e.affected_crates,
    e.root_cause_class,
    e.remedy_recipe,
    t.strategy_id,
    t.symbol,
    t.entry_price,
    t.exit_price,
    t.direction,
    t.entry_regime,
    t.exit_reason,
    t.realized_pnl_r,
    t.mfe_r,
    t.mae_r,
    t.parameter_path,
    t.suggested_param_value,
    t.evidence_math
FROM harness.lessons_learned l
LEFT JOIN harness.lesson_engineering_details e ON l.lesson_id = e.lesson_id
LEFT JOIN harness.lesson_trade_contexts t ON l.lesson_id = t.lesson_id
WHERE l.validity_state = 'VALID';
```

### 2.5 Bảng 4: `harness.worktree_cards` (SSOT Trạng Thái Worktree & Tích Hợp Attestation Receipts)

> [!IMPORTANT]
> **Triệt tiêu Race Condition & Xóa Bỏ 85+ Tệp Tin Receipt Rác**:
> Thay vì ghi đè file tĩnh `docs/reports/worktree_harness_state.json` và sản sinh hàng chục tệp tin receipt rời rạc (`dbtest_canary_receipt_*.json`, `ci_attestation_receipt_*.json`, `watchdog_cognitive_report_*.json`, `settled_state_card_*.json`), toàn bộ vòng đời và chứng từ kiểm định của Worktree được quản lý tập trung trong bảng `harness.worktree_cards` với khóa chính `wt_id`.

```sql
CREATE TABLE IF NOT EXISTS harness.worktree_cards (
    wt_id                   VARCHAR(32) PRIMARY KEY, -- 'WT-1', 'WT-25'
    worktree_dir_name       VARCHAR(128) NOT NULL,   -- 'wt25-learning-hsm8-bridge'
    branch_name             VARCHAR(128) NOT NULL,   -- 'feat/wt25-learning-hsm8-bridge'
    allowed_crate_prefix    VARCHAR(256) NOT NULL,   -- 'crates/nautilus-rust-harness/'
    requires_db_test        BOOLEAN NOT NULL DEFAULT FALSE,
    lifecycle_state         VARCHAR(64) NOT NULL,    -- 'PREPARED_LESSONS_INJECTED', 'AWAITING_OWNER_APPROVAL', 'SEALED'
    dbtest_verified         BOOLEAN NOT NULL DEFAULT FALSE,
    cicd_verified           BOOLEAN NOT NULL DEFAULT FALSE,
    defects_logged          INTEGER NOT NULL DEFAULT 0,
    owner_signature_hash    VARCHAR(128) DEFAULT '',
    merged_main_sha         VARCHAR(64) DEFAULT '',
    -- Tích hợp chứng từ kiểm định (Attestation Receipts) loại bỏ hoàn toàn các file JSON rời rạc
    settled_state_card      JSONB DEFAULT '{}',     -- Thay thế settled_state_card_wt*.json
    watchdog_cognitive_card JSONB DEFAULT '{}',     -- Thay thế watchdog_cognitive_report_wt*.json
    dbtest_canary_card      JSONB DEFAULT '{}',     -- Thay thế dbtest_canary_receipt_wt*.json
    ci_attestation_card     JSONB DEFAULT '{}',     -- Thay thế ci_attestation_receipt_wt*.json
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_worktree_cards_state ON harness.worktree_cards(lifecycle_state);
CREATE INDEX IF NOT EXISTS idx_worktree_cards_branch ON harness.worktree_cards(branch_name);
```

### 2.6 Bảng 5: `harness.defect_registry` (Sổ Bộ Khiếm Khuyết & Lỗi Tự Động)

Thay thế file tĩnh `docs/reports/defect_and_bug_registry.json`.

```sql
CREATE TABLE IF NOT EXISTS harness.defect_registry (
    defect_id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    wt_id                   VARCHAR(32) NOT NULL REFERENCES harness.worktree_cards(wt_id) ON DELETE CASCADE,
    failure_signature_hash  VARCHAR(64) NOT NULL,
    attempt_count           INTEGER NOT NULL DEFAULT 1,
    failure_class           VARCHAR(64) NOT NULL, -- 'SYNTAX', 'TYPE_MISMATCH', 'DB_SCHEMA', 'ICD_MISMATCH'
    last_error_summary      TEXT NOT NULL,
    resolution_status       VARCHAR(32) NOT NULL DEFAULT 'UNRESOLVED', -- 'UNRESOLVED', 'REPAIRED', 'ESCALATED'
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_defect_sig ON harness.defect_registry(failure_signature_hash);
CREATE INDEX IF NOT EXISTS idx_defect_wt ON harness.defect_registry(wt_id);
```

### 2.7 View Tổng Hợp: `harness.v_learning_scorecard` (Xóa Bỏ File Phái Sinh Tĩnh)

Thay thế hoàn toàn 2 tệp tin scorecard tĩnh bị nhân bản trên Git (`learning_loop_scorecard.json` và `harness_learning_scorecard.json`):

```sql
CREATE OR REPLACE VIEW harness.v_learning_scorecard AS
SELECT 
    project_id,
    COUNT(*) AS total_lessons,
    COUNT(*) FILTER (WHERE lesson_tier = 'TIER_A_HARDENED') AS hardened_lessons_count,
    COUNT(*) FILTER (WHERE lesson_tier = 'TIER_B_VERIFIED') AS verified_lessons_count,
    COUNT(*) FILTER (WHERE lesson_tier = 'TIER_C_CANDIDATE') AS candidate_lessons_count,
    ROUND(AVG(effectiveness_score)::numeric, 4) AS avg_effectiveness_score,
    COUNT(*) FILTER (WHERE validity_state = 'VALID') AS active_valid_lessons,
    COUNT(*) FILTER (WHERE validity_state = 'DEPRECATED') AS deprecated_lessons,
    MAX(updated_at) AS last_compounding_timestamp
FROM harness.lessons_learned
GROUP BY project_id;
```

### 2.8 Quy Trình Đồng Bộ Toàn Bộ Dữ Liệu Thực Tế, Xử Lý Nợ Kỹ Thuật, Xóa Bỏ File Rác & Cập Nhật Doct-as-Code / Architecture-as-Code

Sau khi hoàn tất cấu trúc bảng và schema, hệ thống bắt buộc thực hiện đồng bộ dữ liệu toàn diện (Full Data Synchronization), dọn dẹp các tệp tin phế tích và tái chuẩn hóa tài liệu kiến trúc sống:

#### 2.8.1 Đồng Bộ Toàn Bộ Dữ Liệu Thực Tế & Đối Soát Tính Toàn Vẹn (Data Sync & Parity Check)
1. **Di trú toàn bộ dữ liệu bài học kỹ thuật & bài học giao dịch**:
   - Di trú đầy đủ **71 bài học** (9 bài học `HL-001..HL-009` cho `harness-flow`, 62 bài học `L-001..L-062` cho `nautilus-rust-v2`) từ các file Markdown cũ sang bảng `harness.lessons_learned` và `harness.lesson_engineering_details`.
   - Di trú toàn bộ **27 khuyến nghị HSM8** (`public.hsm8_recommendations`) sang `harness.lessons_learned` (`domain = 'QUANT_STRATEGY'`) và bảng `harness.lesson_trade_contexts`.
2. **Di trú 25 thẻ Worktree Cards & Defect Registry**:
   - Nạp 100% dữ liệu từ `docs/reports/worktree_harness_state.json` (25 cards WT-1..WT-25) vào bảng `harness.worktree_cards`.
   - Nạp toàn bộ dữ liệu từ `docs/reports/defect_and_bug_registry.json` vào bảng `harness.defect_registry`.
3. **Đối soát tính toàn vẹn (Data Parity Verification)**:
   - Thực thi các câu lệnh đếm kiểm toán (`COUNT(*)`) và kiểm tra tính toàn vẹn khóa ngoại (FK constraints), bảo đảm không thất thoát bất kỳ bài học hay trạng thái nào.

#### 2.8.2 Dọn Dẹp & Xóa Bỏ Triệt Để Các Tệp Tin Rác (Legacy File Purge)
1. **Xóa sạch 85+ tệp tin Receipt và Thẻ rác khỏi Git Tracking**:
   - Chạy lệnh `git rm -f` loại bỏ hoàn toàn các file `docs/reports/*_wt*.json` (gồm 24 `ci_attestation_receipt_*.json`, 22 `dbtest_canary_receipt_*.json`, 19 `watchdog_cognitive_report_*.json`, 20 `settled_state_card_*.json`).
   - Xóa bỏ 2 file scorecard phái sinh tĩnh: `docs/reports/learning_loop_scorecard.json` và `docs/reports/harness_learning_scorecard.json`.
2. **Cập nhật `.gitignore` phòng ngừa tái phát**:
   ```gitignore
   # Temporary Harness Attestation Receipts & Scorecards (SSOT moved to PostgreSQL :5442)
   docs/reports/dbtest_canary_receipt_*.json
   docs/reports/ci_attestation_receipt_*.json
   docs/reports/watchdog_cognitive_report_*.json
   docs/reports/settled_state_card_*.json
   docs/reports/learning_loop_scorecard.json
   docs/reports/harness_learning_scorecard.json
   ```
3. **Loại bỏ mã nguồn ghi file tĩnh phân tán**:
   - Cập nhật `crates/nautilus-rust-harness/src/main.rs` (dòng 3585, 3625, 4169, 4357, 4392, 4720, 5026, 5163) không ghi đĩa riêng lẻ mà ghi giao dịch trực tiếp vào DB :5442.

#### 2.8.3 Cập Nhật "Doct-as-Code" và "Architecture-as-Code" (Living Architecture Parity)
1. **Đồng bộ hóa tài liệu kiến trúc sống (`arch_doc_sync`)**:
   - Chạy `cargo run --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync -- --sync --verify` để cập nhật toàn bộ 8 thẻ chuẩn hóa (`@module`, `@pillar`, `@icd_layers`, `@python_origin`, `@q1_owner`, `@q2_coupling`, `@q3_bounds`, `@q4_test`) phản ánh schema `harness` mới.
   - Cập nhật [`00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/nautilus-rust-v2/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md) và [`living_atlas_status.json`](file:///D:/nautilus-rust-v2/docs/architecture/living_atlas_status.json) đồng bộ Pillar P1 và P6.
2. **Cập nhật Đồ thị Tri thức CodeGraph / Graphify**:
   - Chạy `graphify update .` trên cả hai kho mã để làm mới đồ thị phụ thuộc (`graphify-out/graph.json`), cập nhật AST Registries (`docs/architecture/migration_ssot_registry.json`), loại bỏ các biểu tượng dead-code do các file receipt bị xóa.

---

## 3. Ánh Xạ Dữ Liệu Thực Tế Của Bot V7 và Bot V11

Từ 4,592 trades hiện hữu trong `public.utif_trade_snapshot` (gồm 2,475 trades của V7 và 2,117 trades của V11) và 27 recommendations trong `public.hsm8_recommendations`:

### 3.1 Dữ liệu thực tế Bot V11 (Lệnh `4373515d-f0b6-4d80-8e3c-c75d414761b7` ETHUSDT)
* **Vào lệnh**: `entry_price = 2242.04 USD`, `direction = LONG`, `qty = 0.076939 ETH`, `entry_regime = BULLISH_TREND`.
  - `entry_indicators`: `CVD = 33903.1`, `OBI = 0.6372`, `ATR = 0.7379`, `Spread = 0 bps`, `Hawkes Intensity Ratio = 0.5354`.
* **Thoát lệnh**: `exit_price = 2243.96 USD`, `exit_reason = TRAILING_STOP`, `hold_duration_seconds = 1618` (26.98 phút).
  - `gross_pnl_usd = 0.1477 USD`, `commission_usd = 0.1381 USD`, `realized_pnl_usd = 0.0096 USD` (`2.60 R`).
* **Bài học HSM8 rút ra**:
  - `regret_lesson_kind = PREMATURE_TAKE_PROFIT`.
  - `parameter_path = v11.cells.ETHUSDT.trailing_ratchet_activation`.
  - `suggested_param_value = {"trailing_step_atr": 1.2, "activation_r": 1.5}`.
  - `evidence_math`: *"Lệnh đạt 2.60R nhưng phí chiếm 93% gross PnL; khuyến nghị tăng ngưỡng kích hoạt trailing để biên lợi nhuận vượt trội hoàn toàn phí sàn"*.

### 3.2 Dữ liệu thực tế Bot V7 (Lệnh `BINANCE-1-1548` BNBUSDT)
* **Vào lệnh**: `entry_price = 570.898 USD`, `direction = SHORT`, `entry_regime = TRENDING`, `hmm_action = ALLOW_ALL`.
* **Thoát lệnh**: `exit_price = 570.890 USD`, `exit_reason = STRUCTURE_EXIT`, `hold_duration_seconds = 360` (6.0 phút), `realized_pnl_usd = -18.13 USD`.
* **Bài học HSM8 rút ra**:
  - `regret_lesson_kind = CHOP_STOP_LOSS_NOISE`.
  - `parameter_path = v7.gates.structure_break.confirmation_bars`.
  - `suggested_param_value = {"min_confirmation_bars": 3}`.
  - `evidence_math`: *"Thoát cấu trúc quá sớm trong 6 phút khi giá chưa đi hết biên độ biến động; tăng số nến xác nhận giúp tránh cắt non"*.

---

## 4. Luồng Tự Động Hóa 2 Vòng Lặp Học Tập (Two Automated Closed Loops)

```mermaid
sequenceDiagram
    autonumber
    
    rect rgb(240, 248, 255)
    Note over Agent,DB: VÒNG LẶP 1: LẬP TRÌNH KỸ THUẬT (ENGINEERING CODE LOOP)
    Agent->>CLI: 1. harness-cli --prepare-wt WT-X
    CLI->>DB: Truy vấn Top-3..5 bài học (project_id, affected_crates, validity_state='VALID')
    DB-->>CLI: Trả về bài học active (score >= 0.85)
    CLI-->>Agent: Bơm bài học vào đầu TRACE_WT<X>.md & Console Context
    Agent->>CLI: 2. harness-cli --close-prepare WT-X (Kiểm toán Anti-Loosening & 6 khối Trace)
    CLI-->>Agent: Vượt qua kiểm toán -> Hiển thị 🛑 [AWAITING_OWNER_APPROVAL]
    Owner->>CLI: 3. \vault\sign WT-X (Ký Ed25519)
    Agent->>CLI: 4. harness-cli --complete-seal WT-X
    CLI->>DB: INSERT bài học từ [LESSON_CANDIDATES] vào harness.lessons_learned & harness.lesson_engineering_details
    end

    rect rgb(255, 250, 240)
    Note over Bot,DB: VÒNG LẶP 2: CHIẾN LƯỢC QUANT TRADE (QUANT STRATEGY LOOP)
    Bot->>DB: 1. Lệnh trade đóng -> Ghi vào public.utif_trade_snapshot
    ModuleC->>ModuleC: 2. evaluate_trade_regret() đánh giá Over-blocking / Slippage / Exit Reason
    ModuleC->>DB: 3. Ghi đề xuất vào public.hsm8_recommendations
    DB->>DB: 4. Auto Ingest Hook ghi vào harness.lessons_learned & harness.lesson_trade_contexts
    WalkForward->>DB: 5. sim2real worker đọc bài học -> cập nhật configs/symbols/{SYM}.json
    end
```

### 4.3 Cổng Rà Soát Cuối Hậu Thực Thi (Post-Execution Quality, Token & Anti-Slop Audit Gate)

> [!IMPORTANT]
> **Quy Tắc Chốt Chặn Bắt Buộc Sau Khi Code Xong (The Final Audit Gate Before Review/Seal)**:
> Khi Agent hoàn thành xong công việc lập trình cho 1 Phase, Task, Milestone hoặc Worktree, hệ thống **BẮT BUỘC** kích hoạt Cổng Rà Soát Cuối (Post-Execution Quality, Token & Anti-Slop Audit Gate) trước khi chuyển sang trạm đóng (`--close-prepare` / `--complete-seal`).
> Cổng này thẩm định máy móc độc lập qua 5 lớp chốt chặn khắt khe:

```mermaid
flowchart TD
    FinishCode["Agent Hoàn Thành Lập Trình\n(Candidate Code Ready)"] --> Gate1{"1. Defect & Latent Bug Audit\n(Compiler, Clippy, Panic, L5)"}
    Gate1 -- "Phát hiện lỗi/warning" --> Halt1["🚨 HALT: Sửa triệt để bug/warning"]
    Gate1 -- "PASS" --> Gate2{"2. Anti-Slop & Duplication Audit\n(Duplicate code, concurrent branch slop)"}
    Gate2 -- "Trùng lặp code / Mock rác" --> Halt2["🚨 HALT: Refactor, DRY, gỡ bỏ slop"]
    Gate2 -- "PASS" --> Gate3{"3. SSOT Architecture Taxonomy Audit\n(Khớp chuẩn tên module/struct/field)"}
    Gate3 -- "Sai lệch danh pháp SSOT" --> Halt3["🚨 HALT: Chuẩn hóa tên theo Living Atlas"]
    Gate3 -- "PASS" --> Gate4{"4. Token Waste & Repetition Audit\n(Polling, lặp thao tác, token budget)"}
    Gate4 -- "Lãng phí token / Thao tác lặp" --> Halt4["🚨 HALT: Tự động hóa & Batch command"]
    Gate4 -- "PASS" --> Gate5{"5. New File & In-Codebase Reuse Gate\n(Quét git status: File mới có trùng thừa?)"}
    Gate5 -- "Tạo file trùng chức năng" --> Halt5["🚨 HALT: Tận dụng & mở rộng file sẵn có"]
    Gate5 -- "PASS: Tận dụng triệt để file sẵn có" --> SignReady["✅ VƯỢT QUA CỔNG RÀ SOÁT CUỐI\nSẵn sàng gọi --close-prepare"]
```

#### 1. Lớp 1: Kiểm Tra Khiếm Khuyết & Lỗi Tiềm Ẩn (Defect & Latent Bug Audit)
- Kiểm tra toàn bộ lỗi biên dịch, cảnh báo compiler, và linter (`cargo clippy --all-targets -- -D warnings`).
- Quét các điểm rò rỉ ngoại lệ: Cấm tuyệt đối các lời gọi `.unwrap()` hoặc `.expect()` trái phép vi phạm quy tắc `L5_FAIL_CLOSED` hàng không vũ trụ.
- Kiểm tra các lỗi toán học định lượng: Chặn đứng chia cho 0 (`division by zero`), giá trị trôi dạt vô hạn/không xác định (`is_nan()`, `is_infinite()`).
- Kiểm tra cơ chế bất đồng bộ: Cấm các lệnh chặn đồng bộ (`std::thread::sleep`, `std::process::Command`, synchronous file write) trong async Tokio runtime.

#### 2. Lớp 2: Kiểm Tra Trùng Code & Thừa Code Do Phân Nhánh Song Song (Anti-Slop & Concurrent Duplication Audit)
- **Chống phân mảnh do nhiều luồng làm song song (Concurrent Branch Slop)**: Khi nhiều worktree (WT19, WT25, WT-X) chạy đồng thời, kiểm tra xem có phát sinh các struct, enum, trait hay hàm tiện ích (helper functions) có nội dung hoặc nghiệp vụ trùng lặp nhau hay không.
- **Triệt tiêu Synthetic Slop & Mock rác**: Quét và loại bỏ toàn bộ các đoạn code giả lập, dữ liệu nến nhân tạo (`Math.sin()`), hoặc code scaffolding tạm bợ không nằm trong hợp đồng nghiệm thu máy.

#### 3. Lớp 3: Kiểm Tra Đồng Bộ Danh Pháp Kiến Trúc SSOT (Taxonomy & Architecture SSOT Naming Audit)
- Đối soát toàn bộ tên gọi (struct, enum, method, module, endpoint URL, cột database) so với Bản Đồ Kiến Trúc Sống ([`00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/nautilus-rust-v2/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md)) và các hợp đồng ICD 5 tầng.
- Triệt tiêu hiện tượng "phân mảnh danh pháp" (Taxonomy Drift): Ngăn chặn việc cùng một khái niệm nghiệp vụ nhưng `harness-flow` đặt một tên, `nautilus-rust-v2` đặt một tên khác, gây đứt gãy luồng tra soát (broken provenance).

#### 4. Lớp 4: Tối Ưu Hóa & Triệt Tiêu Lãng Phí Token (Token Waste & Repetitive Action Elimination)
- Rà soát toàn diện các thao tác lập đi lập lại của Agent trong phiên làm việc:
  - Cấm chạy vòng lặp thăm dò (polling loop) kiểm tra task/subagent status; bắt buộc chuyển sang chế độ đánh thức phản ứng (reactive wakeup).
  - Cấm đọc lặp đi lặp lại các file kích thước lớn (> 16 KB) mà không dùng slice giới hạn dòng (`StartLine`/`EndLine`).
  - Cấm chạy rời rạc các lệnh kiểm thử đơn lẻ gây tiêu tốn nhiều turn chat; bắt buộc gộp lệnh (batch commands) vào một tiến trình duy nhất.
- Đóng gói các chuỗi thao tác thủ công phức tạp thành script hoặc lệnh CLI tự động để tái sử dụng lâu dài.
- Giám sát Context Meter: Khi token vượt quá $105,000$ ($70\%$ ngưỡng an toàn), bắt buộc kích hoạt khuyến nghị `/compact`.

#### 5. Lớp 5: Kiểm Tra Phát Sinh File Mới & Tận Dụng Triệt Để Chức Năng Sẵn Có (New File Audit & In-Codebase Reuse Gate)
- **Quét tệp tin mới phát sinh**: Chạy `git status --porcelain` để lập danh sách toàn bộ các file mới được tạo ra trong suốt quá trình thực thi nhiệm vụ.
- **Rà soát trùng thừa chức năng (Anti-Redundant File Check)**:
  - Với mỗi file mới phát sinh, Agent phải trả lời câu hỏi phản biện: *Chức năng này đã có file nào trong codebase đảm nhiệm chưa? Có file nào sẵn có mang tính chất tương tự không?*
- **Quy tắc Tái Sử Dụng Mã Nguồn Sẵn Có (In-Codebase Reuse First — Ponytail Minimalist Ladder Rung 2)**:
  - **Nhiệm vụ tối cao là TỐI ƯU VÀ TẬN DỤNG TRIỆT ĐỂ những file và chức năng đã có sẵn trong codebase**, hoặc sửa đổi/bổ sung (modify/extend) vào file hiện hữu để đáp ứng nghiệp vụ mới, thay vì tạo thêm file mới bừa bãi.
  - Tuyệt đối cấm tạo các file wrapper, adapter hay script phụ trợ rác khi cấu trúc hiện hữu hoàn toàn có thể mở rộng được.
  - Chỉ cho phép tạo file mới khi và chỉ khi chứng minh được đó là một ranh giới thành phần độc lập (standalone crate/module) không thể dung nạp vào bất kỳ file sẵn có nào.

---

## 5. Ranh Giới 5 Tầng ICD Hàng Không Vũ Trụ (`NASA SP-2016-6105`)

| Tầng ICD | Thành Phần Phân Định | Hợp Đồng Kỹ Thuật Bắt Buộc | Cơ Chế Kiểm Chứng & Chế Tài |
| :---: | :--- | :--- | :--- |
| **Tầng 1: AST Call-Graph Boundary** | Caller $\leftrightarrow$ Callee | • Producer: `harness-cli --prepare-wt` & `--complete-seal`.<br>• Consumer: `jit_memory_adapter` & `db_lesson_sink`.<br>• Ký hiệu hàm phải có kiểu trả về `Result<T>` tường minh, cấm `unwrap()` hoặc `panic!`. | CodeGraph AST exploration, 0 orphan symbols. |
| **Tầng 2: Process & Port Boundary** | Binary Rust $\leftrightarrow$ Postgres Docker | • Cổng kết nối SSOT: `127.0.0.1:5442` (trỏ vào `nautilus-rust-v2-postgres`).<br>• Database đích: `nautilus_trading_v2_clean`.<br>• Timeout kết nối tối đa: 3000ms. | Kiểm tra Docker health-check trước khi query; ngắt ngay nếu rớt mạng. |
| **Tầng 3: Live Database Schema Contract** | Schema `harness` trên PostgreSQL | • Bảng Master: `harness.lessons_learned`, `lesson_engineering_details`, `lesson_trade_contexts`.<br>• Ràng buộc toàn vẹn khóa ngoại 1:1 và index tối ưu. | Truy vấn đối soát schema trước khi nạp/ghi. |
| **Tầng 4: Serialization & Envelope Schema** | JSON Payload & Traces | • Tuân thủ chuẩn RFC 8785 (Canonical JSON / JCS) cho file SSOT `worktree_harness_state.json`.<br>• Định dạng Trace: Tuân thủ cấu trúc Markdown 6 khối chuẩn DO-178C. | Parser xác thực schema trước khi nạp/ghi. |
| **Tầng 5: Fault Containment & Zero Silent Fallback** | Fail-Closed & Fallback minh bạch | • Tuyệt đối cấm nuốt ngoại lệ (`catch (...) {}`).<br>• **Quy tắc Fallback Minh Bạch**: Nếu DB offline, hệ thống chuyển sang đọc từ file Sổ Cái cục bộ ở chế độ **`DEGRADED_LOCAL_SSOT`**, nhưng **bắt buộc phải hiển thị cảnh báo `⚠️ [WARN_DB_OFFLINE_DEGRADED_MODE]`** ra console, cấm giả mạo "kết nối DB thành công". | Fail-closed kiểm tra cờ trạng thái; ghi nhận vào telemetry. |

---

## 6. Khung Đánh Giá Định Lượng (Quant Evaluation & Intelligence Compounding Framework)

Để trả lời câu hỏi cốt lõi: *"Hệ thống có thực sự thông minh lên chút một theo thời gian không?"*, hệ thống đo lường hiệu quả thích ứng bằng 6 chỉ số định lượng bắt buộc:

### 6.1 Khung 6 Chỉ Số Đo Lường Năng Lực Tự Học (Quant Learning Metrics)

1. **Walk-Forward Efficiency Ratio ($WFER$)**:
   $$\text{WFER} = \frac{\text{Sharpe}_{\text{Out-of-Sample}}}{\text{Sharpe}_{\text{In-Sample}}} \ge 65\%$$
   - Khi bài học trade context được cập nhật vào `configs/symbols/{SYM}.json`, hiệu suất out-of-sample phải duy trì $\ge 65\%$ so với in-sample, chứng minh không overfit.
2. **Sim2Real PnL Parity Drift ($\Delta_{\text{Sim2Real}}$)**:
   $$\Delta_{\text{Sim2Real}} = \left| \frac{\text{PnL}_{\text{Live}} - \text{PnL}_{\text{Sim}}}{\text{PnL}_{\text{Sim}}} \right| \le 5.0\%$$
   - Sai số lợi nhuận giữa lệnh mô phỏng và lệnh thực tế trên sàn phải $\le 5\%$, bảo đảm độ trượt giá (`slippage_usd`) và phí commission được mô hình hóa chính xác.
3. **Tốc Độ Suy Giảm Điểm Hối Tiếc (Counterfactual Regret Decay Rate - $R_{\text{decay}}$)**:
   $$R_{\text{decay}} = \frac{\text{RegretScore}_{t} - \text{RegretScore}_{t-100}}{\text{RegretScore}_{t-100}} \le -15\%$$
   - Qua mỗi chu kỳ 100 lệnh, tổng điểm hối tiếc của 4 loại lỗi (`PREMATURE_TAKE_PROFIT`, `CHOP_STOP_LOSS_NOISE`, `ADVERSE_EXCURSION_EXCEEDED`, `OVERBLOCKING_REGRET`) phải giảm ít nhất 15%.
4. **Tỷ Lệ Giảm Chặn Nhầm Tín Hiệu (Over-blocking Reduction Ratio)**:
   - Tỷ lệ tín hiệu bị 8-gate veto mà sau đó đạt $\ge +1.5R$ MFE phải giảm $\ge 20\%$ sau khi điều chỉnh ngưỡng theo bài học `OVERBLOCKING_REGRET`.
5. **Tỷ Lệ Tái Phát Lỗi Lập Trình (Defect Recurrence Rate - $DRR$)**:
   $$DRR = \frac{\text{Số lần lỗi cũ xuất hiện lại}}{\text{Tổng số task/worktree}} = 0\%$$
   - Nhờ JIT Scoped Injection nạp đúng bài học trước khi Agent code, tỷ lệ tái phát các lỗi đã lưu trong `harness.lesson_engineering_details` phải bằng $0\%$.
6. **Chi Phí Token Định Mức (Token Overhead Ceiling)**:
   - JIT Injection giới hạn tối đa $\le 5$ bài học liên quan nhất ($\le 1,500$ tokens), bảo vệ Context Meter luôn nằm dưới ngưỡng trần an toàn **$150,000$ tokens**.

---

## 7. Danh Mục Toàn Bộ Rules, Skills & Governance Documents Cần Đồng Bộ

1. **[`AGENTS.md`](file:///D:/harness-flow/AGENTS.md) (Hiến pháp trung tâm)**:
   - Sửa Mục 4 (Lifecycle Flow): Trạm 1 (`--prepare-wt`) nạp JIT trực tiếp từ Database PostgreSQL cổng 5442 theo đúng `project_id`. Trạm 7 (`--complete-seal`) tự động đóng gói bài học ghi vào DB.
   - Sửa Mục 5 (Maker-Checker): Khẳng định `harness.lessons_learned` là Master SSOT. **Cấm Agent tự ý sửa file `ENGINEERING_LESSONS_LEDGER.md` bằng tay**.
2. **[`.agents/rules/maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md)**:
   - Đưa tiêu chí kiểm tra Anti-Loosening Gate và xác nhận bài học đã được máy nạp từ DB (cờ `db_lessons_injected`) vào checklist nghiệm thu bắt buộc của Checker.
3. **[`.agents/rules/ssot-and-atlas-governance.md`](file:///D:/harness-flow/.agents/rules/ssot-and-atlas-governance.md)**:
   - Quy định rõ: Database :5442 là Master SSOT. Mọi file `.md` về bài học chỉ là Bản Xuất Đọc (Generated Read-Only View) phục vụ con người xem qua lệnh `harness-cli export-ledger`.
4. **[`.agents/skills/learning-hsm8-bridge/SKILL.md`](file:///D:/harness-flow/.agents/skills/learning-hsm8-bridge/SKILL.md)**:
   - Thay đổi mô tả kỹ năng: Chuyển toàn bộ cơ chế từ việc "quét thư mục markdown tĩnh / cổng 5432 cũ" sang "kết nối PostgreSQL cổng 5442, truy vấn có phân vùng theo `project_id` và phân loại 2 vòng lặp `ENGINEERING` vs `QUANT_STRATEGY`".
5. **[`.agents/skills/ops-harness-task-prep/SKILL.md`](file:///D:/harness-flow/.agents/skills/ops-harness-task-prep/SKILL.md)**:
   - Cập nhật Invariant tại bước G-1 PREPARE: Lệnh `harness-cli --prepare-wt` tự động inject Top-3..5 bài học `ACTIVE` từ DB vào file Trace và in console, không cần Agent tự đọc sổ cái markdown.
6. **[`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md)**:
   - Bổ sung quy định: Toàn bộ bài học kỹ thuật Rust và bài học giao dịch Quant của `nautilus-rust-v2` được quản lý thống nhất trong Database trung tâm với `project_id = 'nautilus-rust-v2'`.

---

## 8. Tiêu Chuẩn Nghiệm Thu Đo Lường Được (`Acceptance Criteria`)

1. **Root Cause & Full Provenance**: 100% bài học trong DB bắt buộc có đầy đủ chứng từ nguồn gốc (`origin_kind`, `trace_id` hoặc `source_trade_id`/`source_recommendation_id`).
2. **Zero Manual Markdown Editing**: Agent và User tuyệt đối không cần gõ bài học vào file `.md` thủ công. Lệnh `--complete-seal` tự động lưu bài học vào DB :5442.
3. **Project Scoping Test**: 
   - Đứng tại `harness-flow`: Chỉ truy xuất bài học `project_id = 'harness-flow'`.
   - Đứng tại `nautilus-rust-v2`: Chỉ truy xuất bài học `project_id = 'nautilus-rust-v2'`.
4. **Dual Domain Test**: Phân biệt rành mạch bài học code kỹ thuật (`ENGINEERING`) và bài học lệnh giao dịch (`QUANT_STRATEGY`).
5. **Bot V7 & V11 Snapshot Fidelity**: Lưu vết chính xác 100% giá trị tại entry/exit (giá, khối lượng, PnL, regime, indicators) cho cả 2 bot.
6. **Full Data Synchronization & Data Parity**: Di trú thành công 100% 71 bài học (HL-001..HL-009, L-001..L-062), 27 HSM8 recommendations, 25 worktree cards, và defect registry vào DB :5442. Đối soát parity đạt 100% số lượng bản ghi.
7. **Legacy File Purge & Zero Receipt Residue**: 85+ file receipt tĩnh rác (`docs/reports/*_wt*.json`) và 2 file scorecard tĩnh được xóa sạch khỏi Git tracking. `.gitignore` ngăn chặn triệt để file rác tái phát.
8. **Doct-as-Code & Architecture-as-Code Synchronization**: Chạy `arch_doc_sync --sync --verify` và `graphify update .` thành công, 8 thẻ `@doct` chuẩn hóa, 6 Pillar và 5 ICD layers đồng bộ hoàn toàn với mã nguồn Rust.
9. **Post-Execution Quality, Token & Anti-Slop Audit Gate Clearance**: Máy tự động kiểm toán đạt 5/5 lớp chốt chặn: 0 lỗi/warning compiler, 0 đoạn code trùng lặp/mock slop giữa các nhánh song song, 100% chuẩn danh pháp SSOT, 0 vòng lặp lãng phí token (tuân thủ trần 150k token an toàn), và 100% file mới được kiểm tra tái sử dụng mã nguồn sẵn có trước khi tạo mới.
10. **Governance Coherence**: Toàn bộ 6 văn bản quy tắc và kỹ năng liên quan được cập nhật đồng bộ, không còn bất kỳ dòng hướng dẫn nào yêu cầu sửa file markdown bằng tay.
11. **Code Invariance**: Không làm gãy bất kỳ struct, API hoặc unit test nào của `nautilus-rust-v2`.
