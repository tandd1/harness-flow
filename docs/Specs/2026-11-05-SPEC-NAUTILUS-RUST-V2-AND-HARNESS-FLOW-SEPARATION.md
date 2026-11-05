# TECHNICAL SPECIFICATION: TÁCH ĐỘC LẬP HỆ ĐIỀU HÀNH HARNESS FLOW (`D:\harness-flow`) & KHỞI TẠO NỀN TẢNG GIAO DỊCH THẾ HỆ MỚI (`D:\nautilus-rust-v2`)
## Chuẩn Hàng Không Vũ Trụ: NASA/SP-2016-6105 ICD & DO-178C §6.4.4.2

- **Spec ID**: `SPEC-2026-11-05-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION`
- **Phiên bản**: `1.2.0` (Đã chốt tên `D:\harness-flow` & `D:\nautilus-rust-v2`)
- **Ngày lập**: `2026-11-05`
- **Trạng thái**: `APPROVED_AND_IMPLEMENTED`
- **Mutation Boundary (`allowed_paths`)**:
  - `D:\harness-flow\**` (Standalone Harness Core Repository)
  - `D:\nautilus-rust-v2\**` (Standalone NautilusTrader v2.0 Pure-Rust Repository)
  - `D:\nautilus-v2` được bảo vệ 100% (Read-Only / Zero-Touch).

---

## 1. Kiến Trúc Tổng Thể 3 Khối Độc Lập (Tri-Repository Topology)

```mermaid
flowchart TD
    subgraph HARNESS_REPO ["1. D:\\harness-flow (Standalone Harness Flow Repository)"]
        H_CORE["Harness Core Runtime<br>(nautilus_harness_runtime)"]
        H_ENG["Engine & Verifiers<br>(AST, Domain, Deliverable, 2PC)"]
        H_GUARDS["Universal Guards<br>(checklist_guard, architecture_guard, aerospace_icd_guard)"]
        H_BUILD["Release Builder & Distributor<br>(harness-cli.exe + sync_harness_to_target.py)"]
        H_CORE --> H_ENG --> H_GUARDS --> H_BUILD
    end

    subgraph LEGACY_V2 ["2. D:\\nautilus-v2 (Baseline Cython v1 — Giữ Nguyên 100%)"]
        V2_CFG["harness/config/project_profile.yaml<br>(repository_id: nautilus-v2)"]
        V2_APP["5 Modules (NautilusTrader 1.228.0 / 1.231.0)"]
        V2_INFRA["Docker Stack V1<br>Ports: PG 5432 | TS 5433 | Redis 6379<br>DB: nautilus_trading_v2_clean"]
    end

    subgraph NEW_RUST_V2 ["3. D:\\nautilus-rust-v2 (NautilusTrader v2.0 Pure-Rust — Clean Slate)"]
        RV2_CFG["harness/config/project_profile.yaml<br>(repository_id: nautilus-rust-v2)"]
        RV2_PYO3["5 Modules (Module A–E) trên<br>NautilusTrader 2.0 Pure-Rust Core (PyO3)"]
        RV2_CARGO["Rust Cargo Workspace (crates/)<br>nautilus-trading | nautilus-live | nautilus-binance"]
        RV2_INFRA["Docker Stack Rust-V2 (Cô Lập Tuyệt Đối)<br>Ports: PG 5442 | TS 5443 | Redis 6389<br>DB: nautilus_rust_v2_trading"]
    end

    H_BUILD ==>|"Cấp phát Binary & Core Guards<br>(repository_harness_core.yaml)"| V2_CFG
    H_BUILD ==>|"Cấp phát Binary & Core Guards<br>(repository_harness_core.yaml)"| RV2_CFG
    V2_APP -.->|"Upstream Git Read-Only (Cherry-pick bài học/logic)"| RV2_PYO3
```

---

## 2. Đặc Tả Tách Riêng Harness Flow (`D:\harness-flow`)

### 2.1. Phân Tầng Ranh Giới Theo [`harness/config/project_profile.yaml`](file:///D:/harness-flow/harness/config/project_profile.yaml)
Hệ thống Harness được tách thành 3 lớp (`CORE`, `CONFIG`, `EXTENSION`) với **`D:\harness-flow`** nắm giữ toàn quyền lớp `CORE` (Primary SSOT cho bộ máy thực thi quản trị):

| Lớp (Layer) | Nơi Lưu Trữ Chuẩn (SSOT) | Danh Sách Thành Phần | Quy Tắc Sở Hữu |
| :--- | :--- | :--- | :--- |
| **`CORE`**<br>*(Harness Flow Engine)* | **`D:\harness-flow`**<br>*(Repo độc lập)* | • `harness/src/nautilus_harness_runtime/**`<br>• `harness/engine/**`<br>• `harness/schemas/**`<br>• `harness/migrations/**`<br>• `harness/scripts/**`<br>• `harness/templates/**`<br>• `harness/tests/**`<br>• `tools/harness/**`<br>• `scripts/checklist_guard.py`, `scripts/architecture_guard.py`, `scripts/guards/**`<br>• `harness.cmd`, `harness.ps1`, `scripts/harness_pipeline.ps1`<br>• `.agents/skills/harness-*`, `.agents/skills/ops-harness-*` | Phát triển độc lập tại `D:\harness-flow` (`repository_id: harness-flow`). Build ra `harness-cli.exe` và đồng bộ sang các repo ứng dụng qua `scripts/sync_harness_to_target.py`. |
| **`CONFIG`**<br>*(Cấu hình theo từng Project)* | Nằm tại từng Project con (`D:\nautilus-rust-v2\harness\config\`) | • `harness/config/project_profile.yaml` (`repository_id: nautilus-rust-v2`)<br>• `harness/config/architecture_domains.yaml`<br>• `harness/config/deployment_topology.yaml`<br>• `harness/config/runtime_registry.yaml`<br>• `harness/config/repository_harness_core.yaml` | Mỗi Project tự định nghĩa cấu trúc domain, cổng DB/Docker và `repository_id` riêng của mình. |
| **`EXTENSION`**<br>*(Mã nguồn nghiệp vụ)* | Nằm tại từng Project con (`D:\nautilus-rust-v2\`) | • `src/**` (5 Module Python)<br>• `crates/**`, `Cargo.toml` (Native Rust Nodes)<br>• `scripts/**` (Runners & WFO)<br>• `database/**`, `sql/**`<br>• `docs/**`, `tests/**` | Hoàn toàn thuộc về Project giao dịch (`nautilus-rust-v2`). |

---

## 3. Ma Trận Tác Động Xuyên Phân Hệ (Cross-Module Blast Radius Matrix — Module A-E & Canonical Domains)

- **`market_data` (`Module A`)**: `[AFFECTED]` — Nâng cấp `scripts/nva_catalog_materializer.py` sang dùng `src/shared/nautilus_compat.py`, tách biệt thư mục Parquet Arrow v2 tại `data/catalog_v2` và cơ sở dữ liệu TimescaleDB tại cổng `5443` (`nautilus_rust_v2_ticks`).
- **`strategy_runtime` (`Module B`)**: `[AFFECTED]` — Nâng cấp `src/utils/instruments.py`, `src/v7_refactored/nautilus_adapter.py`, `src/v11_portfolio/nautilus_adapter.py`, `scripts/run_v7_sandbox.py`, `scripts/run_v11_shadow.py`, `scripts/run_v7_unified.py`, `scripts/run_v11_unified.py` lên `LiveNode` PyO3 v2.0, đồng bộ `RSIAdapter` / `ADXCalculator` và khởi tạo `crates/nautilus-rust-node`.
- **`research` (`Module C`)**: `[AFFECTED]` — Nâng cấp `scripts/run_coin_pipeline.py` và `configs/backtest_config.py` tương thích với `BacktestEngine` v2.0 và `MakerTakerFeeModel` gắn trên Venue.
- **`governance` (`Module D` & Harness Core)**: `[AFFECTED]` — Tách độc lập `D:\harness-flow` khỏi `nautilus-v2`, gỡ bỏ 12 điểm gắn cứng `'nautilus-v2'` và cập nhật `src/shared/context_plane/nautilus_feed_adapter.py` hỗ trợ `OrderBook` PyO3 `BookLevel`.
- **`dashboard` (`Module D` Presentation)**: `[UNCHANGED]` — Giữ nguyên giao thức hiển thị và Telegram envelope (`tele_message_envelope`), chỉ định tuyến sang biến môi trường cô lập của `nautilus-rust-v2`.
- **`portfolio` (`Module E` Risk & Sizing)**: `[AFFECTED]` — Bọc an toàn hàm `get_equity()` trong `src/v7_refactored/position/executor.py` trước đối tượng `Account` PyO3 của NautilusTrader v2.0, đảm bảo cơ chế `EQUITY_FAIL_CLOSED`.
- **`execution` (`Module E` Execution & Recon)**: `[AFFECTED]` — Cô lập hoàn toàn `docker-compose-postgres.yml` và `harness/config/deployment_topology.yaml` sang cổng `5442`/`5443`/`6389` và container `nautilus-rust-v2-*`.

---

## 4. Hợp Đồng Giao Diện 5 Tầng (NASA/SP-2016-6105 5-Layer ICD & DO-178C Data Coupling / Control Coupling)

| Tầng ICD | Ranh Giới Giao Tiếp | Đặc Tả Kỹ Thuật Trên `nautilus-rust-v2` (DO-178C Coupling & Units) |
| :--- | :--- | :--- |
| **Layer 1: AST & PyO3 / Rust Call-Graph** | 5 Module (`A`–`E`) $\leftrightarrow$ `nautilus_trader` 2.0 (`crates/nautilus-*`) | • **Data Coupling**: Sử dụng `src/shared/nautilus_compat.py` chuẩn hóa Flattened Imports (`LiveNode`, `BacktestEngine`, `nautilus_trader.model.*`).<br>• **Control Coupling**: Mọi truy cập trạng thái PyO3 dùng `is_component_running(comp)` hỗ trợ cả method `comp.is_running()` (bool) và property.<br>• Hỗ trợ song song `crates/nautilus-rust-node/src/lib.rs`. |
| **Layer 2: Container Topology** | 8 Containers độc lập trong `docker-compose-postgres.yml` | • 5 App containers (`nautilus-rust-v2-v7-live`, `nautilus-rust-v2-v11-shadow`, `nautilus-rust-v2-sidecar-workers`, `nautilus-rust-v2-reconciliation-daemon`, `nautilus-rust-v2-r7-research`) + 3 Infra containers (`5442`, `5443`, `6389`). |
| **Layer 3: Live DB Schema & Storage Lineage (Primary SSOT)** | `nautilus_rust_v2_trading` (Port `5442`) & `nautilus_rust_v2_ticks` (Port `5443`) | • Giữ nguyên hợp đồng bảng chuẩn `public.utif_trade_snapshot` (34 cột, timestamp đơn vị `ms`/`ns`, khoảng giá trị `obi_l5` $\in [-1.0, 1.0]$) và view `public.v_canonical_rejected_signals`. |
| **Layer 4: JSON & Redis Payload Contracts** | `configs/v11_symbol_params/{SYMBOL}.json`, Redis `canonical:active_positions` & `tele:messages` | • Giữ nguyên 100% chuẩn NASA $N^2$ Handover Dictionary (`UtifTradeSnapshot`, `ActivePositionState`, `SymbolParamsConfig`, `TeleMessageEnvelope`) giữa Python và Rust (`serde_json`). |
| **Layer 5: Fault Containment Zones (Zero Silent Fallback & Fail-Closed Guarantee)** | Cô lập lỗi giữa Rust Core, PyO3 và DB/Redis | • **Zero Silent Fallback / Fail-Closed**: Bắt mọi `PyErr` / `TypeError` tại biên PyO3 (`PositionExecutor.get_equity()`, `NautilusContextFeedAdapter`) — tuyệt đối không trả về giá trị giả âm thầm; nếu ở chế độ Live mà mất kết nối ví thì kích hoạt `EQUITY_FAIL_CLOSED`. |

---

## 5. Đánh Giá 4 Câu Hỏi Chống Chắp Vá (Anti-Patchwork Evaluation)

1. **Symmetry (Tính Đối Xứng)**: Đồng bộ đối xứng hoàn toàn giữa `src/v7_refactored/host/strategy.py` và `src/v7_refactored/nautilus_adapter.py`, cũng như đối xứng giữa các runner V7 và V11 qua `src/shared/nautilus_compat.py`.
2. **Root Cause (Giải Quyết Tận Gốc / Canonical)**: Xử lý tận gốc sự thay đổi kiến trúc từ Cython (v1.x) sang Pure-Rust + PyO3 (v2.0) thông qua module tương thích trung tâm `src/shared/nautilus_compat.py` và tách hẳn `D:\harness-flow` thành repo độc lập.
3. **Control Flow Integrity (Bảo Toàn Luồng Điều Khiển)**: Bảo toàn 100% luồng thực thi của `CompositeGate` (V7), `SymbolStateMachine` (V11) và lifecycle `harness.cmd`.
4. **Zero Dual-SSOT (Chống Split-Brain)**: Mỗi dự án có `repository_id`, cổng cơ sở dữ liệu (`5442`/`5443`/`6389` vs `5432`/`5433`/`6379`) và `data/catalog_v2` riêng biệt; `D:\harness-flow` là SSOT duy nhất cho lớp `CORE`.
