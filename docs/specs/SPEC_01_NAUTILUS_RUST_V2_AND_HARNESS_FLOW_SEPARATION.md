# TECHNICAL SPECIFICATION: TÁCH ĐỘC LẬP `D:\harness-flow` & KHỞI TẠO DỰ ÁN 100% PURE-RUST TỪ ĐẦU (`D:\nautilus-rust-v2`)
## Chuẩn Hàng Không Vũ Trụ: NASA/SP-2016-6105 ICD & DO-178C §6.4.4.2

- **Spec ID**: `SPEC-2026-11-05-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION`
- **Phiên bản**: `2.0.0` (100% Pure-Rust Clean Slate & Complete Harness Separation)
- **Ngày lập**: `2026-11-05`
- **Trạng thái**: `AWAITING_PLAN_APPROVAL`
- **Phạm vi 3 Dự Án Độc Lập Tuyệt Đối**:
  1. **`D:\nautilus-v2`**: Giữ nguyên 100% hiện trạng hệ thống Python/Cython hiện tại (Bất biến / Zero-Touch).
  2. **`D:\harness-flow`**: Nơi duy nhất chứa toàn bộ **Harness Flow (`harness/`, `tools/harness/`, `scripts/guards/`, `.agents/`)** để phát triển độc lập về sau.
  3. **`D:\nautilus-rust-v2`**: Dự án **100% Pure-Rust Clean Slate** khởi tạo mới hoàn toàn từ số 0 (`git init` mới, **không** copy code Python, `scripts/`, `src/`, `archive/`, hay `harness/` từ `nautilus-v2`). Chỉ chứa **Cargo Workspace (`Cargo.toml` + 5 Rust Crates tương ứng 5 Module `A`–`E`)**, `docker-compose.yml` cô lập, và bộ tài liệu kiến trúc chuẩn (`docs/architecture/`, `docs/Specs/`, `docs/Implementation_Plans/`).

---

## 1. Kiến Trúc Tổng Thể 3 Dự Án Tách Biệt Hoàn Toàn (Zero-Overlap Topology)

```mermaid
flowchart TD
    subgraph REPO_V1 ["1. D:\\nautilus-v2 (Legacy Python + Cython — Giữ Nguyên 100%)"]
        V1_CODE["Python Codebase (src/, scripts/, harness/)<br>NautilusTrader 1.228.0"]
        V1_INFRA["Docker Stack V1<br>PG: 5432 | TS: 5433 | Redis: 6379"]
    end

    subgraph REPO_HARNESS ["2. D:\\harness-flow (Standalone Harness Flow Repo)"]
        HF_CORE["harness/ + tools/harness/ + scripts/guards/ + .agents/<br>(Đã gỡ bỏ 12 điểm gắn cứng 'nautilus-v2')"]
        HF_DOCS["docs/Specs/ & docs/Implementation_Plans/"]
    end

    subgraph REPO_RUST ["3. D:\\nautilus-rust-v2 (100% Pure-Rust Clean Slate — Từ Số 0)"]
        R_WS["Cargo.toml (Rust Workspace)<br>+ rust-toolchain.toml + .gitignore"]
        R_CRATES["5 Rust Crates (Tương ứng 5 Module):<br>• crates/module-a-data-plane<br>• crates/module-b-strategy-core<br>• crates/module-c-learning-loop<br>• crates/module-d-telemetry<br>• crates/module-e-risk-recon<br>• crates/nautilus-rust-bin (Main Binary)"]
        R_DOCS["docs/architecture/ (7 Dossiers SSOT)<br>docs/Specs/ & docs/Implementation_Plans/"]
        R_INFRA["docker-compose.yml (Cô lập 100%)<br>PG: 5442 | TS: 5443 | Redis: 6389"]
        R_WS --> R_CRATES
    end

    V1_CODE -.->|"Chỉ tham khảo kiến trúc 7 Dossiers<br>(KHÔNG copy code Python/lịch sử cũ)"| R_DOCS
```

---

## 2. Cấu Trúc Thư Mục Sạch Từ Đầu Của `D:\nautilus-rust-v2` (100% Pure-Rust)

Tuyệt đối **không** tồn tại `src/*.py`, `scripts/*.py`, `harness/`, `tools/`, `archive/`, `phase_packages/` trong `D:\nautilus-rust-v2`. Cấu trúc thư mục chuẩn của `D:\nautilus-rust-v2` gồm:

```text
D:\nautilus-rust-v2\
├── .git/                                      # Git repo khởi tạo mới từ đầu (Clean history, 1 initial commit)
├── .gitignore                                 # Ignore target/, .env, data/catalog_v2/
├── .env.example                               # Cấu hình mẫu cô lập (PG 5442, TS 5443, Redis 6389)
├── Cargo.toml                                 # Cargo Workspace quản lý 6 crates Rust
├── rust-toolchain.toml                        # Pin Rust stable toolchain + clippy + rustfmt
├── Dockerfile                                 # Multi-stage Rust builder (cargo build --release) -> debian-slim
├── docker-compose.yml                         # Hạ tầng cô lập (nautilus-rust-v2-postgres:5442, timescale:5443, redis:6389)
├── README.md                                  # Hướng dẫn kiến trúc và lệnh cargo build/test/run
├── configs/
│   └── v11_symbol_params/                     # Thư mục chứa JSON tham số symbol theo chuẩn ICD
├── data/
│   └── catalog_v2/.gitkeep                    # Thư mục Parquet Arrow v2 cho NautilusTrader 2.0 Rust
├── crates/
│   ├── common-icd/                            # Shared NASA N2 ICD structs (UtifTradeSnapshot, ActivePositionState, ...)
│   ├── module-a-data-plane/                   # Module A (Rust): WebSocket Ingest, TimescaleDB & Parquet Arrow v2 Materializer
│   ├── module-b-strategy-core/                # Module B (Rust): V7 25-Gate & V11 7-Gate Strategy/Actor trên nautilus-trading/live
│   ├── module-c-learning-loop/                # Module C (Rust): WFO Backtest runner & HSM8 Regime/Calibration Engine
│   ├── module-d-telemetry/                    # Module D (Rust): Context Plane OBI/CVD Accumulator & Telegram Gateway
│   ├── module-e-risk-recon/                   # Module E (Rust): Persist-Before-Dispatch WAL, SafetyGate & Position Recon Daemon
│   └── nautilus-rust-node/                    # Binary entrypoint khởi chạy LiveNode / ShadowNode / BacktestNode bằng Rust
└── docs/
    ├── architecture/
    │   ├── MODULAR_HANDOVER_AND_INTERFACE_SSOT.md
    │   └── dossiers/                          # 6 Dossiers kiến trúc gốc (Master, Module A, B, C, D, E)
    ├── Specs/
    │   └── 2026-11-05-SPEC-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION.md
    └── Implementation_Plans/
        └── 2026-11-05-PLAN-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION.md
```

---

## 3. Ánh Xạ 5 Module Từ Kiến Trúc Dossier Sang 5 Crates Rust Trên NautilusTrader v2.0

| Module | Tên Crate Rust Trong `D:\nautilus-rust-v2` | Crates NautilusTrader v2.0 Tương Ứng | Hợp Đồng Giao Tiếp Chuẩn (NASA $N^2$ ICD) |
| :--- | :--- | :--- | :--- |
| **Shared ICD** | `crates/common-icd` | `serde`, `serde_json`, `chrono`, `uuid` | Định nghĩa 4 struct bất biến: `UtifTradeSnapshot` (34 trường), `ActivePositionState`, `SymbolParamsConfig`, `TeleMessageEnvelope`. |
| **Module A**<br>*(Data Plane)* | `crates/module-a-data-plane` | `nautilus-model`, `nautilus-persistence`, `nautilus-binance`, `tokio-postgres`, `arrow`, `parquet` | Ingest `TradeTick`, `OrderBookDeltas`, `Bar` từ Binance Futures $\to$ TimescaleDB (`5443`) và Parquet Catalog (`data/catalog_v2`). |
| **Module B**<br>*(Strategy Core)* | `crates/module-b-strategy-core` | `nautilus-trading`, `nautilus-live`, `nautilus-indicators`, `nautilus-model` | Thực thi `V7Strategy` (25 cổng `CompositeGate`) và `V11ShadowActor` (7 cổng `SymbolStateMachine`) với tốc độ native Rust (nanosecond latency, zero GIL). |
| **Module C**<br>*(Learning Loop)* | `crates/module-c-learning-loop` | `nautilus-backtest`, `nautilus-execution`, `sqlx` | Chạy Walk-Forward Optimization (`BacktestEngine` Rust) và xuất file cấu hình `configs/v11_symbol_params/{SYMBOL}.json`. |
| **Module D**<br>*(Telemetry)* | `crates/module-d-telemetry` | `nautilus-common`, `redis`, `reqwest`, `sqlx` | Tích lũy `OrderBookImbalance` (L1–L5), `TradeFlowAccumulator` (CVD/OFI), ghi `public.utif_trade_snapshot` và gửi cảnh báo qua `TelegramSendGateway`. |
| **Module E**<br>*(Risk & Recon)* | `crates/module-e-risk-recon` | `nautilus-risk`, `nautilus-execution`, `redis`, `sqlx` | Quản lý `ProtectiveStateMachine` (Persist-Before-Dispatch WAL), `EquityFailClosed` và đối soát vị thế `ReconciliationDaemon`. |

---

## 4. Cấu Trúc Độc Lập Của `D:\harness-flow`

- Giữ nguyên toàn bộ phần lõi `Harness Flow` đã được tách ra tại **`D:\harness-flow`** (đã xóa 12 điểm gắn cứng `'nautilus-v2'`).
- Hoàn toàn tách rời khỏi `D:\nautilus-rust-v2`: không chép bất kỳ thư mục `harness/`, `tools/harness/`, hay `.agents/` nào vào `D:\nautilus-rust-v2`. Khi nào trong tương lai bạn muốn tích hợp hoặc phát triển tiếp `D:\harness-flow`, hai bên đều có Spec và Plan lưu sẵn trong `docs/` của từng repo.
