# Kế Hoạch Thực Thi (Phase 5): Quy Hoạch Cây Thư Mục `D:\nautilus-rust-v2` & Trích Xuất Schema Chuẩn Trực Tiếp Từ Live Databases

## Goal Description

Để [`D:\nautilus-rust-v2`](file:///D:/nautilus-rust-v2) đạt chuẩn **Institutional Rust Workspace** gọn gàng, sạch sẽ hơn hẳn [`D:\nautilus-v2`](file:///D:/nautilus-v2) cũ (vốn có hơn 75 thư mục/file ở cấp gốc, 18 thư mục con trong `src/`, và 9 thư mục `sql/` rời rạc), đồng thời đảm bảo **Database Schema khớp 100% với trạng thái vận hành thực tế hiện tại**:
1. **Không copy các file `.sql` cũ rải rác trên ổ đĩa**, mà **trích xuất trực tiếp (`pg_dump --schema-only`) từ 3 Database thực tế đang chạy** trong Docker (`nautilus-postgres` port `5432` và `nautilus-timescale` port `5433`):
   - Từ DB **`nautilus_trading_v2_clean`** (`82` bảng `public`, `16` views `public`, `14` views `dashboard`, `3` bảng `mdg`, `1` bảng `ops` — loại bỏ schema `harness`) $\rightarrow$ xuất thành file chuẩn `D:\nautilus-rust-v2\sql\postgres_trading\01_nautilus_trading_live_schema.sql`.
   - Từ DB **`os_services_v2_clean`** (riêng phần `public` gồm `10` bảng điều khiển runtime/shadow: `control_requests`, `effective_policies`, `health_heartbeats`, `scheduler_jobs`, `v7_shadow_*`) $\rightarrow$ xuất thành `D:\nautilus-rust-v2\sql\postgres_trading\02_runtime_control_live_schema.sql`.
   - Từ DB **`nautilus_ticks_v2_clean`** (`43` bảng/hypertables + `11` views trên TimescaleDB) $\rightarrow$ xuất thành file chuẩn `D:\nautilus-rust-v2\sql\timescale_ticks\01_nautilus_ticks_live_schema.sql`.
   - Đồng thời trích xuất phần schema `harness` (`39` bảng + `11` views trong `os_services_v2_clean`) sang **`D:\harness-flow\sql\01_harness_os_services_live_schema.sql`** để dự án Harness độc lập cũng có bản chụp DB chuẩn hiện hành.
2. **Quy hoạch cây thư mục `D:\nautilus-rust-v2` về đúng 5 thư mục gốc chuẩn**: `crates/`, `configs/`, `sql/`, `data/`, `docs/`.

---

## 1. Bảng Đối Chiếu Nguồn Trích Xuất Live Database & Quy Hoạch Thư Mục

| Nguồn Live Database Đang Chạy | Nội Dung Thực Tế Hiện Tại | File Chuẩn Đầu Ra (Đích) |
| :--- | :--- | :--- |
| **`nautilus-postgres`** (`5432`)<br>DB: `nautilus_trading_v2_clean` | `82` BASE TABLEs + `16` VIEWs (`public`), `14` VIEWs (`dashboard`), `3` BASE TABLEs (`mdg`), `1` BASE TABLE (`ops`) + WORM triggers & indexes | `D:\nautilus-rust-v2\sql\postgres_trading\00_roles_and_extensions.sql`<br>`D:\nautilus-rust-v2\sql\postgres_trading\01_nautilus_trading_live_schema.sql` |
| **`nautilus-postgres`** (`5432`)<br>DB: `os_services_v2_clean` (`--schema=public`) | `10` BASE TABLEs điều khiển runtime (`control_requests`, `control_request_events`, `effective_policies`, `health_heartbeats`, `scheduler_jobs`, `v7_shadow_*`) | `D:\nautilus-rust-v2\sql\postgres_trading\02_runtime_control_live_schema.sql` |
| **`nautilus-timescale`** (`5433`)<br>DB: `nautilus_ticks_v2_clean` | `43` BASE TABLEs/Hypertables + `11` Continuous Aggregate VIEWs (`public`), `1` BASE TABLE (`ops`) | `D:\nautilus-rust-v2\sql\timescale_ticks\00_roles_and_extensions.sql`<br>`D:\nautilus-rust-v2\sql\timescale_ticks\01_nautilus_ticks_live_schema.sql` |
| **`nautilus-postgres`** (`5432`)<br>DB: `os_services_v2_clean` (`--schema=harness --schema=ops`) | `39` BASE TABLEs + `11` VIEWs (`harness`) + `2` BASE TABLEs (`ops`) của bộ máy quản trị Harness Flow | `D:\harness-flow\sql\01_harness_os_services_live_schema.sql` |

---

## User Review Required

> [!IMPORTANT]
> **Xác nhận cơ chế lấy Schema chuẩn từ Live DB & Quy hoạch thư mục**:
> 1. **Trích xuất trực tiếp bằng `pg_dump --schema-only --no-owner --no-privileges`** từ các DB thực tế đang chạy (`nautilus_trading_v2_clean`, `nautilus_ticks_v2_clean`, `os_services_v2_clean`) trên container `nautilus-postgres` và `nautilus-timescale`, đảm bảo giữ nguyên 100% cấu trúc bảng, view, constraint, index, function và trigger hiện hành.
> 2. **Tách bạch hoàn toàn schema `harness`**: Toàn bộ bảng thuộc schema `harness` được xuất sang `D:\harness-flow\sql\`, không để lẫn vào DB giao dịch của `D:\nautilus-rust-v2\sql\`.
> 3. **Quy hoạch gọn 5 thư mục gốc trong `D:\nautilus-rust-v2`**: `crates/` (phân rã sẵn các submodule `.rs`), `configs/` (`symbols/`, `gates/`, `calibration/`, `universe/`, `telemetry/`), `sql/` (`postgres_trading/`, `timescale_ticks/`), `data/` (`catalog_v2/`, `wal/`), và `docs/`.

---

## Proposed Changes

### 1. Trích Xuất Schema Chuẩn Từ Live DB Vào `D:\nautilus-rust-v2\sql\` & `D:\harness-flow\sql\`

#### [NEW] `D:\nautilus-rust-v2\sql\postgres_trading\00_roles_and_extensions.sql`
- Khởi tạo idempotent các role (`nautilus_trading_user`, `v7_runtime_writer`, `v11_runtime_writer`, `dashboard_reader`, `market_data_reader`, `market_data_writer`, `os_services_user`) và extensions (`pgcrypto`, `uuid-ossp`).

#### [NEW] `D:\nautilus-rust-v2\sql\postgres_trading\01_nautilus_trading_live_schema.sql`
- Xuất trực tiếp từ container `nautilus-postgres`:
  ```powershell
  docker exec nautilus-postgres pg_dump -U nautilus_user -d nautilus_trading_v2_clean --schema-only --no-owner --no-privileges --exclude-schema=harness
  ```

#### [NEW] `D:\nautilus-rust-v2\sql\postgres_trading\02_runtime_control_live_schema.sql`
- Xuất trực tiếp 10 bảng runtime control & shadow từ `os_services_v2_clean` (`--schema=public`):
  ```powershell
  docker exec nautilus-postgres pg_dump -U nautilus_user -d os_services_v2_clean --schema-only --no-owner --no-privileges --schema=public
  ```

#### [NEW] `D:\nautilus-rust-v2\sql\timescale_ticks\00_roles_and_extensions.sql` & `01_nautilus_ticks_live_schema.sql`
- Xuất trực tiếp từ container `nautilus-timescale`:
  ```powershell
  docker exec nautilus-timescale pg_dump -U nautilus_user -d nautilus_ticks_v2_clean --schema-only --no-owner --no-privileges
  ```

#### [NEW] `D:\harness-flow\sql\01_harness_os_services_live_schema.sql`
- Xuất trực tiếp schema `harness` và `ops` từ `os_services_v2_clean` cho dự án `D:\harness-flow`:
  ```powershell
  docker exec nautilus-postgres pg_dump -U nautilus_user -d os_services_v2_clean --schema-only --no-owner --no-privileges --schema=harness --schema=ops
  ```

#### [MODIFY] `D:\nautilus-rust-v2\docker-compose.yml` & `.env.example`
- Cập nhật `POSTGRES_DB: nautilus_trading_v2_clean` (port `5442`) và `TIMESCALEDB_DB: nautilus_ticks_v2_clean` (port `5443`), đồng thời mount `./sql/postgres_trading:/docker-entrypoint-initdb.d:ro` và `./sql/timescale_ticks:/docker-entrypoint-initdb.d:ro` để tự động nạp schema chuẩn ngay khi khởi tạo container.

---

### 2. Quy Hoạch Chi Tiết Nội Bộ 7 Rust Crates (`D:\nautilus-rust-v2\crates\**`)

Tạo sẵn các file submodule `.rs` bên trong từng crate theo đúng ranh giới chức năng:
- **`crates/common-icd/src/`**: `lib.rs`, `trade_snapshot.rs`, `position_state.rs`, `symbol_params.rs`, `tele_envelope.rs`.
- **`crates/module-a-data-plane/src/`**: `lib.rs`, `catalog.rs`, `postgres_repo.rs`, `timescale_ingest.rs`.
- **`crates/module-b-strategy-core/src/`**: `lib.rs`, `v7_gates.rs`, `v11_state_machine.rs`, `param_loader.rs`.
- **`crates/module-c-learning-loop/src/`**: `lib.rs`, `walk_forward.rs`, `hsm8_regret.rs`, `calibration.rs`.
- **`crates/module-d-telemetry/src/`**: `lib.rs`, `microstructure.rs`, `redis_bus.rs`, `telegram_reporter.rs`.
- **`crates/module-e-risk-recon/src/`**: `lib.rs`, `protective_fsm.rs`, `equity_guard.rs`, `reconciler.rs`.

---

### 3. Quy Hoạch & Copy Chọn Lọc Thư Mục `configs/` & `data/` (`D:\nautilus-rust-v2\**`)

- **`configs/symbols/`**: `BTCUSDT.json`, `ETHUSDT.json`, `SOLUSDT.json`, `BNBUSDT.json`.
- **`configs/gates/`**: `v7_gate_activation_contract.json`, `v7_gate_config_registry.json`.
- **`configs/calibration/`**: `microstructure_180_matrix.json`, `market_state_probability_matrix.json`, `market_state_probability_matrix.metadata.json`, `cross_asset_calibration.yaml`.
- **`configs/universe/`**: `trading_universe.yaml`, `cost_models.yaml`, `v11_portfolio_allocation.json`.
- **`configs/telemetry/`**: `telegram_routing.json`.
- **`data/catalog_v2/.gitkeep`** & **`data/wal/.gitkeep`**.

---

## Verification Plan

### Automated Verification
```powershell
# 1. Kiểm tra D:\nautilus-v2 nguyên vẹn 100%
git -C D:\nautilus-v2 status --porcelain

# 2. Kiểm tra các file SQL trích xuất từ Live DB có đầy đủ bảng/view chuẩn và 0 lỗi
Get-Item D:\nautilus-rust-v2\sql\**\*.sql, D:\harness-flow\sql\*.sql | Select-Object FullName, Length

# 3. Kiểm tra cấu trúc 5 thư mục gốc của D:\nautilus-rust-v2 và đảm bảo 0 file .py
Get-ChildItem D:\nautilus-rust-v2
Get-ChildItem D:\nautilus-rust-v2 -Recurse -Filter "*.py"
```
