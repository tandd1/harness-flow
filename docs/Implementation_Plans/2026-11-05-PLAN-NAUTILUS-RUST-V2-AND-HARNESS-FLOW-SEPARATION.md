# Kế Hoạch Thực Thi: Chuẩn Hóa `D:\nautilus-rust-v2` Thành Dự Án 100% Pure-Rust Từ Số 0 (Clean Slate) & Tách Rời Hoàn Toàn `D:\harness-flow`

## Goal Description

Ở bước trước, việc khởi tạo `D:\nautilus-rust-v2` bằng cách checkout nhánh `main` từ `nautilus-v2` rồi đồng bộ `harness/` sang đã khiến `D:\nautilus-rust-v2` mang theo toàn bộ code Python cũ (`src/`, `scripts/`, `archive/`, `tests/`, ...) và thư mục `harness/`.

Theo đúng xác nhận của bạn, kế hoạch này sẽ **làm sạch triệt để `D:\nautilus-rust-v2` về đúng nghĩa "Clear từ đầu" (100% Pure-Rust Clean Slate)**:
1. **`D:\nautilus-v2`**: Giữ nguyên 100% (không đụng chạm).
2. **`D:\harness-flow`**: Giữ độc lập hoàn toàn toàn bộ bộ máy Harness Flow (`harness/`, `tools/harness/`, `scripts/guards/`, `.agents/`, `docs/Specs/`, `docs/Implementation_Plans/`).
3. **`D:\nautilus-rust-v2`**:
   - **Xóa bỏ 100%** toàn bộ code Python cũ (`src/`, `scripts/`, `configs/*.py`, `tests/`, `archive/`, `sql/`, `database/`, `web/`, ...) và **xóa bỏ 100%** các thư mục Harness (`harness/`, `tools/`, `.agents/`, `harness.cmd`, `harness.ps1`) khỏi `D:\nautilus-rust-v2`.
   - Khởi tạo lại Git mới tinh từ đầu (`git init -b main`, lịch sử sạch 100% bắt đầu từ commit đầu tiên của dự án Rust, vẫn giữ remote `upstream-v1` ở chế độ chỉ đọc `pushurl = DISABLED` nếu cần tra cứu).
   - Thiết lập kiến trúc **100% Pure-Rust Cargo Workspace** gồm **6 crates Rust** ánh xạ chuẩn xác 5 Module (`Module A` $\to$ `Module E`) + `common-icd` + `nautilus-rust-node`, kèm bộ tài liệu kiến trúc gốc (`docs/architecture/`), `docs/Specs/`, và `docs/Implementation_Plans/`.

---

## User Review Required

> [!IMPORTANT]
> **Xác nhận cấu trúc sạch 100% của `D:\nautilus-rust-v2`**:
> - Không còn bất kỳ file `.py` hay thư mục `harness/`, `scripts/`, `src/` cũ nào của `nautilus-v2`.
> - Chỉ bao gồm:
>   1. `Cargo.toml` + `rust-toolchain.toml` + `crates/` (`common-icd`, `module-a-data-plane`, `module-b-strategy-core`, `module-c-learning-loop`, `module-d-telemetry`, `module-e-risk-recon`, `nautilus-rust-node`).
>   2. `docker-compose.yml` + `Dockerfile` + `.env.example` (cô lập cổng `5442`, `5443`, `6389`).
>   3. `docs/architecture/` (7 hồ sơ kiến trúc Dossiers làm chuẩn thiết kế), `docs/Specs/` và `docs/Implementation_Plans/`.

---

## Proposed Changes

### 1. Làm Sạch Triệt Để & Khởi Tạo Lại `D:\nautilus-rust-v2` (Pure-Rust Clean Slate)

#### [DELETE] Toàn bộ di sản Python & Harness trong `D:\nautilus-rust-v2`
- Xóa toàn bộ thư mục/tệp cũ đã copy từ `nautilus-v2` và `harness-flow`: `src/`, `scripts/`, `harness/`, `tools/`, `.agents/`, `archive/`, `tests/`, `database/`, `sql/`, `configs/*.py`, `requirements.txt`, `harness.cmd`, `harness.ps1`, `AGENTS.md`, `CLAUDE.md`, và `.git/` cũ.

#### [NEW] `D:\nautilus-rust-v2\Cargo.toml` & `D:\nautilus-rust-v2\rust-toolchain.toml`
- Khai báo Cargo Workspace cấp dự án gồm 7 thành phần:
  ```toml
  [workspace]
  resolver = "2"
  members = [
      "crates/common-icd",
      "crates/module-a-data-plane",
      "crates/module-b-strategy-core",
      "crates/module-c-learning-loop",
      "crates/module-d-telemetry",
      "crates/module-e-risk-recon",
      "crates/nautilus-rust-node",
  ]
  ```

#### [NEW] 7 Crates Rust Chuẩn Hóa Theo 5 Module (`D:\nautilus-rust-v2\crates\**`)
- **[NEW] `crates/common-icd`**: Định nghĩa các hợp đồng dữ liệu bất biến chuẩn NASA $N^2$ (`UtifTradeSnapshot`, `ActivePositionState`, `SymbolParamsConfig`, `TeleMessageEnvelope`) dùng chung giữa 5 Module.
- **[NEW] `crates/module-a-data-plane`**: Khung Rust cho Module A (Ingest dữ liệu thị trường, kết nối TimescaleDB cổng `5443` và Parquet Arrow v2 Catalog tại `data/catalog_v2`).
- **[NEW] `crates/module-b-strategy-core`**: Khung Rust cho Module B (Hệ thống 25 cổng `CompositeGate` của V7 và 7 cổng `SymbolStateMachine` của V11 trên nền `nautilus-trading` / `nautilus-live`).
- **[NEW] `crates/module-c-learning-loop`**: Khung Rust cho Module C (Walk-Forward Optimization `BacktestEngine` và xuất cấu hình JSON vào `configs/v11_symbol_params/`).
- **[NEW] `crates/module-d-telemetry`**: Khung Rust cho Module D (Bộ tích lũy `OrderBookImbalance` L1–L5, `TradeFlowAccumulator` CVD/OFI, ghi `utif_trade_snapshot` và gửi cảnh báo Telegram).
- **[NEW] `crates/module-e-risk-recon`**: Khung Rust cho Module E (`ProtectiveStateMachine` với Persist-Before-Dispatch WAL, `EquityFailClosed`, và `ReconciliationDaemon`).
- **[NEW] `crates/nautilus-rust-node`**: Binary crate chính (`cargo run --bin nautilus-rust-node`) kết nối cả 5 Module crate.

#### [NEW] Hạ Tầng & Tài Liệu Chuẩn Trong `D:\nautilus-rust-v2`
- **[NEW] `D:\nautilus-rust-v2\docker-compose.yml` & `.env.example` & `Dockerfile`**: Chỉ định nghĩa hạ tầng sạch cho Rust (`nautilus-rust-v2-postgres` port `5442`, `nautilus-rust-v2-timescale` port `5443`, `nautilus-rust-v2-redis` port `6389`, và container `nautilus-rust-node`).
- **[NEW] `D:\nautilus-rust-v2\docs\`**:
  - `docs/architecture/MODULAR_HANDOVER_AND_INTERFACE_SSOT.md` + `docs/architecture/dossiers/*.md` (7 hồ sơ kiến trúc nền tảng).
  - `docs/Specs/2026-11-05-SPEC-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION.md`
  - `docs/Implementation_Plans/2026-11-05-PLAN-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION.md`

---

### 2. Cập Nhật Tài Liệu Trong `D:\harness-flow`

#### [MODIFY] `D:\harness-flow\docs\Specs\2026-11-05-SPEC-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION.md` & `D:\harness-flow\docs\Implementation_Plans\2026-11-05-PLAN-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION.md`
- Đồng bộ phiên bản `2.0.0` của Spec và Plan vào `D:\harness-flow\docs\` để phản ánh việc `D:\harness-flow` tách rời hoàn toàn khỏi `D:\nautilus-rust-v2`.

---

## Verification Plan

### Automated Tests
```powershell
# 1. Kiểm tra D:\nautilus-v2 nguyên vẹn 100%
git -C D:\nautilus-v2 status --porcelain

# 2. Kiểm tra D:\nautilus-rust-v2 hoàn toàn sạch bóng file .py và thư mục harness/
Get-ChildItem D:\nautilus-rust-v2 -Force
Get-ChildItem D:\nautilus-rust-v2 -Recurse -Filter "*.py"

# 3. Kiểm tra biên dịch và chạy unit test toàn bộ 7 crates Rust trong D:\nautilus-rust-v2 (nếu máy có cargo)
cargo test --manifest-path D:\nautilus-rust-v2\Cargo.toml
```

### Manual Verification
- Mở `D:\nautilus-rust-v2` để kiểm tra cây thư mục gọn nhẹ, chỉ gồm `Cargo.toml`, `crates/` (5 Module Rust), `docs/` (Architecture + Spec + Plan), `configs/`, `data/catalog_v2/`, và `docker-compose.yml`.
