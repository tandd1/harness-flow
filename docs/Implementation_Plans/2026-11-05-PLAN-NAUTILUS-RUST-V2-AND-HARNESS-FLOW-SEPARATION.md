# Kế Hoạch Thực Thi: Tách Riêng `D:\harness-flow` & Khởi Tạo Dự Án Độc Lập `D:\nautilus-rust-v2` (NautilusTrader v2.0 Pure-Rust)

## 1. Mục Tiêu & Kiến Trúc Đích (Goal Description)

Thực hiện tách bạch hoàn toàn hệ sinh thái hiện tại thành **3 dự án (repositories) độc lập tuyệt đối** trên ổ `D:\`, đảm bảo **`D:\nautilus-v2` không bị ảnh hưởng dù chỉ 1 byte**:

1. **`D:\nautilus-v2` (Production Baseline v1 — Giữ Nguyên 100%)**:
   - Giữ nguyên hiện trạng mã nguồn, Git worktrees, containers Docker và cơ sở dữ liệu ở các cổng `5432`, `5433`, `6379`.
2. **`D:\harness-flow` (Standalone Harness Flow Project)**:
   - Tách toàn bộ phần lõi **Harness Flow (`CORE` Layer)** ra thư mục và Git repository riêng biệt **`D:\harness-flow`** (`repository_id: harness-flow`) để phát triển độc lập.
   - Xóa bỏ toàn bộ **12 vị trí gắn cứng `'nautilus-v2'` / `'D:\nautilus-v2'`** trong mã nguồn Harness, chuyển sang đọc cấu hình động từ `harness/config/project_profile.yaml` (`repository_id`) của từng project đích.
   - Cung cấp công cụ đồng bộ một lệnh (`D:\harness-flow\scripts\sync_harness_to_target.py`) để phát hành `harness-cli.exe` và bộ Guards chuẩn sang `D:\nautilus-rust-v2` (và các dự án khác trong tương lai).
3. **`D:\nautilus-rust-v2` (Next-Gen Pure-Rust NautilusTrader v2.0 Project — Clean Slate)**:
   - Khởi tạo sạch từ đầu (`Clean Slate`: không mang theo `.worktrees/` cũ, `phase_packages/` cũ, `harness.db` cũ hay `data/catalog/` cũ của `nautilus-v2`).
   - Cô lập 100% hạ tầng: cổng PostgreSQL **`5442`**, TimescaleDB **`5443`**, Redis **`6389`**, tên database `nautilus_rust_v2_*`, `COMPOSE_PROJECT_NAME=nautilus_rust_v2`.
   - Cấu hình Git thông minh:
     - `origin`: Trỏ tới repo độc lập của `nautilus-rust-v2`.
     - `upstream-v1`: Trỏ tới `D:\nautilus-v2` với khóa chống ghi nhầm (`pushurl = DISABLED`) để chỉ lấy (`fetch` / `cherry-pick`) các bản vá nghiệp vụ khi cần.
   - Nâng cấp cả **5 Module (`Module A` $\to$ `Module E`)** lên **NautilusTrader v2.0 (Pure-Rust Core + PyO3)** kèm khởi tạo sẵn **Cargo Workspace (`Cargo.toml` + `crates/`)** để phát triển các node thực thi bằng Rust thuần.

> [!NOTE]
> Bản Đặc tả Kỹ thuật chuẩn Hàng không Vũ trụ (`SPEC-2026-11-05-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION`) đã được cập nhật đồng bộ tại:
> 👉 [spec_nautilus_rust_v2_and_harness_separation.md](file:///C:/Users/daodu/.gemini/antigravity-cli/brain/a9538f5f-b44d-4548-ad6b-3c0ebfbbfd9f/spec_nautilus_rust_v2_and_harness_separation.md)

---

## 2. Sơ Đồ Luồng Triển Khai 4 Giai Đoạn (4-Phase Rollout Topology)

```mermaid
flowchart LR
    P1["Pha 1: Tách & Chuẩn Hóa<br>D:\\harness-flow<br>(Gỡ 12 hardcodes nautilus-v2)"] --> P2["Pha 2: Khởi Tạo Clean-Slate<br>D:\\nautilus-rust-v2<br>(Git Sync + Cô lập Ports/DB)"]
    P2 --> P3["Pha 3: Nâng Cấp 5 Module<br>lên NautilusTrader v2.0<br>(Pure-Rust PyO3 + Cargo Crates)"]
    P3 --> P4["Pha 4: Nhúng Spec/Plan<br>& Kiểm Chứng Độc Lập<br>(Zero-Collision Verification)"]
```

---

## 3. Chi Tiết Các Thay Đổi Đề Xuất Theo Từng Dự Án (Proposed Changes)

### Khối 1: Khởi Tạo Thư Mục Riêng Cho Harness Flow (`D:\harness-flow`)

Tạo thư mục độc lập `D:\harness-flow` chứa trọn vẹn lớp `CORE` của Harness OS:

#### [NEW] `D:\harness-flow\` (Standalone Repository)
- **Cấu trúc thư mục được trích xuất và làm sạch**:
  - `harness/src/nautilus_harness_runtime/**` (Toàn bộ mã nguồn runtime `NHR`).
  - `harness/engine/**`, `harness/schemas/**`, `harness/migrations/**`, `harness/templates/**`, `harness/scripts/**`, `harness/tests/**`.
  - `tools/harness/**` (`import_trace.py`, `reconcile_database_ssot.py`, `audit_verifier.py`, `orchestrator_guard.py`, `seal_context_manifest.py`).
  - `scripts/checklist_guard.py`, `scripts/architecture_guard.py`, `scripts/guards/**` (`aerospace_icd_guard.py`, `ast_blast_radius_guard.py`, `living_spec_registry.py`).
  - `harness.cmd`, `harness.ps1`, `scripts/harness_pipeline.ps1`.
  - `.agents/skills/harness-core/**`, `.agents/skills/harness-orchestration/**`, `.agents/skills/ops-harness-task-prep/**`.
- **Cải tiến đa dự án (Multi-Tenant Decoupling trong `D:\harness-flow`)**:
  - Thêm hàm `resolve_project_identity(root_dir: Path) -> str` đọc `repository_id` từ `harness/config/project_profile.yaml` (fallback về `root_dir.name`).
  - Thay thế toàn bộ 12 vị trí gắn cứng `'nautilus-v2'` và `'D:/nautilus-v2'` trong `bootstrap_service.py`, `execution_broker.py`, `sqlite_projection.py`, `admin_close_repository.py`, `harness_repository.py`, `work_node_repository.py`, `aerospace_icd_guard.py`, `living_spec_registry.py`, `audit_verifier.py`, `orchestrator_guard.py`, `seal_context_manifest.py` và `.agents/governance_command_policy.yaml`.
- **Công cụ phân phối sang Project đích**:
  - Tạo [NEW] `D:\harness-flow\scripts\sync_harness_to_target.py`: Đồng bộ lớp `CORE` (và binary `harness-cli.exe`) từ `D:\harness-flow` sang `D:\nautilus-rust-v2` kèm cập nhật mã băm SHA-256 trong `harness/config/repository_harness_core.yaml`.

---

### Khối 2: Khởi Tạo Dự Án Mới `D:\nautilus-rust-v2` (Tách Biệt 100% Từ Đầu)

#### [NEW] `D:\nautilus-rust-v2\` (Clean-Slate Project Repository)
1. **Thiết lập Git & Khóa Chống Ghi Đè Nhầm (`upstream-v1` Read-Only)**:
   - Clone mã nguồn từ `D:\nautilus-v2` sang `D:\nautilus-rust-v2` (`--single-branch --branch main`).
   - Đổi tên remote cũ thành `upstream-v1` và **khóa chiều push**:
     ```powershell
     git -C D:\nautilus-rust-v2 remote rename origin upstream-v1
     git -C D:\nautilus-rust-v2 remote set-url --push upstream-v1 DISABLED
     ```
2. **Dọn Sạch Dấu Vết Vận Hành Cũ Của `nautilus-v2` (Clean Slate Hygiene)**:
   - Xóa sạch trong `D:\nautilus-rust-v2` các dữ liệu trạng thái lịch sử của `nautilus-v2`:
     - `phase_packages/*` (các gói task cũ của `nautilus-v2`)
     - `harness/harness.db` & `harness/generated/*` (SQLite cache cũ của `nautilus-v2`)
     - `data/catalog/*` (Parquet catalog schema v1 cũ)
     - `docs/governance/approvals/*` & `docs/governance/closeouts/*` cũ (khởi tạo sổ cái quản trị mới cho `nautilus-rust-v2`).
3. **Định danh & Cô Lập Hạ Tầng (`project_profile.yaml`, `deployment_topology.yaml`, `docker-compose-postgres.yml`, `.env.example`)**:
   - Cập nhật `D:\nautilus-rust-v2\harness\config\project_profile.yaml`:
     ```yaml
     schema_version: 1
     repository_id: nautilus-rust-v2
     repository_root_policy: manifest_anchored
     ```
   - Cập nhật `D:\nautilus-rust-v2\harness\config\repository_harness_core.yaml` trỏ `upstream_repository` về `D:/harness-flow`.
   - Cập nhật `D:\nautilus-rust-v2\harness\config\deployment_topology.yaml` & `docker-compose-postgres.yml`:
     - Đổi toàn bộ `container_name` sang `nautilus-rust-v2-*` (`nautilus-rust-v2-postgres`, `nautilus-rust-v2-timescale`, `nautilus-rust-v2-redis`, `nautilus-rust-v2-v7-live`, `nautilus-rust-v2-v11-shadow`, `nautilus-rust-v2-sidecar-workers`, `nautilus-rust-v2-reconciliation-daemon`, `nautilus-rust-v2-r7-research`).
     - Đổi toàn bộ cổng Host sang: Postgres **`5442:5432`**, TimescaleDB **`5443:5432`**, Redis **`6389:6379`**.
     - Đổi tên DB mặc định sang: `nautilus_rust_v2_trading`, `nautilus_rust_v2_os`, `nautilus_rust_v2_ticks`.
     - Đổi tên Docker Volumes & Networks sang `nautilus_rust_v2_*`.

---

### Khối 3: Nâng Cấp 5 Module Trong `D:\nautilus-rust-v2` Lên NautilusTrader v2.0 (Pure-Rust)

#### [NEW] `D:\nautilus-rust-v2\src\shared\nautilus_compat.py`
Tạo lớp cầu nối chuẩn hóa API giữa NautilusTrader v2.0 (Pure-Rust PyO3) và 5 Module:
- Hỗ trợ Flattened Imports của v2.0 (`LiveNode` từ `nautilus_trader.live`, `BacktestEngine` / `BacktestNode` từ `nautilus_trader.backtest`, các model từ `nautilus_trader.model`).
- Cung cấp helper `is_component_running(comp)` tự động xử lý method PyO3 `comp.is_running()` của v2.0.
- Cung cấp factory `create_crypto_perpetual(...)` và `create_venue_fee_model(...)` tương thích với schema `Instrument` mới của v2.0 (đã loại bỏ `maker_fee` và `taker_fee` khỏi `CryptoPerpetual` và Arrow schema).

#### [MODIFY] 5 Module trong `D:\nautilus-rust-v2\`
- **Module A (`scripts/nva_catalog_materializer.py`)**: Chuyển đường dẫn mặc định sang `data/catalog_v2` và dùng import/schema Arrow v2 của `nautilus_trader` 2.0.
- **Module B (`src/utils/instruments.py`, `src/v7_refactored/**`, `src/v11_portfolio/**`, `scripts/run_v7_*.py`, `scripts/run_v11_*.py`)**:
  - Chuyển sang `nautilus_compat.py` (`LiveNode`, `CryptoPerpetual` v2).
  - Đồng bộ `RSIAdapter` và `ADXCalculator` vào cả `src/v7_refactored/host/strategy.py` và `src/v7_refactored/nautilus_adapter.py`.
- **Module C (`scripts/run_coin_pipeline.py`, `configs/backtest_config.py`, `scripts/v11_onboard_symbol.py`)**:
  - Cập nhật `BacktestEngine` v2.0, `DataCatalogConfig` có cấu trúc và `MakerTakerFeeModel` tường minh trên Venue.
- **Module D (`src/shared/context_plane/nautilus_feed_adapter.py`)**:
  - Đảm bảo bộ đọc `OrderBook` L1–L5 và `TradeTick` tương thích với kiểu dữ liệu PyO3 struct của v2.0.
- **Module E (`src/v7_refactored/position/executor.py`)**:
  - Đảm bảo `get_equity()` và `enter_market()` tương thích với `Portfolio` / `Account` PyO3 v2.0.

#### [NEW] `D:\nautilus-rust-v2\Cargo.toml` & `D:\nautilus-rust-v2\crates\nautilus-rust-node\`
- Khởi tạo sẵn Cargo Workspace cấu hình kết nối với các crate Rust của NautilusTrader v2.0 (`nautilus-core`, `nautilus-model`, `nautilus-trading`, `nautilus-live`, `nautilus-binance`) + `tokio`, `sqlx`, `redis`, `serde_json` để phát triển các Actor/Strategy bằng 100% Rust trong `D:\nautilus-rust-v2`.
- Lưu bản Spec và Plan chính thức vào:
  - `D:\nautilus-rust-v2\docs\Specs\2026-11-05-SPEC-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION.md`
  - `D:\nautilus-rust-v2\docs\Implementation_Plans\2026-11-05-PLAN-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION.md`
  - Và đồng bộ bản sao vào `D:\harness-flow\docs\`.

---

## 4. Kế Hoạch Xác Minh Tự Động (Verification Plan)

```powershell
# 1. Xác minh D:\nautilus-v2 hoàn toàn nguyên vẹn (0 file bị sửa đổi)
git -C D:\nautilus-v2 status --porcelain

# 2. Xác minh D:\harness-flow hoạt động độc lập và đã gỡ sạch 12 điểm hardcode 'nautilus-v2'
git -C D:\harness-flow status
python D:\harness-flow\scripts\sync_harness_to_target.py --target D:\nautilus-rust-v2 --verify

# 3. Xác minh D:\nautilus-rust-v2 tách biệt hoàn toàn (ports, container names, repository_id, git remotes)
git -C D:\nautilus-rust-v2 remote -v
python D:\nautilus-rust-v2\scripts\guards\living_spec_registry.py --verify
python D:\nautilus-rust-v2\scripts\guards\aerospace_icd_guard.py --spec D:\nautilus-rust-v2\docs\Specs\2026-11-05-SPEC-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION.md
```
