# TECHNICAL SPECIFICATION: TÁCH ĐỘC LẬP HỆ ĐIỀU HÀNH HARNESS FLOW (`D:\harness-flow`) & KHỞI TẠO NỀN TẢNG GIAO DỊCH THẾ HỆ MỚI (`D:\nautilus-rust-v2`)
## Chuẩn Hàng Không Vũ Trụ: NASA/SP-2016-6105 ICD & DO-178C §6.4.4.2

- **Spec ID**: `SPEC-2026-11-05-NAUTILUS-RUST-V2-AND-HARNESS-FLOW-SEPARATION`
- **Phiên bản**: `1.1.0` (Đã chốt tên `D:\harness-flow` & `D:\nautilus-rust-v2`)
- **Ngày lập**: `2026-11-05`
- **Trạng thái**: `READY_FOR_EXECUTION`
- **Phạm vi**:
  1. **`D:\nautilus-v2`**: Giữ nguyên trạng thái Baseline v1 hiện tại (Bất biến / Zero-Touch).
  2. **`D:\harness-flow`**: Tách riêng toàn bộ **Harness Flow (`CORE` Layer)** thành một repository/project độc lập để phát triển, đóng gói `harness-cli` và phân phối cho nhiều dự án.
  3. **`D:\nautilus-rust-v2`**: Khởi tạo project giao dịch độc lập hoàn toàn (`Clean Slate`) cho **NautilusTrader v2.0 (100% Pure-Rust Core + PyO3 / Native Rust Cargo)** trên cả 5 Module (`Module A` $\to$ `Module E`).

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

### 2.1. Phân Tầng Ranh Giới Theo [`harness/config/project_profile.yaml`](file:///D:/nautilus-v2/harness/config/project_profile.yaml)
Hệ thống Harness được tách thành 3 lớp (`CORE`, `CONFIG`, `EXTENSION`) với **`D:\harness-flow`** nắm giữ toàn quyền lớp `CORE`:

| Lớp (Layer) | Nơi Lưu Trữ Chuẩn (SSOT) | Danh Sách Thành Phần | Quy Tắc Sở Hữu |
| :--- | :--- | :--- | :--- |
| **`CORE`**<br>*(Harness Flow Engine)* | **`D:\harness-flow`**<br>*(Repo độc lập)* | • `harness/src/nautilus_harness_runtime/**`<br>• `harness/engine/**`<br>• `harness/schemas/**`<br>• `harness/migrations/**`<br>• `harness/scripts/**`<br>• `harness/templates/**`<br>• `harness/tests/**`<br>• `tools/harness/**`<br>• `scripts/checklist_guard.py`, `scripts/architecture_guard.py`, `scripts/guards/**`<br>• `harness.cmd`, `harness.ps1`, `scripts/harness_pipeline.ps1`<br>• `.agents/skills/harness-*`, `.agents/skills/ops-harness-*` | Phát triển độc lập tại `D:\harness-flow` (`repository_id: harness-flow`). Build ra `harness-cli.exe` và đồng bộ sang các repo ứng dụng qua `scripts/sync_harness_to_target.py`. |
| **`CONFIG`**<br>*(Cấu hình theo từng Project)* | Nằm tại từng Project con (`D:\nautilus-rust-v2\harness\config\`) | • `harness/config/project_profile.yaml` (`repository_id: nautilus-rust-v2`)<br>• `harness/config/architecture_domains.yaml`<br>• `harness/config/deployment_topology.yaml`<br>• `harness/config/runtime_registry.yaml`<br>• `harness/config/repository_harness_core.yaml` | Mỗi Project tự định nghĩa cấu trúc domain, cổng DB/Docker và `repository_id` riêng của mình. |
| **`EXTENSION`**<br>*(Mã nguồn nghiệp vụ)* | Nằm tại từng Project con (`D:\nautilus-rust-v2\`) | • `src/**` (5 Module Python)<br>• `crates/**`, `Cargo.toml` (Native Rust Nodes)<br>• `scripts/**` (Runners & WFO)<br>• `database/**`, `sql/**`<br>• `docs/**`, `tests/**` | Hoàn toàn thuộc về Project giao dịch (`nautilus-rust-v2`). |

### 2.2. Xóa Bỏ Triệt Để 12 Điểm Gắn Cứng `'nautilus-v2'` Trong `D:\harness-flow` (Multi-Project Parameterization)
Để `D:\harness-flow` hoạt động tổng quát cho cả `D:\nautilus-rust-v2` và bất kỳ dự án nào trong tương lai, **12 điểm gắn cứng** sau đây trong `CORE` phải được chuyển sang đọc động từ `project_profile.yaml` (`repository_id`) và biến môi trường `HARNESS_PROJECT_ROOT` / `Path.cwd()`:

1. **[.agents/governance_command_policy.yaml](file:///D:/nautilus-v2/.agents/governance_command_policy.yaml#L5)**: Đổi `root: "D:\\nautilus-v2"` $\to$ `root: "."` (phân giải tương đối theo repo root).
2. **[harness/src/nautilus_harness_runtime/sqlite_projection.py](file:///D:/nautilus-v2/harness/src/nautilus_harness_runtime/sqlite_projection.py#L126)**: Xóa `fallback_root = Path("D:/nautilus-v2/.env")`; bắt buộc tìm `.env` từ `self.root_dir / ".env"` để cấm tuyệt đối việc đọc nhầm DB của project khác.
3. **[harness/src/nautilus_harness_runtime/application/execution_broker.py](file:///D:/nautilus-v2/harness/src/nautilus_harness_runtime/application/execution_broker.py#L36-L37)**: Thay `if rel_path.startswith("d:/nautilus-v2/"):` bằng chuẩn hóa tương đối theo `self.root_dir.as_posix().lower()`.
4. **[harness/src/nautilus_harness_runtime/application/bootstrap_service.py](file:///D:/nautilus-v2/harness/src/nautilus_harness_runtime/application/bootstrap_service.py#L158)** (các dòng 158, 206, 450, 538, 663): Thay chuỗi cứng `'nautilus-v2'` trong câu lệnh SQL `INSERT INTO ...` bằng `self.project_id` đọc từ `harness/config/project_profile.yaml -> repository_id`.
5. **[harness/src/nautilus_harness_runtime/repositories/admin_close_repository.py](file:///D:/nautilus-v2/harness/src/nautilus_harness_runtime/repositories/admin_close_repository.py#L133)** (các dòng 133, 145, 160): Thay `'nautilus-v2'` bằng tham số `project_id`.
6. **[harness/src/nautilus_harness_runtime/repositories/harness_repository.py](file:///D:/nautilus-v2/harness/src/nautilus_harness_runtime/repositories/harness_repository.py#L75)** (các dòng 75, 406, 465): Thay default `'nautilus-v2'` bằng `self.project_id`.
7. **[harness/src/nautilus_harness_runtime/repositories/work_node_repository.py](file:///D:/nautilus-v2/harness/src/nautilus_harness_runtime/repositories/work_node_repository.py#L27)**: Đọc `project_id` từ `project_profile.yaml`.
8. **[scripts/guards/aerospace_icd_guard.py](file:///D:/nautilus-v2/scripts/guards/aerospace_icd_guard.py#L149)** & **[scripts/guards/living_spec_registry.py](file:///D:/nautilus-v2/scripts/guards/living_spec_registry.py#L115)**: Tự động cắt prefix dựa trên `REPO_ROOT.as_posix()` thay vì chỉ cắt `"D:/nautilus-v2/"`.
9. **[tools/harness/audit_verifier.py](file:///D:/nautilus-v2/tools/harness/audit_verifier.py#L50)** & **[tools/harness/orchestrator_guard.py](file:///D:/nautilus-v2/tools/harness/orchestrator_guard.py#L1741)** & **[tools/harness/seal_context_manifest.py](file:///D:/nautilus-v2/tools/harness/seal_context_manifest.py#L134)**: Phân giải `REPO_ROOT` động và đọc `project_id` từ `project_profile.yaml`.

---

## 3. Đặc Tả Tách Biệt Tuyệt Đối `D:\nautilus-rust-v2` Khỏi `D:\nautilus-v2` (Zero-Coupling Matrix)

Để đảm bảo `D:\nautilus-rust-v2` hoàn toàn sạch sẽ (`Clean Slate`) và không bao giờ va chạm với `D:\nautilus-v2`:

| Lớp Cô Lập (Isolation Boundary) | `D:\nautilus-v2` (Giữ nguyên) | `D:\nautilus-rust-v2` (Project Mới Độc Lập) | Cơ Chế Cưỡng Chế (Enforcement) |
| :--- | :--- | :--- | :--- |
| **1. Định danh Project (`repository_id`)** | `nautilus-v2` | **`nautilus-rust-v2`** | Khai báo tại `harness/config/project_profile.yaml`. |
| **2. Trạng thái Lịch sử Task / Worktree** | Giữ nguyên `phase_packages/`, `.worktrees/`, `harness.db` cũ. | **Xóa sạch 100%**: Không mang theo `.worktrees/`, `phase_packages/`, `docs/Traces/` cũ, `harness.db` cũ hay `data/catalog/` cũ của `nautilus-v2`. | Khởi tạo `harness.db` mới tinh và thư mục `phase_packages/` trống cho `nautilus-rust-v2`. |
| **3. Môi trường Thực thi (`.venv` & Rust)** | `.venv` chạy `nautilus_trader` 1.x (Cython v1). | `.venv` riêng chạy **`nautilus_trader` 2.0 (Pure-Rust PyO3)** + `Cargo.toml` workspace (`crates/`). | Guard kiểm tra `nautilus_trader` 2.x trong `nautilus-rust-v2`. |
| **4. Docker Compose & Network** | `nautilus-v2` (`nautilus-db-net`, `nautilus-trading-net`) | `COMPOSE_PROJECT_NAME=nautilus_rust_v2`<br>Network: `nautilus-rust-v2-db-net`, `nautilus-rust-v2-trading-net` | Tên container tiền tố `nautilus-rust-v2-*`. |
| **5. Cổng & Tên Database (Ports & Schemas)** | • PG: `5432` (`nautilus_trading_v2_clean`, `os_services_v2_clean`)<br>• TS: `5433` (`nautilus_ticks_v2_clean`)<br>• Redis: `6379` | • PG: **`5442`** (`nautilus_rust_v2_trading`, `nautilus_rust_v2_os`)<br>• TS: **`5443`** (`nautilus_rust_v2_ticks`)<br>• Redis: **`6389`** | Cấu hình trong `.env` và `harness/config/deployment_topology.yaml` của `nautilus-rust-v2`. |
| **6. Parquet Data Catalog** | `D:\nautilus-v2\data\catalog` | `D:\nautilus-rust-v2\data\catalog_v2` | Schema Arrow v2 của Rust core hoàn toàn tách biệt. |
| **7. Git Remotes** | `origin` $\to$ `tandd1/nautilus-v2.git` | • `origin` $\to$ `tandd1/nautilus-rust-v2.git`<br>• `upstream-v1` $\to$ `D:\nautilus-v2` (`pushurl = DISABLED`) | Chặn `git push upstream-v1` bằng `git remote set-url --push upstream-v1 DISABLED` để không bao giờ push nhầm từ `nautilus-rust-v2` về `nautilus-v2`. |

---

## 4. Hợp Đồng Giao Diện 5 Tầng (5-Layer ICD) Cho `nautilus-rust-v2` Trên Lõi NautilusTrader 2.0

| Tầng ICD | Ranh Giới Giao Tiếp | Đặc Tả Kỹ Thuật Trên `nautilus-rust-v2` |
| :--- | :--- | :--- |
| **Layer 1: AST & PyO3 / Rust Call-Graph** | 5 Module (`A`–`E`) $\leftrightarrow$ `nautilus_trader` 2.0 (`crates/nautilus-*`) | • Sử dụng lớp cầu nối `src/shared/nautilus_compat.py` chuẩn hóa Flattened Imports (`LiveNode`, `BacktestEngine`, `nautilus_trader.model.*`).<br>• Mọi truy cập trạng thái PyO3 dùng method (`strategy.is_running()`).<br>• Hỗ trợ song song `crates/nautilus-rust-node` (Native Rust binary). |
| **Layer 2: Container Topology** | 8 Containers độc lập của `nautilus-rust-v2` | • 5 App containers (`nautilus-rust-v2-v7-live`, `nautilus-rust-v2-v11-shadow`, `nautilus-rust-v2-sidecar-workers`, `nautilus-rust-v2-reconciliation-daemon`, `nautilus-rust-v2-r7-research`) + 3 Infra containers (`5442`, `5443`, `6389`). |
| **Layer 3: Live DB Schema & Storage SSOT** | `nautilus_rust_v2_trading` (Port `5442`) & `nautilus_rust_v2_ticks` (Port `5443`) | • Giữ nguyên hợp đồng bảng chuẩn `public.utif_trade_snapshot` (34 cột) và view `public.v_canonical_rejected_signals` để cả Python node và Rust node (`sqlx`) đều đọc/ghi đồng nhất. |
| **Layer 4: JSON & Redis Payload Contracts** | `configs/v11_symbol_params/{SYMBOL}.json`, Redis `canonical:active_positions` & `tele:messages` | • Giữ nguyên 100% chuẩn NASA $N^2$ Handover Dictionary để khi chuyển `v7-live` hoặc `v11-shadow` sang Rust crate (`serde_json` + `redis-rs`), Module C (`r7-research`) và Module D (`centralized_tele_reporter`) nhận dữ liệu liền mạch. |
| **Layer 5: Fault Containment Zones (FCZ)** | Cô lập lỗi giữa Rust Core, PyO3 và DB/Redis | • **FCZ-PyO3**: Bắt mọi `PyErr` / `TypeError` tại biên PyO3 (`PositionExecutor`, `NautilusContextFeedAdapter`) và chuyển về `Safe Hold` (`EQUITY_FAIL_CLOSED`).<br>• **FCZ-Cross-Repo**: Chặn cứng mọi kết nối từ `nautilus-rust-v2` sang cổng `5432`/`5433`/`6379` của `nautilus-v2`. |
