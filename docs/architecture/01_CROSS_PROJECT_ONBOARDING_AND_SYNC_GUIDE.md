# HƯỚNG DẪN ONBOARDING VÀ ĐỒNG BỘ ĐA DỰ ÁN TƯƠNG LAI (`CROSS-PROJECT ONBOARDING & GOVERNANCE SYNC GUIDE`)

- **Tài liệu SSOT**: [`docs/architecture/01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md`](file:///D:/harness-flow/docs/architecture/01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md)
- **Kho quản trị gốc (`Central Hub`)**: [`D:\harness-flow\AGENTS.md`](file:///D:/harness-flow/AGENTS.md)
- **Bản đồ kiến trúc tham chiếu**: [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md)
- **Đặc tả kỹ thuật liên quan**: [`docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md`](file:///D:/harness-flow/docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md), [`docs/specs/SPEC_04_INTERACTIVE_HALT_GATE_AND_ZERO_SILENT_ASSUMPTIONS.md`](file:///D:/harness-flow/docs/specs/SPEC_04_INTERACTIVE_HALT_GATE_AND_ZERO_SILENT_ASSUMPTIONS.md)

---

## 1. Mô Hình Tổng Thể Hub-and-Spoke (Tổng Hành Dinh & Dự Án Vệ Tinh)

Hệ thống Harness OS được thiết kế theo mô hình **Hub-and-Spoke**, trong đó:
- **Central Hub (`D:\harness-flow`)**: Là nơi lưu trữ quy chuẩn quản trị gốc (SSOT), các bản mẫu Task Contract, hiến pháp Agent, và Kho Binary Release trung tâm (`Central Binary Vault`).
- **Satellite Projects (Dự án vệ tinh)**: Bao gồm `D:\nautilus-rust-v2` (100% Pure-Rust trading) và **bất kỳ dự án mới nào được khởi tạo trong tương lai** (ví dụ: `D:\quant-service`, `D:\market-feed-rust`,...). *(Kho cũ `D:\nautilus-v2` được đóng băng ở chế độ chỉ đọc `@python_origin`, không bao giờ là đích ghi đồng bộ.)*

```mermaid
flowchart TD
    HUB["🏰 CENTRAL HUB: D:\\harness-flow<br/>├── AGENTS.md (Hiến pháp gốc)<br/>├── .agents/rules/maker_checker_policy.md<br/>├── harness/schemas/task_contract.schema.json<br/>├── harness/templates/task_contract.json<br/>└── bin/releases/NRH-X.Y.Z/nautilus-rust-harness.exe"]
    
    REG["SỔ ĐĂNG KÝ: harness/config/rust_runtime_registry.json<br/>registered_projects: [nautilus-rust-v2, my-new-project, ...]"]

    SYNC["LỆNH TOÀN CỤC: harness-rust.cmd --sync-governance"]

    P1["Project A: D:\\nautilus-rust-v2<br/>(Node, Telemetry, Strategy, 6 Worktrees)"]
    P2["Project B: [Dự án mới tương lai]<br/>(Tự động đồng bộ Hiến pháp & Binary Lock)"]

    HUB --> REG
    REG --> SYNC
    SYNC -->|Đẩy Hiến pháp & Maker-Checker| P1
    SYNC -->|Đẩy Hiến pháp & Maker-Checker| P2
    HUB -->|Zero-Touch Auto-Pull Binary| P1
    HUB -->|Zero-Touch Auto-Pull Binary| P2
```

---

## 2. Quy Trình 3 Bước Onboarding Dự Án Mới Trong Tương Lai

Khi bạn tạo một repository mới trên máy (ví dụ `D:\new-quant-project`), để đưa dự án này vào hệ sinh thái Harness OS và kích hoạt toàn bộ 4 Ranh Giới Đỏ, bạn thực hiện đúng 3 bước sau:

### Bước 1: Khai Báo Dự Án Vào Sổ Đăng Ký Toàn Cầu
Mở file [`harness/config/rust_runtime_registry.json`](file:///D:/harness-flow/harness/config/rust_runtime_registry.json) trên `D:\harness-flow` và thêm đường dẫn tuyệt đối của dự án mới vào mảng `registered_projects`:
```json
{
  "schema_version": "1.0.0",
  "latest_active_runtime": "NRH-1.5.13",
  "active_version": "NRH-1.5.13",
  "vault_path": "D:/harness-flow/bin/releases/NRH-1.5.13/nautilus-rust-harness.exe",
  "registered_projects": [
    "D:/nautilus-rust-v2",
    "D:/new-quant-project"
  ]
}
```

### Bước 2: Chạy Lệnh Đồng Bộ Hiến Pháp & Quản Trị
Đứng tại thư mục `D:\harness-flow` và chạy lệnh router toàn cục:
```powershell
.\harness-rust.cmd --sync-governance
```
Lệnh này sẽ tự động:
1. Tạo thư mục `.agents/rules/` trong dự án mới và sao chép [`maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md) (chứa quy tắc Halt & Ask, Friction Log).
2. Kiểm tra `AGENTS.md` của dự án mới: Nếu chưa có mục `Zero Silent Assumptions & Interactive Halt Protocol`, lệnh sẽ tự động tiêm 4 Ranh Giới Đỏ vào hiến pháp của dự án.
3. Nếu dự án có các nhánh git worktree (thư mục `.worktrees/`), lệnh sẽ duyệt qua và đồng bộ hóa toàn bộ các worktree đó.

### Bước 3: Xác Thực Cổng Dừng Bắt Buộc (Interactive Halt Verification)
Kiểm tra chốt chặn an toàn ngay trên dự án mới:
```powershell
.\harness-rust.cmd --repo-root D:\new-quant-project --verify-halt-gates
```
Kết quả hiển thị:
```text
✅ [INTERACTIVE_HALT_GATE]: All 4 Red Lines respected. Zero unauthorized diffs.
```
Từ thời điểm này, mọi Agent làm việc trên dự án mới đều bị giám sát chặt chẽ bởi hệ thống máy tính: không được tự ý release, không được sửa test, không được vi phạm Living Doct và không được sửa sai âm thầm quá 1 lần.

---

## 3. Quy Tắc Quản Lý Phiên Bản Nhị Phân SemVer (`NRH-MAJOR.MINOR.PATCH`)

### 3.1. Giải Thích Hiện Tượng "Version Cũ" Trước Đây
Trong các phiên bản sơ khai trước khi hợp nhất thành Pure-Rust `nautilus-rust-harness`, chuỗi `"NRH-1.0.0"` từng bị gán cứng làm định danh phát hành (`release_id`). Từ kiến trúc Pure-Rust hiện hành (`D:\harness-flow\harness-rust.cmd`), phiên bản được quản lý động theo SemVer qua `harness/config/rust_runtime_registry.json` và `.agents/harness_runtime_lock.json`.

### 3.2. Quy Chuẩn Đánh Phiên Bản Mới
Áp dụng chuẩn **Semantic Versioning 2.0 (SemVer)** cho Harness Runtime với tiền tố `NRH-`:
- **PATCH (`NRH-x.y.Z`)**: Tăng số PATCH khi sửa các bug logic nội bộ, tối ưu hiệu năng token, sửa cú pháp mà không làm thay đổi hợp đồng giao tiếp (Ví dụ: `NRH-1.0.0` $\to$ `NRH-1.0.1`).
- **MINOR (`NRH-x.Y.0`)**: Tăng số MINOR khi bổ sung tính năng quản trị mới, thêm cờ CLI mới (như Interactive Halt Gate, `--sync-governance`, `--verify-halt-gates`) nhưng vẫn tương thích ngược (Ví dụ: `NRH-1.0.0` $\to$ `NRH-1.1.0`).
- **MAJOR (`NRH-X.0.0`)**: Tăng số MAJOR khi có sự thay đổi mang tính đột phá về cấu trúc hợp đồng Task Contract hoặc thay đổi kiến trúc không tương thích ngược (Ví dụ: chuyển dịch sang Pure-Rust hoàn toàn).

### 3.3. Tính Bất Biến Của Kho Binary Vault
Mỗi phiên bản khi được build release bắt buộc phải sinh ra một thư mục riêng biệt tại:
`D:\harness-flow\bin\releases\NRH-<VERSION>\`
- `nautilus-rust-harness.exe` (File thực thi)
- `runtime_manifest.json` (Chứng từ SLSA L3)
- `runtime_manifest.fnv1a64` (Mã băm FNV1a-64)

> [!IMPORTANT]
> **Quy tắc bất biến**: Tuyệt đối không bao giờ ghi đè lên thư mục của một phiên bản đã phát hành trong quá khứ. Mọi thay đổi code sau khi được kiểm định phải được đẩy vào một số hiệu phiên bản mới.

---

## 4. Chuỗi 5 Cổng Kiểm Định Code Bắt Buộc Trước Khi Build Release (Pre-Release Quality Gates)

Để đảm bảo không một binary lỗi hoặc kém chất lượng nào lọt vào Central Vault, lệnh build release **bắt buộc phải vượt qua toàn bộ 5 cổng kiểm định sau**:

```mermaid
flowchart TD
    START["Yêu cầu Build Release (Owner Approved)"] --> G1["CỔNG 1: Living Architecture Doct Audit<br/>(harness-rust.cmd --sync --verify -> 0 broken links)"]
    G1 -->|PASS| G2["CỔNG 2: Anti-Cheat & Anti-Slop Audit<br/>(0 assert!(true), 0 todo!(), 0 unwrap() trần)"]
    G2 -->|PASS| G3["CỔNG 3: 4-Layer Capability & Zero-Secrets<br/>(0 Private Key, 0 API Token, 0 DROP TABLE)"]
    G3 -->|PASS| G4["CỔNG 4: Strict Linter Zero-Tolerance<br/>(cargo clippy --all-targets -- -D warnings -> 0 warning)"]
    G4 -->|PASS| G5["CỔNG 5: Full Automated Test Suite<br/>(cargo test --workspace -> 100% PASS)"]
    
    G1 -.->|FAIL| HALT["🛑 TỰ ĐỘNG CHẶN (FAIL-CLOSED)<br/>Từ chối biên dịch release<br/>Thoát Exit Code 2 (AWAITING_OWNER_INPUT)"]
    G2 -.->|FAIL| HALT
    G3 -.->|FAIL| HALT
    G4 -.->|FAIL| HALT
    G5 -.->|FAIL| HALT

    G5 -->|100% PASS| BUILD["🔨 Biên Dịch Release --locked<br/>Tạo thư mục bin/releases/NRH-X.Y.Z/<br/>Tạo chứng từ SLSA L3 & Tự động Push đa dự án"]
```

| Cổng Kiểm Định | Công Cụ Kiểm Tra | Tiêu Chí Bắt Buộc (Zero Tolerance) |
| :--- | :--- | :--- |
| **Cổng 1: Kiến Trúc Sống (Living Doct)** | `harness-rust.cmd --sync --verify` | • 100% file `.rs` có đủ 8 thẻ metadata DO-178C.<br/>• 0 liên kết Markdown bị hỏng.<br/>• 0 file/thư mục rác nằm ngoài phân tầng kiến trúc. |
| **Cổng 2: Chống Gian Lận (Anti-Cheat & Slop)** | Quét AST toàn bộ workspace | • 0 test giả tạo (`assert!(true)`, `assert_eq!(1, 1)`).<br/>• 0 nợ kỹ thuật (`todo!()`, `unimplemented!()`, `// TODO`).<br/>• 0 `.unwrap()` trần trong code chạy thật. |
| **Cổng 3: Bảo Mật Tuyệt Đối (Zero-Secrets)** | Quét biểu thức chính quy bảo mật | • 0 Private Key, API Token, Password chưa che.<br/>• 0 câu lệnh SQL phá hủy nguy hiểm (`DROP TABLE`, `FLUSHALL`). |
| **Cổng 4: Tiêu Chuẩn Mã Nguồn (Clippy)** | `cargo clippy --workspace --all-targets -- -D warnings` | **Đạt đúng 0 cảnh báo (0 warnings)**. Bất kỳ cảnh báo nào cũng được coi là lỗi nghiêm trọng làm hỏng build. |
| **Cổng 5: Kiểm Thử Tự Động (Test Suite)** | `cargo test --workspace` | **100% bài test vượt qua (100% PASS)**, không có bài test nào bị fail hoặc bị ignore bất thường. |

---

## 5. Bảng Tóm Tắt Lệnh Vận Hành Nhanh Cho Quản Trị Viên

| Mục Đích Thao Tác | Câu Lệnh Thực Thi |
| :--- | :--- |
| **Đồng bộ hiến pháp cho mọi project** | `.\harness-rust.cmd --sync-governance` |
| **Kiểm tra ranh giới đỏ & diff** | `.\harness-rust.cmd --verify-halt-gates` |
| **Kiểm tra liên kết kiến trúc sống** | `.\harness-rust.cmd --sync --verify` |
| **Kiểm thử linting nghiêm ngặt** | `cargo clippy --manifest-path D:\nautilus-rust-v2\Cargo.toml --all-targets -- -D warnings` |
| **Build release binary chuẩn có cổng bảo vệ (Owner Approved)** | `D:\harness-flow\harness-rust.cmd --build-release-binary --release-id NRH-X.Y.Z` |

---

## 6. Ranh Giới Áp Dụng `nautechsystems/nautilus_engineering` (`WT-60B` R6)

| Hạng mục | Quyết định | Lý do kỹ thuật (Pure-Rust Windows-First SSOT) |
| :--- | :---: | :--- |
| `.config/nextest.toml` (`fail-fast`, `[profile.mutants]`, `[test-groups]`), anchored tool-version preflight, CI/Rust pin SSOT check, *Projection Rule* | **Adopted (`WT-60B`)** | Tăng tốc mutation gate, loại bỏ false-green timeout saturation và khóa đồng bộ phiên bản `cargo-nextest@0.9.150`. |
| `harness/tools.toml`, Pure-Rust `Cargo.lock` release-age cooldown, GitHub Actions full-SHA + 14-day cooldown, 2PC staging `--sync-governance` | **Deferred (`WT-61`)** | Cần thiết kế Pure-Rust riêng để khắc phục 4 bẫy bash/Python của upstream (shallow-clone bypass, seed-DB bypass, 3-line diff hunk reset, stale `mkdir` lock không kiểm tra PID). |
| Bash/Python/Makefile scripts (`sync.py`, `check-cargo-cooldown.sh`, `security-audit.py`), `cargo-hawk` (nightly `rustc_private`), nightly `rustfmt.toml` (`group_imports`, `newline_style = "Unix"`), `prek`/Node/Docker Python | **Rejected** | Xung đột trực tiếp với hiến pháp 100% Pure-Rust ổn định (`rust-toolchain.toml = 1.88.0`) trên Windows. |
