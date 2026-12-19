# HƯỚNG DẪN VẬN HÀNH VÀ ĐỒNG BỘ KHO BÍ MẬT TẬP TRUNG AK-VAULT (`02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md`)

- **Tài liệu SSOT**: [`docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md`](file:///D:/harness-flow/docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md)
- **Kho bí mật trung tâm duy nhất (`Master Vault SSOT`)**: [`D:\vault\vault.enc`](file:///D:/vault/vault.enc)
- **Bộ định tuyến điều khiển**: [`D:\harness-flow\harness-rust.cmd`](file:///D:/harness-flow/harness-rust.cmd)
- **Chính sách an toàn định danh**: [`.agents/rules/credential-safety.md`](file:///D:/harness-flow/.agents/rules/credential-safety.md)
- **Bản đồ kiến trúc tham chiếu**: [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md)

---

## 1. Nguyên Lý Vận Hành & Kiến Trúc Bảo Mật Cốt Lõi

Hệ thống quản lý biến môi trường bí mật (API Keys, Database Passwords, Secret Tokens) của toàn bộ hệ sinh thái Pure-Rust (`D:\harness-flow`, `D:\nautilus-rust-v2` và các dự án vệ tinh tương lai) được chuyển đổi triệt để sang cơ chế **Pure-Rust Centralized Keystore**:

```mermaid
flowchart TD
    MV["🏛️ MASTER VAULT DUY NHẤT<br/>D:\\vault\\vault.enc<br/>(Mã hóa ChaCha20 RFC 8439 + MAC FNV1a-64)"]
    
    ROUTER["🎯 HARNESS ROUTER<br/>D:\\harness-flow\\harness-rust.cmd<br/>(HARNESS_VAULT_PATH = D:\\vault\\vault.enc)"]

    SUB_A["🚀 In-Memory RAM Injection<br/>(--vault-run -- cargo nextest run)"]
    SUB_B["🐳 In-Memory RAM Injection<br/>(--vault-run -- docker compose up -d)"]
    SUB_C["🦀 In-Memory RAM Injection<br/>(--vault-run -- cargo run -p nautilus-rust-node)"]

    P1["D:\\nautilus-rust-v2<br/>(Sạch 100% không .env, không vault.enc)"]
    P2["D:\\harness-flow<br/>(Sạch 100% không plaintext pass)"]
    P3["Future Satellite Projects<br/>(Sạch 100% chỉ có .env.example)"]

    MV <-->|Đọc & Giải mã trong RAM| ROUTER
    ROUTER --> SUB_A --> P1
    ROUTER --> SUB_B --> P2
    ROUTER --> SUB_C --> P3
```

### Các Tiên Đề Bất Biến (Security Invariants)
1. **Zero Plaintext on Disk**: Tuyệt đối không lưu file `.env` chứa mật khẩu thực tế trong bất kỳ cây thư mục mã nguồn nào.
2. **Single Centralized SSOT**: Chỉ tồn tại **1 file kho khóa duy nhất** tại `D:\vault\vault.enc`. Không duy trì các bản copy cục bộ `configs/vault.enc` rải rác để triệt tiêu hoàn toàn rủi ro lệch pha bí mật (Secret Drift) và rủi ro commit nhầm vào Git.
3. **In-Memory Injection (`--vault-run`)**: Toàn bộ secrets chỉ được giải mã tạm thời trong RAM của tiến trình con khi được gọi thông qua router `harness-rust.cmd --vault-run`. Khi tiến trình con kết thúc, RAM được giải phóng tự động.
4. **Safe Hinting & Masking**: Mọi thao tác log, debug hoặc liệt kê terminal đều tự động che mật khẩu dạng `c0***4d`, `na***6!` hoặc `***`.

---

## 2. Bảng Tra Cứu Lệnh Vận Hành Nhanh (CLI Cheatsheet)

Mọi thao tác quản lý và thực thi đều gọi qua router chuẩn tại `D:\harness-flow`:

```powershell
# Cú pháp tổng quát:
D:\harness-flow\harness-rust.cmd <LỆNH_VAULT> [THAM_SỐ...]
```

| Lệnh | Ý nghĩa | Ví dụ thực tế |
|---|---|---|
| `--vault-list` | Liệt kê toàn bộ các key hiện có (kèm hint đã che) | `D:\harness-flow\harness-rust.cmd --vault-list` |
| `--vault-get <KEY>` | Kiểm tra sự tồn tại và hint của một key | `D:\harness-flow\harness-rust.cmd --vault-get POSTGRES_PASSWORD` |
| `--vault-set <KEY> <VALUE>` | **Thêm mới hoặc cập nhật một bí mật vào Master Vault** | `D:\harness-flow\harness-rust.cmd --vault-set OKX_SECRET_KEY my_new_key_here` |
| `--vault-import <PATH> [--sanitize]` | Nhập từ file `.env` cũ và tự động sinh file `.env.example` che `***` | `D:\harness-flow\harness-rust.cmd --vault-import D:\my-new-project\.env --sanitize` |
| `--vault-run -- <LỆNH>` | **Nạp biến từ RAM và chạy tiến trình (Không cần `.env`)** | `D:\harness-flow\harness-rust.cmd --vault-run -- cargo test --workspace` |

---

## 3. Hướng Dẫn Thao Tác Chi Tiết Cho Từng Tình Huống

### Tình huống 1: Thêm mới hoặc Cập nhật API Key / Mật khẩu
Khi bạn đổi mật khẩu PostgreSQL, đổi khóa Binance API, hoặc thêm token mới (như Discord/Telegram):
```powershell
# Đứng ở bất kỳ đâu trên máy tính, chạy:
D:\harness-flow\harness-rust.cmd --vault-set BINANCE_API_KEY <api_key_mới>
D:\harness-flow\harness-rust.cmd --vault-set BINANCE_API_SECRET <secret_mới>
```
> [!NOTE]
> Ngay sau khi chạy lệnh trên, toàn bộ các dự án Pure-Rust (`D:\harness-flow`, `D:\nautilus-rust-v2`, và các dự án vệ tinh) lập tức nhận giá trị mới trong RAM ở lần chạy kế tiếp mà **không cần copy hay sync thủ công bất kỳ file nào**.

---

### Tình huống 2: Chạy Kiểm Thử Unit / Workspace Test (Rust)
Thay vì tạo file `.env` trong thư mục repo:
```powershell
cd D:\nautilus-rust-v2
D:\harness-flow\harness-rust.cmd --vault-run -- cargo test -p module-a-data-plane
```
- **Cơ chế**: Vault đọc [D:\vault\vault.enc](file:///D:/vault/vault.enc), giải mã các biến `POSTGRES_HOST`, `POSTGRES_PASSWORD`, `TIMESCALE_*` vào RAM và truyền vào tiến trình `cargo test`.
- **Bảo mật**: Kết thúc test, RAM tự thu hồi. Mã nguồn trên đĩa vẫn sạch 100%.

---

### Tình huống 3: Khởi Động Dịch Vụ Docker Compose
Khi khởi động cụm cơ sở dữ liệu PostgreSQL `:5442` / TimescaleDB `:5443` hoặc container vệ tinh:
```powershell
cd D:\nautilus-rust-v2
D:\harness-flow\harness-rust.cmd --vault-run -- docker compose up -d
```
- Docker Compose tự động kế thừa các biến môi trường từ tiến trình cha trong RAM (`POSTGRES_PASSWORD`, `POSTGRES_USER`,...) mà không yêu cầu file `.env` nằm trong thư mục gốc.

---

### Tình huống 4: Chạy Ứng Dụng Pure-Rust Trading Node Hoặc Backtest Engine
Khi chạy node giao dịch hoặc backtest Pure-Rust:
```powershell
cd D:\nautilus-rust-v2
D:\harness-flow\harness-rust.cmd --vault-run -- cargo run -p nautilus-rust-node -- --config configs/universe/live.toml
```
- Tiến trình Rust đọc trực tiếp biến môi trường từ RAM (`std::env::var`) và mọi lỗi stderr đều đi qua `error_sanitizer.rs` để bảo đảm zero secret leakage.

---

### Tình huống 5: Khử Trùng Dự Án Mới (Import & Sanitize)
Khi onboarding một dự án mới có file `.env` chứa mật khẩu plaintext:
1. Chạy lệnh import kèm cờ `--sanitize`:
   ```powershell
   D:\harness-flow\harness-rust.cmd --vault-import D:\new-project\.env --sanitize
   ```
2. Lệnh sẽ:
   - Nạp toàn bộ key/value mới vào Master Vault [D:\vault\vault.enc](file:///D:/vault/vault.enc).
   - Tự động ghi đè file `.env.example` với các giá trị được che thành `***` (an toàn để commit lên Git).
3. Xóa bỏ vĩnh viễn file `.env` plaintext ban đầu:
   ```powershell
   Remove-Item D:\new-project\.env
   ```

---

## 4. Quy Chuẩn Bắt Buộc Dành Cho AI Agent Khi Lập Trình

Mọi Agent hoạt động trong hệ thống Harness OS bắt buộc phải tuân thủ 4 quy định sau:

1. **Không Hardcode Bí Mật**: Tuyệt đối không nhúng mật khẩu, API key, token hoặc chuỗi kết nối DSN đầy đủ vào code hoặc test cases.
2. **Không Tự Tạo File `.env`**: Agent không được tạo ra các file `.env` vật lý trên đĩa để chạy test hay chạy app. Mọi lệnh chạy cần thông tin bảo mật bắt buộc phải được bọc qua `--vault-run`.
3. **Mặt Nạ Hóa Chuỗi Kết Nối (DSN Masking)**: Trong mã nguồn Rust hoặc Python, khi in ra log hoặc debug chuỗi DSN kết nối cơ sở dữ liệu, bắt buộc phải che password dạng `:***@`.
4. **Bảo Tồn Master Vault**: Agent không được xóa, đổi tên, hoặc tạo file rác cạnh `D:\vault\vault.enc`. Mọi chỉnh sửa bí mật phải đi qua lệnh quản lý `--vault-set`.
