# KẾ HOẠCH TRIỂN KHAI (`PLAN_07`): NÂNG CẤP HARNESS OS LÊN PHIÊN BẢN `NRH-1.2.4` — XÁC THỰC CHỮ KÝ BẤT ĐỐI XỨNG ED25519 QUA AK-VAULT CHO LỆNH `--owner-sign`

- **Tài liệu**: [`docs/plans/PLAN_07_NRH_1_2_4_ED25519_VAULT_SIGNING_UPGRADE.md`](file:///D:/harness-flow/docs/plans/PLAN_07_NRH_1_2_4_ED25519_VAULT_SIGNING_UPGRADE.md)
- **Đặc tả kỹ thuật SSOT**: [`docs/specs/SPEC_05_NRH_1_2_4_ED25519_AK_VAULT_OWNER_SIGN_ENFORCEMENT.md`](file:///D:/harness-flow/docs/specs/SPEC_05_NRH_1_2_4_ED25519_AK_VAULT_OWNER_SIGN_ENFORCEMENT.md)
- **Hộp thư tiếp nhận**: [`docs/traces/HARNESS_INBOX_ESCALATIONS.md`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md) (`ESC-004`)
- **Kho thực thi**: `D:\harness-flow`
- **Phiên bản nâng cấp**: `NRH-1.2.3` $\longrightarrow$ **`NRH-1.2.4`**
- **Trạng thái**: `COMPLETED_AND_RELEASED`

---

## 1. Mục Tiêu & Tiêu Chí Nghiệm Thu (Acceptance Criteria)

- [x] **AC-01 (Loại bỏ Dummy Hash)**: Xóa bỏ hoàn toàn việc sinh chuỗi băm FNV1a-64 tĩnh trong lệnh `--owner-sign`.
- [x] **AC-02 (Giải mã Master Vault SSOT)**: Tích hợp module đọc Master Vault [`D:\vault\vault.enc`](file:///D:/vault/vault.enc) để trích xuất mỏ neo `HARNESS_OWNER_PUBLIC_KEY_PIN`.
- [x] **AC-03 (Xác thực Khóa Công Khai)**: Bắt buộc kiểm tra SHA-256 của `owner_public_key.pem` phải khớp chính xác với PIN trong Vault.
- [x] **AC-04 (Ký & Thẩm Tra Chữ Ký Số Ed25519)**:
  - Tự động nạp khóa riêng từ [`D:\vault\owner_private_key.pem`](file:///D:/vault/owner_private_key.pem) để ký trên Canonical Payload `OWNER_APPROVED:{wt_id}:{branch}:{tree_hash}`.
  - Xác thực chữ ký bằng khóa công khai. Chữ ký sai hoặc khóa giả mạo phải bị **Fail-Closed**.
- [x] **AC-05 (Worktree State Integrity)**: Ghi nhận chữ ký số 128 ký tự hex vào `owner_signature_hash` của Worktree tương ứng.
- [x] **AC-06 (Automated Test Suite)**: Bổ sung bộ kiểm thử 5 ca (`TC-01`..`TC-05`) chạy xanh 100% trong `cargo test`.
- [x] **AC-07 (Release & Auto-Push)**: Đóng gói thành công binary `NRH-1.2.4`, cập nhật `rust_runtime_registry.json`, và đồng bộ sang [`D:\nautilus-rust-v2`](file:///D:/nautilus-rust-v2).

---

## 2. Lộ Trình 4 Pha Thực Thi Chi Tiết

### Pha 1: Chuẩn Bị & Cấu Hình Khóa (Đã Hoàn Thành Trước Lúc Bàn Giao)
- [x] Đã di chuyển khóa riêng sang [`D:\vault\owner_private_key.pem`](file:///D:/vault/owner_private_key.pem).
- [x] Đã khóa quyền NTFS thư mục `D:\vault\` chỉ cho tài khoản Owner truy cập.
- [x] Đã phân phối khóa công khai vào [`D:\vault\owner_public_key.pem`](file:///D:/vault/owner_public_key.pem) và [`D:\harness-flow\harness\config\owner_public_key.pem`](file:///D:/harness-flow/harness/config/owner_public_key.pem).
- [x] Đã xác nhận SHA-256 fingerprint: `563c1e39a597c3fecee20870f067de9d13d81fc21e5f1ed229f2c89d041780af`.

---

### Pha 2: Hiện Thực Hóa Logic Mật Mã Trong `crates/nautilus-rust-harness`

- [x] **Bước 2.1 — Khai báo Crate Thư Viện Chữ Ký Số**:
  - Mở file [`crates/nautilus-rust-harness/Cargo.toml`](file:///D:/harness-flow/crates/nautilus-rust-harness/Cargo.toml).
  - Thêm dependency chuẩn Pure-Rust: `ed25519-dalek`, `sha2`, `pkcs8`.
- [x] **Bước 2.2 — Tích hợp Module Giải Mã Vault & Thẩm Tra Ed25519**:
  - Thêm hàm giải mã ChaCha20 RFC 8439 đọc `D:\vault\vault.enc` lấy `HARNESS_OWNER_PUBLIC_KEY_PIN`.
  - Thêm hàm `resolve_owner_public_key_and_pin()` đọc PEM và kiểm tra SHA-256 fingerprint với PIN.
  - Thêm hàm `resolve_or_create_owner_signature()` nạp private key từ `D:\vault\owner_private_key.pem` và ký Ed25519 hoặc nhận `--signature-hex`.
  - Thêm hàm xác thực chữ ký số 64-byte.
- [x] **Bước 2.3 — Cập nhật Lệnh `--owner-sign` trong `main.rs`**:
  - Thay thế khối code cũ tại dòng `4250-4263`:
    1. Lấy git tree hash hiện tại của branch qua `git rev-parse HEAD^{tree}`.
    2. Sinh canonical payload: `format!("OWNER_APPROVED:{wt_id}:{}:{tree_hash}", card.branch_name)`.
    3. Thực hiện ký (hoặc nhận `--signature-hex`).
    4. Thẩm tra chữ ký số Ed25519 với khóa công khai đã được xác thực PIN.
    5. Ghi nhận chuỗi chữ ký 128-hex vào `card.owner_signature_hash`.
    6. Chuyển `card.lifecycle_state = "OWNER_SIGNED"`.

---

### Pha 3: Viết Unit Tests & Thẩm Định Toàn Diện Bằng Máy

- [x] **Bước 3.1 — Viết Test Suite trong `crates/nautilus-rust-harness/src/main.rs`**:
  - `test_owner_ed25519_sign_and_verify_valid`: Kiểm tra chữ ký thật pass 100%.
  - `test_owner_ed25519_tampered_payload_rejected`: Thay đổi payload bị reject.
  - `test_owner_ed25519_wrong_key_rejected`: Khóa lạ ký bị reject.
  - `test_owner_public_key_pin_mismatch_fails_closed`: Lệch PIN trong Vault lập tức báo lỗi.
  - `test_owner_vault_chacha20_pin_extraction`: Giải mã PIN từ Master Vault `D:\vault\vault.enc` pass 100%.
- [x] **Bước 3.2 — Chạy Kiểm Thử Chặt Chẽ**:
  - `cargo test --manifest-path Cargo.toml` (10/10 tests pass).
  - `cargo clippy --manifest-path Cargo.toml --all-targets -- -D warnings` (0 warnings).

---

### Pha 4: Đóng Gói Binary `NRH-1.2.4`, Auto-Sync & Nghiệm Thu

- [x] **Bước 4.1 — Biên dịch Release Binary**:
  - Đã đóng gói thành công: `D:\harness-flow\bin\releases\NRH-1.2.4\nautilus-rust-harness.exe` (1,502,208 bytes, SHA FNV1a-64: `150138f441f48831`).
  - Đã cập nhật registry SSOT: `D:\harness-flow\harness\config\rust_runtime_registry.json` lên `NRH-1.2.4`.
  - Tự động đồng bộ sang `D:\nautilus-rust-v2` và toàn bộ 7 worktrees (`harness_runtime_lock.json`).
- [x] **Bước 4.2 — Đóng Phiếu Bàn Giao `ESC-004`**:
  - Cập nhật [`docs/traces/HARNESS_INBOX_ESCALATIONS.md`](file:///D:/harness-flow/docs/traces/HARNESS_INBOX_ESCALATIONS.md) sang `RESOLVED_BY_NRH-1.2.4`.
- [x] **Bước 4.3 — Quay Lại Ký Duyệt `WT-3` Tại `D:\nautilus-rust-v2`**:
  - Chạy lệnh ký duyệt thật qua khóa số:
    ```powershell
    cd D:\nautilus-rust-v2
    D:\harness-flow\harness-rust.cmd --owner-sign WT-3 --passphrase "Hongngoc@2029"
    ```
  - Xác nhận `WT-3` được cấp chữ ký số Ed25519 thật (128 ký tự hex: `821ed95d32a6b110e8375733626bd3d9bea7d668e985432a08da374cfbaaefc0a3146c137c52591b6bfc08191412369e27f5336b6cdf407c5082693c38e98008`) và chuyển sang `OWNER_SIGNED`.
  - Đã chạy Pass 2 hoàn tất đóng dấu:
    ```powershell
    D:\harness-flow\harness-rust.cmd --pipeline WT-3
    ```
  - `WT-3` đạt trạng thái `CLOSED_WITH_EVIDENCE`.
