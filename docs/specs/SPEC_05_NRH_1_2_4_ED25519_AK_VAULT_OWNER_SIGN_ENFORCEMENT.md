# ĐẶC TẢ KỸ THUẬT (`SPEC_05`): CƯỠNG CHẾ XÁC THỰC CHỮ KÝ SỐ ED25519 & MỎ NEO MASTER VAULT CHO LỆNH `--owner-sign` TRONG HARNESS OS (`NRH-1.2.4`)

- **Tài liệu**: [`docs/specs/SPEC_05_NRH_1_2_4_ED25519_AK_VAULT_OWNER_SIGN_ENFORCEMENT.md`](file:///D:/harness-flow/docs/specs/SPEC_05_NRH_1_2_4_ED25519_AK_VAULT_OWNER_SIGN_ENFORCEMENT.md)
- **Kế hoạch triển khai**: [`docs/plans/PLAN_07_NRH_1_2_4_ED25519_VAULT_SIGNING_UPGRADE.md`](file:///D:/harness-flow/docs/plans/PLAN_07_NRH_1_2_4_ED25519_VAULT_SIGNING_UPGRADE.md)
- **Phiên bản mục tiêu**: `NRH-1.2.4`
- **Phiên bản hiện tại**: `NRH-1.2.3`
- **Tiêu chuẩn tuân thủ**: DO-178C DAL-A §6.3, NASA JPL Rule 3, Maker – Checker Segregation, RFC 8032 (Ed25519), RFC 8439 (ChaCha20).
- **Mã bàn giao**: `ESC-004` (từ `nautilus-rust-v2 / WT-3`)

---

## 1. Bối Cảnh Kỹ Thuật & Lỗ Hổng Cần Khắc Phục (Root Cause)

### 1.1. Hiện Trạng Của Lệnh `--owner-sign` Tại `NRH-1.2.3`
Trong [`crates/nautilus-rust-harness/src/main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs#L4250-L4263):
```rust
if let Some(wt_id) = get_arg_value(args, "--owner-sign") {
    let mut states = load_or_init_worktree_states(repo_root)?;
    let Some(card) = states.iter_mut().find(|c| c.wt_id == wt_id) else {
        anyhow::bail!("Unknown Worktree ID `{wt_id}`");
    };
    // ⚠️ LỖ HỔNG: Chỉ băm chuỗi tĩnh FNV1a-64, không có chữ ký mật mã thật
    let sig = compute_fnv1a64_hex(format!("OWNER_APPROVED:{wt_id}:{}", card.branch_name).as_bytes());
    card.owner_signature_hash = sig.clone();
    card.lifecycle_state = "OWNER_SIGNED".to_string();
    save_worktree_states(repo_root, &states)?;
    ...
}
```

### 1.2. Hậu Quả Bảo Mật
- Bất kỳ tiến trình nào (kể cả AI Agent đang đóng vai Maker) đều có thể tự động gọi `--owner-sign <WT-X>` và chuyển trạng thái sang `OWNER_SIGNED` mà không cần có sự hiện diện của Owner.
- Phá vỡ nguyên tắc độc lập **Maker – Checker**: Người làm (AI Agent) tự duyệt công việc của chính mình mà không cần khóa riêng của người duyệt (Human Owner).
- Vi phạm tiêu chuẩn hàng không vũ trụ **DO-178C DAL-A §6.3.4** về kiểm soát độc lập và tính toàn vẹn của bằng chứng nghiệm thu.

---

## 2. Kiến Trúc Xác Thực 3 Lớp Bắt Buộc Trong `NRH-1.2.4`

```mermaid
flowchart TD
    subgraph VAULT["🏛️ MASTER VAULT SSOT (D:\\vault\\vault.enc)"]
        PIN_ENTRY["Khóa bí mật: HARNESS_OWNER_PUBLIC_KEY_PIN<br/>Vân tay SHA-256: 563c1e39a597c3fecee20870f067de9d13d81fc21e5f1ed229f2c89d041780af"]
    end

    subgraph KEYS["🔑 KEYSTORE LƯU TRỮ TẬP TRUNG (D:\\vault\\)"]
        PRIV_KEY["Khóa riêng (Private Key):<br/>D:\\vault\\owner_private_key.pem<br/>(Chỉ Owner sở hữu, NTFS Restricted)"]
        PUB_KEY["Khóa công khai (Public Key):<br/>D:\\vault\\owner_public_key.pem<br/>& D:\\harness-flow\\harness\\config\\owner_public_key.pem"]
    end

    subgraph ENGINE["⚙️ ENGINE HARNESS (NRH-1.2.4)"]
        RESOLVE_PUB["1. Đọc Public Key & Tính SHA-256"]
        CHECK_PIN{"2. SHA-256 == HARNESS_OWNER_PUBLIC_KEY_PIN?"}
        BUILD_PAYLOAD["3. Tạo Canonical Payload:<br/>OWNER_APPROVED:{wt}:{branch}:{tree_hash}"]
        SIGN_OR_READ["4. Ký số bằng Private Key (hoặc nhận --signature-hex)"]
        VERIFY_SIG{"5. Verify Ed25519 Signature<br/>với Public Key?"}
        PASS["✅ Chuyển OWNER_SIGNED<br/>Ghi nhận 128-hex Ed25519 Sig"]
        FAIL["🛑 FAIL-CLOSED (REJECT)"]
    end

    PUB_KEY --> RESOLVE_PUB
    VAULT --> CHECK_PIN
    RESOLVE_PUB --> CHECK_PIN
    CHECK_PIN -- "Khớp PIN" --> BUILD_PAYLOAD
    CHECK_PIN -- "Sai PIN" --> FAIL
    PRIV_KEY --> SIGN_OR_READ
    BUILD_PAYLOAD --> SIGN_OR_READ
    SIGN_OR_READ --> VERIFY_SIG
    VERIFY_SIG -- "Hợp lệ" --> PASS
    VERIFY_SIG -- "Sai chữ ký" --> FAIL
```

---

## 3. Đặc Tả Chi Tiết 5 Thành Phần Kỹ Thuật

### 3.1. Phân Giải Khóa Công Khai & Mỏ Neo Tin Cậy (Trust Anchor Resolution)
Thứ tự phân giải Public Key:
1. `D:\vault\owner_public_key.pem`
2. `D:\harness-flow\harness\config\owner_public_key.pem`
3. `C:\Users\daodu\.nautilus\owner_public_key.pem`

**Kiểm định Mỏ neo Vân tay (Fingerprint Pinning)**:
- Đọc `HARNESS_OWNER_PUBLIC_KEY_PIN` từ Master Vault [`D:\vault\vault.enc`](file:///D:/vault/vault.enc) (giải mã bằng ChaCha20 RFC 8439) hoặc biến môi trường `HARNESS_OWNER_PUBLIC_KEY_PIN`.
- Băm `SHA-256(raw_public_key_pem_bytes).to_hex().to_lowercase()`.
- Bắt buộc so khớp chính xác:
  ```
  actual_sha256 == "563c1e39a597c3fecee20870f067de9d13d81fc21e5f1ed229f2c89d041780af"
  ```
- Nếu không khớp hoặc không tìm thấy PIN: **DỪNG NGAY LẬP TỨC (`HALT — [OWNER_TRUST_ANCHOR_MISMATCH]`)**.

### 3.2. Phân Giải Khóa Riêng Của Owner (Private Key Resolution)
Thứ tự phân giải Private Key khi thực hiện lệnh ký:
1. `D:\vault\owner_private_key.pem` (Vị trí chuẩn tập trung)
2. Đường dẫn chỉ định qua cờ `--key-path <path>` hoặc biến `HARNESS_OWNER_PRIVATE_KEY_PATH`
3. Fallback: `C:\Users\daodu\.nautilus\owner_private_key.pem`
4. Chế độ ký Offline: Cho phép truyền trực tiếp chữ ký đã ký sẵn qua cờ `--signature-hex <128_hex_chars>`.

### 3.3. Cấu Trúc Payload Chuẩn Hóa (Canonical Payload)
Payload ký duyệt bắt buộc phải ghim chặt với trạng thái Git hiện tại của Worktree để chống tấn công phát lại (Replay Attack):
```
OWNER_APPROVED:{wt_id}:{branch_name}:{git_tree_hash}
```
Trong đó:
- `{wt_id}`: Mã Worktree (ví dụ `WT-3`).
- `{branch_name}`: Tên nhánh tương ứng (ví dụ `feat/wt3-module-b-strategy`).
- `{git_tree_hash}`: Mã băm trạng thái thư mục Git hiện tại (`git rev-parse HEAD^{tree}`).

### 3.4. Thuật Toán Ký & Thẩm Tra Ed25519 (Pure-Rust RFC 8032)
- Khóa Ed25519: Curve25519, SHA-512.
- Độ dài chữ ký: 64 bytes (128 ký tự hex).
- Khi xác thực:
  ```rust
  let is_valid = verify_ed25519_signature(&public_key_bytes, payload.as_bytes(), &signature_bytes)?;
  if !is_valid {
      anyhow::bail!("🛑 [OWNER_AUTH_REJECTED] Ed25519 signature verification failed! The signature was not produced by the authentic Owner private key.");
  }
  ```

### 3.5. Cập Nhật Sổ Cái Trạng Thái (`worktree_harness_state.json`)
Khi xác thực thành công:
- `card.owner_signature_hash`: Lưu chuỗi **128 ký tự hex** của chữ ký Ed25519 thật (thay cho chuỗi 16 ký tự của FNV1a-64 cũ).
- `card.lifecycle_state`: Chuyển sang `"OWNER_SIGNED"`.
- Cho phép mở khóa các bước tiếp theo: Trạm 6 (`--cicd-verify`) và Trạm 7 (`--complete-seal`).

---

## 4. Kế Hoạch Kiểm Thử Tự Động (Test Matrix)

| Test Case | Mô Tả Kịch Bản | Kết Quả Mong Đợi |
| :--- | :--- | :--- |
| `TC-01` | Ký với Private Key thật khớp với Public Key và đúng Payload | **PASS**: `OWNER_SIGNED`, ghi nhận 128-hex signature |
| `TC-02` | Ký với một Private Key lạ khác (chữ ký không khớp Public Key) | **FAIL-CLOSED**: Báo lỗi `OWNER_AUTH_REJECTED` |
| `TC-03` | Cố tình sửa đổi Public Key (fingerprint lệch với PIN trong Vault) | **FAIL-CLOSED**: Báo lỗi `OWNER_TRUST_ANCHOR_MISMATCH` |
| `TC-04` | Cố tình sửa đổi Payload (thay đổi branch hoặc tree hash sau khi ký) | **FAIL-CLOSED**: Chữ ký không khớp, từ chối nghiệm thu |
| `TC-05` | Ký ở chế độ offline `--signature-hex` | **PASS** nếu chữ ký hex hợp lệ |

---

## 5. Quy Trình Đóng Gói Bản Phát Hành `NRH-1.2.4`

1. Kiểm tra toàn bộ unit tests:
   ```powershell
   cargo test --manifest-path D:\harness-flow\Cargo.toml
   ```
2. Đóng gói binary release:
   ```powershell
   cargo run --manifest-path D:\harness-flow\Cargo.toml --bin nautilus-rust-harness -- --repo-root D:\harness-flow --build-release-binary
   ```
3. Xác nhận binary mới:
   - File nhị phân: `D:\harness-flow\bin\releases\NRH-1.2.4\nautilus-rust-harness.exe`
   - Registry SSOT: `D:\harness-flow\harness\config\rust_runtime_registry.json` cập nhật `active_version: "NRH-1.2.4"`
   - Tự động đồng bộ sang `D:\nautilus-rust-v2`.
