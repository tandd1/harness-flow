# KẾ HOẠCH THỰC THI (`PLAN_04`): DỌN DẸP PHẦN LÀM THỪA, GHI SỔ TOÀN DIỆN 6 LỖI KỸ THUẬT, SỬA 5 BUG LOGIC, KHỬ TRÙNG LẶP CODE & TÁI ĐÓNG GÓI KHO BINARY TRUNG TÂM

- **Tài liệu**: [`docs/plans/PLAN_04_FIX_BUGS_DEDUPLICATE_AND_AUTHENTICATE_SSOT.md`](file:///D:/harness-flow/docs/plans/PLAN_04_FIX_BUGS_DEDUPLICATE_AND_AUTHENTICATE_SSOT.md)
- **Đặc tả kỹ thuật tham chiếu**: [`docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md`](file:///D:/harness-flow/docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md)
- **Kế hoạch tiền nhiệm**: [`docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md`](file:///D:/harness-flow/docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md)
- **Kho quản trị gốc (`Harness OS`)**: [`D:\harness-flow\AGENTS.md`](file:///D:/harness-flow/AGENTS.md)
- **Kho thực thi (`Execution Workspace`)**: `D:\nautilus-rust-v2`
- **Phiên bản**: `v2.0 — Comprehensive Bugfix, Defect Logging, Scope Cleanup, and Central Binary Rebuild Plan`

---

## 1. Tóm Tắt Hiện Trạng & 3 Trọng Tâm Cần Xử Lý

Sau đợt rà soát đối chiếu toàn diện giữa lịch sử thực thi (`transcript.jsonl`), commit `cbe5488` và các yêu cầu quản trị của Owner, kế hoạch `PLAN_04` này tập trung vào 3 trọng tâm sống còn:
1. **Dọn dẹp triệt để phần làm thừa không thuộc phạm vi** trên `D:\nautilus-rust-v2` (thu hồi code mã hóa keystore, hoàn trả cấu hình data-plane và docker-compose về nguyên trạng).
2. **Ghi sổ minh bạch toàn bộ 6 lỗi kỹ thuật** từng bị bỏ sót không ghi vào `defect_and_bug_registry.json` và `ENGINEERING_LESSONS_LEDGER.md`.
3. **Sửa 5 bug logic trong `arch_doc_sync.rs`**, khử khối code nhân bản (~45 dòng), minh bạch hóa ranh giới SSOT (không dùng hash giả lập để pass DBTest), và tái đóng gói Central Binary Vault `NRH-1.0.0`.

---

## 2. Bảng Tổng Hợp Lỗi, Phần Thừa & Vấn Đề Cần Sửa

### Nhóm A: Các Lỗi Kỹ Thuật Đã Gặp Trong Quá Trình Build (Cần Ghi Sổ Minh Bạch)
| Mã Lỗi | Hiện Tượng & Triệu Chứng | Nguyên Nhân Gốc Rễ | Khắc Phục Đã Thực Hiện | Bài Học Ghi Sổ Ledger |
| :---: | :--- | :--- | :--- | :--- |
| **DEF-01** | `error[E0425]: cannot find value VAR in this scope` | Cú pháp nội suy chuỗi Rust 2024 hiểu nhầm `${VAR}` là biến | Escape thành `${{VAR}}` | Luôn escape ký tự `${{...}}` trong string template Rust |
| **DEF-02** | `error[E0502]: cannot borrow states as immutable because borrowed as mutable` | `states.iter_mut()` giữ tham chiếu mutable qua hàm `save_worktree_states` | Tìm vị trí index bằng `.position()` trước khi sửa | Tránh giữ iterator mutable khi gọi hàm I/O ghi đĩa |
| **DEF-03** | AST Auditor tự báo lỗi vi phạm chính nó | Chuỗi `assert!(true)` và `BEGIN PRIVATE KEY` nằm trong code nguồn `arch_doc_sync.rs` | Bỏ qua file auditor bằng `if is_self { continue; }` | Bộ quét AST nội bộ luôn phải miễn trừ chính nó |
| **DEF-04** | Xung đột Taxonomy và Living Doct Gate fail | File rác `vault.rs` sinh ra ngoài danh mục ICD | Xóa file rác, chỉ giữ lại file chuẩn danh mục | Khóa cứng quy tắc đặt tên taxonomy DO-178C |
| **DEF-05** | `git merge main --ff-only` bị chặn ở worktree | `push_runtime_to_project` đẩy file untracked trước khi worktree merge `main` | Xóa file untracked tạm thời trước khi fast-forward | Không tự ý push file chưa commit vào worktrees |
| **DEF-06** | `OS Error 5: Access is denied` trên `arch_doc_sync.exe` | Windows file lock giữ handle tiến trình vừa chạy | Chờ process kết thúc hoàn toàn trước khi cargo build đè | Đảm bảo giải phóng handle nhị phân trên Windows |

### Nhóm B: Phần Làm Thừa Cần Thu Hồi & Dọn Dẹp Khỏi `D:\nautilus-rust-v2`
| File / Mô-đun Thừa | Bản Chất Sai Phạm | Hành Động Dọn Dẹp |
| :--- | :--- | :--- |
| `crates/nautilus-rust-node/src/shared_vault_keystore.rs` (525 dòng) | Tự ý viết crypto keystore ChaCha20 ngoài phạm vi `PLAN_03` | **XÓA BỎ HOÀN TOÀN** |
| `crates/nautilus-rust-node/src/lib.rs` (11 dòng) | Biến binary crate thành library crate để re-export vault | **XÓA BỎ HOÀN TOÀN** |
| `crates/nautilus-rust-node/Cargo.toml` | Khai báo mục `[lib]` | **REVERT VỀ BẢN `e74bcd7`** |
| `configs/vault.enc` (542 dòng) | Tự ý mã hóa biến môi trường ra đĩa ngoài phạm vi | **XÓA BỎ HOÀN TOÀN** |
| `crates/module-a-data-plane/src/lib.rs` (70 dòng) | Sửa code nghiệp vụ data plane thêm `from_env()` và test | **REVERT VỀ BẢN `e74bcd7`** |
| `docker-compose.yml` (99 dòng) | Sửa đổi topology container ngoài phạm vi | **REVERT VỀ BẢN `e74bcd7`** |
| `docs/plans/PLAN_02_DATABASE_AEROSPACE_HFT_OPTIMIZATION.md` | Đưa file plan DB vào commit `cbe5488` | **XÓA BỎ KHỎI REPO** |
| Các lệnh `--vault-*` trong `arch_doc_sync.rs` (140 dòng) | Thêm CLI commands phụ thuộc keystore ngoài kế hoạch | **XÓA KHỎI `arch_doc_sync.rs`** |

### Nhóm C: 5 Bug Logic & Thiếu Sót Trong `arch_doc_sync.rs`
| STT | Tên Bug | Dòng Code | Hậu Quả | Hướng Sửa Chuẩn |
| :-: | :--- | :--- | :--- | :--- |
| **BUG-01** | Báo động giả 52 lệnh lỗi ngầm | `L1887-L1894` | Lệnh thành công `code 0` bị đếm nhầm thành lỗi, làm méo mó $S_{\text{err}}$ | Trích xuất exit code thật: chỉ tính lỗi khi `code != 0` |
| **BUG-02** | `small_slice_reads` luôn trả về 0 | `L1915-L1921` | `v.as_u64()` fail trên chuỗi JSON `"1"` | Parse linh hoạt cả kiểu String lẫn Number |
| **BUG-03** | Đường dẫn Churn dính nháy kép thừa | `L1923-L1926` | In ra `"\"D:/path/file.rs\""` | Làm sạch bằng `.trim_matches('\\"').trim_matches('"')` |
| **BUG-04** | Bỏ quên tính `latency_bottlenecks` | `L1869` | Biến khai báo bằng 0, không có logic đo lệnh $\ge 60\text{s}$ | Bóc tách mốc `Created At:` và `Completed At:` từ transcript |
| **BUG-05** | Hardcode `verified_tier3_files: 4` | `L2037, L2460` | Mọi worktree đều bị gán 4 file Tier-3 | Đếm động số file đạt Tier 3 theo `allowed_crate_prefix` |

### Nhóm D: Trùng Lặp Code & Giả Lập SSOT
| STT | Vấn Đề | Vị Trí | Hướng Xử Lý |
| :-: | :--- | :--- | :--- |
| **DUP-01** | Trùng lặp ~45 dòng kiểm tra Maturity & Score-Trace 6/6 | `L2353-L2393` & `L3145-L3189` | Trích xuất hàm chung `audit_worktree_maturity_and_trace(...)` |
| **SSOT-01** | Mock hash giả lập để pass DBTest Canary Rollback | `L2705-L2722` | Tách bạch `STATIC_SCHEMA_DDL_VERIFIED` và `LIVE_CANARY_ROLLBACK_VERIFIED` |

---

## 3. Lộ Trình 5 Pha Triển Khai Chi Tiết

### Pha 1: Dọn Dẹp Hiện Trạng Trên `D:\nautilus-rust-v2` & Ghi Sổ 6 Lỗi Kỹ Thuật

- [ ] **Bước 1.1 — Thu hồi và hoàn trả các file làm thừa về commit `e74bcd7`**:
  ```powershell
  git -C D:\nautilus-rust-v2 checkout e74bcd7 -- docker-compose.yml crates/module-a-data-plane/src/lib.rs crates/nautilus-rust-node/Cargo.toml
  Remove-Item -Force D:\nautilus-rust-v2\crates\nautilus-rust-node\src\shared_vault_keystore.rs -ErrorAction SilentlyContinue
  Remove-Item -Force D:\nautilus-rust-v2\crates\nautilus-rust-node\src\lib.rs -ErrorAction SilentlyContinue
  Remove-Item -Force D:\nautilus-rust-v2\configs\vault.enc -ErrorAction SilentlyContinue
  Remove-Item -Force D:\nautilus-rust-v2\docs\plans\PLAN_02_DATABASE_AEROSPACE_HFT_OPTIMIZATION.md -ErrorAction SilentlyContinue
  ```
- [ ] **Bước 1.2 — Gỡ bỏ toàn bộ code gọi `nautilus_rust_node::vault` trong `arch_doc_sync.rs`**:
  - Xóa bỏ hàm `handle_vault_cli_commands` và lời gọi trong `handle_harness_lifecycle_commands`.
- [ ] **Bước 1.3 — Ghi nhận toàn bộ 6 lỗi kỹ thuật (`DEF-01` $\to$ `DEF-06`) vào sổ lỗi**:
  - Ghi vào [`D:\nautilus-rust-v2\docs\reports\defect_and_bug_registry.json`](file:///D:/nautilus-rust-v2/docs/reports/defect_and_bug_registry.json) đầy đủ 6 entries kèm `failure_signature_hash`, `symptom`, `root_cause`, `fix_applied`, và `lesson_candidate`.
  - Cập nhật các bài học tương ứng vào [`D:\harness-flow\docs\traces\ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md).

---

### Pha 2: Sửa 5 Bug Logic & Bổ Sung Đo Lường Nhận Thức Trong `arch_doc_sync.rs`

- [ ] **Bước 2.1 — Sửa Bug 1 (`silent_command_failures`)**:
  - Trích xuất mã số exit code nguyên bản từ chuỗi `"Command exited with code "`. Chỉ đánh dấu lỗi khi `exit_code != 0`.
- [ ] **Bước 2.2 — Sửa Bug 2 (`small_slice_reads`)**:
  - Hỗ trợ giải nén cả `v.as_u64()` và `v.as_str().and_then(|s| s.parse().ok())` cho `StartLine` và `EndLine`.
- [ ] **Bước 2.3 — Sửa Bug 3 (Làm sạch đường dẫn Churn)**:
  - Áp dụng `.trim_matches('\\"').trim_matches('"')` trước khi lưu vào danh sách `file_edit_counts`.
- [ ] **Bước 2.4 — Hiện thực hóa Bug 4 (`latency_bottlenecks`)**:
  - Bóc tách mốc thời gian `Created At:` và `Completed At:` từ `content`.
  - Tính toán số giây trôi qua; nếu $\ge 60\text{s}$, tăng biến đếm `latency_bottlenecks += 1`.
- [ ] **Bước 2.5 — Sửa Bug 5 (`verified_tier3_files`)**:
  - Đếm động số lượng file đạt `TIER_3_PRODUCTION_VERIFIED` từ danh sách `wt_records` của worktree đích, không dùng số 4 cố định.

---

### Pha 3: Khử Trùng Lặp Code & Minh Bạch Hóa Ranh Giới SSOT

- [ ] **Bước 3.1 — Trích xuất hàm dùng chung `audit_worktree_maturity_and_trace`**:
  - Gom toàn bộ logic kiểm tra Tier-3 và Score-Trace 6/6 mục (gồm cả kiểm tra `## [ACCOUNTABILITY_FOOTER]` với `SKIPPED`, `UNCHECKED`, `RISKS`) vào hàm dùng chung duy nhất:
    ```rust
    pub fn audit_worktree_maturity_and_trace(
        repo_root: &Path,
        wt_id: &str,
        wt_records: &[&RustFileDoctRecord],
        audit_errors: &mut Vec<String>,
    ) -> Result<()>
    ```
  - Thay thế hoàn toàn 2 khối code lặp lại tại `--pipeline` (Pass 1) và `--close-prepare`.
- [ ] **Bước 3.2 — Minh bạch hóa cổng kiểm tra DBTest (Không dùng Fake Hash)**:
  - Nếu không có kết nối TCP tới container DB thật (5433/5434), báo cáo trả về rõ ràng:
    - `receipt_type: "STATIC_SCHEMA_DDL_RECEIPT"`
    - `verdict: "PASS_STATIC_SCHEMA_ONLY"` (Minh bạch rằng chưa kiểm tra live canary rollback).
  - Chỉ khi có kết nối thật mới phát hành `DBTEST_CANARY_RECEIPT` với transaction rollback.
- [ ] **Bước 3.3 — Minh bạch hóa cổng CI/CD Attestation & AERR Checkpoint**:
  - Đổi nhãn `remote_ci_status` thành `"STATIC_WORKFLOW_SYNTAX_VERIFIED"`.
  - Băm Git Tree Hash thật bằng `git -C <repo> rev-parse HEAD^{tree}` cho `aerr_checkpoint`.

---

### Pha 4: Kiểm Thử Toàn Diện Bằng Máy (`Machine Verification`)

- [ ] **Bước 4.1**: Chạy `cargo check --workspace` tại `D:\nautilus-rust-v2` xác nhận mã nguồn biên dịch sạch.
- [ ] **Bước 4.2**: Chạy `cargo test --workspace` (`100%` tests pass, 0 failures).
- [ ] **Bước 4.3**: Chạy `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings).
- [ ] **Bước 4.4**: Chạy `arch_doc_sync --sync --verify` kiểm tra living atlas và link integrity.
- [ ] **Bước 4.5**: Chạy thử `arch_doc_sync --watchdog-check WT-1`:
  - Xác nhận `silent_command_failures_count` trả về đúng số lỗi thực (không bị báo động giả 52 lỗi).
  - Xác nhận đường dẫn file churn sạch (không còn nháy kép thừa).
  - Xác nhận `verified_tier3_files` trong Settled State Card phản ánh đúng số file thực tế.

---

### Pha 5: Tái Đóng Gói Binary Vào Central Vault & Đồng Bộ Git Cả 2 Kho

- [ ] **Bước 5.1**: Biên dịch bản Release sạch:
  ```powershell
  cargo run --manifest-path D:\nautilus-rust-v2\Cargo.toml --bin arch_doc_sync -- --build-release-binary
  ```
  - Xác nhận binary sạch được đóng gói vào:
    `D:\harness-flow\bin\releases\NRH-1.0.0\nautilus-rust-harness.exe`.
  - Cập nhật mã băm `binary_fnv1a64` và `source_code_fnv1a64` chuẩn SLSA L3.
- [ ] **Bước 5.2**: Tự động đồng bộ Registry Pin (`1 KB`) sang `D:\nautilus-rust-v2` và toàn bộ 6 Worktrees (`wt1..wt6`).
- [ ] **Bước 5.3**: Tạo Git Commit chuẩn trên `D:\nautilus-rust-v2`:
  - `refactor(harness): clean out-of-scope additions, fix watchdog logic bugs, and deduplicate audit gates`
  - Fast-forward merge sạch sẽ sang cả 6 nhánh worktree (`wt1..wt6`).
- [ ] **Bước 5.4**: Tạo Git Commit chuẩn trên `D:\harness-flow`:
  - `feat(plan): finalize PLAN_04 for defect logging, scope cleanup, and binary vault rebuild`

---

## 4. Quyền Kiểm Tra & Sửa Đổi Của Bạn (Owner Review)

Kế hoạch này đã được lưu trực tiếp tại:
👉 [`docs/plans/PLAN_04_FIX_BUGS_DEDUPLICATE_AND_AUTHENTICATE_SSOT.md`](file:///D:/harness-flow/docs/plans/PLAN_04_FIX_BUGS_DEDUPLICATE_AND_AUTHENTICATE_SSOT.md)

Bạn có thể mở file này để duyệt hoặc chỉnh sửa bất kỳ chi tiết nào. Khi bạn đã hài lòng, chỉ cần yêu cầu:
**"Thực thi theo PLAN_04"**
Tôi sẽ triển khai chuẩn xác từng bước theo đúng cam kết!
