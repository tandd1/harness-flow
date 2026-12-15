---
wt_id: WT-55
risk_lane: high_risk
target_files:
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/vault_crypto.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - .agents/hooks/pre_tool_guard.ps1
  - crates/nautilus-rust-harness/templates/c3_adversarial_prompt.md
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/specs/SPEC_WT55_TAMPER_PROOF_CROSS_MODEL_C3_EVALUATOR.md
  - docs/plans/PLAN_WT55_TAMPER_PROOF_CROSS_MODEL_C3_EVALUATOR.md
  - docs/traces/TRACE_WT55.md
---

# SPEC_WT55 — Tamper-Proof Cross-Model Adversarial C3 Evaluator & `ReviewerAttestationReceiptV2` (`GAP-H1`, `RC-0C`, Owner Q1=A)

- **Kế hoạch triển khai 1:1**: [`PLAN_WT55_TAMPER_PROOF_CROSS_MODEL_C3_EVALUATOR.md`](../plans/PLAN_WT55_TAMPER_PROOF_CROSS_MODEL_C3_EVALUATOR.md)
- **Báo cáo nguyên nhân gốc**: [`REPORT_HARNESS_V1_ROOT_CAUSE_AUDIT.md`](../reports/REPORT_HARNESS_V1_ROOT_CAUSE_AUDIT.md)
- **Chuỗi Micro-WT**: `2/4` trên `D:\harness-flow` (mở sau khi `WT-54` seal lên `main` tại `66cd4aa`).
- **Quyết định Owner đã chốt (`Q1 = A`, Red Line #2 `G1`, khóa SSOT `G1..G12`)**:
  - Hỗ trợ đa provider (`claude.exe` / `codex.exe` / `agy.exe`), mặc định chọn **khác họ model với Maker**, fallback sang `agy` fresh-context `pro`.
  - Owner phê duyệt nâng cấp **input fixture** của 2 test sẵn có (`quality_audit.rs:2876-2970` và `tests/lifecycle_e2e_test.rs:475-522`, kèm temp `.vault.key` trong `TempGitWorktreeFixture::create`) lên `ReviewerAttestationReceiptV2` ký HMAC, giữ nguyên **100%** các assertion gốc (`G1`).

---

## 1. Yêu Cầu Theo Cú Pháp EARS (`R1 .. R6`)

### R1 — CLI Runner Độc Lập `--run-c3-review <WT-X>` & Clean Context Isolation (`c3_evaluator.rs`, `lifecycle.rs`)
- **WHEN** chạy `harness-rust.cmd --run-c3-review <WT-X> [--provider auto|claude|codex|agy-pro] [--maker-model <name>] [--output <path>]`:
  - Dispatch thông qua `lifecycle::try_handle_fast_cli_command` (`main.rs` giữ nguyên thin shell `<= 450` prod lines, `G11`).
  - Runner PHẢI đóng gói **Clean Context Bundle** (`<= 120 KB`, cắt theo thứ tự ưu tiên `.rs` > `.sql` > `.json`/`.toml` và cảnh báo nếu bị cắt) chỉ gồm:
    1. `SPEC_WT<X>_*.md` và `task_contract.json` (`behavioral_acs`, `allowed_paths`)
    2. `git diff <base>...HEAD` (toàn bộ diff thực tế)
    3. Các file SSOT liên quan trực tiếp đến diff tồn tại trong repo (`configs/gates/harness_invariants.json`, `configs/`, `sql/`, `harness/config/rust_runtime_registry.json`, và `crates/common-icd/` khi chạy trên `nautilus-rust-v2`)
    4. Tóm tắt kết quả máy Layer 1–4 hiện có (và mutation report từ `WT-56` khi tồn tại).
  - Runner **TUYỆT ĐỐI KHÔNG** đính kèm `transcript.jsonl`, lịch sử chat, hoặc lời biện minh của Maker (`0` byte từ `transcript.jsonl`).
  - **G6 (Windows 32 KB `CreateProcess` Limit)**: Toàn bộ prompt + Clean Context Bundle PHẢI truyền cho subprocess provider qua **piped `stdin`** (cấm truyền qua CLI argument), có 2 luồng nền đọc `stdout`/`stderr` chống pipe deadlock và timeout cứng `180s`:
    - `claude`: `claude -p --output-format json --permission-mode plan`
    - `codex`: `codex exec -s read-only -`
    - `agy-pro`: `agy --mode plan --output-format json -p "..."` (đọc Clean Context Bundle đã khóa tamper tại `.harness/c3_bundle_<wt_slug>.md`, tùy chọn `HARNESS_C3_AGY_MODEL`)
  - Khi `--provider auto`:
    - **IF** Maker là họ Gemini/Antigravity $\to$ ưu tiên `claude` $\to$ `codex` $\to$ fallback `agy-pro`.
    - **IF** Maker là họ Claude $\to$ ưu tiên `codex` $\to$ `agy-pro`.
    - **IF** Maker là họ OpenAI/Codex $\to$ ưu tiên `claude` $\to$ `agy-pro`.
  - Runner PHẢI lưu raw output phiên review vào `.harness/c3_transcript_<wt_slug>.log`, tính `reviewer_transcript_sha256 = SHA-256(raw_log)`, và ghi 1 dòng append-only vào `.harness/c3_rounds_<wt_slug>.jsonl` (`round`, `verdict`, `reviewed_head_sha`, `p0_p1_count`, `p2_count`, `known_debt_count`, `transcript_sha256`, `issued_at_utc`) làm cầu nối SSOT cho `WT-57` (`G9`).

### R2 — Schema `ReviewerAttestationReceiptV2` Bất Khả Giả Mạo (`c3_evaluator.rs`, `vault_crypto.rs`)
- **UBIQUITOUS** (`G2`, `G9`): Đặt `ReviewerAttestationReceiptV2`, `AdversarialRubricChecks`, `RubricAxisCheck`, `AdversarialFinding`, `ReviewerVerdict`, và toàn bộ logic validate V2 trong `crates/nautilus-rust-harness/src/c3_evaluator.rs` để giữ `quality_audit.rs` dưới trần `T7 <= 2,500` dòng production (hiện `2,486/2,500`).
- Struct `ReviewerAttestationReceiptV2` PHẢI gắn `#[serde(deny_unknown_fields)]` gồm đủ các trường bắt buộc:
  - `schema_version` (`"2.0.0"`), `receipt_type` (`"REVIEWER_ATTESTATION_RECEIPT_V2"`), `wt_id`, `reviewed_head_sha`, `reviewed_tree_sha`
  - `maker_model`, `maker_conversation_id`, `reviewer_role` (`"C3_ARBITER"`), `reviewer_model`, `reviewer_provider`, `reviewer_session_id`, `reviewer_transcript_sha256`, `cross_model_family: bool`
  - `rubric_checks: AdversarialRubricChecks` (6 trục cố định: `ssot_cross_layer_parity`, `zero_synthetic_and_fallback_audit`, `fail_closed_and_auth_boundary`, `wiring_and_reachability`, `test_non_tautology_and_edge_cases`, `spec_and_scope_fidelity` — mỗi trục gồm `status: "PASS" | "FAIL"` và `citations: Vec<String>` chứa `file:line`)
  - `paths_checked: Vec<String>` (phải phủ **100%** mọi file `.rs`/`.sql`/`.json`/`.toml` ngoài `docs/` xuất hiện trong `git diff <base>...<reviewed_head_sha>`)
  - `p0_p1_findings: Vec<AdversarialFinding>` (bắt buộc rỗng mới được `APPROVED`)
  - `p2_deferred_backlog: Vec<AdversarialFinding>` (không chặn merge)
  - `known_debt_candidates: Vec<AdversarialFinding>` (nợ cũ ngoài diff, tách khỏi đánh giá WT theo `RC-0C` và làm đầu vào cho `harness.known_tech_debt` ở `WT-57`)
  - `verdict: ReviewerVerdict` (`Approved` / `"APPROVED"` | `RejectedP0P1` / `"REJECTED_P0_P1"`, khớp `SPEC_WT56:68`)
  - `issued_at_utc`, `harness_hmac_sha256`.
- **WHEN** `c3_evaluator.rs` xuất receipt (`G7`): PHẢI tái sử dụng trực tiếp hàm pure-Rust `hkdf_sha256_derive_32`, `compute_hmac_sha256`, `constant_time_eq` trong `vault_crypto.rs` (`0` crate ngoài mới) qua 2 hàm công khai nhận `vault_root: &Path`:
  - `sign_c3_attestation_payload(canonical_json: &[u8], vault_root: &Path) -> Result<String>`
  - `verify_c3_attestation_payload(canonical_json: &[u8], expected_hex: &str, vault_root: &Path) -> Result<bool>`
  - Dùng HKDF domain `"harness-c3-attestation-v2"` dẫn xuất từ `load_v2_secret_material(vault_root)` (`D:\vault\.vault.key` hoặc `HARNESS_VAULT_ROOT` / `HARNESS_VAULT_KEY` cho Linux CI & test cô lập).

### R3 — Hardening `audit_reviewer_attestation_gate` (`quality_audit.rs`, `c3_evaluator.rs`)
- **WHEN** `audit_reviewer_attestation_gate` xác minh receipt:
  - PHẢI **xóa vĩnh viễn** fallback đọc `main_root/docs/reports/...` (`quality_audit.rs:178-181`): chỉ chấp nhận receipt nằm đúng trong `target_git_dir/docs/reports/reviewer_attestation_<wt_slug>.json`.
  - **IF** receipt là bản V1 lịch sử (`receipt_type == "REVIEWER_ATTESTATION_RECEIPT"`): chỉ chấp nhận **khi và chỉ khi** `wt_id` đã có trạng thái `CLOSED_WITH_EVIDENCE` trong DB/StateStore (phủ `WT-0..54`, `G5`); truy vấn read-only không được tạo mới file state trên đĩa, và fail-closed từ chối V1 nếu DB không khả dụng. Tuyệt đối không truy vấn DB khi xác minh V2.
  - **IF** bất kỳ điều kiện nào sau đây sai đối với V2 $\to$ **BLOCKED**:
    1. Chữ ký `harness_hmac_sha256` không khớp (`C3_HMAC_INVALID_OR_FORGED`).
    2. `reviewer_session_id` rỗng, hoặc `reviewer_session_id == maker_conversation_id`, hoặc `reviewer_transcript_sha256` không phải chuỗi hex 64 ký tự (`C3_NOT_FRESH_CONTEXT`).
    3. `reviewed_head_sha` không khớp `HEAD` hiện tại (hoặc không phải `commit_delta == 1` chỉ thêm đúng file receipt), HOẶC `reviewed_tree_sha` không khớp `git rev-parse <reviewed_head_sha>^{tree}` (`G4`, `REVIEWER_ATTESTATION_STALE_HEAD`).
    4. `paths_checked` thiếu bất kỳ file `.rs`/`.sql`/`.json`/`.toml` nào trong diff (`C3_INCOMPLETE_DIFF_COVERAGE`).
    5. Bất kỳ trục nào trong 6 trục `rubric_checks` mang trạng thái != `PASS` hoặc thiếu citation có dạng `path:line` (`C3_RUBRIC_AXIS_FAILED`).
    6. `!p0_p1_findings.is_empty()` hoặc `verdict != ReviewerVerdict::Approved` (`C3_VERDICT_REJECTED`).

### R4 — Prompt Đối Kháng 6 Trục & Chính Sách Chống Sycophancy (`crates/nautilus-rust-harness/templates/c3_adversarial_prompt.md`)
- **UBIQUITOUS**: Prompt mẫu `crates/nautilus-rust-harness/templates/c3_adversarial_prompt.md` PHẢI được nhúng trực tiếp vào binary bằng `include_str!("../templates/c3_adversarial_prompt.md")` (để binary `nautilus-rust-harness` chạy độc lập trên mọi project con như `D:\nautilus-rust-v2` vốn không có thư mục `harness/`, vẫn cho phép override tùy chọn nếu repo có `harness/templates/c3_adversarial_prompt.md`) và PHẢI:
  - Đặt giả định đối kháng: *"Giả định diff này ĐANG CÓ BUG hoặc LỆCH SSOT. Mọi kết luận PASS hay FAIL đều bắt buộc kèm `file:line`."*
  - Ép đầu ra JSON thuần khớp `C3RawEvaluationOutput` (chỉ kiểm trong phạm vi **In-WT Diff + Affected Callers**).
  - Quy định phân loại cứng:
    - **`P0`**: Fail-open, mất an toàn tài chính/auth, corrupt dữ liệu, deadlock, leak secret.
    - **`P1`**: Sai `SPEC`, lệch SSOT giữa các miền, synthetic fallback, code chưa nối dây, wrapper song song (`RC-0A`), test giả.
    - **`P2`**: Style, đặt tên, refactor ngoài `SPEC` $\to$ đưa vào `p2_deferred_backlog`, **cấm** chuyển thành `REJECTED_P0_P1`.
    - **Nợ cũ ngoài diff**: Đưa vào `known_debt_candidates` (không đánh rớt WT hiện tại).

### R5 — Vá Bug Fail-Open `c3_verified`, Cập Nhật `last_verify_receipt.json` & Khóa Hook `.harness/` (`lifecycle.rs`, `pre_tool_guard.ps1`)
- **G3 (Vá Bug Fail-Open `WT-54`)**: Tại `lifecycle.rs:1161-1163` và `1884-1885`, thay denylist (`!contains("BLOCKED")...`) bằng allowlist nghiêm ngặt: `rev_errs.is_empty() && (status.starts_with("VERIFIED") || status == "NOT_REQUIRED")`.
- **G8 (`Stop` Receipt & Hook Tamper Lock)**:
  - **WHEN** `--run-c3-review <WT-X>` hoàn tất với `verdict == Approved`: cập nhật `c3_verified = true` trong `.harness/last_verify_receipt.json` cho đúng `tree_digest` hiện tại, giữ nguyên `overall_verdict` đã tồn tại nếu `tree_digest` khớp (nếu chưa có biên lai trước đó thì ghi `"C3_VERIFIED_PENDING_AUDIT"`, **tuyệt đối không** tự giả mạo `"ACCEPTED"`).
  - Trong `.agents/hooks/pre_tool_guard.ps1`: (a) bổ sung luật chặn Maker dùng `run_command` hoặc file-mutation tool ghi đè `.harness/c3_transcript_*.log`, `.harness/c3_rounds_*.jsonl`, và `.harness/last_verify_receipt.json`; (b) sửa tận gốc lỗi `Resolve-RootAndContract` (`pre_tool_guard.ps1:359`) chỉ chấp nhận `task_contract.json` nằm tại Git/Worktree root (`.git` tồn tại, thư mục `.worktrees/<wt>`, hoặc `$boundRoot`), không nhận nhầm file template như `harness/templates/task_contract.json` trên mọi project dùng Harness Flow.

### R6 — Đồng Bộ Living Architecture & High-Risk Registry (`semantic_gates.rs`, `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`)
- **G11**: Bổ sung `"crates/nautilus-rust-harness/src/c3_evaluator.rs"` vào `core_harness_files` tại `semantic_gates.rs:47-59` và bổ sung `c3_evaluator.rs` vào sơ đồ + bảng phân hệ của `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`.
- `c3_evaluator.rs` PHẢI gắn đủ 8 thẻ `@doct` (`@module: NAUTILUS_RUST_NODE`, `@pillar: P5_SECURITY_RISK_AND_CAPABILITY_BOUNDARIES`), `///` cho mọi `pub`, `0` từ khóa cấm (`TODO`/`FIXME`/`STUB`/`PLACEHOLDER`), `>= 45` executable lines, `>= 1` safety guard và `@q4_test` có `>= 2` asserts để đạt `TIER_3_PRODUCTION_VERIFIED`.

---

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS] (5 Trục Khóa Mờ Nhạt — Đã Chốt)

| Trục | Khai Báo Cố Định | Trạng Thái |
| :--- | :--- | :---: |
| **1. Origin** | Quyết định Owner `Q1 = A`, Red Line #2 (`G1`), và khóa SSOT `G1..G12`; đã xác minh `claude.exe` (`2.1.145`), `codex.exe` (`0.177.4`), `agy.exe` (`1.5.31`) tồn tại trên máy; tái sử dụng hàm HKDF/HMAC pure-Rust trong `vault_crypto.rs` (`WT-49`/`WT-53`, `0` crate mới). | `RESOLVED` |
| **2. Units & Bounds** | Timeout subprocess C3 = `180s`; kích thước Clean Context Bundle trần `<= 120 KB` truyền qua piped `stdin` (`G6`, tránh giới hạn `32 KB` `CreateProcess` trên Windows); `quality_audit.rs` giữ nghiêm ngặt `<= 2,500` dòng production (`G2`, `T7`). | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Nếu provider ưu tiên (`claude`/`codex`) lỗi auth hoặc timeout $\to$ ghi rõ log `provider_fallback_reason` và thử provider tiếp theo; nếu tất cả provider thất bại $\to$ fail-closed `C3_RUNNER_UNAVAILABLE`, **tuyệt đối không** cho phép Maker tự viết file JSON thay thế; DB offline khi đọc V1 $\to$ fail-closed từ chối V1 (`G5`). | `RESOLVED` |
| **4. Auth / Risk Boundary** | Khóa HMAC dẫn xuất từ `vault_root/.vault.key` (hoặc `HARNESS_VAULT_KEY` trong môi trường test/CI) qua HKDF domain `"harness-c3-attestation-v2"`; không bao giờ in khóa ra stdout/stderr/log; `PreToolUse` chặn Maker sửa `reviewer_attestation_*.json`, `.harness/c3_transcript_*.log`, `.harness/c3_rounds_*.jsonl`, `.harness/last_verify_receipt.json` (`G8`). | `RESOLVED` |
| **5. Cross-Domain Impact** | Giới hạn 13 file trong `D:\harness-flow` (`<= 15` Atomic Scope); giữ tương thích legacy V1 chỉ cho `WT-0..54` đã `CLOSED_WITH_EVIDENCE` (`G5`); nâng cấp fixture 2 test sẵn có theo phê duyệt Red Line #2 (`G1`); xuất `ReviewerVerdict` cho `WT-56` & `.harness/c3_rounds_<wt>.jsonl` cho `WT-57` (`G9`); bootstrap đóng `WT-55` dưới `NRH-1.5.10` theo `G10` (dogfood V2 xuất ra `.harness/c3_v2_dogfood_wt55.json`). | `RESOLVED` |

---

## 3. Tiêu Chí Nghiệm Thu (`Acceptance Criteria`)

1. **AC-WT55-01 (`AC-V2-02`)**: Maker tự viết file `reviewer_attestation_wt99.json` đúng format V2 nhưng sai/thiếu `harness_hmac_sha256` $\to$ `audit_reviewer_attestation_gate` trả **BLOCKED (`C3_HMAC_INVALID_OR_FORGED`)**.
2. **AC-WT55-02**: Receipt thiếu 1 file `.rs` trong `paths_checked` so với diff thật, hoặc có `reviewer_session_id == maker_conversation_id`, hoặc `reviewed_tree_sha` lệch `git rev-parse <reviewed_head_sha>^{tree}` $\to$ **BLOCKED**; đồng thời `c3_verified` trả `false` cho `"INVALID"` và `"STALE_HEAD"` (`G3`).
3. **AC-WT55-03 (`AC-V2-08`)**: Receipt ký HMAC hợp lệ có `0` `P0/P1`, đủ 6 trục `rubric_checks` kèm `file:line`, `3` `P2` trong `p2_deferred_backlog` + `2` mục trong `known_debt_candidates` (kể cả sau `commit_delta == 1` commit file receipt) $\to$ trả `VERIFIED (C3_ARBITER ...)` (không chặn merge, không kích hoạt vòng lặp nitpick).
4. **AC-WT55-04**: Test chọn provider tự động chứng minh Maker=`gemini` ưu tiên `claude` $\to$ `codex` $\to$ `agy-pro`, Clean Context Bundle (`<= 120 KB`) chứa `0` byte từ `transcript.jsonl`, ghi append-only `.harness/c3_rounds_<wt>.jsonl`, và `--run-c3-review` không bao giờ tự giả mạo `overall_verdict = "ACCEPTED"` trong `last_verify_receipt.json`.
5. **AC-WT55-05**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (100% PASS kể cả Linux CI không có `D:\vault\.vault.key` và 2 test fixture đã nâng cấp theo `G1`), `harness-rust.cmd --sync --verify` PASS 100%, và chạy dogfooding thật 1 vòng `--run-c3-review WT-55 --output .harness/c3_v2_dogfood_wt55.json` bằng binary biên dịch mới của `WT-55` (`G10`).
