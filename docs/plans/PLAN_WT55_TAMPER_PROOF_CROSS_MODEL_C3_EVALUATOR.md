# PLAN_WT55 — Tamper-Proof Cross-Model Adversarial C3 Evaluator & `ReviewerAttestationReceiptV2`

- **Đặc tả kỹ thuật 1:1**: [`SPEC_WT55_TAMPER_PROOF_CROSS_MODEL_C3_EVALUATOR.md`](../specs/SPEC_WT55_TAMPER_PROOF_CROSS_MODEL_C3_EVALUATOR.md)
- **Worktree dự kiến**: `D:\harness-flow\.worktrees\wt55-tamper-proof-cross-model-c3-evaluator` (`feat/wt55-tamper-proof-cross-model-c3-evaluator`, `high_risk`)
- **Phạm vi nguyên tử (Atomic Scope)**: `6` Rust src files + `1` E2E test file + `1` PowerShell hook + `1` prompt template + `4` docs (`13` files `<= 15`, `0` crate ngoài mới — tái sử dụng trực tiếp các hàm pure-Rust `compute_hmac_sha256` / `hkdf_sha256_derive_32` / `constant_time_eq` trên `sha2` đã có trong `vault_crypto.rs`, `G7`).

---

## 1. Impact Analysis (`L1 .. L5`)
- **L1 (AST / Rust / `T7`)**: Tạo module mới `c3_evaluator.rs` (8-tag `@doct`, chứa toàn bộ `ReviewerAttestationReceiptV2`, `AdversarialRubricChecks`, `ReviewerVerdict`, runner & validator để giữ `quality_audit.rs` dưới trần `T7 <= 2,500` prod lines — hiện `2,486/2,500`, `G2`); thêm hàm HKDF/HMAC ký/xác minh C3 trong `vault_crypto.rs`; nối CLI `--run-c3-review` qua `lifecycle::try_handle_fast_cli_command` (`main.rs` giữ nguyên); đăng ký `c3_evaluator.rs` vào `semantic_gates.rs:47-59` (`core_harness_files`, `G11`).
- **L2 (Subprocess Providers & Hooks)**: Gọi `claude -p --output-format json --permission-mode plan` hoặc `codex exec -s read-only -` qua **piped `stdin`**, hoặc `agy --mode plan --output-format json -p "..."` đọc Clean Context Bundle đã khóa tamper tại `.harness/c3_bundle_<wt_slug>.md` (tránh giới hạn `32 KB` `CreateProcess` trên Windows, `G6`), 2 luồng hút `stdout`/`stderr`, timeout `180s`; khóa ghi đè `.harness/c3_transcript_*.log`, `.harness/c3_rounds_*.jsonl`, `.harness/c3_bundle_*.md`, `.harness/last_verify_receipt.json` trong `.agents/hooks/pre_tool_guard.ps1` (`G8`).
- **L3 (PostgreSQL `:5442` & Legacy Boundary)**: Chỉ kiểm tra trạng thái `CLOSED_WITH_EVIDENCE` (phủ `WT-0..54`) read-only khi gặp receipt V1; không gọi DB khi xác minh V2; fail-closed nếu DB offline với V1 (`G5`).
- **L4 (Wire Schema & Cross-WT Handoff)**: Khóa `reviewed_tree_sha == git rev-parse <reviewed_head_sha>^{tree}` cho cả `commit_delta == 0` và `commit_delta == 1` (`G4`); xuất `ReviewerVerdict` cho `WT-56` và append-only `.harness/c3_rounds_<wt_slug>.jsonl` cho `WT-57` (`G9`); giữ nguyên `overall_verdict` khi cập nhật `c3_verified = true` trong `last_verify_receipt.json` (`G8`).
- **L5 (Security & Fail-Closed)**: Vá bug Fail-Open `c3_verified` trong `lifecycle.rs:1161-1163, 1884-1885` (`G3`); xóa fallback đọc receipt từ `main_root` (`quality_audit.rs:178-181`); truyền `vault_root: &Path` + tạo temp `.vault.key` trong `TempGitWorktreeFixture::create` cho Linux CI (`G7`).

---

## 2. Lộ Trình Thực Thi Từng Bước

### Checkpoint 1: Cryptographic Signing (`vault_crypto.rs`) & Prompt Template (`c3_adversarial_prompt.md`)
- [ ] Thêm `sign_c3_attestation_payload(canonical_json: &[u8], vault_root: &Path) -> Result<String>` và `verify_c3_attestation_payload(canonical_json: &[u8], expected_hex: &str, vault_root: &Path) -> Result<bool>` trong `vault_crypto.rs` (HKDF domain `"harness-c3-attestation-v2"`, `constant_time_eq`, tái sử dụng hàm pure-Rust sẵn có).
- [ ] Tạo `crates/nautilus-rust-harness/templates/c3_adversarial_prompt.md` (nhúng compile-time `include_str!` để portable đa project) với 6 trục đối kháng, yêu cầu citation `file:line`, định dạng JSON thuần khớp `C3RawEvaluationOutput` và phân loại cứng `P0/P1` vs `P2` vs `known_debt_candidates`.

### Checkpoint 2: Clean Context Bundle, V2 Schema & Cross-Model Subprocess Runner (`c3_evaluator.rs`)
- [ ] Tạo `crates/nautilus-rust-harness/src/c3_evaluator.rs` (đủ 8 thẻ `@doct`, đăng ký trong `lib.rs`) chứa:
  - `ReviewerAttestationReceiptV2` (`#[serde(deny_unknown_fields)]`), `AdversarialRubricChecks`, `RubricAxisCheck`, `AdversarialFinding`, `ReviewerVerdict` (`Approved` / `RejectedP0P1`), `C3RawEvaluationOutput`, `C3RoundRecord`.
  - `canonical_c3_receipt_signing_bytes(&ReviewerAttestationReceiptV2)` và `validate_reviewer_attestation_receipt_v2(...)` (HMAC, fresh context, `reviewed_tree_sha == <reviewed_head_sha>^{tree}`, 100% `paths_checked`, 6 trục `rubric_checks` có `file:line`, `p0_p1_findings.is_empty()`).
  - `build_clean_c3_context_bundle(wt_dir, wt_id, base_ref)` (`<= 120 KB`, `0` byte `transcript.jsonl`, gom SPEC + `task_contract.json` + diff + SSOT files thực tế).
  - `select_cross_model_provider(maker_model, requested_provider)` ưu tiên khác họ (`claude` / `codex` / `agy-pro`) + fallback chuỗi có log lý do.
  - `execute_c3_adversarial_review(...)`: gọi subprocess read-only qua piped `stdin` (`timeout 180s`, dual-thread pipe drain), lưu `.harness/c3_transcript_<wt_slug>.log` + SHA-256, ghi append-only `.harness/c3_rounds_<wt_slug>.jsonl`, parse JSON strict (kể cả bóc JSON wrapper của `claude`/`agy` CLI), ký `harness_hmac_sha256`, ghi receipt ra `--output` hoặc `docs/reports/reviewer_attestation_<wt_slug>.json`, cập nhật `c3_verified = true` trong `.harness/last_verify_receipt.json` mà không giả mạo `overall_verdict`.

### Checkpoint 3: Hardening Gate, Fail-Open Bugfix, Hooks & Atlas Wiring (`quality_audit.rs`, `lifecycle.rs`, `semantic_gates.rs`, `pre_tool_guard.ps1`, Atlas)
- [ ] Nâng cấp `audit_reviewer_attestation_gate` (`quality_audit.rs:113-243`): xóa fallback `main_root`, delegate toàn bộ xác minh V2 sang `c3_evaluator.rs`, giữ nhánh đọc V1 read-only duy nhất cho `WT-0..54` đã `CLOSED_WITH_EVIDENCE` trong DB/StateStore (giữ `quality_audit.rs <= 2,500` prod lines).
- [ ] Nối `--run-c3-review <WT-X> [--provider ...] [--maker-model ...] [--output ...]` trong `lifecycle.rs::try_handle_fast_cli_command`, đồng thời vá bug Fail-Open `c3_verified` tại `lifecycle.rs:1161-1163` và `1884-1885` (`G3`).
- [ ] Khóa ghi đè `.harness/c3_transcript_*.log`, `.harness/c3_rounds_*.jsonl`, `.harness/last_verify_receipt.json` và vá tận gốc `Resolve-RootAndContract` (yêu cầu Git/Worktree root) trong `.agents/hooks/pre_tool_guard.ps1` (`G8`).
- [ ] Thêm `crates/nautilus-rust-harness/src/c3_evaluator.rs` vào `core_harness_files` (`semantic_gates.rs:47-59`) và cập nhật `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md` (`G11`).

### Checkpoint 4: Authorized Fixture Upgrade, Verification, Dogfooding & Closeout (`WT-55`)
- [ ] Nâng cấp input fixture của 2 test sẵn có theo phê duyệt Red Line #2 (`G1`): `quality_audit.rs:2876-2970` và `tests/lifecycle_e2e_test.rs:475-522` (+ temp `.vault.key` trong `TempGitWorktreeFixture::create`, giữ nguyên 100% các assertion gốc).
- [ ] Viết trọn bộ unit + E2E tests `AC-WT55-01..05` (test âm bản giả mạo HMAC, thiếu `paths_checked`, trùng `session_id`, sai `reviewed_tree_sha`, `P2`/`known_debt` không chặn merge, `c3_verified` allowlist, chọn provider & Clean Context Bundle `0` byte `transcript.jsonl`, append-only `c3_rounds`).
- [ ] Dogfooding thật 1 vòng `--run-c3-review WT-55 --output .harness/c3_v2_dogfood_wt55.json` bằng binary biên dịch mới của `WT-55` (`G10`).
- [ ] Chạy `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `harness-rust.cmd --sync --verify`, Independent C3 Arbiter (`Model: pro`, tuân thủ bootstrap `NRH-1.5.10` `G10`), `--close-prepare WT-55`, Remote CI `3/3` GREEN, Owner `\vault\sign WT-55`, `--complete-seal WT-55`, merge `--no-ff`, `--reconcile-main`, push `main`.
