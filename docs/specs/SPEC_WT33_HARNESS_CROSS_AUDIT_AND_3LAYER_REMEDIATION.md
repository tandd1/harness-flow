---
id: SPEC_WT33_HARNESS_CROSS_AUDIT_AND_3LAYER_REMEDIATION
module: enterprise_agent_harness
pillar: P1_THROUGH_P6_FULL_ENTERPRISE_STACK
milestone: WT-33
status: APPROVED_FOR_EXECUTION
superseded_by: null
target_files:
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - rustfmt.toml
  - .github/workflows/harness_flow_ci.yml
  - configs/gates/harness_invariants.json
  - docs/specs/SPEC_WT33_HARNESS_CROSS_AUDIT_AND_3LAYER_REMEDIATION.md
  - docs/plans/PLAN_WT33_HARNESS_CROSS_AUDIT_AND_3LAYER_REMEDIATION.md
  - docs/traces/TRACE_WT33.md
created_at: 2026-12-02
updated_at: 2026-12-02
commit_binding: pending
---

# ĐẶC TẢ KỸ THUẬT HARNESS OS (`WT-33` / `NRH-1.4.6`)
## Rà Soát Chéo 4 Trục & Khắc Phục Lỗ Hổng 3 Lớp Trên `D:\harness-flow` (Xuất Phát Từ `d20f204`)

- **Kế hoạch thực thi 1:1**: [`PLAN_WT33_HARNESS_CROSS_AUDIT_AND_3LAYER_REMEDIATION.md`](../plans/PLAN_WT33_HARNESS_CROSS_AUDIT_AND_3LAYER_REMEDIATION.md)
- **Phạm vi**: Khắc phục các lỗ hổng đã xác minh sau `WT-32` (`NRH-1.4.5`, commit `d20f204`) trên `D:\harness-flow`, đóng gói `NRH-1.4.6`, rồi đồng bộ pin runtime sang `D:\nautilus-rust-v2`.

## 1. Lỗ Hổng Đã Xác Minh Trên `d20f204`
1. **Pass 2 `--pipeline` Deadlock (`P6` / `L5_FAIL_CLOSED`, `main.rs:4511, 4549`)**:
   - `execute_pipeline_ssot` (`OWNER_SIGNED`) kiểm tra `cicd_receipt.status != "PASS"` và gán `cicd_verified = cicd_receipt.status == "PASS"`, trong khi `execute_cicd_verification` trả `"REMOTE_CI_PASSED"`.
2. **Living Doct Link Parser & Self-Exemption (`P6` / `L1_AST`, `main.rs:2123-2170, 4377, 7611`)**:
   - `verify_and_heal_markdown_links` quét `[` tham lam xuyên nhiều dòng và nối link `file:///D:/nautilus-rust-v2/...` vào `repo_root` ngay cả khi đang chạy trên `D:\harness-flow`, khiến `living_atlas_status.json` kẹt `FAIL_AGENT_ACTION_REQUIRED` (`26` broken/stale links) và `harness-flow` tự miễn trừ `doct_overall_pass`.
3. **CI & `rustfmt` Parity (`L1_AST`)**:
   - Thiếu `rustfmt.toml` và `configs/gates/harness_invariants.json` tại `D:\harness-flow`; `.github/workflows/harness_flow_ci.yml` thiếu `cargo fmt --all -- --check` và `--verify`.
4. **Độ Chính Xác `universal_gates.rs` & Graph Freshness (`L1_AST`)**:
   - `audit_unwired_new_pub_symbols` dùng substring `match_indices(&sym)` thay vì word-boundary identifier match; chưa có cảnh báo độ tươi giữa `graphify-out/GRAPH_REPORT.md` và `HEAD`.
5. **Lớp 2 Token Telemetry (`P4`, `main.rs:3490`)**:
   - `execute_watchdog_check` đọc toàn bộ `transcript.jsonl` thay vì bounded tail `256 KB`, chưa trích `peak_input_tokens`, `latest_cache_read_tokens`, `cache_hit_ratio`, `ceiling_utilization_pct` (trên trần `150_000`), và chưa kết nối best-effort vào `harness.otel_trace_summaries`.
6. **Bảo Mật `PGPASSWORD` (`P5` / `L5_FAIL_CLOSED`, `main.rs:5606`)**:
   - Hardcoded literal `PGPASSWORD` fallback trong `execute_harness_sql`; cần đọc từ `HARNESS_PGPASSWORD` / `PGPASSWORD` env và fail-closed nếu thiếu.

## 2. Khung 5-Layer ICD, DO-178C Coupling & Fail-Closed
- **L1_AST**: `rustfmt --check`, `clippy --all-targets -- -D warnings`, word-boundary identifier check trong `universal_gates.rs`, single-line balanced Markdown link parser.
- **L2_CONTAINER_ENV**: Biến môi trường `HARNESS_PGPASSWORD` / `PGPASSWORD` (nạp từ Vault/env trong RAM); Zero hardcoded secret literals.
- **L3_DB_SCHEMA**: `execute_watchdog_check` ghi best-effort vào `harness.otel_trace_summaries` (khi PG `:5442` sẵn sàng; không ảnh hưởng offline unit test).
- **L4_JSON_WIRE**: `WatchdogCognitiveReport` mở rộng tương thích ngược bằng `#[serde(default)]` (`peak_input_tokens`, `latest_cache_read_tokens`, `cache_hit_ratio`, `ceiling_utilization_pct`).
- **L5_FAIL_CLOSED**: Zero silent fallback khi thiếu `PGPASSWORD` ở TCP `psql` fallback; Pass 2 chỉ cho seal khi `REMOTE_CI_PASSED` hoặc `PASS`.

## 3. Ma Trận Tác Động Xuyên Phân Hệ (Blast Radius)
- `market_data` (`Module A`): `[UNCHANGED]` — không sửa crate data plane của `nautilus-rust-v2`.
- `strategy_runtime` (`Module B`): `[UNCHANGED]` — không sửa logic chiến lược `nautilus-rust-v2`.
- `research` (`Module C`): `[UNCHANGED]` — không sửa thuật toán WFO/HSM8 của `nautilus-rust-v2`.
- `governance` (`Module D`): `[AFFECTED]` — cập nhật `execute_watchdog_check` (token metrics + best-effort OTel summary) và `Living Doct` link verification trong `D:\harness-flow`.
- `portfolio` / `execution` (`Module E`): `[UNCHANGED]` — không sửa cổng rủi ro `nautilus-rust-v2`.
- `dashboard` (`Presentation`): `[UNCHANGED]` — không thay đổi giao diện HTML hiện hành, chỉ giữ tương thích JSON.
