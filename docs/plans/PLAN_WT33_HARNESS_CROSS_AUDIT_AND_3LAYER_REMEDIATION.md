---
id: PLAN_WT33_HARNESS_CROSS_AUDIT_AND_3LAYER_REMEDIATION
spec_id: SPEC_WT33_HARNESS_CROSS_AUDIT_AND_3LAYER_REMEDIATION
milestone: WT-33
status: IN_PROGRESS
---

# KẾ HOẠCH THỰC THI `WT-33` (`PLAN_WT33_HARNESS_CROSS_AUDIT_AND_3LAYER_REMEDIATION.md`)

1. **Hạng mục A (`crates/nautilus-rust-harness/src/main.rs`)**:
   - Sửa Pass 2 `--pipeline` (`OWNER_SIGNED`) chấp nhận `"REMOTE_CI_PASSED"` và `"PASS"`.
   - Sửa `verify_and_heal_markdown_links`: quét link trên từng dòng (tránh bắt nhầm `[...]` xuyên dòng trong Mermaid/bảng) và hỗ trợ link `file:///D:/harness-flow/...` + cross-repo `file:///D:/nautilus-rust-v2/...`; gỡ tự miễn trừ `doct_overall_pass` cho `harness-flow`.
   - Nâng cấp `execute_watchdog_check`: bounded tail `256 KB`, trích `peak_input_tokens`, `latest_cache_read_tokens`, `cache_hit_ratio`, `ceiling_utilization_pct`, reset sau `/compact`, và ghi best-effort vào `harness.otel_trace_summaries`.
   - Xóa hardcoded `PGPASSWORD` literal trong `execute_harness_sql`, đọc từ `HARNESS_PGPASSWORD` / `PGPASSWORD` env (fail-closed nếu thiếu).
2. **Hạng mục B (`crates/nautilus-rust-harness/src/universal_gates.rs`)**:
   - Nâng cấp `audit_unwired_new_pub_symbols` sang word-boundary identifier token check (`count_identifier_occurrences`).
   - Bổ sung kiểm tra độ tươi `GRAPH_REPORT.md` vs `HEAD` ở dạng cảnh báo không block giả trong worktree.
3. **Hạng mục C (Config, CI & Docs Parity)**:
   - Thêm `rustfmt.toml`, `configs/gates/harness_invariants.json`, cập nhật `.github/workflows/harness_flow_ci.yml` (`cargo fmt --check`, `--verify`).
   - Dọn link hỏng thực sự (nếu còn) trong `docs/` để `living_atlas_status.json` đạt `PASS`.
   - Cập nhật `C:\Users\daodu\.gemini\config\hooks\nautilus-pre-tool-guard.cmd` trỏ về `D:\harness-flow\.agents\hooks\pre_tool_guard.ps1`.
4. **Hạng mục D (Verify, Seal, Release `NRH-1.4.6` & Sync sang `D:\nautilus-rust-v2`)**:
   - Chạy `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace`, `--sync --verify`, `--audit-quality WT-33`, `--close-prepare WT-33`.
   - Sau `\vault\sign WT-33`, CI xanh, merge `--ff-only` vào `main`, đóng gói `NRH-1.4.6` rồi mới đồng bộ pin runtime sang `D:\nautilus-rust-v2`.
