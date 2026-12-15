# REPORT: Kiểm Toán Nguyên Nhân Gốc Harness v1 & Kiến Trúc Khóa Chặt Harness v2

- **Ngày kiểm toán**: `2026-12-15`
- **Cam kết nguồn (`HEAD`)**: `D:\harness-flow @ 770b618` | `D:\nautilus-rust-v2 @ e4bdc17`
- **Nguồn bằng chứng**:
  - PostgreSQL `:5442` (`harness.defect_registry` `192` bản ghi, `harness.lessons_learned` `99` `VALID` + `1` `DEPRECATED`, `harness.worktree_cards`)
  - `D:\nautilus-rust-v2\docs\traces\TRACE_WT60.md` .. `TRACE_WT69.md` và `configs\gates\harness_invariants.json` (`30` rules)
  - Mã nguồn `D:\harness-flow\crates\nautilus-rust-harness\src\*.rs`, `.agents\hooks\*`, `.cloud-harness\hooks.json`, `.githooks\*`, `Cargo.toml`, `clippy.toml`
  - Chuẩn Antigravity Lifecycle Hooks (`hooks.json`) & phương pháp kỹ thuật phần mềm chuẩn thế giới (*Correctness by Construction*, *EARS Ambiguity-Zero SDD*, *Cross-Domain Schema-First SSOT*, *Adversarial Cross-Model Review*, *Incremental Mutation Testing*).

---

## 1. 4 Nguyên Nhân Gốc Tầng 0 (Systemic Design Physics — Sâu Hơn Mọi Hook/Gate)

Nếu chỉ vá cơ chế Harness Tầng 1 mà bỏ qua 4 nguyên nhân gốc Tầng 0 dưới đây, vòng lặp *"code xong hỏi lại vẫn ra lỗi / nợ kỹ thuật / lệch SSOT"* vẫn sẽ tái diễn:

| Mã | Nguyên Nhân Gốc Tầng 0 | Bằng Chứng Cứng (`file:line` / DB `:5442`) | Cơ Chế Giải Quyết Cứng (`Harness v2`) |
| :--- | :--- | :--- | :--- |
| **RC-0A** | **Nghịch lý "Red Line #2 $\to$ Đẻ Additive Wrapper $\to$ Tạo 2 Đường Chạy Song Song"** | `TRACE_WT68.md:16,50,54` (`L-WT68-02`), `TRACE_WT62.md:47` (`BLOCK-WT62-01`). Vì sợ chạm test cũ, Agent giữ nguyên chữ ký hàm cũ và đẻ thêm hàm mới (`*_with_policy_gates_and_adx_decay`, `try_from_repo_root`). `rustc` không báo lỗi các caller cũ $\to$ `cargo test` xanh 100% nhưng chính C3 Pass 1 `WT-68` bắt **2 lỗi High chưa nối dây**. | Tách rõ Red Line #2 (cấm sửa/xóa `assert!`, nhưng **bắt buộc sửa thẳng 1 chữ ký canonical duy nhất** để `rustc` ép 100% caller đổi theo) + AST gate **`NO_PARALLEL_WRAPPER_OVERLOAD`** (`WT-56`). |
| **RC-0B** | **Hố ngăn cách "Unit Test trong RAM $\neq$ Runtime Thật" (`Pre-Deploy Wall`)** | `TRACE_WT68.md:61-62` (`SKIPPED`/`UNCHECKED`), `WT-65` (`16,089` `WARN ClockDrift` + `26` `FATAL auth` trên `:5443`), `WT-66` (`96` SHADOW rejections sai trên `:5442`), `WT-67` (fake BNB boot alert, Redis `-LOADING`). | Bắt buộc **`execute_bounded_runtime_soak_gate`** (`15–20s` debug binary nối thật Postgres `:5442` / Timescale `:5443` / Redis / `:8089`, `0` `ERROR`/`FATAL`/`ClockDrift` + DB read-back & cleanup) trước seal (`WT-57`). |
| **RC-0C** | **Điểm giả `rubric_score = 100` & Ảo giác trộn "Lỗi WT mới" với "Nợ lịch sử toàn Repo"** | `crates/nautilus-rust-harness/src/pg_store.rs:814,1306-1408,1998` **hardcode `rubric_score = 100` ở 8 chỗ** (kể cả `WT-50` có `23` defects!). Đồng thời `quality_audit.rs:1910-1940` ratcheting giấu nợ ngoài diff (`LEGACY_PREEXISTING_OUTSIDE_WT_DIFF`), nên khi hỏi toàn repo thì nợ từ `WT-1..WT-59` trồi lên. | Xóa toàn bộ 8 chỗ hardcode `rubric_score = 100`, tính điểm thật từ lỗi/reject/missed mutants/soak warns + tách bảng **`harness.known_tech_debt`** và lệnh `--debt-inventory` (`WT-57`). |
| **RC-0D** | **Logic phân tán (`Scattered Call Sites`) & Thiếu Khóa Kiểu Dữ Liệu Xuyên Miền** | `RC-67-05` (`maybe_persist_wt30_rejected_signal` rải ở `9` nơi $\to$ sửa `2` sót `7/9` `"live_production"`), `T68-03` (5 Entry Gates chưa nối), `T68-04` (`cost_models.yaml` bỏ qua 4 khóa). | Bật **`clippy::wildcard_enum_match_arm = "deny"`**, AST guard **`SCATTERED_LITERAL_CALL_SITES`**, và chuyển dần sang **Schema-First (`schemars`) + Compile-Time SQL (`sqlx::query!`) + DTO-to-UI Contract** (`WT-56`, `WT-70`, `WT-71`). |

---

## 2. Thống Kê Lỗi Lọt Lưới Thực Nghiệm (`WT-60..WT-68` & PostgreSQL `:5442`)

- **Tổng `harness.defect_registry`**: `192` bản ghi (`131` `QUALITY_AUDIT`, `17` `DB_SCHEMA`, `16` `AST_TAXONOMY`, `12` `CLIPPY_LINT`, `10` `SYNTAX`, `6` `TYPE_MISMATCH`).
- **Tần suất xuất hiện trên 9 WT gần nhất (`WT-60..WT-68`)**:
  1. **Lệch SSOT xuyên tầng (Config/SQL/Rust/WFO/UI)**: **8/9 WT (89%)**
  2. **Dữ liệu giả / Synthetic / Fallback ngầm**: **7/9 WT (78%)**
  3. **Hằng số / Allowlist / Credential cứng**: **7/9 WT (78%)**
  4. **Fail-Open / Nuốt lỗi / Bỏ qua Auth**: **6/9 WT (67%)**
  5. **Test yếu / Ô nhiễm fixture / Invariant lọt phạm vi**: **6/9 WT (67%)**
  6. **Nợ Governance / Hook / Environment**: **6/9 WT (67%)**
  7. **Code chưa nối dây (`Unwired / Half-Wired`)**: **5/9 WT (56%)**
  8. **Blocking I/O & Lỗi thứ tự Async**: **4/9 WT (44%)**

---

## 3. 8 Lỗ Hổng Cấp Code Ngay Trong Harness v1 (`GAP-H1 .. GAP-H8`)

| ID | Lỗ Hổng | Vị Trí Mã Nguồn | Micro-WT Đóng |
| :--- | :--- | :--- | :---: |
| **GAP-H1** | `ReviewerAttestationReceipt` không có HMAC/session/transcript binding, không ép fresh-context/cross-model, serde bỏ qua trường rubric, fallback `main_root` | `crates/nautilus-rust-harness/src/quality_audit.rs:35-243` | `WT-55` |
| **GAP-H2** | Chưa có Antigravity native `.agents/hooks.json` (`Stop` hook chống báo xong sớm); `pre_tool_guard.ps1` bỏ qua `run_command` (`298-301`), có env bypass (`507`), mù inline `#[cfg(test)]` (`533`); `post_tool_lint.ps1` luôn `exit 0` | `.cloud-harness/hooks.json`, `.agents/hooks/pre_tool_guard.ps1`, `.agents/hooks/post_tool_lint.ps1` | `WT-54`, `WT-70` |
| **GAP-H3** | Layer 2 AC chỉ kiểm chuỗi `cmd.contains(...)` không chạy thật, bỏ qua `evidence_sha256` nếu rỗng; `execution_binding` không được sinh; `allowed_paths` rỗng mở toàn quyền | `quality_audit.rs:1685-1773,2137`, `pg_store.rs:1838-1870`, `universal_gates.rs:990-991,1667-1686` | `WT-54` |
| **GAP-H4** | Không có Frozen Acceptance Test hash-lock (`RED -> GREEN`) và chưa có Incremental Mutation Testing (`cargo-mutants --in-diff`) | `universal_gates.rs`, `lifecycle.rs` | `WT-56` |
| **GAP-H5** | `nautilus-rust-v2\.githooks\pre-commit` thiếu `--verify-halt-gates` & `codegraph sync`, thiếu hẳn `.githooks/pre-merge-commit` | `D:\nautilus-rust-v2\.githooks\*` | `WT-70` |
| **GAP-H6** | `cargo fmt --check` bị skip âm thầm khi `rustfmt.toml` nằm trong `.nautilus-engineering/`; thiếu `let_underscore_must_use`, `float_cmp`, `wildcard_enum_match_arm`, `disallowed-methods` | `universal_gates.rs:2170`, `Cargo.toml`, `clippy.toml` | `WT-54`, `WT-56`, `WT-70` |
| **GAP-H7** | Always-On rules `nautilus-rust-v2` chạm `6,314 / 6,500` tokens (`97.1%` trần, `living-architecture-doct.md:38` ghi sai `8,000`); 2 bộ đếm token tính khác nhau; Watchdog nhặt transcript toàn cục & tự cho `GREEN` nếu thiếu; `HL-001..009` lỗi title `` `HIGH` `` | `doct_scanner.rs:1998`, `learning_release.rs:466-503,2115`, `quality_audit.rs:2066-2093`, Postgres `:5442` | `WT-57`, `WT-71` |
| **GAP-H8** | Mega-WT `50–59` files gây Context Rot; blacklist `harness_invariants.json` có `exclude_path_contains: ["tests/"]`; thiếu cổng Ambiguity-Zero EARS trước khi code | `universal_gates.rs:928-1057`, `harness_invariants.json` | `WT-54`, `WT-56`, `WT-70` |

---

## 4. Lộ Trình 6 Micro-Worktrees (`1:1 SPEC / PLAN` Đã Cài Đặt Trong Dự Án)

1. **`D:\harness-flow` — `WT-54`**: Native Antigravity Hooks (`Stop` + `PreToolUse` + `PostToolUse`), Ambiguity-Zero EARS Pre-Flight Lock, Real Layer 2 AC Runner & `rustfmt` Fix.
2. **`D:\harness-flow` — `WT-55`**: Tamper-Proof Cross-Model Adversarial C3 Evaluator (`claude` / `codex` / `agy-pro`, HMAC + Session/Transcript Binding, `P0/P1` vs `P2`).
3. **`D:\harness-flow` — `WT-56`**: Frozen Acceptance Tests (`RED -> GREEN`), `cargo-mutants --in-diff` (`BLOCKED 85%/75%`), AST `syn` Scanner (`RC-0A` / `RC-0D` / Fail-Open / Zero-Exclusion DSN) & Atomic WT Cap (`<= 15` files).
4. **`D:\harness-flow` — `WT-57`**: Staging E2E Runtime Soak Gate (`RC-0B`), Xóa Hardcode `rubric_score = 100` & `known_tech_debt` (`RC-0C`), Rule Budget SSOT (`<= 3,500` tok), Watchdog Session Binding, DB Escape Telemetry & Release `NRH-2.0.0`.
5. **`D:\nautilus-rust-v2` — `WT-70`**: Adopt `NRH-2.0.0`, Native `.agents/hooks.json`, `.githooks` Parity (`pre-commit` + `pre-merge-commit`), Compiler/Clippy Exhaustiveness (`wildcard_enum_match_arm`, `float_cmp`, `let_underscore_must_use`) & Zero-Exclusion Credential Scan.
6. **`D:\nautilus-rust-v2` — `WT-71`**: Slim Always-On Rules (`6,314 -> <= 3,500` tokens), Cross-Domain SSOT Foundation (`schemars` Config Schema + `sqlx` Compile-Time SQL Contract + DTO-to-UI Contract) & Adversarial Verification Suite (`AC-V2-01..12`).
