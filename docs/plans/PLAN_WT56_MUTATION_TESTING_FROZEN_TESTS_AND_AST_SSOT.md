# PLAN_WT56 — Frozen Acceptance Tests, `cargo-mutants --in-diff` + `nautilus_engineering` `cargo-nextest 0.9.150` (`BLOCKED 85%/75%`), `syn` AST SSOT & Atomic Scope Cap

- **Đặc tả kỹ thuật 1:1**: [`SPEC_WT56_MUTATION_TESTING_FROZEN_TESTS_AND_AST_SSOT.md`](../specs/SPEC_WT56_MUTATION_TESTING_FROZEN_TESTS_AND_AST_SSOT.md)
- **Worktree dự kiến**: `D:\harness-flow\.worktrees\wt56-mutation-frozen-ast-ssot` (`feat/wt56-mutation-frozen-ast-ssot`, `high_risk`)
- **Điều kiện tiên quyết (Phase 0 — Đồng bộ SSOT `nautilus_engineering`)**:
  - Cài **`cargo-nextest` đúng phiên bản `0.9.150`** đã ghim tại `D:\nautilus-rust-v2\.nautilus-engineering\tools.toml` (qua `cargo-binstall` `1.26.2` hoặc `cargo install --locked cargo-nextest --version 0.9.150`) và **`cargo-mutants`** (`cargo binstall -y cargo-mutants` hoặc `cargo install --locked cargo-mutants`).
  - Xác nhận: `cargo nextest --version` (`0.9.150`) và `cargo mutants --version`.
- **Phạm vi nguyên tử (Atomic Scope)**: `14` file code/config (`.rs`/`.toml` $\le 15$, tự tuân thủ R4 không cần mega-waiver) + `4` docs (`00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `SPEC_WT56`, `PLAN_WT56`, `TRACE_WT56.md`); `1` crate chuẩn `syn` đã khai báo tường minh trong SPEC.

---

## Impact Analysis (`L1 .. L5`, CodeGraph & Graphify Pre-Impl Audit tại `303f5ad`)

- **L1 (AST / Compiler & Trần `T7 <= 2,500`)**:
  - Qua kiểm toán thực tế `303f5ad`: `universal_gates.rs = 2,481/2,500`, `lifecycle.rs = 2,411/2,500`, `doct_scanner.rs = 2,466/2,500`, `quality_audit.rs <= 2,500`.
  - **Giải pháp tách module sạch**: Tạo mới **`crates/nautilus-rust-harness/src/mutation_freeze_gate.rs`** (`P5`, 8 thẻ `@doct`, đăng ký vào `lib.rs`, `semantic_gates.rs::core_harness_files`, `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`) để chứa toàn bộ R1 (`--freeze-tests` + audit), R2 (`run_diff_mutation_gate`), và R4 (`evaluate_atomic_scope_cap`). Các file cũ chỉ thêm lời gọi ủy quyền mỏng (`3–15` dòng) $\to$ **0 rủi ro vượt trần `T7`**.
  - Đã chạy thử `cargo clippy` toàn workspace với bộ lint mới: `float_cmp = "deny"` (`0` lỗi), `wildcard_enum_match_arm` (`0` lỗi), `too-many-arguments-threshold = 8` (`0` lỗi). Riêng `disallowed-methods = ["std::thread::sleep"]` ảnh hưởng đúng 2 vòng poll tiến trình con có timeout (`c3_evaluator.rs:1507`, `pg_store.rs:2351`) $\to$ gắn `#[allow(clippy::disallowed_methods)]` kèm lý do timeout tường minh tại 2 điểm này.
- **L2 (Toolchain & SSOT `nautilus_engineering`)**:
  - Thêm `[profile.nextest]` (`inherits = "test"`, `debug = false`) vào `D:\harness-flow\Cargo.toml` khớp 100% `D:\nautilus-rust-v2\Cargo.toml`.
  - `cargo-mutants --in-diff --test-tool nextest` chỉ mutate phần diff `.rs` production nên thời gian cho 1 Micro-WT (`<= 15` files) dự kiến `30s–180s`.
  - Bổ sung `".harness"` vào `ALLOWED_ROOT_DIRS` (`doct_scanner.rs:33`) để `.harness/wt_diff.patch` & `.harness/mutants_out/` không gây `[FORBIDDEN_ROOT_DIRECTORY]` trên `D:\nautilus-rust-v2`.
- **L3 (PostgreSQL / Storage)**: Không thay đổi schema SQL `:5442` trong `WT-56` (dành cho `WT-57`).
- **L4 (JSON Wire Contract Parity)**:
  - `FrozenAcceptanceTestEntry` dùng đúng trường `"path"` khớp 100% với `Get-FrozenTestPathsFromContract` đã có sẵn tại `.agents/hooks/pre_tool_guard.ps1:144-154` (zero sửa đổi hook).
  - Mọi struct config/receipt mới gắn `#[serde(deny_unknown_fields)]`.
- **L5 (Fail-Closed & Red Line #2 Invariance)**:
  - Không fail-open nếu thiếu `cargo-nextest`/`cargo-mutants` trên repo có `Cargo.toml` + Rust diff, hoặc nếu `syn::parse_file` lỗi.
  - Non-Cargo temp fixtures (`T1..T6` trong `lifecycle_e2e_test.rs`) nhận `NOT_APPLICABLE_NO_CARGO_WORKSPACE` $\to$ **0 sửa đổi / 0 gãy pre-existing tests** cả trên Windows local lẫn `ubuntu-latest` CI.

---

## 2. Lộ Trình Thực Thi Từng Bước

### Phase 0: Cài Đặt Chuẩn `nautilus_engineering` Trên Máy Host
- [ ] Cài `cargo-nextest` đúng phiên bản **`0.9.150`** (ghim trong `D:\nautilus-rust-v2\.nautilus-engineering\tools.toml`) và `cargo-mutants`.
- [ ] Xác nhận `cargo nextest --version` (`0.9.150`) và `cargo mutants --version` đều thoát `0`.

### Checkpoint 1: Module Mới `mutation_freeze_gate.rs` (R1 + R2 + R4) & Khả Năng Di Động `.harness/` (R6)
- [ ] Tạo `crates/nautilus-rust-harness/src/mutation_freeze_gate.rs` (đủ 8 thẻ `@doct`, đăng ký trong `lib.rs`, `semantic_gates.rs::core_harness_files`, và `docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`):
  1. `FrozenAcceptanceTestEntry`, `execute_freeze_tests` (`--freeze-tests <WT-X> --files ...`, tính SHA-256 + xác minh `RED` trước khi đóng băng, ghi `task_contract.json.frozen_acceptance_tests` với key `"path"`), và `audit_frozen_acceptance_tests` (chặn `FROZEN_TEST_TAMPERED` & `FROZEN_TEST_STILL_RED`).
  2. `run_diff_mutation_gate` (Layer 3B): kiểm tra `Cargo.toml` (`NOT_APPLICABLE_NO_CARGO_WORKSPACE`) & Rust production diff (`NOT_APPLICABLE_NO_RUST_DIFF`), xuất `.harness/wt_diff.patch`, kiểm tra binary `cargo-nextest`/`cargo-mutants` (thiếu $\to$ `BLOCKED: MUTATION_TOOL_MISSING` kèm lệnh cài `cargo-nextest@0.9.150`), gọi `cargo mutants --in-diff ... --test-tool nextest --timeout 60 --output .harness/mutants_out`, parse `outcomes.json` với ngưỡng `85%` (core) / `75%` (normal) / `0` missed trên nhánh safety `L5_FAIL_CLOSED`.
  3. `evaluate_atomic_scope_cap` (`> 10` advisory, `> 15` `BLOCKED: ATOMIC_SCOPE_CAP_EXCEEDED` trừ khi có `owner_mega_wt_waiver: true` + `owner_waiver_reason` không rỗng).
- [ ] Nối ủy quyền mỏng vào `universal_gates.rs` (`run_pure_rust_scope_and_blast_guard`), `quality_audit.rs` (`execute_quality_audit_detailed`), `lifecycle.rs` (`try_handle_fast_cli_command`), và `main.rs`.
- [ ] Thêm `".harness"` vào `ALLOWED_ROOT_DIRS` trong `doct_scanner.rs`.

### Checkpoint 2: AST `syn` Semantic Scanner (`semantic_gates.rs` — R3)
- [ ] Thêm `syn = { version = "2", features = ["full", "visit"] }` vào `Cargo.toml` và `crates/nautilus-rust-harness/Cargo.toml`.
- [ ] Triển khai 6 bộ phân tích AST `syn` trong `semantic_gates.rs` (fail-closed `AST_SYN_PARSE_ERROR` nếu parse lỗi) và nối vào `quality_audit.rs`:
  1. `audit_no_parallel_wrapper_overload` (`RC-0A` — `DUAL_PATH_WRAPPER_DRIFT`)
  2. `audit_scattered_literal_call_sites` (`RC-0D` — `SCATTERED_LITERAL_CALL_SITES`)
  3. `audit_ast_fail_open_on_safety_domain` (`AST_FAIL_OPEN_SAFETY`)
  4. `audit_config_structs_deny_unknown_fields` (`CONFIG_MISSING_DENY_UNKNOWN_FIELDS`)
  5. `audit_zero_exclusion_credentials_in_diff` (100% diff kể cả `tests/` & `#[cfg(test)]`)
  6. `audit_unwired_enum_and_pub_crate_symbols` (`UNWIRED_DEAD_ARTIFACT`)

### Checkpoint 3: Siết `Cargo.toml` & `clippy.toml` Đồng Bộ `nautilus_engineering` (R5)
- [ ] Cập nhật `D:\harness-flow\Cargo.toml`: thêm `[profile.nextest]`, `clippy::float_cmp = "deny"`, `clippy::wildcard_enum_match_arm = "warn"`.
- [ ] Cập nhật `D:\harness-flow\clippy.toml`: giữ `allow-*-in-tests = true`, bổ sung `cognitive-complexity-threshold = 25`, `too-many-arguments-threshold = 8`, `type-complexity-threshold = 300`, `disallowed-methods` (`std::thread::sleep`).
- [ ] Gắn `#[allow(clippy::disallowed_methods)]` kèm lý do timeout tường minh tại `c3_evaluator.rs:1507` và `pg_store.rs:2351`; gắn `#[deny(clippy::wildcard_enum_match_arm)]` lên match `ReviewerVerdict` / `LifecycleState` / `FindingSeverity`.

### Checkpoint 4: Verification, Dogfooding & 2PC Closeout (`WT-56`)
- [ ] Viết đầy đủ unit + integration tests cho `AC-WT56-01..05` (bao gồm cả deterministic `outcomes.json` + live mini-crate `price <= 0.0` khi có `cargo-nextest`/`cargo-mutants` + tamper test `--freeze-tests` + 6 AST `syn` rules + 16-file Atomic Scope Cap).
- [ ] Chạy đầy đủ: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (kèm `T7`), `cargo nextest run --cargo-profile nextest`, `--sync --verify`, dogfooding `cargo-mutants --in-diff` & `--run-c3-review WT-56`.
- [ ] Independent C3 Arbiter (`Model: pro`), Remote GitHub Actions CI `3/3` GREEN, `--close-prepare WT-56`, Owner `\vault\sign WT-56`, `--complete-seal WT-56`, merge `--no-ff`, `--reconcile-main`, push `main`, rebuild Graphify & CodeGraph.
