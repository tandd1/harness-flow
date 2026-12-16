---
wt_id: WT-56
risk_lane: high_risk
target_files:
  - Cargo.toml
  - clippy.toml
  - crates/nautilus-rust-harness/Cargo.toml
  - crates/nautilus-rust-harness/src/lib.rs
  - crates/nautilus-rust-harness/src/mutation_freeze_gate.rs
  - crates/nautilus-rust-harness/src/semantic_gates.rs
  - crates/nautilus-rust-harness/src/universal_gates.rs
  - crates/nautilus-rust-harness/src/quality_audit.rs
  - crates/nautilus-rust-harness/src/lifecycle.rs
  - crates/nautilus-rust-harness/src/main.rs
  - crates/nautilus-rust-harness/src/doct_scanner.rs
  - crates/nautilus-rust-harness/src/c3_evaluator.rs
  - crates/nautilus-rust-harness/src/pg_store.rs
  - crates/nautilus-rust-harness/tests/lifecycle_e2e_test.rs
  - docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md
  - docs/specs/SPEC_WT56_MUTATION_TESTING_FROZEN_TESTS_AND_AST_SSOT.md
  - docs/plans/PLAN_WT56_MUTATION_TESTING_FROZEN_TESTS_AND_AST_SSOT.md
  - docs/traces/TRACE_WT56.md
---

# SPEC_WT56 — Frozen Acceptance Tests, `cargo-mutants --in-diff` + `nautilus_engineering` `cargo-nextest 0.9.150` (`BLOCKED 85%/75%`), `syn` AST SSOT (`RC-0A`/`RC-0D`) & Atomic Scope Cap (`GAP-H4`, `GAP-H6`, `GAP-H8`, Owner Q2=A)

- **Kế hoạch triển khai 1:1**: [`PLAN_WT56_MUTATION_TESTING_FROZEN_TESTS_AND_AST_SSOT.md`](../plans/PLAN_WT56_MUTATION_TESTING_FROZEN_TESTS_AND_AST_SSOT.md)
- **Báo cáo nguyên nhân gốc**: [`REPORT_HARNESS_V1_ROOT_CAUSE_AUDIT.md`](../reports/REPORT_HARNESS_V1_ROOT_CAUSE_AUDIT.md)
- **Chuỗi Micro-WT**: `3/4` trên `D:\harness-flow` (mở sau khi `WT-55` đã seal & merge tại `303f5ad`).
- **Quyết định Owner đã chốt (`Q2 = A` + SSOT `nautilus_engineering`)**:
  1. Đồng bộ 100% SSOT công cụ chạy test theo cấu hình chính thức của `nautechsystems/nautilus_engineering` đã ghim tại `D:\nautilus-rust-v2\.nautilus-engineering\tools.toml`: **`cargo-nextest = "0.9.150"`** (cài qua `cargo-binstall = "1.26.2"` hoặc `cargo install --locked cargo-nextest --version 0.9.150`) và đồng bộ **`[profile.nextest]`** vào `D:\harness-flow\Cargo.toml`.
  2. Giữ tách bạch tầng kiến trúc: `nautilus-testkit` và `proptest` thuộc tầng domain trading của `D:\nautilus-rust-v2` (`[dev-dependencies]`), **không** kéo vào `D:\harness-flow` để Harness OS giữ tính trung lập đa dự án; `cargo-mutants` đóng vai trò lớp cổng kiểm định chất lượng test do AI viết (chống test rỗng / bỏ sót nhánh fail-closed) mà `nautilus_engineering` chưa có.
  3. Bật `cargo-mutants --in-diff --test-tool nextest` ở chế độ **`BLOCKED` ngay** (`>= 85%` crate lõi, `>= 75%` crate thường, `0` missed trên nhánh safety/fail-closed).

---

## 1. Yêu Cầu Theo Cú Pháp EARS (`R1 .. R6`)

### R1 — Frozen Acceptance Tests Hash-Lock & Bằng Chứng `RED -> GREEN` (`GAP-H4`)
- **WHEN** Owner hoặc Maker ở cuối `G-3` chạy `harness-rust.cmd --freeze-tests <WT-X> --files <test_paths...> [--must-fail-before-impl true|false]`:
  - Module mới [`mutation_freeze_gate.rs`](../../crates/nautilus-rust-harness/src/mutation_freeze_gate.rs) PHẢI tính `SHA-256` cho từng file test nghiệm thu và ghi vào `task_contract.json.frozen_acceptance_tests` dưới dạng mảng `FrozenAcceptanceTestEntry` (`#[serde(deny_unknown_fields)]`) dùng đúng khóa wire **`"path"`** (khớp 100% với `Get-FrozenTestPathsFromContract` tại `.agents/hooks/pre_tool_guard.ps1:144-154`):
    ```json
    {
      "path": "crates/.../tests/foo_test.rs",
      "sha256": "<64-hex>",
      "must_fail_before_impl": true,
      "red_proof_verified": true,
      "frozen_at": "<ISO-8601 UTC>"
    }
    ```
  - **IF** `must_fail_before_impl == true` (mặc định `true` khi `wt_kind` là `bugfix | parity` hoặc truyền cờ tường minh): lệnh `--freeze-tests` PHẢI chạy trước bài test mục tiêu (`cargo nextest run` hoặc fallback `cargo test` nếu chỉ kiểm tra đơn lẻ trong môi trường test harness) và xác nhận exit code `!= 0` (`red_proof_verified = true`) rồi mới đóng băng hash (chứng minh test thật sự bắt được bug trước khi sửa). Nếu test đã xanh sẵn $\to$ trả lỗi `FREEZE_TEST_RED_PROOF_FAILED` (không đóng băng).
- **WHILE** WT đang ở `G-4` (`IMPLEMENT`): `PreToolUse` (`.agents/hooks/pre_tool_guard.ps1:144-155, 733`) tự động đọc `task_contract.json.frozen_acceptance_tests[*].path` và chặn mọi thao tác sửa file test đã đóng băng (`FROZEN_TEST_IMMUTABLE`).
- **WHEN** chạy `--audit-quality <WT-X>` ở `G-5`: `audit_frozen_acceptance_tests` (`mutation_freeze_gate.rs`) PHẢI đối chiếu lại `SHA-256` từng file trong `frozen_acceptance_tests` (và chạy kiểm chứng chuyển trạng thái `RED -> GREEN` cho từng file test):
  - **IF** file bị xóa hoặc lệch dù 1 byte hash $\to$ **BLOCKED (`FROZEN_TEST_TAMPERED`)**.
  - **IF** bài test đã đóng băng vẫn FAIL ở `G-5` $\to$ **BLOCKED (`FROZEN_TEST_STILL_RED`)**.

### R2 — Incremental Diff Mutation Testing Gate (`cargo-mutants --in-diff` + `nautilus_engineering` `cargo-nextest 0.9.150`, Layer 3B — `GAP-H4`, `Q2 = A`)
- **WHEN** chạy `--audit-quality <WT-X>` trên một workspace có `Cargo.toml` và có thay đổi file `.rs` production trong `crates/` (loại trừ `/tests/`):
  - `run_diff_mutation_gate` (`mutation_freeze_gate.rs`, gọi từ `quality_audit.rs`) PHẢI xuất unified diff `git diff <base>...HEAD -- crates/` (cộng thay đổi working tree nếu có) vào `.harness/wt_diff.patch` và gọi:
    ```text
    cargo mutants --in-diff .harness/wt_diff.patch --test-tool nextest --timeout 60 --output .harness/mutants_out
    ```
    (kèm truyền `CARGO_TARGET_DIR` an toàn nếu đang chạy trên repo không dùng chung target dir và bật `--test-tool-args=--cargo-profile=nextest` khi `Cargo.toml` có `[profile.nextest]`).
  - Đọc `.harness/mutants_out/outcomes.json`, tính `kill_rate = caught / (caught + missed)` (loại trừ `unviable`; `timeout` được tính là `caught` chỉ khi không vượt ngưỡng fail-closed theo schema `outcomes.json` chuẩn của `cargo-mutants`).
  - **IF** workspace không có `Cargo.toml` $\to$ skip hợp lệ với `NOT_APPLICABLE_NO_CARGO_WORKSPACE` (bảo toàn bất biến Red Line #2 cho fixture non-Cargo cũ `T1..T6`).
  - **IF** diff không có dòng code `.rs` production trong `crates/` (chỉ sửa docs/SQL/tests/config) $\to$ skip hợp lệ với `NOT_APPLICABLE_NO_RUST_DIFF`.
  - **IF** `cargo-nextest` hoặc `cargo-mutants` chưa được cài trên máy $\to$ **BLOCKED (`MUTATION_TOOL_MISSING`)** (không fail-open!) và in đúng lệnh cài đồng bộ `nautilus_engineering` (`tools.toml`):
    - `cargo binstall -y cargo-nextest@0.9.150 cargo-mutants` (hoặc `cargo install --locked cargo-nextest --version 0.9.150` và `cargo install --locked cargo-mutants`).
  - **IF** `kill_rate < 0.85` trên crate lõi (`module-b-strategy-core`, `module-e-risk-recon`, `nautilus-rust-harness`) HOẶC `kill_rate < 0.75` trên crate thường HOẶC có bất kỳ `missed` mutant nào nằm trong nhánh `L5_FAIL_CLOSED` / `Err(...)` / `is_finite()` / auth / kill-switch guard $\to$ **BLOCKED (`MUTATION_KILL_RATE_BELOW_THRESHOLD` hoặc `MUTATION_SAFETY_BRANCH_MISSED`)** và in rõ danh sách `file:line:mutation_desc` để Agent bổ sung assertion thật.

### R3 — AST `syn` Semantic Scanner Thay Thế Regex Blacklist (`RC-0A`, `RC-0D`, `GAP-H6`)
- **UBIQUITOUS**: Bổ sung duy nhất 1 crate chuẩn `syn = { version = "2", features = ["full", "visit"] }` vào workspace `Cargo.toml` và `crates/nautilus-rust-harness/Cargo.toml` để phân tích cây AST chuẩn xác trong `semantic_gates.rs` (parse lỗi AST $\to$ **BLOCKED (`AST_SYN_PARSE_ERROR`)**, fail-closed):
  1. **`NO_PARALLEL_WRAPPER_OVERLOAD` (`RC-0A` — Chặn bẫy Additive Wrapper)**:
     - **WHEN** diff thêm mới `pub fn <base>_with_<suffix>` hoặc `pub fn <base>_v2` trong khi `pub fn <base>` vẫn tồn tại trong workspace và có `>= 1` production caller chưa chuyển sang hàm mới (và `task_contract.json` không có `deprecation_waiver` còn hạn cho `<base>`) $\to$ **BLOCKED (`DUAL_PATH_WRAPPER_DRIFT`)**.
  2. **`SCATTERED_LITERAL_CALL_SITES` (`RC-0D` — Ép Single Choke Point)**:
     - **WHEN** một hàm ghi DB / rủi ro / thực thi (`persist_*`, `evaluate_*gate*`, `submit_*order*`) có `>= 3` production call sites truyền trực tiếp literal (`"live_production"`, `true`/`false`, số trần) cho tham số ngữ cảnh (`session_id`, `is_live_mode`, `execution_mode`) $\to$ **BLOCKED (`SCATTERED_LITERAL_CALL_SITES`)**, yêu cầu gom qua 1 `ExecutionContext` / Newtype duy nhất.
  3. **`AST_FAIL_OPEN_ON_SAFETY_DOMAIN`**:
     - **WHEN** cây AST (`syn::visit`) phát hiện `.unwrap_or(false)`, `.unwrap_or(true)`, `.unwrap_or(0.0)`, `.unwrap_or_default()` trên chuỗi gọi hàm chứa từ khóa miền an toàn (`kill_switch`, `recon`, `auth`, `unlock`, `gate`, `policy`, `risk`, `validate`, `parse_cost`, `verify`) ngoài `#[cfg(test)]` $\to$ **BLOCKED (`AST_FAIL_OPEN_SAFETY`)**.
  4. **`STRICT_CONFIG_DENY_UNKNOWN_FIELDS`**:
     - **WHEN** một `struct` mới/sửa trong diff có `#[derive(... Deserialize ...)]` thuộc nhóm struct cấu hình (`*Config`, `*Params`, `*Governance*`, `*Limits`, `*Contract`) mà thiếu `#[serde(deny_unknown_fields)]` $\to$ **BLOCKED (`CONFIG_MISSING_DENY_UNKNOWN_FIELDS`)**.
  5. **`ZERO_EXCLUSION_CREDENTIAL_SCAN`**:
     - Quét hardcoded DSN/password (`postgres://`, `timescale`, `nautilus_password`, `password=`) trên **100% file trong diff kể cả `tests/` và `#[cfg(test)]`** (xóa hoàn toàn vùng mù `exclude_path_contains: ["tests/"]` gây `RC-65-02`; chỉ cho phép biến môi trường / placeholder không chứa credential thật).
  6. **`UNWIRED_ENUM_AND_PUB_CRATE_REACHABILITY`**:
     - Mở rộng kiểm tra reachability từ `pub fn` sang cả `pub(crate) fn` và `enum` variants mới thêm trong diff (`0` nhánh `match` / tham chiếu xử lý trong production $\to$ **BLOCKED (`UNWIRED_DEAD_ARTIFACT`)**).

### R4 — Atomic Worktree Scope Cap (`GAP-H8`) & Trần Dòng Module `T7`
- **WHEN** `run_pure_rust_scope_and_blast_guard` (`universal_gates.rs:928`, ủy quyền sang `evaluate_atomic_scope_cap` trong `mutation_freeze_gate.rs`) quét diff của WT:
  - Đếm số file code/config/sql (`.rs`, `.sql`, `.json`, `.toml`, loại trừ `task_contract.json` và artifact hệ thống trong `is_permitted_system_artifact`):
  - **IF** số file `> 10` và `<= 15`: phát cảnh báo `ATOMIC_SCOPE_ADVISORY` (`Degraded` hoặc thông báo rõ, không chặn).
  - **IF** số file `> 15` và `task_contract.json` không có `owner_mega_wt_waiver: true` kèm `owner_waiver_reason` không rỗng $\to$ **BLOCKED (`ATOMIC_SCOPE_CAP_EXCEEDED`)**, buộc tách Micro-WT chống Context Rot.
- **UBIQUITOUS (Bảo vệ trần `T7 <= 2,500` prod lines)**:
  - `universal_gates.rs` (hiện `2,481/2,500`), `lifecycle.rs` (`2,411/2,500`), `doct_scanner.rs` (`2,466/2,500`), và `quality_audit.rs` (`<= 2,500`) PHẢI giữ dưới `2,500` dòng production bằng cách đặt logic R1/R2/R4 trong `mutation_freeze_gate.rs` (và đăng ký `mutation_freeze_gate.rs` vào `lib.rs`, `semantic_gates.rs::core_harness_files`, `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`).

### R5 — Siết `D:\harness-flow\Cargo.toml` & `clippy.toml` Khớp `nautilus_engineering` (`GAP-H6`)
- **UBIQUITOUS**: Cập nhật `D:\harness-flow\Cargo.toml`:
  - Bổ sung `[profile.nextest]` (`inherits = "test"`, `debug = false`) khớp 100% với `D:\nautilus-rust-v2\Cargo.toml:138-140`.
  - Bổ sung `[workspace.lints.clippy]`:
    - `float_cmp = "deny"`
    - `wildcard_enum_match_arm = "warn"` (kèm gắn `#[deny(clippy::wildcard_enum_match_arm)]` trên các nhánh match của `LifecycleState`, `FindingSeverity`, `ReviewerVerdict`).
- **UBIQUITOUS**: Cập nhật `D:\harness-flow\clippy.toml` khớp `.nautilus-engineering/clippy.toml` đồng thời bảo toàn test config hiện có:
  - Giữ nguyên `allow-unwrap-in-tests = true`, `allow-expect-in-tests = true`, `allow-panic-in-tests = true`.
  - Thêm `cognitive-complexity-threshold = 25`, `too-many-arguments-threshold = 8`, `type-complexity-threshold = 300`.
  - Thêm `disallowed-methods = [{ path = "std::thread::sleep", reason = "Forbid unbounded OS thread::sleep; bounded sync child-process poll loops in CLI must explicitly justify #[allow(clippy::disallowed_methods)]." }]` và gắn `#[allow(clippy::disallowed_methods)]` có lý do timeout tường minh tại đúng 2 điểm poll tiến trình con đồng bộ hiện hữu (`c3_evaluator.rs:1507` `50ms`, `pg_store.rs:2351` `25ms`). *(Không bật `nursery` lint `cognitive_complexity = "warn"` toàn workspace trong `WT-56` để không phá Atomic Scope Cap ở 9 hàm legacy).*

### R6 — Tính Di Động Đa Dự Án `.harness/` Trong `doct_scanner.rs`
- **UBIQUITOUS**: Thêm `".harness"` vào `ALLOWED_ROOT_DIRS` trong [`doct_scanner.rs`](../../crates/nautilus-rust-harness/src/doct_scanner.rs#L33-L50) (`+1` dòng, tổng `2,467/2,500`) để các tệp `.harness/wt_diff.patch`, `.harness/mutants_out/`, `.harness/last_verify_receipt.json`, `.harness/c3_*` không bị gắn cờ `[FORBIDDEN_ROOT_DIRECTORY]` khi chạy `--sync --verify` trên `D:\nautilus-rust-v2` hoặc bất kỳ dự án Rust nào khác.

---

## 2. [ASSUMPTIONS_AND_OPEN_QUESTIONS] (5 Trục Khóa Mờ Nhạt — Đã Chốt)

| Trục | Khai Báo Cố Định | Trạng Thái |
| :--- | :--- | :---: |
| **1. Origin** | Quyết định Owner `Q2 = A`; đồng bộ phiên bản `cargo-nextest = "0.9.150"` & `cargo-binstall = "1.26.2"` từ `D:\nautilus-rust-v2\.nautilus-engineering\tools.toml` (`nautechsystems/nautilus_engineering`) + `[profile.nextest]` từ `D:\nautilus-rust-v2\Cargo.toml`; thêm `syn` (`2.x`) từ `crates.io`; ngưỡng `85%/75%` và Atomic Cap `<= 15` từ `REPORT_HARNESS_V1_ROOT_CAUSE_AUDIT.md`. | `RESOLVED` |
| **2. Units & Bounds** | Timeout per-mutant = `60s`; core crate kill rate `>= 0.85`; non-core `>= 0.75`; safety-branch missed mutants `== 0`; Atomic Cap: advisory `> 10`, block `> 15` files; mọi module `src/*.rs <= 2,500` prod lines (`T7`); `main.rs <= 450`. | `RESOLVED` |
| **3. Failure Behavior (`IF`)** | Thiếu `cargo-mutants`/`cargo-nextest` trên repo có `Cargo.toml` & Rust diff $\to$ `BLOCKED (MUTATION_TOOL_MISSING)`; không có `Cargo.toml` $\to$ `NOT_APPLICABLE_NO_CARGO_WORKSPACE`; không có diff `.rs` production $\to$ `NOT_APPLICABLE_NO_RUST_DIFF`; parse AST `syn` lỗi $\to$ `BLOCKED (AST_SYN_PARSE_ERROR)`. | `RESOLVED` |
| **4. Auth / Risk Boundary** | `owner_mega_wt_waiver` và `deprecation_waiver` chỉ hợp lệ khi có trong `task_contract.json` đã được duyệt trước `G-4`; `frozen_acceptance_tests` bị khóa bất biến bởi `pre_tool_guard.ps1` trong suốt `G-4`. | `RESOLVED` |
| **5. Cross-Domain Impact** | Thêm đúng `1` dependency (`syn`) vào `nautilus-rust-harness` (được phép theo Ponytail Rung 4 nhờ khai báo tường minh trong SPEC); `0` tác động lên runtime crates của `D:\nautilus-rust-v2`; giữ nguyên `nautilus-testkit`/`proptest` ở tầng ứng dụng trading của `D:\nautilus-rust-v2` để không làm nhiễm domain vào Harness OS. | `RESOLVED` |

---

## 3. Tiêu Chí Nghiệm Thu (`Acceptance Criteria`)

1. **AC-WT56-01 (`AC-V2-03`)**:
   - Deterministic test + live fixture Rust có nhánh `if price <= 0.0 { return Err("L5_FAIL_CLOSED"); }` nhưng chỉ có test `price = 100.0` $\to$ `run_diff_mutation_gate` trả **BLOCKED (`missed = 1`, `MUTATION_SAFETY_BRANCH_MISSED`)**; thêm test biên `price = 0.0` và `-1.0` $\to$ **PASS (`100%`)**.
   - Negative test: khi giả lập thiếu `cargo-nextest` hoặc `cargo-mutants` $\to$ trả **BLOCKED (`MUTATION_TOOL_MISSING`)** kèm lệnh cài đúng phiên bản `cargo-nextest@0.9.150`.
2. **AC-WT56-02 (`AC-V2-05` & `AC-V2-09`)**: Unit tests AST `syn` chứng minh bắt chính xác cả 6 quy tắc: (a) `foo_with_v2` song song `foo` (`DUAL_PATH_WRAPPER_DRIFT`), (b) `>= 3` call sites truyền `"live_production"` (`SCATTERED_LITERAL_CALL_SITES`), (c) `is_redis_kill_switch_tripped().unwrap_or(false)` (`AST_FAIL_OPEN_SAFETY`), (d) config struct thiếu `deny_unknown_fields` (`CONFIG_MISSING_DENY_UNKNOWN_FIELDS`), (e) dummy DSN nằm trong `#[cfg(test)]` / `tests/` (`ZERO_EXCLUSION_CREDENTIAL_SCAN`), (f) `pub(crate) fn` / `enum` variant mới không có nhánh `match` (`UNWIRED_DEAD_ARTIFACT`).
3. **AC-WT56-03**: Test `--freeze-tests` chứng minh: (a) kiểm chứng `RED` trước khi đóng băng, (b) ghi `frozen_acceptance_tests[*].path` khớp 100% với `pre_tool_guard.ps1`, (c) sửa 1 byte trong file test đã đóng băng bị **BLOCKED (`FROZEN_TEST_TAMPERED`)**.
4. **AC-WT56-04**: Test Atomic Scope Cap chứng minh diff `16` files `.rs` không có `owner_mega_wt_waiver` bị **BLOCKED (`ATOMIC_SCOPE_CAP_EXCEEDED`)**, có `owner_mega_wt_waiver: true` + `owner_waiver_reason` không rỗng $\to$ PASS; và chính `WT-56` có `14 <= 15` file code/config.
5. **AC-WT56-05**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (bao gồm `T7` mọi module `<= 2,500` prod lines), `cargo nextest run --cargo-profile nextest`, `--sync --verify` (kể cả `.harness` trong `ALLOWED_ROOT_DIRS`), và Remote GitHub Actions CI `3/3` PASS 100%.
