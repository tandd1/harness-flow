---
name: platform-test-audit
version: "2.0.0"
description: >-
  USE WHEN: Writing, reviewing, or auditing unit/integration tests across crates/** or tests/** to enforce anti-vacuous assertions, 4 Authoring Questions, and zero mock/synthetic slop.
  SKIP WHEN: Editing documentation-only files with no test or source code changes.
---

# Test Selection & Multi-Dimensional Test Audit (`platform-test-audit`)

## Overview
Pure-Rust test selection optimization, authoring gate enforcement, mutation testing (`cargo-mutants` + `cargo-nextest`), anti-vacuous assertion checks, and `nautilus_trader`'s **Projection Rule** across `D:\harness-flow` and `D:\nautilus-rust-v2`.

---

## 1. The 4 Mandatory Authoring Questions (Cổng 4 Câu Hỏi Bắt Buộc)

Trước khi viết bất kỳ file test hoặc hàm `#[test]` nào trong `crates/**/src/*.rs` hoặc `tests/*.rs`, Agent **BẮT BUỘC** phải trả lời rõ 4 câu hỏi sau:

1. **Observable Behavior (Hành vi quan sát được):**
   - *Test bảo vệ hành vi quan sát được nào, state-machine transition nào, hay contract `L5_FAIL_CLOSED` nào?* (Input X -> State A -> B -> Output/Err Y).
2. **Credible Regression (Tình huống hồi quy thực tế):**
   - *Lỗi thực tế nào (credible bug/regression) sẽ làm test này FAIL?*
3. **Existing Coverage (Tại sao test hiện có chưa bắt được?):**
   - *Mỗi contract chỉ có MỘT owner test tại boundary mạnh nhất.* Nếu có thể mở rộng table-driven test / loop cases hiện có, **CẤM** tạo file test mới lặp lại setup.
4. **Wiring & Seam Check (Kiểm tra đấu nối — Zero Test-Only Seams):**
   - *Test có đòi hỏi export, parameter, cờ `if is_testing`, hay parallel wrapper (`RC-0A`) nào mà production code (`crates/**/src/`) không cần không?*
   - **Nếu CÓ**: DỪNG NGAY. Di chuyển test ra Real Boundary và đấu nối vào production code trước.

---

## 2. Junk Patterns Checklist (FAIL GATE Ngay Lúc Viết)

- **Orphan Production Code**: Test cho hàm/struct mới có `0` production callers (`[UNWIRED_DEAD_ARTIFACT]`).
- **Self-Fulfilling Mocks**: Mock tự hiện thực logic đang assert, không chạm logic thật.
- **Assertion-Free Coverage Probes**: Chạy code mà không assert return value / state mutation / error code.
- **Test-Only Seams / Parallel Wrappers (`RC-0A`)**: Tạo wrapper phụ chỉ để tránh cập nhật call-site test cũ.
- **Implementation-Coupled Tests**: Assert private field names thay vì observable contract.
- **Near-Duplicate Tests**: Nhân bản setup thay vì gom table-driven test cases.
- **False-Green Negative Controls**: Test pass do chạm validate sớm bên ngoài thay vì guard mục tiêu (bài học `WT-60A` `lifecycle.rs:322`).

---

## 3. Red-Green Bug Fix Protocol & Nautilus Projection Rule

> *"A regression test that never demonstrably failed proves the mock, not the fix."*

1. **Red Stage**: Viết test tái hiện đúng bug và chạy `cargo nextest run -E 'test(<target>)'` trên code chưa sửa -> **BẮT BUỘC FAIL** đúng mã lỗi/assertion.
2. **Green Stage**: Sửa gốc rễ trong production crate (`crates/*/src/`), giữ nguyên mọi assertion hiện có (`Red Line #2`).
3. **Verify**: Chạy `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace --profile ci`, và `cargo mutants --in-diff` (`--audit-quality WT-X`).

### Nautilus Testing Ladder (*Projection Rule*)
Khớp độ sâu kiểm thử với độ rủi ro module (theo `nautilus_trader` + `WT-60B`):
- **Core / Safety / Risk / Harness Engines (`>= 85%` mutation kill, `0` safety-branch missed, `0` timeout saturation)**: Unit + fail-closed `L5_FAIL_CLOSED` boundary tests + diff `cargo-mutants` (`--profile mutants`, `--fail-fast`, `--timeout-multiplier 3.0`).
- **Math / Parser / Serialization / Indicator Invariants**: Table-driven boundary tests (`NaN`/`Inf`/UTF-8/empty/corrupt) + property checks.
- **Adapters & Integration Boundaries**: Bounded E2E tests (`crates/*/tests/`) + live PostgreSQL `:5442` / TimescaleDB `:5443` rollback canaries (`--dbtest-verify` khi có SQL DDL).

---

## 4. Contract-Driven Targeted Test Selection (`GAP-08`)

Chọn lệnh kiểm thử theo `task_contract.json.allowed_paths` và tác động `codegraph_explore` / `graphify` (`d=1`/`d=2`). Cấm hardcode Task ID / Phase ID / Release ID trong production hoặc verifier code.

```powershell
# 1. Targeted unit/module run (fast local feedback with fail-fast)
cargo nextest run --workspace --lib --profile mutants -E 'test(<module_stem>::)'

# 2. Full CI parity check (fmt + clippy + rustdoc + nextest CI profile)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
$env:RUSTDOCFLAGS = "-D warnings"; cargo doc --no-deps --workspace
cargo nextest run --workspace --profile ci

# 3. Living Doct & full quality/mutation gate
D:\harness-flow\harness-rust.cmd --sync --verify
D:\harness-flow\harness-rust.cmd --audit-quality WT-X
```

Với thay đổi container, recreate duy nhất service bị ảnh hưởng bằng `docker compose up -d --no-deps <service>` (cấm `docker restart`) và kiểm tra `docker logs --since 1m`.
