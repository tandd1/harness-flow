---
name: platform-test-audit
version: "1.0.0"
description: >-
  USE WHEN: Writing, reviewing, or auditing unit/integration tests across crates/** or tests/** to enforce anti-vacuous assertions, 4 Authoring Questions, and zero mock/synthetic slop.
  SKIP WHEN: Editing documentation-only files with no test or source code changes.
---

# Test Selection & Multi-Dimensional Test Audit (`platform-test-audit`)

## Overview
Test selection optimization, authoring gate enforcement, mutation testing, anti-vacuous assertion checks, and anti-patchwork test governance.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `test-audit`
- `ops-targeted-test-selector`

---

## Section: Source `test-audit`

# Test Audit Skill (Nautilus-V2 Edition)

> **Mục tiêu:** Chặn đứng các bài test rác, test lừa đảo (fake passes), test chỉ chạy mock tự biên tự diễn, và ngăn chặn việc tạo ra các "test-only seams" hoặc code mồ côi không ai gọi.

---

## 1. The 4 Mandatory Authoring Questions (Cổng 4 Câu Hỏi Bắt Buộc)

Trước khi viết bất kỳ file test hoặc hàm test nào trong `tests/`, Agent **BẮT BUỘC** phải trả lời rõ ràng 4 câu hỏi này. Thiếu câu trả lời đồng nghĩa với việc **chưa được phép viết test**:

1. **Observable Behavior (Hành vi quan sát được):**
   * *Test này bảo vệ hành vi quan sát được nào, transition của state machine nào, hay contract độc lập nào của hệ thống?*
   * Trả lời cụ thể: Khi input là X, state chuyển từ A sang B và output/event là Y.
2. **Credible Regression (Tình huống hồi quy thực tế):**
   * *Lỗi thực tế nào (credible bug/regression) sẽ làm test này FAIL?*
   * Nếu không chỉ ra được lỗi thực tế nào có thể phát sinh, bài test này không có giá trị bảo vệ.
3. **Existing Coverage (Tại sao test hiện có chưa bắt được?):**
   * *Tại sao bộ test hiện tại không phát hiện được lỗi đó?*
   * Mỗi contract chỉ có MỘT owner test duy nhất tại boundary mạnh nhất. Nếu có thể mở rộng một test case có sẵn (ví dụ: thêm tham số vào `@pytest.mark.parametrize` hoặc bảng data), **CẤM** tạo thêm file test hoặc hàm test mới lặp lại logic setup.
4. **Wiring & Seam Check (Kiểm tra đấu nối & khe hở chỉ phục vụ test):**
   * *Test này có đòi hỏi một export, parameter, cờ `if is_testing`, hay wrapper nào mà **không có caller nào trong production code (`src/`, `runtime/`)** cần hay không?*
   * **Nếu CÓ:** DỪNG LẠI NGAY. Bạn đang tạo ra một "Test-Only Seam". Hãy di chuyển test ra đúng ranh giới thực tế (Real Boundary) và đấu nối component vào production code trước.

---

## 2. Junk Patterns Checklist (Danh Sách Mẫu Test Rác Cần Chặn Ngay Lúc Viết)

Bất kỳ test nào khớp với một trong các mẫu sau sẽ bị **FAIL GATE** ngay lập tức:

* 🚫 **Orphan Production Code:** Viết test cho class/function mới được tạo trong `src/` nhưng symbol đó có **0 caller** trong toàn bộ mã nguồn chính (`src/`, `runtime/`).
* 🚫 **Self-Fulfilling Mocks:** Mock tự triển khai luôn logic mà test đang assert, hoặc mock toàn bộ các thành phần khiến test chỉ kiểm tra sự tồn tại của mock chứ không chạm vào logic thật.
* 🚫 **Assertion-free Coverage Probes:** Chạy code chỉ để tăng dòng test coverage nhưng không assert kết quả trả về, không kiểm tra đột biến state hay side-effect.
* 🚫 **Test-Only Seams / Wrappers:** Tạo các hàm helper, wrapper, hoặc biến toàn cục trong `src/` chỉ để file test gọi.
* 🚫 **Implementation-Coupled Tests:** Assert chi tiết triển khai nội bộ (tên biến private, thứ tự gọi hàm private) thay vì assert hành vi đầu ra; khiến code không thể refactor dù logic nghiệp vụ không đổi.
* 🚫 **Near-Duplicate Tests:** Sao chép lại 90% logic của một test đã có thay vì gom chung vào table-driven test.
* 🚫 **Negative Controls Passing for Unrelated Reasons:** Test case thất bại mong muốn nhưng pass do vướng phải một validate vòng ngoài khác chứ không chạm tới guard đang cần kiểm thử.

---

## 3. Red-Green Bug Fix Protocol (Giao Thức Red-Green Bắt Buộc Khi Sửa Bug)

> *"A regression test that never demonstrably failed proves the mock, not the fix."*  
> *(Một bài test hồi quy chưa từng thực sự fail thì chỉ chứng minh rằng cái mock pass, chứ không chứng minh code đã được sửa).*

Khi thực hiện sửa lỗi (Bug Fix), Agent bắt buộc phải thực hiện đúng 3 bước:
1. **Bước 1 (Red Stage - Chứng minh lỗi tồn tại):**
   * Viết test mô tả tình huống xảy ra bug.
   * Chạy test trên **mã nguồn hiện tại (chưa sửa)**:
     ```powershell
     python -m pytest tests/path/to/test.py
     ```
   * Terminal **BẮT BUỘC PHẢI FAIL** đúng mã lỗi / assertion mong muốn. Ghi nhận stdout làm bằng chứng tái hiện.
2. **Bước 2 (Green Stage - Sửa gốc rễ trong Source chính):**
   * Sửa lỗi trong `src/` hoặc `runtime/` tại module sở hữu logic đó.
3. **Bước 3 (Verify):**
   * Chạy lại test. Terminal **BẮT BUỘC PHẢI PASS** với exit code = 0.

---

## Section: Source `ops-targeted-test-selector`

# Targeted Test Selector

Use this mapping to avoid slow full-suite runs while still testing the right blast radius (`d=1` direct callers and `d=2` indirect dependents).

## Adaptive Contract-Driven Verification Rule (`GAP-08`)

- Select verification commands based on the candidate's changed files, `task_contract.json.allowed_paths`, and upstream call-graph impact (`gitnexus_impact` / `codegraph_explore`).
- Never hardcode specific Task IDs (`TASK-*`, `story-*`), Phase IDs (`WP*`), or Release IDs (`NHR-1.1.14`) into production/runtime/verifier code just to make a targeted test pass. All checks and tests must remain valid across arbitrary task contracts.

## Mapping

```text
src/v11_portfolio/nautilus_adapter.py
  python -m pytest tests/test_v11_phase1.py tests/test_runtime_container_fixes.py -q

scripts/daily_hmm_refit.py
  python -m pytest tests/v7_refactored/test_hmm_fallback.py tests/v7_refactored/test_hmm_refit_lock.py -q

scripts/centralized_tele_reporter.py
  python -m pytest tests/observability/test_centralized_reconciler_logic.py tests/observability/test_reconciler_event_persistence.py -q

scripts/sync_feature_store.py
  python -m pytest tests/test_runtime_container_fixes.py -q
  plus SQL/data readiness checks for cvd_realtime and v7_feature_store

src/workers/portfolio_risk_worker.py or src/analysis/portfolio_risk_engine.py
  python -m pytest tests/test_v11_portfolio_risk_engine.py tests/test_runtime_container_fixes.py -q

src/analysis/market_state_engine.py or src/workers/market_state_worker.py
  python -m pytest tests/test_v11_market_state_engine.py -q

tools/harness or docs/Stories/docs/Traces
  python -m py_compile tools/harness/*.py
  .\harness.cmd score-trace --task <TASK_ID>
```

Always add:

```powershell
python -m py_compile <changed-python-files>
```

For containerized runtime work, recreate affected containers via `docker compose -f docker-compose-postgres.yml up -d --no-deps <service>` (never `docker restart`) and verify `docker logs --since 1m`.

---
