---
name: platform-aerospace-assurance
version: "1.0.0"
description: >-
  USE WHEN: Performing DO-178C / STPA hazard analysis, fault containment zone verification, 5-layer ICD fail-closed boundary reviews, or architectural impact audits across crates/** and harness/**.
  SKIP WHEN: Trivial documentation formatting with zero impact on safety-critical code or ICD contracts.
---

# Aerospace Safety Assurance & Architecture Review (`platform-aerospace-assurance`)

## Overview
Aerospace-grade safety engineering (DO-178C, ARP4761, STPA, NASA ICD) applied to safety-critical trading pipelines, 5-layer boundary containment, and architectural impact reviews.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `ops-aerospace-assurance`
- `platform-architecture-impact-review`

---

## Section: Source `ops-aerospace-assurance`

# Aerospace Software Assurance & Hazard-First Protocol

> **Mục tiêu:** Chấm dứt vòng lặp "mỗi lần review lại lòi ra một lỗi tiềm ẩn" (Whack-a-Mole). Chuẩn hóa phương pháp thiết kế và thẩm định theo tư duy an toàn nhiệm vụ hàng không vũ trụ (NASA NPR 7150.2, DO-178C Level A, ESA ECSS-E-ST-40C) vào hệ thống Harness OS và Nautilus V2.

---

## 1. Triết Lý Cốt Lõi: State-Space thay vì Symptom-Patching

Trong các hệ thống thông thường, kỹ sư thường sửa lỗi theo triệu chứng: gặp lỗi nào vá lỗi đó. Nhưng trong hệ thống kiểm soát nhiệm vụ (Mission-Critical Assurance Gate):
* **Sửa theo triệu chứng (Reactive Patching)** sẽ liên tục để lộ góc chết, biến Reconciler thành một tập hợp các câu lệnh `if...else` chắp vá.
* **Mô hình hóa Không gian Trạng thái (State-Space Modeling)**: Mọi dữ liệu đầu vào (Manifest, Artifact, Binding, Receipt, Seal) chỉ tồn tại trong một số trạng thái toán học hữu hạn. Hệ thống bắt buộc phải chứng minh đã xử lý fail-closed trên **100% không gian trạng thái** đó trước khi viết code.

---

## 2. HARD-GATE 1 — Lập Ma Trận Mối Nguy (Hazard Matrix First)

**QUY TẮC BẮT BUỘC:** CẤM mở file code production để sửa trước khi lập xong Ma trận Mối nguy cho thành phần cần xử lý.

Mọi đầu vào kiểm chứng (Verification Input) phải được đối soát qua 6 chế độ lỗi chuẩn (The 6 Failure Modes):

| Mã | Chế độ lỗi (Failure Mode) | Kịch bản đối kháng (Adversarial Scenario) | Hành vi bắt buộc |
| :---: | :--- | :--- | :---: |
| **FM-1** | **Missing** (Vắng mặt) | Tệp hoặc trường dữ liệu hoàn toàn không tồn tại trên đĩa / payload. | `FAIL-CLOSED` (Abort / Reject) |
| **FM-2** | **Empty / Corrupted** | Tệp 0-byte, tệp rỗng `{}`, hoặc chuỗi JSON/YAML sai cú pháp. | `FAIL-CLOSED` (Parse Error) |
| **FM-3** | **Identity Mismatch** | Tệp hợp lệ nhưng thuộc về `task_id`, `run_id`, hoặc `work_generation` khác. | `FAIL-CLOSED` (Mismatched Lineage) |
| **FM-4** | **Tampered / Drift** | Nội dung bị sửa đổi sau thời điểm sinh (sai SHA-256 hoặc lệch cấu hình runtime). | `FAIL-CLOSED` (Integrity / Drift Violation) |
| **FM-5** | **Forged Provenance** | Tệp nằm ở đường dẫn lạ, thư mục giả mạo, hoặc lợi dụng so sánh chuỗi lỏng lẻo (`.endswith`). | `FAIL-CLOSED` (Untrusted Path) |
| **FM-6** | **Signature Bypass** | Caller truyền token rỗng, bỏ qua chữ ký HMAC, hoặc tự tính hash từ chính index rồi tự khen. | `FAIL-CLOSED` (Untrusted Authority) |

---

## 3. HARD-GATE 2 — Bộ Quy Tắc Bất Biến "Zero Heuristic" (Code Rules)

Bất kỳ dòng code nào vi phạm một trong các quy tắc sau trong tầng Gate / Verifier / Reconciler đều bị coi là **DEFECT**:

1. **Tuyệt đối cấm Path Substring / Endswith Matching:**
   * ❌ *Cấm:* `if str(path).endswith("governance"):` hoặc `if "task_contracts" in str(path):`
   * ✅ *Bắt buộc:* `path.resolve() == canonical_root.resolve()` hoặc kiểm tra phân cấp cha con chính quy qua `parent.resolve()`.
2. **Tuyệt đối cấm "File Exists = Verified":**
   * ❌ *Cấm:* `if binding_path.exists(): has_verified = True`
   * ✅ *Bắt buộc:* Phải parse cấu trúc, kiểm tra schema, đối soát hash với `prepare_receipt` và kiểm tra độ trôi dạt (`verify_binding_drift`).
3. **Tuyệt đối cấm "Permissive Secret Fallback":**
   * ❌ *Cấm:* `if self.secret_key: verify_hmac()` (nếu không có key thì âm thầm cho qua).
   * ✅ *Bắt buộc:* Khi một hành động đòi hỏi niêm phong, việc thiếu secret key hoặc thiếu signature phải ngay lập tức ném lỗi `FAIL-CLOSED`.
4. **Chuẩn hóa Serialization theo RFC 8785 (JCS):**
   * Mọi bằng chứng trước khi băm SHA-256 hoặc ký HMAC phải đi qua bộ tuần tự hóa chuẩn hóa xác định (deterministic key sorting, không khoảng trắng dư thừa, UTF-8 byte stream).

---

## 4. HARD-GATE 3 — Chu trình Kiểm thử RED-First Toàn Diện (Exhaustive TDD)

Thay vì viết 1 test rồi sửa code 1 lần:

1. **Bước 1 (RED Suite):** Viết đồng loạt toàn bộ các test case đối kháng tương ứng với 6 Failure Modes trong bảng Hazard Matrix.
2. **Bước 2 (Execute RED):** Chạy test trên mã nguồn chưa sửa. Ghi nhận terminal output chứng minh **toàn bộ các ca đối kháng đều bắt đúng lỗ hổng (FAIL)**.
3. **Bước 3 (Single Minimal Fix):** Sửa mã nguồn production tại đúng module sở hữu logic (Root Cause First). Cấm thêm cờ chắp vá ở downstream callers.
4. **Bước 4 (GREEN Suite):** Chạy lại toàn bộ test suite. Tất cả phải chuyển sang **PASS** trong một lần nghiệm thu duy nhất.

---

## 5. HARD-GATE 4 — Phân Định Trách Nhiệm Maker – Checker

1. **Maker (Antigravity / Worker):**
   - Lập Hazard Matrix.
   - Viết test đối kháng và thực hiện sửa lỗi.
   - Cung cấp lệnh thực thi chính xác và bằng chứng terminal cho Checker.
   - **Tuyệt đối không tự ý commit, merge hoặc tự kết luận "đã đủ an toàn".**
2. **Checker (Reviewer / CloudHarness / Verifier độc lập):**
   - Chạy kiểm thử độc lập trong môi trường cô lập chuẩn tắc (chỉ định rõ `.venv` runtime, không dùng môi trường bị nhiễm tạp).
   - Thẩm định độ bao phủ của Hazard Matrix xem có bỏ sót Failure Mode nào không.
   - Cấp lệnh Approved chính thức trước khi Maker thực hiện candidate commit.

---

## 6. HARD-GATE 5 — Chuẩn Phối Hợp BA $\leftrightarrow$ DEV Hàng Không Vũ Trụ: ICD, DO-178C Coupling & STPA (`Prepare Gate`)

Trong công nghiệp Hàng không Vũ trụ và Hệ thống Nhiệm vụ Tới hạn (NASA Systems Engineering `NASA/SP-2016-6105`, `DO-178C Level A`, `ARP4754A`, và `STPA` của MIT), **80% thảm họa phần mềm không xảy ra do một hàm tính toán sai (đã có Unit Test bắt), mà xảy ra tại RANH GIỚI GIAO TIẾP (Interface Boundary) giữa các phân hệ** (ví dụ: Tàu Mars Climate Orbiter nổ vì phân hệ A của Lockheed Martin xuất lực đẩy theo đơn vị `lbf·s`, còn phân hệ B của NASA đọc theo đơn vị `N·s` — cả hai phân hệ đều PASS 100% Unit Test riêng lẻ!).

Để BA/Architect (khi viết Spec) và DEV (khi chạy `prepare` trước khi code) cover 100% không bỏ sót bất kỳ lỗi ranh giới nào, bắt buộc áp dụng **3 Công Cụ Chuẩn Thế Giới** sau:

### 6.1. NASA Systems Engineering (`NASA/SP-2016-6105`): Bảng ICD (Interface Control Document) & Ma Trận $N^2$
Trước khi chốt bất kỳ Spec nào có luồng dữ liệu đi qua $\ge 2$ thành phần, BA/Architect bắt buộc lập bảng **ICD 5 Tầng** (thay vì chỉ vẽ sơ đồ khối trừu tượng):
1. **Tầng 1 — AST Call-Graph (`CodeGraph` & `Graphify`)**: Tên hàm Producer, tên hàm Consumer, chữ ký hàm.
2. **Tầng 2 — Physical Process & Container Boundary (`docker-compose`)**:
   - Producer chạy ở Container/OS Process nào? Consumer chạy ở Container/OS Process nào?
   - Nếu khác Process: Giao tiếp qua Volume nào (`./data`, `./logs`, `./reports` đã mount ở cả 2 bên chưa?), hay qua RAM (đã có cơ chế `reload_if_updated()` định kỳ ở phía Consumer chưa?), biến `.env` nào bật/tắt luồng?
3. **Tầng 3 — Live Database Schema & Unit/Format Contract (`information_schema` + Sample Data)**:
   - Chạy truy vấn trực tiếp trên DB thật (`PostgreSQL` 5432 / `TimescaleDB` 5433) để đối chiếu **tên cột vật lý** (cấm đoán tên cột SQL).
   - Đối chiếu **định dạng giá trị (Data Format / Unit)** giữa 2 bảng (ví dụ: bảng A lưu `'BTCUSDT-PERP.BINANCE'`, bảng B lưu `'BTCUSDT'` $\to$ bắt buộc khai báo hàm chuẩn hóa `normalize_symbol` ngay trong ICD).
4. **Tầng 4 — Serialization & Envelope Schema (`JSON / Dict / Queue`)**:
   - Đối chiếu cấu trúc thực tế khi serialize (`event["payload"]["decision"]` vs `event["decision"]`, hoặc đường dẫn `reports/<task_id>/<run_id>/execution_context.json`).
5. **Tầng 5 — Fault Containment & Zero Silent Fallback**:
   - Cấm dùng `except Exception:` để âm thầm gán giá trị giả (`0.0`) khi câu lệnh SQL hoặc file I/O bị lỗi schema.

### 6.2. DO-178C §6.4.4.2: Kiểm Chứng Data Coupling & Control Coupling
Tiêu chuẩn hàng không `DO-178C §6.4.4.2` quy định rõ: **Unit Test dùng Mock (Host/Isolated Test) KHÔNG ĐƯỢC CÔNG NHẬN là bằng chứng thông luồng tích hợp**, vì Mock luôn được lập trình viên gán theo giả định chủ quan của mình.
- **Data Coupling Check**: Phải lấy 1 mẫu output thật từ Producer (hoặc dòng dữ liệu thật từ DB A) truyền trực tiếp vào Consumer (hoặc câu query thật trên DB B).
- **Control Coupling Check**: Kiểm tra các biến điều khiển luồng (`os.getenv`, cron timer, đường dẫn thư mục động theo `run_id`) trên đúng cấu hình `docker-compose-postgres.yml` thực tế.

### 6.3. MIT STPA (Systems-Theoretic Process Analysis): Kiểm Toán Vòng Lặp Phản Hồi (Feedback Control Loop)
Mọi hệ thống học khép kín (Closed-Loop Learning) đều gồm 4 mắt xích: **Controller $\to$ Actuator $\to$ Controlled Process $\to$ Sensor/Feedback**.
- Nếu bất kỳ mắt xích nào bị tắc (ví dụ: hàng đợi `PENDING` 703,539 dòng bị nghẽn FIFO không bao giờ xử lý tới các sự kiện `REJECTED:*` mới), toàn bộ vòng lặp phản hồi bị "mù" dù không có hàm nào văng crash!

### 6.4. Chốt Chặn Tại Bước `harness.cmd prepare` — Quy Tắc `SPEC_AMENDMENT_REQUIRED`
Trong luồng Harness, bước `prepare` (ngay sau `specify` và trước khi viết code) là **Cổng Kiểm Định Thiết Kế Tới Hạn (Critical Design Review — CDR)**:
- Khi chạy bước chuẩn bị (`prepare` / Step 0 Preflight), DEV/Agent bắt buộc chạy **Kiểm tra chéo ICD 5 Tầng** (đối chiếu `SPEC.md` với `CodeGraph` + `docker-compose-postgres.yml` + `Live DB Schema`).
- **Nếu phát hiện bất kỳ điểm nào trong Spec lệch với Schema DB thật, thiếu Volume Mount, khác Process RAM, hoặc lệch định dạng Symbol/JSON**:
  1. **DỪNG NGAY LẬP TỨC (`HALT — [SPEC_AMENDMENT_REQUIRED]`)** — tuyệt đối không được vừa code vừa tự chế cách vá!
  2. Báo cáo rõ bảng sai lệch ICD cho BA/Owner.
  3. Cập nhật lại bản `SPEC.md` (và `task_contract.json` nếu phát sinh file cần sửa) để Spec phản ánh đúng 100% thực tế vật lý.
  4. Chạy lại `prepare` đạt `READY` rồi mới bắt đầu viết code.

### 6.5. Chuẩn Hồ Sơ BA & Kiến Trúc Sư Hệ Thống (Business Analyst Architecture Dossier Standard)
Mọi cuộc rà soát hoặc đại tu module kiến trúc (như Modules A $\to$ E) bắt buộc phải đóng gói thành một **Hồ Sơ Kiến Trúc (Architecture Dossier)** lưu trữ tại `docs/architecture/dossiers/MODULE_<NAME>_DOSSIER.md` gồm đúng 5 thành phần chuẩn hóa:
1. **Khái Quát Nghiệp Vụ & Bối Cảnh (Executive Summary & Business Context)**: Vai trò của module trong hệ thống, các đối tác giao tiếp chính.
2. **Mô Hình Kiến Trúc C4 (C4 Model Level 2 Container & Level 3 Component Flowchart)**:
   - Sơ đồ C4 Container thể hiện vị trí container/process, volume mount, và kênh kết nối (PostgreSQL, Redis, File IPC).
   - Sơ đồ C4 Component logic (Mermaid flowchart) chi tiết các hình thoi rẽ nhánh điều kiện, trạng thái state machine và luồng thoát lỗi (Safe Hold).
3. **Bảng Hợp Đồng Giao Diện 5 Tầng (NASA SP-2016-6105 5-Layer ICD)**:
   - Tầng 1 (AST symbols), Tầng 2 (Container/Volume/Env), Tầng 3 (DB tables/columns), Tầng 4 (JSON payload / event keys), Tầng 5 (Fault containment & safe hold).
4. **Từ Điển Dữ Liệu Chi Tiết (Data Dictionary)**:
   - Tên trường (Field Name), Kiểu dữ liệu (Type), Đơn vị vật lý (Unit: USD, bps, ns, base quantity), Dải hợp lệ (Range: `[min, max]`), Cho phép NULL (Nullable: Yes/No), Mô tả nghiệp vụ.
5. **Ma Trận Truy Vết Yêu Cầu (Requirements Traceability Matrix — RTM)**:
   - Bảng ánh xạ 1-1 giữa: Mục tiêu nghiệp vụ (Business Requirement ID) $\leftrightarrow$ Mục trong Spec $\leftrightarrow$ File & Hàm mã nguồn (`src/...`) $\leftrightarrow$ File kiểm thử tự động (`tests/...`).

### 6.6. Tiêu Chuẩn Kiểm Thử Hợp Đồng Ranh Giới (DO-178C Integration Contract Testing)
1. **Consumer-Driven Contract Tests**:
   - Khi một Consumer phụ thuộc vào dữ liệu do Producer sinh ra, bắt buộc phải có ít nhất 1 test case nạp chính fixture dữ liệu thực tế do Producer xuất ra (hoặc nạp dòng DB thật).
2. **Boundary Stress Testing (Kiểm thử Giới hạn Biên)**:
   - Test case bắt buộc kiểm tra các trường hợp bất thường: giá trị tràn số (`int` vs `float`), giá trị rỗng/None, giá trị `NaN`, giá trị âm đối với giá/khối lượng, và trường dữ liệu bị thiếu.
   - Kết quả bắt buộc phải là `FAIL-CLOSED` an toàn, cấm nuốt ngoại lệ hay tự suy diễn giá trị mặc định thiếu kiểm soát.

---

## 7. Checklist Tự Kiểm Tra Nhanh Trước Khi Trình Reviewer

- [ ] Đã lập Bảng ICD 5 Tầng (AST $\to$ Container/Volume/RAM $\to$ Live DB Schema/Format $\to$ JSON Payload $\to$ Zero Silent Fallback) chưa?
- [ ] Nếu phát hiện lệch giữa Spec và DB/Container thực tế ở bước `prepare`, đã dừng lại báo `SPEC_AMENDMENT_REQUIRED` để sửa Spec trước khi code chưa?
- [ ] Đã kiểm tra mọi đầu vào dữ liệu qua đủ 6 Failure Modes (FM-1 đến FM-6) chưa?
- [ ] Có câu lệnh nào dùng `.endswith()`, substring check, hoặc `exists()` đơn thuần không?
- [ ] Có nhánh `except Exception: pass` hoặc `except Exception:` gán số `0.0` giả âm thầm nuốt lỗi SQL/IO không?
- [ ] Đã chạy `git diff --check` đảm bảo không có lỗi định dạng / khoảng trắng chưa?
- [ ] Test suite có chạy độc lập trên môi trường Python chuẩn (`.venv`) không?
- [ ] Đã tách biệt Maker và Checker, chờ phê duyệt trước khi commit chưa?

---

## Section: Source `platform-architecture-impact-review`

# Architecture Impact Review

Use this before large design or runtime architecture changes.

## Checklist

```text
GitHub Issue:
Story/Spec:
Risk Lane:
Affected Containers:
Affected DB Tables:
Affected Redis Keys:
Affected Runtime Loops:
Backtest Impact:
Production Impact:
Observability Impact:
Rollback Plan:
Tests:
Runtime Verification:
```

## Required Analysis

1. Run GitNexus query/context/impact for indexed symbols.
2. For any table, column, Redis data shape, analytics dataset, or research feature change, check `docs/data-catalog/` first.
3. Classify the data asset tier and require/update the relevant table, column, or feature contract before implementation.
4. Identify database migrations, verification SQL, and rollback SQL if schema changes.
5. Map the known lineage as `Source -> Table.Column -> Feature -> Consumer -> Strategy -> Trade -> PnL`; mark unknown links explicitly.
6. Identify container restart vs rebuild rule.
7. Identify Redis key compatibility.
8. Identify whether backtests, paper trading, or live runtime are affected.
9. Define proof artifacts before coding.
10. Present the review/spec and wait for explicit human approval before implementation for architecture, runtime, schema, governance, or cross-service contract changes.

High-risk changes must include a decision record and trace.

---

## Section 8: Lệnh Kiểm Toán Đặc Tả Kỹ Thuật Một Cửa (Aerospace Full Spec Audit Command & Trigger Hook)

Trước khi chuyển từ giai đoạn `specify` sang `prepare` và triển khai mã nguồn, bắt buộc kích hoạt kiểm toán một cửa qua công cụ máy:

```powershell
python scripts/guards/aerospace_icd_guard.py --spec <đường_dẫn_spec> --full-audit
```

**4 BƯỚC KIỂM TRA MÁY CHUẨN TẮC:**
1. **B1: AST & Link Verifier**: Quét 100% siêu liên kết `file://`, line anchors `#L...` và import symbol trong tài liệu đối soát với AST thật trên ổ đĩa.
2. **B2: Atlas 6-Dimension Integrity**: Kiểm tra sự hiện diện và toàn vẹn của 6 chiều kiến trúc (Topological Graph, Data Lineage SSOT, Dynamic Flow, Gate Inspector, Interface Fault-Containment, Mutation Boundary).
3. **B3: 5-Layer ICD Completeness**: Thẩm định bảng ICD 5 tầng (AST, Topology/Container, Live DB, JSON Payload, Zero Silent Fallback).
4. **B4: Anti-Patchwork 4 Questions**: Thẩm định 4 tiêu chí chất lượng (Tính đối xứng Long/Short, Sửa tận gốc tại Canonical Owner, Bảo toàn luồng điều khiển, Triệt tiêu nguy cơ Dual-SSOT Split-Brain).

**Phán Quyết Máy Tự Động:**
- `[DECISION]: READY_FOR_PREPARE` $\implies$ Đạt 100% tiêu chuẩn, cho phép tiến hành `harness.cmd prepare`.
- `[DECISION]: SPEC_AMENDMENT_REQUIRED` $\implies$ DỪNG LẠI và sửa đổi Spec cho tới khi mọi vi phạm được giải quyết.

