# SSOT, CODE ATLAS & MULTI-AGENT GOVERNANCE POLICY (`ssot-and-atlas-governance.md`)

Tài liệu này là Quy Tắc Quản Trị Cưỡng Chế (Enforcement Rule) trong Google Antigravity v2, được tự động nạp vào mọi phiên làm việc của Agent và Subagent.

---

## 1. QUY TẮC TEST SUITE (Testing & Anti-Junk Gate)
- **Vị trí và Đặt tên Cố định**:
  - Mọi file test Python bắt buộc đặt trong `tests/<domain>/test_<module>.py` hoặc `harness/tests/test_<module>.py` đúng theo phân tầng module của `src/` và `harness/src/`.
  - Cấm đặt file test lẫn vào trong `src/` hoặc tạo thư mục test tự do ở thư mục gốc repo.
- **Cổng 4 Câu Hỏi & Chống Test Rác (`.agents/skills/test-audit/SKILL.md`)**:
  - Trước khi tạo hàm/file test mới, bắt buộc kiểm tra xem test hiện có (`protecting_tests`) đã phủ module đó chưa.
  - Nếu đã có file test cho module: **Bắt buộc bổ sung test case hoặc mở rộng `@pytest.mark.parametrize` ngay trong file test hiện hữu**, cấm tạo thêm file `test_*_v2.py`, `test_*_new.py` trùng lặp setup.
  - Cấm tuyệt đối: `Orphan Production Code` (test hàm không có caller trong `src/`/`runtime/`), `Self-Fulfilling Mocks`, `Assertion-free Probes` và `Test-Only Seams`.
- **Xác thực Tự động (Red-Green Protocol)**:
  - Khi sửa bug, phải chạy `pytest <path>` chứng minh test `FAIL` trước khi sửa code (Red) và `PASS` (`exit_code == 0`) sau khi sửa (Green). Nếu test fail, tuyệt đối không được kết thúc task.

---

## 2. QUY TẮC CHỐNG TẠO FILE THỪA & TRÙNG LẶP (Zero Redundant Files & Reuse-First)
- **Quy trình Tra cứu Bắt buộc Trước khi Tạo File Mới**:
  1. Truy vấn **CodeGraph** (`codegraph_explore` / `codegraph explore "<symbol/concept>"`), **GitNexus** (`gitnexus_query`), và **Code Atlas Catalog** (`reports/architecture/code_atlas_catalog.json`) để kiểm tra xem đã có service, helper, model, guard hoặc script nào đảm nhiệm vai trò tương tự chưa.
  2. **Nếu đã tồn tại**: Bắt buộc thực hiện **sửa đổi hoặc mở rộng (`EXTEND` / `PATCH`)** trực tiếp vào file canonical hiện hữu theo đúng `component_registry.yaml`.
  3. **Chỉ được phép tạo file mới** khi và chỉ khi đó là một Bounded Context/Module hoàn toàn độc lập đã được khai báo tường minh trong mục `allowed_paths` của `Task Contract` và được duyệt qua Prepare Gate.
- **Cấm Tuyệt đối File Tạm / Bản Sao trong Repo**:
  - Cấm tạo các file `temp_*`, `*_draft.*`, `*.bak`, `*_old.*`, `*_copy.*`, `scratch_*` trong bất kỳ thư mục nào của repo.
  - Nếu cần chạy script nháp để chẩn đoán, bắt buộc đặt ngoài repo tại `<appDataDir>/brain/<conversation-id>/scratch/` và xóa ngay sau khi hoàn tất.

---

## 3. BẢN ĐỒ 6 THƯ MỤC `docs/` BẤT BIẾN & QUY TẮC ĐẶT TÊN ĐỐI XỨNG 1:1 `SPEC` ⟷ `PLAN`
Toàn bộ tài liệu, đặc tả, kế hoạch và báo cáo trong `D:\harness-flow` và `D:\nautilus-rust-v2` chỉ được phép lưu và đọc tại đúng **6 thư mục con chữ thường trong `docs/`** (tuyệt đối cấm tạo lại các thư mục cũ như `docs/Specs/`, `docs/Implementation_Plans/`, `docs/Stories/`, `docs/Decisions/`, `docs/Traces/`):

| STT | Loại Artifact | Thư mục SSOT Duy nhất (`Canonical Path`) | Quy tắc Đặt Tên Chuẩn & Ràng Buộc Đối Xứng 1:1 |
| :---: | :--- | :--- | :--- |
| **1** | **Đặc tả Kỹ thuật (`SPEC`)** | `docs/specs/` | • Theo số thứ tự: `SPEC_<NN>_<TOPIC>.md`<br>• Theo Worktree / Phiếu: `SPEC_<WT_OR_ESC_ID>_<TOPIC>.md`<br>• **Bắt buộc khớp 1:1 chỉ số `<NN>` / `<ID>` và `<TOPIC>` với file `PLAN` tương ứng**. |
| **2** | **Kế hoạch Thực thi (`PLAN`)** | `docs/plans/` | • Theo số thứ tự: `PLAN_<NN>_<TOPIC>.md`<br>• Theo Worktree / Phiếu: `PLAN_<WT_OR_ESC_ID>_<TOPIC>.md`<br>• **CẤM** tạo `PLAN` mà không có `SPEC` đi kèm; **CẤM** lệch chỉ số giữa `SPEC_<NN>` và `PLAN_<NN>` (khi tạo cặp mới по số thứ tự, lấy `<NN> = max(SPEC_NN, PLAN_NN) + 1`). |
| **3** | **Kiến trúc Sống (`Architecture`)** | `docs/architecture/` & `docs/architecture/dossiers/` | • `00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`, `<NN>_<TOPIC>.md`, `dossiers/<MODULE>_DOSSIER.md`. |
| **4** | **Quyết định Kiến trúc (`ADR`)** | `docs/decisions/` | • `ADR_<NNN>_<TITLE>.md` (3 chữ số: `ADR_001_...`). |
| **5** | **Nhật ký & Bài học (`Trace & Lessons`)** | `docs/traces/` | • Cú pháp ngắn bắt buộc: `TRACE_WT<X>.md` (ví dụ: `TRACE_WT25.md`) chứa đủ 6 block DO-178C (`[DECISIONS]`, `[DEFECTS_AND_BUGS_FIXED]`, `[EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]`, `[FRICTION_TAGS]`, `[LESSON_CANDIDATES]`, `[ACCOUNTABILITY_FOOTER]`).<br>• **SSOT Closed-Loop Memory**: PostgreSQL :5442 `harness.lessons_learned` là Master SSOT; các sổ cái `ENGINEERING_LESSONS_LEDGER.md` và `HARNESS_OS_LESSONS_LEDGER.md` là bản kết xuất chỉ đọc (Read-Only Generated Views) qua lệnh `harness-cli export-ledger`. |
| **6** | **Báo cáo Máy sinh (`Reports`)** | `docs/reports/` *(và `reports/<TASK_ID>/` cho runtime logs)* | • `<report_name>.json`, `REPORT_<TOPIC>.md`.<br>• **Loại bỏ Receipts Rời Rạc (`NRH-1.2.13+`)**: Toàn bộ chứng từ kiểm định (`settled_state_card`, `watchdog_cognitive_card`, `dbtest_canary_card`, `ci_attestation_card`) được lưu trực tiếp vào JSONB của `harness.worktree_cards` trên PostgreSQL :5442; các scorecard tĩnh được thay bằng view `harness.v_learning_scorecard`. Tuyệt đối cấm commit receipt rời rạc lên Git. |

---

## 4. QUY TẮC ĐỐI CHIẾU 6 TRỤ CỘT & KIỂM TRA 6 THÀNH PHẦN KIỂM SOÁT KIẾN TRÚC
Khi sửa hoặc thêm bất kỳ Task/Phase/Code nào, Agent bắt buộc phải đối chiếu 2 chiều:
1. **6 Trụ Cột Nghiệp Vụ Cốt Lõi**:
   - *(1) Database Schema, Migrations & Permissions* (`sql/migrations/`, `database_target_guard.py`)
   - *(2) Domain Models, Entities & State Machines* (`state_machine_registry.yaml`)
   - *(3) Business Service, Strategy & Gate Logic* (`component_registry.yaml`, `silos.yaml`)
   - *(4) API Contracts, Controllers, Redis Keys & Event Schemas* (`capability_registry.yaml`)
   - *(5) Security, Auth, Validation & 4-Layer Capability Boundaries* (`capability_boundary_verifier.py`)
   - *(6) Runtime Containers, Workers, Ports & Deployment Topology* (`docker-compose-postgres.yml`, `DEPLOYMENT_ROUTER.yaml`)
2. **Kiểm Tra Qua 6 Thành Phần Kiểm Soát Kiến Trúc + GitNexus + CodeGraph**:
   - **Trước khi sửa code (`Pre-Edit`)**: Chạy `.\harness.cmd atlas --prepare <Target>`, `codegraph_explore` và `gitnexus_impact({target: "<symbol>", direction: "upstream"})`.
   - **Cảnh báo Breaking Change**: Nếu phát hiện thay đổi làm gãy hàm gọi (`d=1 WILL BREAK`, mức `B_MATERIAL` hoặc `A_BLOCKER`) hoặc làm lệch Core SSOT, Agent **BẮT BUỘC DỪNG LẠI NGAY (`HALT`) và báo cáo cho Human**, tuyệt đối không tự ý áp dụng breaking change âm thầm.
   - **Sau khi sửa code (`Post-Edit`)**: Chạy `gitnexus_detect_changes()`, `.\harness.cmd atlas --audit` và `.\harness.cmd atlas --sync`.

---

## 5. 4 QUY TẮC THỰC CHIẾN BỔ SUNG
1. **Ngữ cảnh Git & Atomic Commits**: Mỗi Task hoặc Sub-task hoàn chỉnh phải gắn với commit nguyên tử sạch theo chuẩn Conventional Commits (`feat(<scope>): ...`, `fix(<scope>): ...`), không gộp chung thay đổi không liên quan.
2. **Zero Hardcoded Secrets & Biến Môi Trường**: Tuyệt đối không ghi cứng API key, password DB, token, DSN vào code hay tài liệu; toàn bộ qua `.env` / `Import-VerifiedHarnessEnv` và được mask `***`.
3. **Giới Hạn Bán Kính Nổ (`Blast Radius Limit`)**: Khóa cứng file sửa theo `task_contract.json.allowed_paths` ($\le 2$ file cho làn $R_1$; từ $\ge 3$ file phải chạy trong worktree cô lập $R_2$).
4. **Tự Kiểm Tra Linting, Type Safety & Compile Gate**: Chạy `python -m py_compile`, `ruff check` và `pytest` mục tiêu trước khi báo cáo hoàn thành.

---

## 6. QUY TẮC PHÂN VAI ORCHESTRATOR VS. SUBAGENT (Chống Chạy Lặp Quy Trình & Tiết Kiệm Usage)

| Vai trò Agent | Ai nắm quy trình nào? | Các bước CẤM TUYỆT ĐỐI chạy lại |
| :--- | :--- | :--- |
| **1. Agent Đầu Đàn (`Parent Orchestrator` — Phiên chính)** | • **Đầu kỳ (1 lần duy nhất)**: Chạy `Prepare Gate` (`.\harness.cmd atlas --prepare`, `codegraph`, `gitnexus_impact`), khóa `SPEC.md` + `prepare_receipt.json` + `change_target_lock.json`, xin duyệt Owner.<br>• **Giữa kỳ**: Tạo `worker_<N>_brief.json` truyền ngữ cảnh đã cắt lát cho Worker.<br>• **Cuối kỳ**: Merge nhánh worker $\to$ chạy 1 lần `Layer 1 Verification` $\to$ gọi `C3 Arbiter` $\to$ chạy `.\harness.cmd pipeline` và `atlas --sync`. | Không tự sửa tuần tự hàng chục file khi có thể giao cho Worker `Model: "flash"`. |
| **2. Agent Thợ (`Bounded Worker Subagent` — `C2`, `Model: "flash"`)** | • Đọc `worker_<N>_brief.json` ở Turn 1 để hiểu trọn vẹn ngữ cảnh kiến trúc mà không quét lại.<br>• Thực thi vi-luồng $\le 4$ turns trong worktree `.worktrees/task-<ID>-worker-<N>`.<br>• Chạy `orchestrator_guard.py --verify-worker-slice` xuất `worker_<N>_receipt.json` (6 mục checklist).<br>• Nếu phát hiện lệch phạm vi $\to$ dừng ngay với cờ `[ESC_SCOPE_DRIFT]`. | • **CẤM** chạy lại `Prepare Gate`, `gitnexus status`, `atlas --prepare` hay quét lại `codegraph`/`gitnexus_impact`.<br>• **CẤM** gọi `.\harness.cmd doctor/prepare/cycle/close/pipeline` hoặc `atlas --sync`.<br>• **CẤM** sửa `SPEC.md` hay đẻ thêm subagent con. |
| **3. Agent Giám Sát & Trọng Tài (`C3 Watchdog & Arbiter` — `Model: "pro"`)** | • Đọc nhật ký thực thi `transcript.jsonl`, `worker_<N>_receipt.json`, `SPEC.md` và `git diff`.<br>• Kiểm soát 4 chiều: (1) Bug/Loop, (2) Đốt token/lãng phí turn, (3) Lệch thiết kế, (4) Cảnh báo cần điều chỉnh thiết kế `[DESIGN_ADJUSTMENT_REQUIRED]`.<br>• Ngân sách tối đa $\le 3$ turns. | • **CẤM** sửa bất kỳ file code nào.<br>• **CẤM** chạy lại toàn bộ test suite lớn mà Agent đầu đàn đã chạy ở Pha 3. |

---

## 7. QUY TẮC KHAI THÁC BỘ NHỚ LỊCH SỬ (Session Memory & Past Learnings Retrieval)
1. **Tra Cứu Bắt Buộc Trước Khi Phân Tích Lỗi Phức Tạp**:
   - Trước khi chẩn đoán các lỗi lặp lại (như V7/V11 trading logic, container crash, stagnation exit, deadlock, migration, reconciler), Agent **BẮT BUỘC** tra cứu lịch sử các phiên trước để không phân tích lại từ đầu (Zero-Repetition).
2. **Kênh Tra Cứu**:
   - **Kênh 1 (MCP Cloud-Harness)**: Gọi `chat_history_list(query="<từ khóa>")` để tìm kiếm session ID và sau đó gọi `chat_history_read(id="<id>")` để nạp tóm tắt quyết định và nguyên nhân gốc rễ.
   - **Kênh 2 (Durable File Catalog)**: Tra cứu trực tiếp file chỉ mục [`docs/chat_history/catalog.json`](file:///D:/nautilus-v2/docs/chat_history/catalog.json) hoặc đọc các file markdown chi tiết tại `docs/chat_history/chat_<id>.md`.
3. **Kế Thừa Tri Thức Đã Chưng Cất**:
   - Tái sử dụng nguyên nhân gốc rễ (Root Cause) và các file artifacts đã tạo ở phiên trước, tập trung ngay vào giải pháp và viết test xác thực.

---

## 8. QUY TRÌNH THẨM ĐỊNH LIÊN RANH GIỚI CHUẨN HÀNG KHÔNG VŨ TRỤ (Aerospace ICD, DO-178C §6.4.4.2 & STPA Gate)

Để triệt tiêu hoàn toàn điểm mù giữa phân tích tĩnh AST (`CodeGraph` / `Graphify`) và thực tế vận hành liên tiến trình/DB/Container, mọi Spec (`harness.cmd specify`) và bước chuẩn bị trước khi code (`harness.cmd prepare`) **BẮT BUỘC** tuân thủ 3 tiêu chuẩn Hàng không Vũ trụ quốc tế (xem chi tiết tại [`.agents/skills/ops-aerospace-assurance/SKILL.md`](file:///D:/nautilus-v2/.agents/skills/ops-aerospace-assurance/SKILL.md)):

1. **NASA Systems Engineering (NASA/SP-2016-6105) — Interface Control Document (ICD) & Ma trận $N^2$**:
   - Mọi luồng dữ liệu đi qua ranh giới vật lý (Process A $\leftrightarrow$ Process B, Python $\leftrightarrow$ SQL DB, Container $\leftrightarrow$ Host Volume, Producer JSON $\leftrightarrow$ Consumer Dict) bắt buộc phải lập **Bảng ICD 5 Tầng**:
     - *Tầng 1 (AST Call-Graph)*: Kiểm tra Caller/Callee qua `codegraph_explore` và `graphify`.
     - *Tầng 2 (Process & Container Topology)*: Kiểm tra Producer và Consumer chạy ở container nào trong `docker-compose-postgres.yml`, volume mount chung (`./data`, `./logs`, `./reports`), cơ chế reload RAM định kỳ (`reload_if_updated`) và biến môi trường bật/tắt (`os.getenv`).
     - *Tầng 3 (Live DB Schema & Value Format)*: Truy vấn trực tiếp `information_schema.columns` và `SELECT ... LIMIT 5` trên PostgreSQL (5432) & TimescaleDB (5433) thật để xác minh 100% tên cột SQL và định dạng chuẩn của dữ liệu (ví dụ: `'BTCUSDT-PERP.BINANCE'` vs `'BTCUSDT'`).
     - *Tầng 4 (Serialization & Payload Contract)*: Đối chiếu cấu trúc dict/JSON thực tế xuất ra từ `to_dict()` của Producer với hàm parse của Consumer.
     - *Tầng 5 (Zero Silent Fallback)*: Cấm khối `except Exception:` nuốt lỗi SQL/IO (`UndefinedColumn`, `FileNotFoundError`) rồi trả về số `0.0` giả hoặc `True`.
2. **DO-178C §6.4.4.2 — Data Coupling & Control Coupling Verification**:
   - Không được dùng Unit Test với Mock/In-Memory đơn thuần làm bằng chứng thông luồng liên hệ thống. Phải kiểm chứng Data Coupling (định dạng trường dữ liệu thật) và Control Coupling (cờ `.env`, đường dẫn `run_id`, cron interval) trên cấu hình/schema thực tế.
3. **Cơ Chế Tự Động Chặn & Yêu Cầu Sửa Lại Spec Tại Bước `prepare` (`SPEC_AMENDMENT_REQUIRED`)**:
   - Tại bước `prepare` (trước khi viết bất kỳ dòng code implementation nào), Agent bắt buộc chạy lại **5-Layer ICD Preflight Check** đối chiếu bản `SPEC.md` với trạng thái thực tế của CodeGraph, `docker-compose-postgres.yml`, và Live DB Schema.
   - **Nếu phát hiện bất kỳ sai lệch nào mà Spec chưa lường trước**: Agent **BẮT BUỘC DỪNG NGAY LẬP TỨC (`HALT — [SPEC_AMENDMENT_REQUIRED]`)**, báo cáo rõ điểm lệch ICD cho Owner, cập nhật lại `SPEC.md` (kèm `task_contract.json`), và chỉ được phép code sau khi Spec đã được đồng bộ 100% với thực tế.

---

## 9. QUY TẮC GIT WORKFLOW, MA TRẬN PHÂN LOẠI 3 CẤP ĐỘ & CẮT LÁT TÀI NGUYÊN WORKTREE (Unified Git Flow & Anti-Bloat Protocol)

### 9.1 Bất Biến Clean Main & Auto-Pull Preflight
1. **Clean Main Invariant**: Thư mục gốc repo (`D:\harness-flow`) trên nhánh `main` luôn luôn là **Gương Sạch (Clean Working Tree)**, tuyệt đối không dùng làm nơi nháp code tính năng.
2. **Auto-Pull Preflight**: Trước khi rẽ nhánh hoặc spawn worktree, hệ thống bắt buộc tự động kiểm tra tính sạch sẽ và chạy `git pull --rebase origin main` để bảo đảm nhánh con được sinh từ commit mới nhất của GitHub. Nếu có file sửa dở chưa commit, hệ thống chặn lại cảnh báo (`[GIT_HYGIENE_DIRTY_MAIN]`) hoặc yêu cầu stash an toàn.

### 9.2 Ma Trận Sàng Lọc Quyết Định 3 Cấp Độ (Triage Matrix)

| Tiêu chí | Tier 1: Fast-Track (Main) | Tier 2: In-Place Branch | Tier 3: Isolated Worktree (Canonical) |
| :--- | :--- | :--- | :--- |
| **Phạm vi** | Sửa tài liệu (`docs/**`, `*.md`), sửa comment, sửa typo, cập nhật rule. | Sửa 1 file script nội bộ, fix nhỏ config CLI cục bộ. | Tính năng mới, sửa logic/thuật toán, refactor mã nguồn, sửa DB schema, build binary. |
| **Risk Lane** | `tiny` | `normal` (cục bộ) | `normal` hoặc `high_risk` |
| **Allowed Paths** | Chỉ trong `docs/**`, `*.md`, `reports/**` | 1–2 file cụ thể | Bất kỳ file nào trong `src/**`, `harness/**`, `scripts/**`, `bin/**` |
| **Không gian làm việc** | Repo gốc (`D:\harness-flow`) | Repo gốc (`D:\harness-flow`) | Thư mục riêng: `.worktrees/task-<TASK_ID>` |
| **Nhánh Git** | `main` | `harness/fix-<ID>` | `harness/<TASK_ID>` |
| **Tác động đến `main`** | Commit trực tiếp | Merge sau khi test pass | Fast-forward merge tự động sau khi Owner ký duyệt (2PC) |

### 9.3 Quy Tắc Thời Điểm: Tạo Issue & Task Card BẮT BUỘC TRƯỚC KHI Agent Thực Thi
- **Bắt buộc**: Phải tạo GitHub Issue (mục tiêu) và chạy `harness flow` (hoặc `start` + `specify`) để sinh `task_contract.json` cùng **Task State Card** TRƯỚC KHI Agent bắt tay vào sửa code.
- **Mục đích**: Niêm phong `allowed_paths` (chống sửa lan ra ngoài ranh giới), chỉ định cụ thể `verification_command_ids` (chống quét test mù bừa bãi), và cung cấp audit trail gắn liền với mã Issue trên Git.

### 9.4 Giao Thức Cắt Lát Tài Nguyên Worktree (4-Tier Slicing Anti-Bloat)
1. **Tier 1 (Core)**: Git worktree tạo từ clean HEAD (tức thì, 0s).
2. **Tier 2 (Junctions)**: Tạo Directory Junctions (`mklink /J`) cho `.venv`, `graphify-out`, và `.codegraph` (0 MB trùng lặp, tái sử dụng instant).
3. **Tier 3 (Active Binary SSOT)**: CHỈ copy duy nhất thư mục release của bản active (`bin/releases/$ActiveRuntime/`), tuyệt đối không copy toàn bộ `bin/` hay các bản build cũ.
4. **Tier 4 (Scoping)**: Agent chỉ được phép đọc và ghi trong phạm vi `allowed_paths` của `task_contract.json`.
5. **Blacklist**: Cấm copy thư mục archive, database wal/shm, hay worktree của task khác.

### 9.5 Điểm Vào 1 Chạm Duy Nhất (`harness flow`)
- Khởi tạo nhiệm vụ:
  ```powershell
  .\harness.cmd flow --issue <ISSUE_ID> --title "<TITLE>" [--risk-lane <tiny|normal|high_risk>]
  ```
- Nghiệm thu & đóng nhiệm vụ:
  ```powershell
  .\harness.cmd flow --finish --task <TASK_ID> [-IssueId <ISSUE_ID>]
  # hoặc:
  .\harness.cmd pipeline -TaskId <TASK_ID> -IssueId <ISSUE_ID>
  ```
  *(Pipeline tự động chạy verification, chờ Owner ký 2PC, tự động fast-forward merge vào `main`, tự động `git push origin main`, tự động đóng GitHub Issue, và tự động xóa dọn dẹp worktree!)*

### 9.6 Giao Thức Đồng Bộ Đặc Tả Hai Chiều Main ⟷ Worktree (`harness sync-spec`)
1. **Bất Biến Đồng Bộ Cả Hai Nơi**: Khi Người dùng yêu cầu *"cập nhật và đồng bộ spec/plan"* hoặc bổ sung yêu cầu phân tích, Agent **BẮT BUỘC PHẢI ĐỒNG BỘ VÀO CẢ HAI NƠI** (Main Repo và Active Worktree) thông qua lệnh `.\harness.cmd sync-spec`. Cấm tuyệt đối chỉ cập nhật 1 bên rồi bỏ rơi bên còn lại.
2. **Quy Tắc Ghép Tích Lũy (Additive-Only Union)**: Mọi ý tưởng phân tích, checklist items `- [ ]` hay đoạn văn bản xuất hiện ở Main hoặc Worktree đều phải được hợp nhất theo phép hội (Union). Tuyệt đối cấm xóa bỏ các mục phân tích đã có nếu không có chỉ thị hủy bỏ tường minh từ Owner.
3. **Red Line 5 (Chống Bịa Spec Từ Tên Nhánh)**: Cấm Agent tự suy diễn hoặc bịa spec dựa vào tên nhánh Git hay tên thư mục worktree. Nếu vào worktree mà thấy spec rỗng hoặc thiếu $\to$ **HALT NGAY LẬP TỨC**, chạy `.\harness.cmd sync-spec` kéo từ Main, hoặc hỏi Owner.
4. **Tự Động Kích Hoạt (Pre-Hook Lifecycle)**: Trước mỗi bước `prepare`, `cycle`, `close`, `pipeline` hoặc khi vừa tạo worktree mới qua `harness flow`, hệ thống tự động chạy ngầm `sync_spec_worktree.py` để giữ 100% tính đồng nhất của SSOT.
