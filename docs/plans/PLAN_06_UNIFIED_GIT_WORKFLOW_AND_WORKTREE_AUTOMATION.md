# PLAN_06: UNIFIED GIT WORKFLOW, TRIAGE MATRIX & WORKTREE AUTOMATION

> **Status**: DRAFT FOR OWNER REVIEW & ANALYSIS  
> **Repository**: `D:\harness-flow`  
> **Author**: Antigravity (Architect / Maker)  
> **Checker/Approver**: System Owner  
> **Date**: 2026-11-07  

---

## 1. Bối cảnh & Phân tích Gốc rễ Vấn đề (Root Problem Analysis)

### 1.1 Hiện tượng
* Khi dev/agent làm việc trực tiếp trên nhánh `main`, thư mục làm việc luôn dính các file thay đổi dở dang. Khi cần `git pull` để nhận cập nhật từ GitHub, Git báo lỗi xung đột hoặc yêu cầu phải `commit` cục bộ trước.
* Sự phân mảnh giữa các khái niệm: `main`, `branch`, `worktree`, task to (`high_risk`), task nhỏ (`tiny`), khiến luồng làm việc bị ngắt quãng, thiếu tính liên tục ("thiếu và chưa đủ và đồng bộ 1 luồng").
* Thiếu một ma trận phân loại chuẩn để người dùng hoặc AI tự động quyết định khi nào sửa thẳng, khi nào tách nhánh, khi nào tạo worktree.

### 1.2 Nguyên lý Bất biến (Core Invariant)
1. **Clean Main Invariant**: Nhánh `main` ở thư mục gốc phải luôn là **Gương sạch (Clean Working Tree)**, không bao giờ dùng làm nơi nháp code tính năng. Điều này cho phép `git pull origin main` diễn ra bất kỳ lúc nào mà không bao giờ gặp lỗi xung đột.
2. **Hermetic Isolation**: Mọi tác vụ có nguy cơ rủi ro cao hoặc cần agent tự động hóa phải chạy trong **Git Worktree độc lập** (`.worktrees/task-<ID>`), có boundary rõ ràng qua `task_contract.json`.
3. **Traceability First**: Mọi thay đổi logic đều phải truy vết được về một Issue / Story ID cụ thể.

---

## 2. Ma trận Sàng lọc Quyết định: Khi nào dùng Main, Branch, Worktree?

Hệ thống phân chia thành **3 cấp độ (3 Tiers)** dựa trên mức độ rủi ro và phạm vi sửa đổi:

```mermaid
flowchart TD
    Start["Yêu cầu công việc mới"] --> Classify{"Phân loại phạm vi & rủi ro"}
    
    Classify -->|"Tier 1: Rủi ro = 0<br>Docs / Typo / Rules"| Tier1["TIER 1: MAIN TRỰC TIẾP (Fast-Track)<br>• Không worktree, không ceremony<br>• Pull rebase -> Edit -> Commit -> Push"]
    
    Classify -->|"Tier 2: Rủi ro Thấp<br>1-2 file script / Hotfix cục bộ"| Tier2["TIER 2: IN-PLACE BRANCH<br>• Nhánh harness/quick-fix-...<br>• Không tách worktree<br>• Merge khi pass test"]
    
    Classify -->|"Tier 3: Rủi ro Vừa & Lớn<br>Feature / Logic / Refactor / Schema"| Tier3["TIER 3: ISOLATED WORKTREE<br>• Bắt buộc sinh .worktrees/task-...<br>• Task Contract & Verification Manifest<br>• Pipeline 2PC Seal -> Auto FF-Merge -> Auto Push & Close"]
```

### Bảng Đặc tả Chi tiết 3 Cấp Độ (Triage Specification)

| Tiêu chí | Tier 1: Fast-Track (Main) | Tier 2: In-Place Branch | Tier 3: Isolated Worktree (Canonical) |
| :--- | :--- | :--- | :--- |
| **Loại công việc** | Sửa tài liệu (`docs/**`, `*.md`), sửa comment, sửa typo, cập nhật `.gitignore`, ghi chép logs/reports. | Sửa 1 file script nội bộ, fix nhỏ config CLI, hotfix 1 hàm tiện ích không đổi kiến trúc. | Tính năng mới, sửa bug thuật toán/logic, refactor mã nguồn, thay đổi DB schema, đổi contract, build binary. |
| **Risk Lane** | `tiny` | `normal` (cục bộ) | `normal` hoặc `high_risk` |
| **Allowed Paths** | Chỉ trong `docs/**`, `*.md`, `reports/**` | 1–2 file cụ thể | Bất kỳ file nào trong `src/**`, `harness/**`, `scripts/**`, `bin/**` |
| **Không gian làm việc** | Repo gốc (`D:\harness-flow`) | Repo gốc (`D:\harness-flow`) | Thư mục riêng: `.worktrees/task-<TASK_ID>` |
| **Nhánh Git** | `main` | `harness/fix-<ID>` | `harness/<TASK_ID>` |
| **Tác động đến `main`** | Commit trực tiếp | Merge sau khi test pass | Fast-forward merge tự động chỉ sau khi Owner ký duyệt (2PC) |
| **Lý do áp dụng** | Tránh lãng phí ceremony & token cho các việc nhỏ nhặt. | Giữ an toàn nhưng không tốn chi phí clone/junction worktree. | Cách ly 100%, bảo vệ repo gốc luôn sạch, cho phép nhiều agent chạy song song. |

---

## 3. Quy trình Thời điểm: Tạo Issue & Task Card TRƯỚC hay SAU khi Agent làm?

> [!IMPORTANT]
> **Quy tắc bắt buộc: Tạo Issue và Task Card TRƯỚC KHI Agent bắt tay vào thực thi code.**

### 3.1 Tại sao phải làm TRƯỚC?
1. **Ranh giới đột biến (Mutation Boundary)**: Agent AI khi không có ranh giới (`allowed_paths`) sẽ có xu hướng tự ý sửa lan sang các file khác hoặc tự ý hạ tiêu chuẩn test để ép code chạy qua. Task Card và Contract niêm phong ranh giới này ngay từ giây đầu tiên.
2. **Kỷ luật kiểm thử (Verification SSOT)**: Tránh việc Agent quét bừa bãi toàn bộ test suite (`pytest tests/` làm tràn context). Task Card chỉ định đúng `verification_command_ids` cần chạy.
3. **Tính truy vết (Audit Trail)**: Mọi commit trong Git đều phải gắn với mã Issue (`#123`) để phục vụ hồi tố khi có sự cố.

### 3.2 Chu trình 5 Bước Chuẩn hóa (Lifecycle Timeline)

```mermaid
sequenceDiagram
    autonumber
    actor Owner as Chủ dự án (Owner)
    participant GH as GitHub Issues
    participant Core as Harness Core
    participant Agent as Implementing Agent
    participant Repo as Git Repository

    Owner->>GH: 1. Tạo Issue (Mục tiêu & Yêu cầu)
    Owner->>Core: 2. harness.cmd start & specify
    Core->>Core: 3. Sinh task_contract.json & Task State Card
    Core->>Agent: 4. Bàn giao Task Card & kích hoạt trong Worktree
    Note over Agent: Agent chỉ code trong bounds của Card
    Agent->>Core: 5. harness.cmd pipeline (Verify & Cycle)
    Core->>Owner: 6. Yêu cầu ký duyệt 2PC (Maker-Checker)
    Owner->>Core: 7. Ký duyệt (sign_approval.py)
    Core->>Repo: 8. Auto FF-Merge vào main & Push origin main
    Core->>GH: 9. Auto gh issue close & Xóa Worktree
```

---

## 4. Mức độ Tự Động Hóa (Automation Feasibility & Scope)

Hệ thống có thể tự động hóa đến đâu?

### 4.1 Mức 1: Tự động Sàng lọc & Phân luồng (Auto-Triage) — *Tự động 90%*
* Khi người dùng đưa yêu cầu:
  * Hệ thống kiểm tra write-set dự kiến. Nếu 100% thuộc `docs/**` -> Tự động chọn **Tier 1 (Fast-Track)**.
  * Nếu có liên quan đến code thực thi (`src/`, `harness/`, `scripts/`) -> Tự động kích hoạt **Tier 3 (Worktree)**.

### 4.2 Mức 2: Tự động Đồng bộ Đầu vào (Auto-Pull Preflight) — *Tự động 100%*
* Trước khi rẽ nhánh hoặc spawn worktree:
  * Tự động kiểm tra `git status` tại thư mục gốc.
  * Nếu sạch -> Tự động chạy `git pull --rebase origin main` để bảo đảm worktree được sinh ra từ commit mới nhất trên GitHub.
  * Nếu có file sửa dở -> Tự động cảnh báo hoặc tạm lưu bằng `git stash`.

### 4.3 Mức 3: Tự động Đóng gói & Dọn dẹp (Auto-Merge, Push & Close) — *Tự động 100%*
* Sau khi Owner ký duyệt:
  * Tự động chuyển về thư mục gốc, thực hiện `git merge --ff-only $BranchName`.
  * Tự động `git push origin main`.
  * Tự động gọi `gh issue close <ID>` kèm báo cáo nghiệm thu.
  * Tự động gỡ junction directory (`.venv`, `graphify-out`) và xóa thư mục `.worktrees/task-<ID>`.

---

## 5. Lộ trình Thực hiện (Implementation Steps)

### Giai đoạn 1: Nâng cấp `scripts/harness_pipeline.ps1` (Auto-Pull & Hygiene Gate)
1. Thêm hàm `Assert-GitWorkingTreeCleanAndSynced`:
   * Chạy `git status --porcelain`. Nếu có dirty files, yêu cầu dọn dẹp hoặc auto-stash.
   * Chạy `git fetch origin main` và so sánh commit hash.
   * Tự động `git pull --rebase origin main` trước khi gọi `git worktree add`.

### Giai đoạn 2: Bổ sung Lệnh 1 Chạm `harness.cmd flow` (Unified Flow Entrypoint)
Tạo subcommand mới `flow` gói gọn 3 bước rời rạc (`start` -> `specify` -> `pipeline`):
```powershell
.\harness.cmd flow --issue <ISSUE_ID> --title "<TITLE>" --risk-lane <tiny|normal|high_risk>
```
* Nếu `--risk-lane tiny`: Tự động kéo code mới, tạo branch in-place hoặc hướng dẫn sửa trực tiếp trên `main`.
* Nếu `--risk-lane normal` hoặc `high_risk`: Tự động pull main -> start story -> generate spec/contract -> spawn worktree -> sẵn sàng cho Agent thực thi.

### Giai đoạn 3: Cập nhật Quy chuẩn Governance & Tài liệu Đào tạo Agent
1. Cập nhật [`.agents/rules/ssot-and-atlas-governance.md`](file:///D:/harness-flow/.agents/rules/ssot-and-atlas-governance.md) với Ma trận Sàng lọc 3 Cấp Độ.
2. Đồng bộ hóa với [`D:\nautilus-rust-v2\AGENTS.md`](file:///D:/nautilus-rust-v2/AGENTS.md) để đảm bảo toàn bộ hệ sinh thái tuân thủ cùng một quy tắc Git khép kín.

---

## 6. Tiêu chí Nghiệm thu (Verification & Acceptance Gates)

1. **Gate 1 (Clean Mirror Test)**: Chạy pipeline tạo worktree, xác nhận thư mục gốc `D:\harness-flow` luôn giữ trạng thái `nothing to commit, working tree clean`.
2. **Gate 2 (Auto-Pull Test)**: Khi remote GitHub có commit mới, lệnh pipeline tự động rebase main trước khi tạo nhánh worktree mà không báo lỗi xung đột.
3. **Gate 3 (End-to-End Teardown Test)**: Task sau khi hoàn thành và có chữ ký Owner sẽ tự động push lên GitHub và đóng issue thành công 100%.
