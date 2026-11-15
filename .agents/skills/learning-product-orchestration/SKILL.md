---
name: learning-product-orchestration
version: "1.0.0"
description: >-
  USE WHEN: Transforming HSM8 evaluator recommendations (REC-*.json) and learning feedback into formal PRDs, specs, and user stories.
  SKIP WHEN: Implementing approved code tasks or running routine tests without product specification drafting.
---

# HSM8 Decision Intelligence & Product Orchestrator (`learning-product-orchestration`)

## Overview
Decision intelligence orchestrator consuming evaluator recommendations (REC-*.json) to automatically draft formal PRDs, specifications, and user stories under strict ADR constraints.

## Subsumed Capabilities
This unified meta-skill consolidates and supersedes the following legacy skills:
- `khuym-product-orchestrator`

---

## Section: Source `khuym-product-orchestrator`

# Khuym Product Orchestrator Skill

Skill này điều phối quy trình phân tích và đặc tả sản phẩm (BA/Product Workflow) khi nhận đầu vào là các khuyến nghị cải tiến kỹ thuật hoặc tối ưu hóa chiến lược từ **HSM 8 (Harness State Monitor V8)**. Quy trình này bảo vệ hệ thống khỏi các thiết kế mơ hồ, thiếu thực chứng hoặc vi phạm quy tắc kiến trúc (ADRs).

---

## 1. Input Contract (HSM 8 Recommendation Schema)

Mỗi khuyến nghị đầu vào từ HSM 8 phải khớp chính xác với cấu trúc JSON/YAML sau:

```json
{
  "recommendation_id": "REC-001",
  "title": "Optimizing Strategy X execution slip",
  "category": "optimization", 
  "evidence": {
    "run_id": "run-20260701-0945",
    "metrics_snapshot": {
      "sharpe_ratio": 2.45,
      "latency_reduction_ms": 12.5,
      "fee_saved_usdt": 150.4
    },
    "linked_trades": ["TRADE-102", "TRADE-105"]
  },
  "adr_refs": ["ADR-001", "ADR-006"],
  "confidence": 0.85
}
```

---

## 2. Evidence Gate (Chốt Chặn Thực Chứng)

Trước khi bắt đầu bất kỳ thiết kế nào, Agent phải kiểm tra tính hợp lệ của trường `evidence`:

> [!IMPORTANT]
> **Quy tắc chặn PRD (Evidence Gate rule):**
> *   Nếu trường `evidence` trống, thiếu `run_id`, hoặc không chứa các số liệu định lượng cụ thể (`metrics_snapshot` trống):
>     *   **CẤM** sinh PRD (`02-prd.md`), User Stories (`03-user-stories-ac.md`), và SRS (`05-screen-srs.md`).
>     *   **CHỈ ĐƯỢC PHÉP** tạo Discovery Brief (`01-discovery-brief.md`) ở trạng thái **`DRAFT (Evidence Gaps)`**.
>     *   Báo cáo chi tiết các khoảng trống bằng chứng (evidence gaps) cần bổ sung vào `changelog.md`.
> *   Nếu `evidence` hợp lệ và đầy đủ: được phép chuyển tiếp quy trình tạo PRD và các tài liệu downstream.

---

## 3. Domain-Specific ADR Filter (Lọc Quy Tắc Kiến Trúc)

Để tránh làm tràn context window khi nạp toàn bộ các ADR của dự án:
*   Chỉ nạp và đối chiếu các ADR được liệt kê trong `adr_refs`.
*   Tự động quét thêm các ADR có tag/domain liên quan trực tiếp đến category của khuyến nghị (ví dụ: domain `dashboard` đối với các tính năng UI, hoặc domain `trading-runtime` đối với các thay đổi chiến lược giao dịch).
*   If thiết kế vi phạm bất kỳ ADR nào, trạng thái của tài liệu phải chuyển thành **`PARKED / BLOCKED (ADR Violation)`** và ghi nhận lỗi cụ thể vào index.

---

## 4. State Machine & Stale Downstream Tracking

Quy trình quản lý tài liệu tuân theo State Machine sau:

```mermaid
stateDiagram-v2
    [*] --> Discovery_Draft : HSM 8 Rec Input
    Discovery_Draft --> Discovery_Approved : Evidence Gate Passed
    Discovery_Approved --> PRD_Draft : Create PRD
    PRD_Draft --> PRD_Approved : ADR Check Passed
    PRD_Approved --> User_Stories : Generate Stories & AC
    User_Stories --> SRS : Generate UI Screen Spec (If applicable)
    
    state Invalidation_Trigger <<choice>>
    SRS --> Invalidation_Trigger : Upstream Document Updated
    User_Stories --> Invalidation_Trigger : Upstream Document Updated
    PRD_Draft --> Invalidation_Trigger : Upstream Document Updated
    Invalidation_Trigger --> Stale_Status : Mark Downstream as Stale
```

### Quy tắc Invalidation (Stale Tracking):
*   Khi có bất kỳ thay đổi nào ở tài liệu thượng nguồn (ví dụ sửa đổi `01-discovery-brief.md`):
    *   Toàn bộ các tài liệu hạ nguồn (`02-prd.md`, `03-user-stories-ac.md`, `05-screen-srs.md`) liên quan phải bị đánh dấu là **`STALE`** (hết hạn/chờ cập nhật) trong `changelog.md`.
    *   Tác vụ tiếp theo bắt buộc phải là cập nhật đồng bộ các file stale trước khi tiến hành code.

---

## 5. Standardized Output Structure

Mọi sản phẩm của Product Orchestrator bắt buộc phải được bàn giao và lưu trữ theo cấu trúc thư mục sau:

```text
docs/product/hsm8-rec-<recommendation_id>-<slug>/
├── 00-index.md             # Trạng thái, metadata, link tới các tài liệu
├── 01-discovery-brief.md   # Phân tích vấn đề, bối cảnh và evidence gaps
├── 02-prd.md               # Product Requirement Document (chỉ khi pass Evidence Gate)
├── 03-user-stories-ac.md   # Danh sách User Stories kèm Acceptance Criteria (AC)
├── 04-stitch-prompt.md     # Stitching prompt dùng để sinh mã cho worker
├── 05-screen-srs.md        # Đặc tả màn hình/UI chi tiết (nếu là UI feature)
├── evidence/               # Chứa bản chụp snapshot dữ liệu chạy thực tế từ monitor
└── changelog.md            # Nhật ký thay đổi trạng thái và stale tracking
```

---

## 6. How to Run / Orchestration Instructions

Khi được kích hoạt, Agent thực hiện theo quy trình:
1.  **Read and Parse:** Đọc khuyến nghị HSM 8 đầu vào.
2.  **Evaluate Evidence:** Kiểm tra chốt chặn Evidence Gate. Quyết định xem có được sinh PRD hay không.
3.  **Check ADR Constraints:** Đối chiếu các ADR liên quan để đảm bảo không vi phạm quy chuẩn dự án.
4.  **Generate Documents:** Sinh các tài liệu tương ứng theo đúng cấu trúc output chuẩn hóa.
5.  **Log Changes:** Ghi nhận nhật ký trạng thái và dấu thời gian vào `changelog.md` và `00-index.md`.

---
