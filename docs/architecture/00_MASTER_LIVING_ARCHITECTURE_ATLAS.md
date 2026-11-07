# BẢN ĐỒ KIẾN TRÚC SỐNG & SƠ ĐỒ TƯ DUY `MINDMAP-AS-CODE` (`00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`)
## Hệ Điều Hành Quản Trị Agent Độc Lập (`D:\harness-flow`) & Cầu Nối Điều Khiển Sang `D:\nautilus-rust-v2`

- **Tài liệu**: [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md)
- **Chuẩn cấu trúc `docs/` 6 ngăn đồng bộ với `D:\nautilus-rust-v2`**:
  1. [`docs/architecture/`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md) — Bản đồ kiến trúc sống, `Mindmap-as-Code`, [`01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md`](file:///D:/harness-flow/docs/architecture/01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md) & [`02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md`](file:///D:/harness-flow/docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md).
  2. [`docs/specs/`](file:///D:/harness-flow/docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md) — Đặc tả kỹ thuật (`SPEC_01`, `SPEC_02`, [`SPEC_03`](file:///D:/harness-flow/docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md) & `templates/`).
  3. [`docs/plans/`](file:///D:/harness-flow/docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md) — Kế hoạch thực thi & Lộ trình (`PLAN_01`, `PLAN_02`, [`PLAN_03`](file:///D:/harness-flow/docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md)).
  4. [`docs/decisions/`](file:///D:/harness-flow/docs/decisions/ADR_001_STANDALONE_HARNESS_OS_AND_6_FOLDER_DOCT_STANDARD.md) — Quyết định kiến trúc (`ADR_001`).
  5. [`docs/traces/`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md) — Sổ cái Bài học Kỹ thuật (`HSM8 Learning Loop Ledger`) & Nhật ký nghiệm thu (`TRACE_*`).
  6. [`docs/reports/`](file:///D:/harness-flow/docs/reports/harness_doct_sync_status.json) — Báo cáo kiểm toán tự động bằng máy.

---

## 1. Sơ Đồ Tư Duy Kiến Trúc `Mindmap-as-Code` Của `D:\harness-flow` (Có Gắn Link `Click` Trực Tiếp Tới Từng File Code)

```mermaid
flowchart LR
    ROOT["D:\harness-flow<br/>(Standalone Agentic Harness OS)"]

    subgraph SG_ENTRY["1. ĐIỂM VÀO & LUỒNG TRẠNG THÁI CỨNG (ENTRYPOINT & STATE FLOW)"]
        direction TB
        E_CMD["harness.cmd & harness.ps1<br/>(Verified .env & Binary Router)"]
        E_FLOW["harness/FLOW.md<br/>(Deterministic Lifecycle Contract)"]
        E_AGENTS["AGENTS.md<br/>(Root Governance Constitution)"]
    end

    subgraph SG_GUARDS["2. CÁC CHỐT CHẶN KIỂM TOÁN & BIÊN GIỚI (MAKER-CHECKER GUARDS)"]
        direction TB
        G_ORCH["tools/harness/orchestrator_guard.py<br/>(State Machine & Order Enforcement)"]
        G_CAP["tools/harness/capability_boundary_verifier.py<br/>(Allowed-Paths & Worktree Isolation)"]
        G_AUDIT["tools/harness/audit_verifier.py<br/>(Anti-Vacuous Test & Evidence Verifier)"]
        G_UNSLOP["tools/harness/unslop_guard.py<br/>(Zero Stub / Zero Slop Gate)"]
        G_DIFF["tools/harness/verify_candidate_diff.py<br/>(Candidate Git Diff Inspector)"]
    end

    subgraph SG_LEARN["3. VÒNG LẶP HỌC TẬP KỸ THUẬT (HSM8 LEARNING LOOP)"]
        direction TB
        L_RET["tools/harness/hsm8_memory_retriever.py<br/>(Pre-Task Past Lesson Injection)"]
        L_IMP["tools/harness/import_trace.py<br/>(Post-Task Score-Trace >= 3/3 Ingestion)"]
        L_LEDGER["docs/traces/ENGINEERING_LESSONS_LEDGER.md<br/>(Cross-Repo Engineering Lessons SSOT)"]
        L_SQL["sql/migrations/<br/>(HSM8 Cognitive Memory Schema)"]
    end

    subgraph SG_BRIDGE["4. CẦU NỐI THỰC THI SIÊU TỐC SANG D:\nautilus-rust-v2"]
        direction TB
        B_RUST["arch_doc_sync.rs<br/>(Compiled 5-Stage Rust Harness Binary)"]
        B_STATE["worktree_harness_state.json<br/>(WT-1..WT-6 State Lock)"]
    end

    ROOT --> SG_ENTRY
    ROOT --> SG_GUARDS
    ROOT --> SG_LEARN
    ROOT --> SG_BRIDGE
    SG_ENTRY --> SG_GUARDS --> SG_LEARN --> SG_BRIDGE

    click E_CMD "file:///D:/harness-flow/harness.ps1"
    click E_FLOW "file:///D:/harness-flow/harness/FLOW.md"
    click E_AGENTS "file:///D:/harness-flow/AGENTS.md"
    click G_ORCH "file:///D:/harness-flow/tools/harness/orchestrator_guard.py"
    click G_CAP "file:///D:/harness-flow/tools/harness/capability_boundary_verifier.py"
    click G_AUDIT "file:///D:/harness-flow/tools/harness/audit_verifier.py"
    click G_UNSLOP "file:///D:/harness-flow/tools/harness/unslop_guard.py"
    click G_DIFF "file:///D:/harness-flow/tools/harness/verify_candidate_diff.py"
    click L_RET "file:///D:/harness-flow/tools/harness/hsm8_memory_retriever.py"
    click L_IMP "file:///D:/harness-flow/tools/harness/import_trace.py"
    click L_LEDGER "file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md"
    click B_RUST "file:///D:/nautilus-rust-v2/crates/nautilus-rust-node/src/bin/arch_doc_sync.rs"
```

---

## 2. Danh Mục Phân Hệ Cốt Lõi Trong `D:\harness-flow`

| Phân Hệ (`Module`) | File Đại Diện (Click để mở) | Vai Trò Trong Kiến Trúc *Deterministic Agentic Harness* |
| :--- | :--- | :--- |
| **1. Bộ Định Tuyến & Bảo Vệ Môi Trường (`Entrypoint`)** | • [`harness.cmd`](file:///D:/harness-flow/harness.cmd)<br>• [`harness.ps1`](file:///D:/harness-flow/harness.ps1)<br>• [`harness/FLOW.md`](file:///D:/harness-flow/harness/FLOW.md) | Kiểm tra tính toàn vẹn `.env` giữa Worktree và Root (`[ENV_SOURCE_CONFLICT_BLOCKED]`), kiểm tra mã băm SHA-256 của Binary runtime và điều phối các lệnh vòng đời. |
| **2. Chốt Chặn Biên Giới & Chống Làm Bừa (`Boundary & Anti-Slop Guards`)** | • [`tools/harness/orchestrator_guard.py`](file:///D:/harness-flow/tools/harness/orchestrator_guard.py)<br>• [`tools/harness/capability_boundary_verifier.py`](file:///D:/harness-flow/tools/harness/capability_boundary_verifier.py)<br>• [`tools/harness/unslop_guard.py`](file:///D:/harness-flow/tools/harness/unslop_guard.py)<br>• [`tools/harness/audit_verifier.py`](file:///D:/harness-flow/tools/harness/audit_verifier.py) | Chặn đứng mọi hành vi nhảy cóc bước, sửa file ngoài `allowed_paths`, để lại code giả (`TODO`/`STUB`), hoặc viết bài test rỗng không có kiểm chứng. |
| **3. Vòng Lặp Học Tập Kỹ Thuật (`HSM8 Learning Loop`)** | • [`tools/harness/hsm8_memory_retriever.py`](file:///D:/harness-flow/tools/harness/hsm8_memory_retriever.py)<br>• [`tools/harness/import_trace.py`](file:///D:/harness-flow/tools/harness/import_trace.py)<br>• [`docs/traces/ENGINEERING_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/ENGINEERING_LESSONS_LEDGER.md) | Trước khi code (`prepare`): nạp bài học quá khứ của đúng phân hệ. Sau khi code (`complete`): chấm điểm báo cáo `TRACE` (`>= 3/3`: `Decisions`, `Friction`, `Lessons`) và lưu vào trí nhớ dài hạn. |
| **4. Kho Kỹ Năng & Quy Tắc Phân Tầng (`Rules & Skills`)** | • [`.agents/rules/maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md)<br>• [`.agents/rules/anti-patchwork-and-symmetry.md`](file:///D:/harness-flow/.agents/rules/anti-patchwork-and-symmetry.md)<br>• [`.agents/skills/harness-core/SKILL.md`](file:///D:/harness-flow/.agents/skills/harness-core/SKILL.md)<br>• [`.agents/skills/learning-hsm8-bridge/SKILL.md`](file:///D:/harness-flow/.agents/skills/learning-hsm8-bridge/SKILL.md) | Định nghĩa quy tắc bất biến về phân tách quyền `Maker` (Agent) $\leftrightarrow$ `Checker` (Máy + Owner) và cầu nối trí nhớ HSM8. |
