# BẢN ĐỒ KIẾN TRÚC SỐNG & SƠ ĐỒ TƯ DUY `MINDMAP-AS-CODE` (`00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`)
## Hệ Điều Hành Quản Trị Agent Thuần Rust (`D:\harness-flow`) & Cầu Nối Điều Khiển Sang `D:\nautilus-rust-v2`

- **Tài liệu**: [`docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md)
- **Chuẩn cấu trúc `docs/` 6 ngăn đồng bộ với `D:\nautilus-rust-v2`**:
  1. [`docs/architecture/`](file:///D:/harness-flow/docs/architecture/00_MASTER_LIVING_ARCHITECTURE_ATLAS.md) — Bản đồ kiến trúc sống, `Mindmap-as-Code`, [`01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md`](file:///D:/harness-flow/docs/architecture/01_CROSS_PROJECT_ONBOARDING_AND_SYNC_GUIDE.md) & [`02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md`](file:///D:/harness-flow/docs/architecture/02_AK_VAULT_CENTRAL_OPERATIONS_AND_INJECTION_GUIDE.md).
  2. [`docs/specs/`](file:///D:/harness-flow/docs/specs/SPEC_03_RUST_HARNESS_BINARY_VAULT_AND_SINGLE_FLOW_SSOT.md) — Đặc tả kỹ thuật (`SPEC_01..SPEC_WT50`).
  3. [`docs/plans/`](file:///D:/harness-flow/docs/plans/PLAN_03_BUILD_RUST_HARNESS_BINARY_AND_AUTO_SYNC_EXECUTION.md) — Kế hoạch thực thi & Lộ trình (`PLAN_01..PLAN_WT50`).
  4. [`docs/decisions/`](file:///D:/harness-flow/docs/decisions/ADR_001_STANDALONE_HARNESS_OS_AND_6_FOLDER_DOCT_STANDARD.md) — Quyết định kiến trúc (`ADR_001`).
  5. [`docs/traces/`](file:///D:/harness-flow/docs/traces/HARNESS_OS_LESSONS_LEDGER.md) — Sổ cái Bài học Kỹ thuật (`HSM8 Learning Loop Ledger`) & Nhật ký nghiệm thu (`TRACE_*`).
  6. [`docs/reports/`](file:///D:/harness-flow/docs/reports/migration_audit_summary.json) — Báo cáo kiểm toán tự động bằng máy.

---

## 1. Sơ Đồ Tư Duy Kiến Trúc `Mindmap-as-Code` Thuần Rust (`D:\harness-flow`)

```mermaid
flowchart LR
    ROOT["D:\harness-flow<br/>(100% Pure-Rust Agentic Harness OS)"]

    subgraph SG_ENTRY["1. ENTRYPOINT & CONSTITUTION"]
        direction TB
        E_CMD["harness-rust.cmd<br/>(Fail-Closed NRH-* Router)"]
        E_FLOW["harness/FLOW.md<br/>(2PC Pure-Rust Lifecycle Contract)"]
        E_AGENTS["AGENTS.md<br/>(Root Governance Constitution)"]
        E_MAIN["crates/nautilus-rust-harness/src/main.rs<br/>(Thin CLI Dispatcher)"]
    end

    subgraph SG_CORE["2. CORE DOMAIN, CONFIG & VAULT CRYPTO"]
        direction TB
        C_DOM["domain.rs<br/>(0-Import Pure State Machine)"]
        C_CFG["config.rs<br/>(RepoContext & Port/Path SSOT)"]
        C_GIT["git_worktree.rs<br/>(Worktree & Tree Digest Guards)"]
        C_VLT["vault_crypto.rs<br/>(ChaCha20 + HKDF/HMAC-SHA256 & Ed25519)"]
    end

    subgraph SG_GATES["3. 5-LAYER FAIL-CLOSED QUALITY & DOCT GATES"]
        direction TB
        G_QA["quality_audit.rs<br/>(5-Layer Audit & Watchdog C_h)"]
        G_C3["c3_evaluator.rs<br/>(Cross-Model C3 & HMAC V2 Gate)"]
        G_MF["mutation_freeze_gate.rs<br/>(Frozen Tests, Mutants & Scope Cap)"]
        G_TS["telemetry_soak_gate.rs<br/>(Staging Soak, Real Rubric & Rule SSOT)"]
        G_UG["universal_gates.rs<br/>(Scope, Blast Radius & Clippy AST)"]
        G_SG["semantic_gates.rs<br/>(Risk Lane & Invariant Guards)"]
        G_RG["runtime_gates.rs<br/>(Live DBTest Canary & Remote CI)"]
        G_DS["doct_scanner.rs<br/>(8-Tag @doct & Link Auditor)"]
    end

    subgraph SG_STATE["4. PERSISTENCE, LIFECYCLE & LEARNING LOOP"]
        direction TB
        S_PG["pg_store.rs<br/>(PostgreSQL :5442 SSOT & JSONB Parity)"]
        S_LC["lifecycle.rs<br/>(Prepare -> Preflight -> Sign -> Seal)"]
        S_LR["learning_release.rs<br/>(HSM8 Sync, Gate 3 Ed25519 Release)"]
        S_LEDGER["docs/traces/HARNESS_OS_LESSONS_LEDGER.md<br/>(Harness OS Lessons SSOT)"]
    end

    ROOT --> SG_ENTRY --> SG_CORE --> SG_GATES --> SG_STATE

    click E_CMD "file:///D:/harness-flow/harness-rust.cmd"
    click E_FLOW "file:///D:/harness-flow/harness/FLOW.md"
    click E_AGENTS "file:///D:/harness-flow/AGENTS.md"
    click E_MAIN "file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs"
    click C_DOM "file:///D:/harness-flow/crates/nautilus-rust-harness/src/domain.rs"
    click C_CFG "file:///D:/harness-flow/crates/nautilus-rust-harness/src/config.rs"
    click C_GIT "file:///D:/harness-flow/crates/nautilus-rust-harness/src/git_worktree.rs"
    click C_VLT "file:///D:/harness-flow/crates/nautilus-rust-harness/src/vault_crypto.rs"
    click G_QA "file:///D:/harness-flow/crates/nautilus-rust-harness/src/quality_audit.rs"
    click G_C3 "file:///D:/harness-flow/crates/nautilus-rust-harness/src/c3_evaluator.rs"
    click G_MF "file:///D:/harness-flow/crates/nautilus-rust-harness/src/mutation_freeze_gate.rs"
    click G_TS "file:///D:/harness-flow/crates/nautilus-rust-harness/src/telemetry_soak_gate.rs"
    click G_UG "file:///D:/harness-flow/crates/nautilus-rust-harness/src/universal_gates.rs"
    click G_SG "file:///D:/harness-flow/crates/nautilus-rust-harness/src/semantic_gates.rs"
    click G_RG "file:///D:/harness-flow/crates/nautilus-rust-harness/src/runtime_gates.rs"
    click G_DS "file:///D:/harness-flow/crates/nautilus-rust-harness/src/doct_scanner.rs"
    click S_PG "file:///D:/harness-flow/crates/nautilus-rust-harness/src/pg_store.rs"
    click S_LC "file:///D:/harness-flow/crates/nautilus-rust-harness/src/lifecycle.rs"
    click S_LR "file:///D:/harness-flow/crates/nautilus-rust-harness/src/learning_release.rs"
    click S_LEDGER "file:///D:/harness-flow/docs/traces/HARNESS_OS_LESSONS_LEDGER.md"
```

---

## 2. Danh Mục Phân Hệ Cốt Lõi Thuần Rust Trong `D:\harness-flow`

| Phân Hệ (`Module`) | File Đại Diện (Click để mở) | Vai Trò Trong Kiến Trúc *Deterministic Pure-Rust Harness* |
| :--- | :--- | :--- |
| **1. Bộ Định Tuyến & Hiến Pháp (`Entrypoint`)** | • [`harness-rust.cmd`](file:///D:/harness-flow/harness-rust.cmd)<br>• [`harness/FLOW.md`](file:///D:/harness-flow/harness/FLOW.md)<br>• [`AGENTS.md`](file:///D:/harness-flow/AGENTS.md)<br>• [`crates/nautilus-rust-harness/src/main.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/main.rs) | Định tuyến fail-closed tới bản nhị phân `NRH-*` hiện hành trong `rust_runtime_registry.json`, điều phối toàn bộ lệnh vòng đời 2PC thuần Rust. |
| **2. Lõi Miền, Cấu Hình & Mật Mã Vault (`Core & P5`)** | • [`domain.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/domain.rs)<br>• [`config.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/config.rs)<br>• [`git_worktree.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/git_worktree.rs)<br>• [`vault_crypto.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/vault_crypto.rs) | Máy trạng thái miền 0-import, chuẩn hóa `RepoContext`/cổng/đường dẫn, bảo vệ `HEAD^{tree}`, mã hóa AK Vault v2 (`ChaCha20 + HKDF-SHA256 + HMAC-SHA256`) và xác thực chữ ký Ed25519. |
| **3. Cổng Kiểm Toán 5 Tầng & Living Doct (`Gates`)** | • [`quality_audit.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/quality_audit.rs)<br>• [`c3_evaluator.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/c3_evaluator.rs)<br>• [`mutation_freeze_gate.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/mutation_freeze_gate.rs)<br>• [`telemetry_soak_gate.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/telemetry_soak_gate.rs)<br>• [`universal_gates.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/universal_gates.rs)<br>• [`semantic_gates.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/semantic_gates.rs)<br>• [`runtime_gates.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/runtime_gates.rs)<br>• [`doct_scanner.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/doct_scanner.rs) | Thực thi 5 tầng kiểm toán fail-closed, đánh giá đối kháng C3 đa mô hình kèm biên lai HMAC-SHA256 V2, khóa test nghiệm thu `--freeze-tests`, kiểm thử đột biến `cargo-mutants --in-diff` (`nextest 0.9.150`), điểm `rubric_score` thực & `--debt-inventory` (`RC-0C`), ngân sách Always-On SSOT `<= 4,000` tok & session `conversationId` binding (`GAP-H7`), trần phạm vi nguyên tử `<= 15`, bộ quét AST `syn`, `DBTest` Rollback Canary `:5442`, Remote CI, và 8 thẻ `@doct`. |
| **4. Lưu Trữ PostgreSQL, Vòng Đời & Học Tập (`State & Release`)** | • [`pg_store.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/pg_store.rs)<br>• [`lifecycle.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/lifecycle.rs)<br>• [`learning_release.rs`](file:///D:/harness-flow/crates/nautilus-rust-harness/src/learning_release.rs)<br>• [`HARNESS_OS_LESSONS_LEDGER.md`](file:///D:/harness-flow/docs/traces/HARNESS_OS_LESSONS_LEDGER.md) | Lưu trữ SSOT trên PostgreSQL `:5442`, điều phối 2PC (`--prepare-wt` → `--close-prepare` → `\vault\sign` → `--complete-seal`), Gate 3 đóng gói phát hành `NRH-*` gắn chứng thực Ed25519 và vòng lặp học tập HSM8. |
| **5. Kho Kỹ Năng & Quy Tắc Phân Tầng (`Rules & Skills`)** | • [`.agents/rules/maker_checker_policy.md`](file:///D:/harness-flow/.agents/rules/maker_checker_policy.md)<br>• [`.agents/rules/anti-patchwork-and-symmetry.md`](file:///D:/harness-flow/.agents/rules/anti-patchwork-and-symmetry.md)<br>• [`.agents/skills/harness-core/SKILL.md`](file:///D:/harness-flow/.agents/skills/harness-core/SKILL.md)<br>• [`.agents/skills/learning-hsm8-bridge/SKILL.md`](file:///D:/harness-flow/.agents/skills/learning-hsm8-bridge/SKILL.md) | Định nghĩa quy tắc bất biến về phân tách quyền `Maker` (Agent) $\leftrightarrow$ `Checker` (Máy + C3 Arbiter + Owner) và cầu nối trí nhớ HSM8. |
