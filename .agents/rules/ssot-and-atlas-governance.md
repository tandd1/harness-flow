---
trigger: always_on
description: SSOT placement, 6 canonical docs folders, reuse-first hygiene, and clean         
        main/worktree rules.
---

# SSOT, Atlas & Multi-Agent Governance (`ssot-and-atlas-governance.md`)

- **Tests & Anti-Junk**: Keep unit tests in `#[cfg(test)] mod tests` and integration tests in `crates/<crate>/tests/*_test.rs`. Ban `_v2`/`_new`/`_temp`/`_copy`/`_old` junk files, orphan prod code, and vacuous mocks; follow Red-Green verification.
- **Reuse-First**: Check CodeGraph and Graphify before creating structs/files; keep scratch artifacts under `<appDataDir>/brain/<conversation-id>/scratch/`.
- **6 Canonical `docs/` Folders**: `specs/` (`SPEC_<ID>_<TOPIC>.md`), `plans/` (`PLAN_<ID>_<TOPIC>.md`, 1:1 with SPEC), `architecture/`, `decisions/` (`ADR_<NNN>_<TITLE>.md`), `traces/` (`TRACE_<WT_ID>.md`, 6 DO-178C blocks), `reports/`.
- **6 Pillars & 5 ICD Layers**: Align `P1..P6` and `L1_AST..L5_FAIL_CLOSED`; live divergence from SPEC halts with `[SPEC_AMENDMENT_REQUIRED]`.
- **Clean Main & Worktrees**: Never edit code on `main`; use `--prepare-wt`, Conventional Commits, and Additive-Only Spec Sync across Main and Worktree.
