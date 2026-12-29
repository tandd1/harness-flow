---
trigger: always_on
description: Bidirectional symmetry, canonical ownership, minimalist ladder, and C3/TRACE accountability footer.
---

# Anti-Patchwork, Symmetry & Accountability (`anti-patchwork-and-symmetry.md`)

1. **Symmetry**: Model and test bidirectional paths (`LONG`/`SHORT`, `ENTRY`/`EXIT`, `BULL`/`BEAR`) identically; unsupported branches Fail-Closed.
2. **Canonical Ownership**: Fix defects at their owning layer; keep Signal, Consensus, Risk Gate, and Sizing separated (no downstream patches).
3. **Minimalist Ladder**: `YAGNI -> In-Codebase Reuse -> Stdlib First -> Zero Unapproved Deps -> Shortest Diff`. Never prune `L5_FAIL_CLOSED` finite/range checks, bilateral schema/unit parity (`USD`/`bps`/`ns`/`qty`), or regression tests.
4. **C3 Veto & Trace Footer**: C3 Arbiter vetoes patchwork diffs. Every `TRACE_WT<X>.md` MUST end with `### [ACCOUNTABILITY FOOTER]` listing `- SKIPPED:`, `- UNCHECKED:`, and `- RISKS:`.
