# Anti-Patchwork, Bidirectional Symmetry & Control Flow Integrity (`anti-patchwork-and-symmetry.md`)

> **Status:** NORMATIVE (Maker, Checker, Arbiter).

## 1. Core Invariants
1. **Bidirectional Symmetry**: Any logic involving direction (`LONG`/`SHORT`), regime (`BULL`/`BEAR`), lifecycle (`ENTRY`/`EXIT`), or flow sign (`OBI`, `CVD`) must be designed and tested symmetrically. Zero asymmetric bypass flags (`if is_short { pass }`); unsupported paths must Fail-Closed.
2. **Anti-Patchwork & Layer Purity**: Fix bugs at the **Canonical Owner**; never add downstream workarounds or cross-layer overrides. Keep Signal/Edge, Consensus/Fusion, State Machine/Gate, and Sizing strictly separated.
3. **Ponytail Minimalist Decision Ladder (5 Rungs + 3 Hard Boundaries)**:
   `1. YAGNI -> 2. In-Codebase Reuse (CodeGraph/Graphify) -> 3. Stdlib First -> 4. Zero Unapproved Deps -> 5. Shortest Working Diff`.
   **Never cut**: (a) `L5_FAIL_CLOSED` `NaN`/`Inf`/`[min, max]` & Cross-Asset provenance checks, (b) Bilateral Producer/Consumer schema & physical-unit parity, (c) Bidirectional & pre-existing tests.
4. **Bilateral Aerospace Contract**: Schema/column/JSON/Redis changes must update Producer and Consumer atomically with explicit physical units (`USD`, `bps`, `ns`, `qty`) and `[min, max]` bounds; invalid boundaries must Fail-Closed (never silently default to `0.0` or `Ok(())`).

## 2. Pre-Edit 5-Point Check & C3 Veto
Before mutating code, confirm: (1) Symmetry, (2) First-Principles vs Patchwork, (3) Layer Purity, (4) No $O(N \times M)$ nested branching debt, (5) Bilateral Coupling & Units. C3 Arbiter may VETO patchwork diffs.

## 3. Mandatory Accountability Footer
Every milestone/trace report (`TRACE_WT<X>.md`) and completion summary MUST end with:
```markdown
### [ACCOUNTABILITY FOOTER]
- SKIPPED: [Intentionally out-of-scope items kept out for minimal diff]
- UNCHECKED: [Runtime checks not executed live]
- RISKS: [Residual risks requiring Owner attention]
```
