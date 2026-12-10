# 5-Layer ICD, DO-178C Coupling & Architecture Dossier Standard

## 5-Layer NASA Systems Engineering ICD (`NASA/SP-2016-6105`)
1. **L1 — AST Call-Graph (`CodeGraph` & `Graphify`)**: Producer/Consumer function signatures and callers.
2. **L2 — Physical Process & Container Boundary**: Container/process ownership, volume mounts (`./data`, `./configs`), hot-reload cadence, and `.env` feature flags.
3. **L3 — Live DB Schema & Unit/Format Contract**: Verify real column names via `information_schema` on PostgreSQL `:5442` / TimescaleDB `:5443`; normalize symbol/unit formats explicitly.
4. **L4 — Serialization & Wire Envelope**: Exact JSON/Redis key paths and field types.
5. **L5 — Fault Containment & Zero Silent Fallback**: Reject invalid boundaries (`Result::Err`); never silently coerce errors to `0.0` or `Ok(())`.

## DO-178C §6.4.4.2 & MIT STPA
- **Data Coupling**: Feed real Producer fixture/DB output directly into Consumer tests (isolated mocks alone are insufficient).
- **Control Coupling**: Verify env flags, timers, and runtime config resolution against live deployment files.
- **STPA Feedback Loop**: Verify all 4 links (`Controller -> Actuator -> Process -> Sensor/Feedback`) have bounded queues with zero silent starvation.

## Architecture Dossier 5 Required Sections (`docs/architecture/dossiers/<MODULE>_DOSSIER.md`)
1. Executive Summary & Business Context
2. C4 Level-2 Container & Level-3 Component Flowchart (Mermaid)
3. 5-Layer ICD Table (`L1..L5`)
4. Data Dictionary (Field, Type, Physical Unit, `[min, max]`, Nullable, Semantics)
5. Requirements Traceability Matrix (`RTM`: Requirement <-> Spec <-> Source <-> Test)

## Impact Review Template
Record: `Issue/WT`, `Risk Lane`, `Affected Crates/Containers`, `DB Tables`, `Redis Keys`, `Runtime Loops`, `Observability Impact`, `Rollback Plan`, `Tests`, and `Runtime Verification`.
