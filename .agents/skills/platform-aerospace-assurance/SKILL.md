---
name: platform-aerospace-assurance
version: "2.0.0"
description: >-
  USE WHEN: Performing DO-178C / STPA hazard analysis, fault containment zone verification, 5-layer ICD fail-closed boundary reviews, or architectural impact audits across crates/** and harness/**.
  SKIP WHEN: Trivial documentation formatting with zero impact on safety-critical code or ICD contracts.
---

# Aerospace Safety Assurance & Architecture Review (`platform-aerospace-assurance`)

## 1. Core Philosophy: State-Space Modeling over Symptom Patching
Model every verification input (Manifest, Artifact, Binding, Receipt, Seal, Market Frame) across its finite state space and prove **Fail-Closed** behavior on 100% of failure modes before editing production code.

## 2. HARD-GATE 1 — 6-Mode Hazard Matrix (Complete Before Editing)
| Code | Failure Mode | Adversarial Scenario | Mandatory Behavior |
| :---: | :--- | :--- | :---: |
| **FM-1** | Missing | File/field absent on disk or payload | `FAIL-CLOSED` |
| **FM-2** | Empty / Corrupted | 0-byte, `{}`, malformed JSON/UTF-8 | `FAIL-CLOSED` |
| **FM-3** | Identity Mismatch | Valid payload from another `wt_id`/`run_id`/asset | `FAIL-CLOSED` |
| **FM-4** | Tampered / Drift | SHA-256 / FNV-1a64 or contract drift | `FAIL-CLOSED` |
| **FM-5** | Forged Provenance | Untrusted path, symlink, loose `.endswith()` | `FAIL-CLOSED` |
| **FM-6** | Signature Bypass | Empty token, skipped HMAC, self-verified hash | `FAIL-CLOSED` |

## 3. HARD-GATE 2 — Zero-Heuristic Code Rules
- **No substring/endswith path checks**: Use canonical path containment (`Path::canonicalize` / `[IO.Path]::GetFullPath` + reparse-point check).
- **No "File Exists = Verified"**: Parse schema, validate lineage, and check cryptographic hashes.
- **No Permissive Secret Fallback**: Missing key/signature must immediately error (`FAIL-CLOSED`).
- **Deterministic Serialization**: Canonical key ordering before hashing/signing.

## 4. HARD-GATE 3 & 4 — Exhaustive TDD & Maker–Checker Separation
1. Author adversarial RED tests covering FM-1..FM-6 and boundary values (`NaN`, `Inf`, negative physical values, out-of-range `[min, max]`).
2. Apply minimal canonical-owner fix (no downstream bypass flags).
3. Verify GREEN suite + independent Checker/C3 Arbiter review before merge.

## 5. HARD-GATE 5 — 5-Layer NASA ICD & `SPEC_AMENDMENT_REQUIRED`
Check all 5 ICD layers (`L1 AST`, `L2 Container/Process/Env`, `L3 Live DB Schema/Units`, `L4 JSON/Wire Envelope`, `L5 Fail-Closed Fault Containment`). If `prepare`/discovery reveals any Spec vs physical DB/container/signature drift (`d=1 WILL BREAK`), **HALT (`SPEC_AMENDMENT_REQUIRED`)** and report to Owner before coding.

## 6. Deep Reference
- Detailed 5-layer ICD checklist, DO-178C §6.4.4.2 Data/Control Coupling, STPA feedback loops, and Architecture Dossier standard: [`references/icd-and-dossier-standard.md`](references/icd-and-dossier-standard.md).
