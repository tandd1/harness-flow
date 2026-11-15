---
name: learning-hsm8-bridge
version: "1.0.0"
description: >-
  USE WHEN: Linking lessons learned, querying contextual cognitive memory, recording incident postmortems, or performing evidence closure.
  SKIP WHEN: Standard feature implementation without cognitive feedback, postmortems, or memory loop integration.
metadata:
  author: "Harness Learning Team"
  tags: ["hsm8", "cognitive-memory", "learning-loop", "postmortem", "taxonomy"]
---

# HSM8 Cognitive Memory & Trace Learning Loop (`learning-hsm8-bridge`)

## Purpose
Bridge operational experiences, failure modes, and architectural lessons into persistent cognitive memory to prevent recurring regressions.

## Core Capabilities & Commands

| Subsystem | Primary Action / Script | Reference Document |
| :--- | :--- | :--- |
| **Lesson Taxonomy Linker** | Classify failure/success into canonical ontology | [`references/taxonomy_and_memory_retrieval.md`](./references/taxonomy_and_memory_retrieval.md) |
| **Contextual Memory** | Query historical lessons prior to modifying code | [`references/taxonomy_and_memory_retrieval.md`](./references/taxonomy_and_memory_retrieval.md) |
| **Incident Postmortem** | Record root cause, timeline, and corrective actions | [`references/postmortem_and_closure.md`](./references/postmortem_and_closure.md) |
| **Compounding Closure** | Finalize task learnings and update compounding registry | [`references/postmortem_and_closure.md`](./references/postmortem_and_closure.md) |
| **Full Historical Archive** | Access all consolidated legacy runbooks | [`references/full_hsm8_learning_archive.md`](./references/full_hsm8_learning_archive.md) |

## Core Operational Invariants
1. **Regret Minimization**: Every critical test failure must reference or generate an HSM8 lesson trace.
2. **Deterministic Linking**: Lessons must map to exact task IDs, commits, and affected crates/modules.
3. **Evidence Closure**: A postmortem is incomplete without verification tests proving the regression is blocked.

## Prerequisites
- Active Harness OS workspace with access to `docs/traces/` or lesson registries.
- Python 3.10+ execution environment.

## Limitations
- Semantic memory retrieval requires valid embeddings or keyword taxonomy matches.
- Lessons must adhere to canonical taxonomy categories to prevent fragmented memory entries.

## Troubleshooting
| Error / Symptom | Root Cause | Solution |
| :--- | :--- | :--- |
| Stale memory query results | Unindexed lesson directory | Re-run taxonomy linker across `docs/traces/` |
| Missing taxonomy category | New failure mode not in schema | Map to closest parent category and submit taxonomy PR |
| Postmortem validation failure | Missing required timeline or remediation sections | Check template requirements in [`references/postmortem_and_closure.md`](./references/postmortem_and_closure.md) |
