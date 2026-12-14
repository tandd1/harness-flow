# TRACE_WT44 — Ratcheted Legacy Waiver Ticket (`NRH-1.5.3`)

## [DECISIONS]
- D-01: Assign `waiver_ticket = Some("LEGACY_PREEXISTING_OUTSIDE_WT_DIFF")` when `quality_audit.rs` ratchets untouched pre-existing `FAIL_OPEN_UNWRAP_OR` or `UNBOUNDED_QUERY_RISK` findings outside the active WT diff to `Degraded`.

## [DEFECTS_AND_BUGS_FIXED]
- Fixed `NRH-1.5.2` auto-escalation of ratcheted legacy `Degraded` findings into `Unverified` (`BLOCKED`) in `finalize_and_write_findings_report`.

## [EXECUTION_TELEMETRY_AND_TOKEN_OPTIMIZATION]
- Bounded single-file patch (`quality_audit.rs`) + unit test; verified via `cargo fmt`, `cargo clippy -D warnings`, and `cargo test --workspace`.

## [FRICTION_TAGS]
- `NRH_RATCHET_WAIVER_TICKET`

## [LESSON_CANDIDATES]
- When emitting `FindingSeverity::Degraded` in Harness OS audits, explicitly attach a deterministic `waiver_ticket` if the finding is intentionally deferred (e.g. pre-existing legacy debt outside the active WT diff), because `finalize_and_write_findings_report` fails closed by escalating unwaived `Degraded` entries to `Unverified`.

## [ACCOUNTABILITY_FOOTER]
- SKIPPED: None
- UNCHECKED: None
- RISKS: Pre-existing legacy `unwrap_or` and unbounded query sites remain tracked as `DEGRADED` (`LEGACY_PREEXISTING_OUTSIDE_WT_DIFF`) for future cleanup WTs; any new or modified line in a WT diff remains strictly `BLOCKED`.
