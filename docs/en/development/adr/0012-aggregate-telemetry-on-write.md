# 0012 — Aggregate telemetry on write

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Locator telemetry is the fastest growing table in the system: one row per flow step per
sign-in. Eight steps and 200 daily sign-ins is over a thousand rows a day, for data that
is meaningless individually.

## Decision

Telemetry is aggregated at write time into a counter table keyed by
`(profile_id, step_index, locator_rank, day)`, rather than stored per event and cleaned
up later.

## Consequences

- Unbounded growth becomes a bounded number of key combinations. This is the single most
  effective size measure in the system.
- Nothing is lost for the intended purpose: drift detection needs ratios, not individual
  events.
- Per-event forensics on locator resolution is not possible. Accepted — the audit log
  covers what actually matters, which is credential release.

## Alternatives considered

**Store raw and rely on retention.** Keeps detail, and makes the database size depend on
usage volume rather than on configuration.
