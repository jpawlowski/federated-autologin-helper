# 0009 — Flow runner in the background, content script as executor

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Login flows span steps. Single-page applications transition without a page load;
classic multi-page flows do reload. A content script holding the flow state would be
destroyed mid-flow in the second case.

## Decision

The state machine lives in the background (service worker / event page) and keeps
per-tab flow state in `storage.session`. The content script is a thin, re-injectable
executor for primitives: `find`, `fill`, `click`, `await`, `report`.

After every navigation the background re-injects and resumes at the stored step.

## Consequences

- Multi-page flows work without special-casing, which is most of the legacy estate.
- Secrets pass through the background, which is also where they are held for the shortest
  possible time and dropped immediately — a single place to audit rather than many.
- The content script stays small enough to reason about, and re-injection is cheap.
- Message passing between the two halves is more machinery than a single script would be,
  and the flow state has to survive service-worker termination.

## Alternatives considered

**All logic in the content script.** Simpler until the first multi-page flow, then
fundamentally broken.
