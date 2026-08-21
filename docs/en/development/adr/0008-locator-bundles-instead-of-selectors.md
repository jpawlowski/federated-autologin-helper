# 0008 — Locator bundles instead of single selectors

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Comparable tools record a CSS selector per field during a setup wizard. That selector
breaks the first time the target application is rebuilt, and it breaks abruptly.

## Decision

Every element is stored as **several independent locators in descending priority**:

1. `autocomplete` attribute
2. `id` / `name`, with instability detection — generated patterns (GUIDs, long
   hex/base64 fragments, `ember1234`, `:r3:`, `mui-…`) are recognised and demoted
3. `data-testid` / `data-test` / `data-qa`
4. ARIA role plus `aria-label` or associated label text
5. Visible label text plus field type
6. Structural path relative to the form anchor

At runtime they are tried in order; the first resolving to exactly one visible element
wins. Which rank succeeded is reported as telemetry.

## Consequences

- A profile degrades instead of failing. When rank 1 stops matching and rank 4 takes over,
  the login still works.
- Drift becomes visible before it becomes an outage: the admin dashboard reports
  "this profile is drifting" so the application change can be handled deliberately.
- Recording and storage are more complex than a single string, and the resolver has to be
  careful about ambiguity — more than one match means no match.
- Heuristic detection runs first anyway, so many applications need no profile at all.

## Alternatives considered

**A single CSS selector.** Simple and fast to implement; it is also the reason the
existing tools in this space have the reputation they do.
