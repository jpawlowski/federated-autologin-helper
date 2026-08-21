# 0011 — The flow schema stays declarative

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Login flows vary enough that an expression language looks tempting: conditionals,
computed selectors, small scripts fetched from the server.

## Decision

The flow schema is **pure data**. No expressions, no `eval`, nothing the server sends is
ever executed. Steps are interpreted by extension code that ships in the bundle.

This is enforced by a test, not by intent.

## Consequences

- Extension store policy forbids remotely hosted executable code. An expression language
  fed from the server would be exactly that, and would put listing at risk.
- The trust boundary stays comprehensible: a compromised or hostile server can direct the
  extension to act on configured domains, but cannot run arbitrary code in the browser.
- Some exotic flows will need a new step type instead of a one-line expression. That is a
  deliberate trade: step types are reviewed, expressions would not be.

## Alternatives considered

**A small sandboxed expression language.** More flexible, and it turns every profile into
untrusted code arriving over the network.
