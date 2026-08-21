# 0015 — API versioning and capability negotiation

- **Status:** accepted
- **Date:** 2026-08-22

## Context

The extension is a single publicly distributed artifact that updates itself through the
browser stores. Servers are self-hosted and updated on each operator's own schedule.
These two drift apart permanently, not occasionally.

## Decision

The API is served under `/api/v1/`. The extension sends its version; the server answers
with a capability list rather than relying on implicit assumptions. The extension
degrades visibly when a capability is missing.

Supported window: a server supports the two preceding minor versions of the extension.

## Consequences

- The first schema change after the first rollout does not break every deployment.
- Capabilities have to be named and maintained, and the degradation path for each has to
  be thought through rather than discovered in the field.
- The support window has to be tested, which means running the extension against an
  older server in CI.

## Alternatives considered

**Assume server and extension move together.** True only for the first deployment, and
false for every one after that.
