# 0014 — FALH-issued sessions, sender-constrained with DPoP

- **Status:** accepted
- **Date:** 2026-08-22

## Context

The extension could use the identity provider's access token directly against the API.
That makes stateless validation easy but revocation awkward: a JWT is valid until it
expires, and the five supported providers differ sharply in refresh semantics.

There is also no way to prove that unmodified extension code is at the other end. A
shared secret in the bundle would be worthless — any CRX can be unpacked.

## Decision

After PKCE against the identity provider, the extension exchanges the result **once** for
a FALH-issued session: a short-lived access token (5 minutes) carrying role and
capabilities, plus a server-side refresh handle that is revocable immediately.

Both are bound to a DPoP key (RFC 9449): an ECDSA P-256 key pair generated with
`extractable: false`, so the private material never leaves the browser's key store.
Refresh handles rotate on use; replaying a spent handle revokes the whole chain.

Revocation uses `tokens_not_before` per principal — per session, per user, or global.

## Consequences

- Immediate revocation, which was the awkward part with a statelessly validated IdP JWT.
- Provider differences end at the system boundary instead of running through the extension.
- A stolen token is useless without the key. This covers theft, replay and leaked tokens.
- It does **not** prove the client is our extension. It proves the same client that
  obtained the token is presenting it. The redirect URI binding to our extension ID adds
  a second, browser-enforced constraint.
- FALH becomes a token issuer, which is more code and must be correct. Server-side session
  state is the price, and it is what makes the kill switch trivial.
- The identity provider stays authoritative: membership is re-validated periodically
  (default every 15 minutes), so revoked groups take effect within one interval.

## Alternatives considered

**Use the IdP access token directly.** Less code, no issuer responsibility, and no way to
revoke a session before it expires.
