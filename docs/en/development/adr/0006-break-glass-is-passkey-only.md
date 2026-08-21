# 0006 — Break-glass is passkey-only and owner-only

- **Status:** accepted
- **Date:** 2026-08-22

## Context

If the identity provider is down or misconfigured, FALH must remain administrable. This
path bypasses federation and is therefore the highest-privilege capability in the system.

## Decision

WebAuthn only. No password, no recovery code, no fallback. Discoverable credentials with
`userVerification: required`, which makes the path phishing-resistant by construction
through WebAuthn's origin binding.

Only owners may register a passkey and sign in locally. **At least two owners with an
active passkey are required**, and the floor is checked on all four paths that can breach
it: deleting a passkey, removing the role, disabling break-glass, erasing a user.

Break-glass uses the role snapshot from the last successful OIDC sign-in. If that snapshot
is older than `FALH_BREAKGLASS_ROLE_MAX_AGE` (default 30 days), sign-in is refused.

Disabled by default. Short absolute sessions. Every use raises a high-priority security
event and, if configured, an immediate alert.

## Consequences

- A single owner would be a single point of failure — a lost key would lock the system
  out permanently. Hence the floor of two, and a persistent warning below it.
- The role snapshot has to exist and has to expire, otherwise a departed owner keeps a
  working key indefinitely.
- Losing the role disables the passkeys immediately and ends running sessions; the OIDC
  path continues with whatever role remains. Passkey rows are disabled, not deleted, so
  the audit trail stays intact.
- Bootstrap uses a CLI command, which means shell access to the container is equivalent
  to full control. That is true regardless, and the documentation says so.

## Alternatives considered

**A local admin password.** Rejected outright: a shared or reused password on the
break-glass path would be the weakest link in a system built to eliminate passwords.
