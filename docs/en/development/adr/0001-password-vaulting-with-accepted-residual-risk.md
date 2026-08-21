# 0001 — Password vaulting with accepted residual risk

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Legacy web applications cannot be connected to the central identity provider. Employees
maintain separate passwords, which means no offboarding lever, no audit, and MFA only
where the application happens to offer it.

Two architectures can close this gap. A browser extension that fills the login form, or
a reverse proxy that performs the login server-side and hands the browser only the
application's session cookie.

## Decision

We build the extension variant, and we state the residual risk explicitly rather than
implying a protection we do not provide.

FALH writes a plaintext password into a form field in the user's browser. Anyone signed
in to that browser can read it back. FALH protects credentials from third parties and
provides central rotation, revocation and audit; it is not a barrier against the person
the credential was issued to. MFA becomes effectively single-factor for authorized users,
because the OIDC session and the TOTP code come from the same source.

## Consequences

- Works with any application that has an HTML login form, without per-application
  server-side work.
- The security claim must be stated precisely in README, SECURITY.md and the threat
  model. Overstating it would be the real failure.
- The TOTP seed still never leaves the server — the code is computed per request in
  memory. That protects the seed from theft even though it does not restore
  two-factor independence.
- A reverse proxy mode remains available as a later optional phase for applications
  where the password must never reach the user's machine.

## Alternatives considered

**Reverse proxy from the start.** Genuinely stronger: the password never leaves the
server. Rejected as the primary architecture because it needs a login flow implemented
per application, DNS and TLS per application, and breaks on applications with absolute
URLs — directly contrary to the low-maintenance goal. Kept as an optional later phase,
sharing the credential and profile model.
