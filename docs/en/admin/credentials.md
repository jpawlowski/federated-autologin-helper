# Managing credentials

A credential is a set of sign-in details for one application, held centrally so that
nobody has to know them.

## Adding one

**Label** — what it is, for the people who maintain it.

**Host pattern** — where it applies. Either an exact host (`app.intern`) or a suffix from
your own domain downwards (`*.intern`). Broader patterns are refused: `*` or `*.com` would
hand the extension most of the internet, and the extension refuses them independently even
if a server sends them.

Matching is by label, not by string. `app.intern` does not match `evil-app.intern`.

**Who may use it** — exactly one of:

- A **group**, for a shared service account. Everyone in that group gets the same details.
- A **person**, for an account belonging to one individual. This takes precedence over a
  group entry for the same host, because a personal account is a deliberate exception to
  the shared default.

The group value must match what your identity provider actually sends. Read it from the
claims inspector rather than guessing.

**User name, password, TOTP seed** — the seed is optional. It accepts what you have to
hand: with or without spaces, in any case, or the whole `otpauth://` URI from behind a QR
code.

## Secrets are write-only

Once stored, a secret is never shown again. The fields can be replaced, never read back.

This is deliberate. It limits what a compromised administration session is worth, and it
is why leaving a secret field blank when editing means *keep what is stored* — there is
nothing to compare against.

Where a deployment has explicitly enabled it, an owner can reveal a stored secret. That
raises its own security event, with a reason.

## The TOTP seed never leaves the server

The code is computed per request, in memory, and only the six digits reach the browser.

This is the one guarantee that survives the residual risk of password vaulting: somebody
who reads a released password still does not hold the second factor's seed, and cannot
generate codes for it tomorrow.

## Pausing

A credential that fails to sign in repeatedly is paused automatically, and stops being
handed out.

This is what stops FALH submitting a stale password until the account behind it locks. It
only happens for failures that indicate the *secret* is wrong — a changed login page
produces a drift warning instead, because pausing there would take a working credential out
of service because somebody redesigned a form.

A paused credential needs a new secret, then resuming from its page.

## Deleting

Removes the entry and its stored material. The audit trail keeps its record of what was
used and when: deleting a credential does not delete the history of it having existed.
