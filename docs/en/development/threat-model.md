# Threat model

Not a formality. FALH holds credentials for a whole estate of applications, and being
precise about what it does and does not defend is more useful than a long list of controls.

## What is worth taking

| Asset | Why |
|---|---|
| Stored credentials | Direct access to every application they cover. |
| TOTP seeds | Ongoing ability to generate second factors, not just one code. |
| The key encryption key | Turns a database copy into every credential in it. |
| Session tokens and refresh handles | Impersonation without needing a credential. |
| Break-glass passkeys | The highest privilege in the system, bypassing federation. |
| The audit trail | Not to steal but to erase: it is what makes misuse visible. |

## Who might come for them

**An outsider with network access.** Blocked by TLS, the identity provider, and the fact
that everything requires a valid session. The reachable surface is small: two unauthenticated
endpoints for health, the sign-in redirect, and the back-channel logout endpoint, which
accepts only signed tokens from the configured issuer.

**Someone who obtains a token.** Sender-constrained sessions make a stolen token useless
without the key it was issued to, and the key is non-extractable in the browser. Replaying a
spent refresh handle revokes the whole chain rather than only failing.

**Someone with read access to the database.** Gets ciphertext. Secrets are envelope
encrypted, the key is never in the database, and session identifiers are stored as digests
so they cannot be replayed as cookies.

**Someone with write access to the database.** This is the case the additional authenticated
data exists for. Without it they could move another user's password ciphertext onto a
credential they are entitled to and have FALH decrypt it for them. With it, a ciphertext is
bound to one credential and one field. Roles are not stored at all, so there is no row to
change to grant themselves access.

**A compromised administration session.** Cannot read a stored secret: fields are write-only.
Cannot manage passkeys, purge records, rotate keys or reveal a secret — those are owner-only.
Cannot change anybody's role, because roles come from the identity provider on every request.

**Someone who can edit the shared password manager vault.** Can rotate a password, which is
the point. Cannot change who is entitled to a credential: an entitlement edit moves the entry
to *change pending approval* and keeps the previous mapping until somebody with a FALH role
confirms it.

**A hostile FALH server, from the extension's point of view.** The extension enforces its own
limits on the policy it is given, refusing patterns like `*` or `*.com`, and the browser
enforces host permissions independently. A policy that grows requires a fresh grant, which
the browser asks for.

**Malware on the user's machine.** Wins. Nothing here defends against code running as the
user with access to their browser.

## What is deliberately not defended

These are properties of the design. Reports about them will be closed as working-as-intended,
which is why they are stated here as well as in SECURITY.md.

**An authorized user reading their own password.** FALH writes it into a form in their
browser. DevTools, `input.value`, an automation agent — all of it works, and no
authentication mechanism changes that, because the secret has to arrive in the page for the
sign-in to happen. The [reverse proxy mode](../reference/configuration.md) is the only
arrangement that closes this, at the cost of a per-application sign-in flow.

**MFA as an independent second factor, for authorized users.** The session and the code come
from the same place. The seed never leaves the server, which protects it from theft, but it
does not make the factor independent.

**Proving the extension is unmodified.** Nothing can. A CRX can be unpacked and a shared
secret compiled into it would be public. What is enforced is that the same client which
obtained a token is presenting it, which covers theft and replay.

**Secrets in browser memory.** JavaScript strings are immutable. Secrets travel as byte
arrays and are zeroed, but the copy created when setting a field value survives until garbage
collection.

**Applications that verify `event.isTrusted`.** A content script cannot forge it. Chrome can
produce genuine events through the debugger interface at the cost of a visible banner, and
that path is excluded from store builds. Firefox has no equivalent.

**Shell access to the container.** Equivalent to owner access, break-glass or not. True of
any such system; restrict it accordingly.

## The failures worth designing against

Not attacks, but the ways this breaks in practice.

**A stale stored password submitted until the account locks.** Prevented by verifying the
sign-in actually worked and pausing the credential after repeated failures — and by
distinguishing a wrong password from a changed login page, which would otherwise both arrive
as "it does not work".

**A wrong key discovered months later.** Prevented by a check value written on first start
and read on every start.

**A backup nobody can restore.** The key is not in it, deliberately. Whether that is a
problem depends on where the key is kept, which is why the operations documentation says to
test the restore rather than assume it.

**Locked out permanently.** Two owners must each hold a passkey, checked on all four paths
that can breach it. Nothing in a backup can restore a passkey.

**Filling the wrong form.** Registration forms, change-password dialogs, search boxes and
honeypots are all refused, and those tests carry more weight than the ones that check a
sign-in form is found.
