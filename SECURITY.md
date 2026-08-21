# Security Policy

## Reporting a vulnerability

Report suspected vulnerabilities through GitHub's private vulnerability reporting on
this repository. Please do not open a public issue for anything exploitable.

Include what you did, what happened, and what you expected. A proof of concept helps.
You will get an acknowledgement within a few days and an assessment after that. We
will credit you in the advisory unless you ask us not to.

## Known and accepted limitations

These are properties of the design, not defects. Reports about them will be closed as
working-as-intended, so please read this section first.

### An authorized user can read their own password

FALH writes a plaintext password into a form field in the user's browser. Anyone
signed in to that browser can read it — DevTools, `input.value`, an automation agent.
No authentication mechanism changes this, because the secret has to arrive in the page
for the login to happen at all.

FALH protects credentials from third parties and provides central rotation, revocation
and audit. It is not a barrier against the person the credential was issued to.

### MFA becomes single-factor for authorized users

The OIDC session and the TOTP code both come from FALH. A user who has one has the
other. The TOTP seed itself never leaves the server, which protects it from theft, but
it does not make the second factor independent.

### The extension cannot prove it is unmodified

There is no mechanism that proves to a server that unmodified extension code is running
at the other end. A shared secret compiled into the extension bundle would be worthless —
any CRX can be unpacked.

What is enforced instead: the OIDC redirect URI binds the flow to our extension ID,
sessions are sender-constrained with a non-extractable key (DPoP, RFC 9449), the origin
is checked, and managed Chrome deployments can additionally require device attestation.
A stolen token is useless without the key. That covers token theft and replay, not a
user acting on their own machine.

### Secrets in browser memory cannot be fully erased

JavaScript strings are immutable. Secrets are transported as byte arrays and zeroed
after use, and are never written to any storage API, but the short-lived string copy
created when setting a field value survives until garbage collection. This narrows the
window; it does not close it. Nothing here defends against an attacker who can dump
browser process memory.

### Sites that verify `event.isTrusted` cannot be automated

Content scripts cannot forge trusted events. Chrome can produce real events through the
debugger API, at the cost of a visible "is debugging this browser" banner, and that path
is excluded from store builds. Firefox has no equivalent. For such applications FALH
fills the fields and leaves the final click to the user.

## Supported versions

Pre-release. Security fixes are applied to `main` only until the first tagged release.
