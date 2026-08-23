# Federated AutoLogin Helper (FALH)

Password-based SSO for legacy web applications that cannot speak OIDC.

An administrator stores credentials centrally and encrypted. Access is authorized
exclusively through federated identities and group membership from your existing
identity provider. When a user opens a configured application, a browser extension
detects the login form, fills in username, password and a freshly computed TOTP
code, and submits it.

**You host it yourself.** There is no service operated by this project. One static
Go binary, one SQLite file, one container.

## What it gives you

- Central control over credentials for applications that have no modern SSO.
- Instant offboarding: revoke the IdP group, access stops. No cleanup in FALH.
- A complete audit trail of who used which credential, when, and whether it worked.
- TOTP seeds never leave the server — the code is computed per request, in memory.
- Secrets can live in SQLite, HashiCorp Vault, OpenBao, Azure Key Vault,
  AWS Secrets Manager, 1Password, or Bitwarden/Vaultwarden.

## What it does not give you

Read this before deciding to deploy it.

FALH types a plaintext password into a form in the user's browser. Anyone signed in
to that browser can read it back — via DevTools, via `input.value`, via any agent
with browser access. **FALH protects credentials from third parties and gives you
central rotation and revocation. It does not stop an authorized user from extracting
their own password.**

For the same reason, MFA becomes effectively single-factor for authorized users: the
OIDC session and the TOTP code come from the same source.

If you need the password to never reach the user's machine, that requires a reverse
proxy performing the login server-side — a different architecture, tracked as a later
optional phase.

## Status

> **Pre-release. Version 0.1.0, no tagged release, not suitable for production.**
>
> This is published so the work can be continued in the open, not because it is ready to
> deploy. Do not put real credentials in it.

Every part of the implementation plan is written, so the feature list looks complete. That
is not the same as finished. What it actually means:

- **One identity provider has been proven.** Keycloak is driven end to end by an automated
  browser run. The presets for Microsoft Entra ID, Authentik, Authelia and Zitadel are
  written from documentation and have never met a live server.
- **The credential flow is unproven in a browser.** Form detection, the flow runner and
  the input escalation ladder have unit tests. Nothing has driven them against a real
  application yet. The enrollment journey — arriving from a portal tile — is the one path
  that has been.
- **The recovery paths are rehearsed by nobody.** Break-glass, session revocation, the
  retention run, backup and restore are all written and unit-tested, and none has been
  walked through.
- **Nothing is in an extension store.** Both bundles build and can be loaded by hand; the
  store identifier does not exist until a first upload, so the redirect URI store users
  would need cannot be documented yet.

The gap between "written" and "proven" is tracked in the
[development backlog](docs/en/development/backlog.md), which also records what is
deliberately deferred and which limitations are permanent by design.

Interfaces will change without notice before 1.0. The API is versioned (`/api/v1/`) and
negotiates capabilities, but that promise starts at a release, not here.

## Documentation

See [`docs/`](docs/README.md) — installation, identity provider setup for Keycloak,
Microsoft Entra ID, Authentik, Authelia and Zitadel, operations, and development.

## Licence

[Apache-2.0](LICENSE)
