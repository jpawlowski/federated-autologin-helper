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

Early development. Not yet suitable for production use.

## Documentation

See [`docs/`](docs/README.md) — installation, identity provider setup for Keycloak,
Microsoft Entra ID, Authentik, Authelia and Zitadel, operations, and development.

## Licence

[Apache-2.0](LICENSE)
