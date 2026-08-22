# Installation

A working deployment needs four things in this order. The order matters: the extension
identifiers have to exist before the identity provider can be configured, and the host
name has to be settled before anyone enrols a passkey.

## 1. Decide the host name

`FALH_PUBLIC_URL` becomes the WebAuthn relying party identifier, and **passkeys are bound
to it**. Moving FALH later invalidates every registered key.

Settle this first. Everything else can be changed afterwards; this cannot, cheaply.

## 2. Fix the extension identifiers

There are two, and both may need registering: the store build and the self-hosted build
have different identifiers. Register whichever you deploy.

The identifiers become the redirect URIs at your identity provider:

- Chrome and Edge: `https://<extension-id>.chromiumapp.org/`
- Firefox: `https://<uuid>.extensions.allizom.org/`

For a self-hosted build, pin the identifier by setting `key` in the Chrome manifest and
`browser_specific_settings.gecko.id` in the Firefox one. For a store build, upload once to
obtain it — which is why that upload comes before the identity provider configuration
rather than after.

## 3. Configure the identity provider

Two clients:

| Client | Type | Used by |
|---|---|---|
| `falh-admin` | confidential | the administration interface |
| `falh-extension` | public, PKCE | the browser extension |

Follow the page for your provider — each has its own steps and its own way of going wrong:

- [Keycloak](idp/keycloak.md)
- [Microsoft Entra ID](idp/entra.md)
- [Authentik](idp/authentik.md)
- [Authelia](idp/authelia.md)
- [Zitadel](idp/zitadel.md)

Then confirm what actually arrives. Sign in to the administration interface and read the
**claims inspector** on the overview page: it shows the exact values your provider sent.
Configure the group mapping from those, rather than from what you expect them to be —
guessing at prefixes, object identifiers and capitalisation is the usual reason a fresh
deployment refuses everybody.

## 4. Start FALH and enrol two owners

See [Deployment](../operations/deployment.md) for the container and configuration, and
[Roles and access](roles-and-access.md) for the group mapping.

```bash
falh-server breakglass enrol --name "Jane Doe"
```

**Two owners, each with a passkey.** One is a single point of failure: a lost or broken
security key would lock the deployment out permanently, and nothing in the backup can
restore a passkey.

## Then

- [Add credentials](credentials.md)
- [Learn sign-in profiles](login-profiles.md) for applications the heuristics do not
  handle on their own
- Roll the extension out with the [policy templates](../../../deploy/policies/)

## What to check before relying on it

- A test user can sign in to a demonstration application.
- Removing that user from the group stops it, without changing anything in FALH.
- `falh-server secrets verify` reports no failures.
- A restored backup works, and the same backup with the wrong key does not.
- `/metrics` reports `falh_owners_with_passkey` at two or more.
