# Keycloak

## Two clients

**`falh-admin`** — the administration interface.

- Client authentication: **on** (confidential)
- Standard flow: on
- Valid redirect URIs: `https://falh.example.com/admin/callback`
- Web origins: `https://falh.example.com`

**`falh-extension`** — the browser extension.

- Client authentication: **off** (public)
- Standard flow: on, PKCE method `S256`
- Valid redirect URIs, **both** of them:
  - `https://<chrome-extension-id>.chromiumapp.org/`
  - `https://<firefox-uuid>.extensions.allizom.org/`
- Web origins: `chrome-extension://<id>` and `moz-extension://<uuid>`

## Three things that catch people out

**Groups are not in the token by default.** Add a *Group Membership* mapper to a client
scope both clients use. Set the token claim name to `groups`.

If you leave *Full group path* on, the values arrive as `/it/admins` rather than
`admins`, and the role mapping must use exactly that form. Read the actual value from the
claims inspector on FALH's overview page rather than guessing.

**Without an audience mapper the audience is `account`,** and the API will reject every
token. Add an *Audience* mapper to a client scope, with the included client audience set
to whatever you configure as `FALH_OIDC_EXT_AUDIENCE`.

**Web origins matter for the extension.** The extension exchanges the authorization code
itself, sending `Origin: chrome-extension://…`. Without the origin listed, the token
endpoint answers without CORS headers and the exchange fails in a way that looks like a
network problem. If you cannot add them, set `FALH_OIDC_TOKEN_EXCHANGE=via_server` and
FALH performs the exchange instead.

## Authentication strength

Keycloak maps `acr_values` onto authentication flows through the realm's *ACR to LoA*
mapping. Configure a level that requires a security key, then:

```
FALH_ADMIN_ACR_VALUES=2
FALH_ADMIN_REQUIRE_ACR=2
```

FALH requests it and verifies the result. A provider that declines to honour the request
is caught, because asking without checking would leave the requirement decorative.

## Configuration

```
FALH_IDP_PRESET=keycloak
FALH_OIDC_ISSUER=https://keycloak.example.com/realms/example
FALH_OIDC_ADMIN_CLIENT_ID=falh-admin
FALH_OIDC_ADMIN_CLIENT_SECRET=…
FALH_OIDC_EXT_CLIENT_ID=falh-extension
FALH_OIDC_EXT_AUDIENCE=falh-api
FALH_OIDC_GROUPS_CLAIM=groups
```

Realm roles rather than groups: set `FALH_OIDC_GROUPS_CLAIM=realm_access.roles`.

## Logout

Keycloak supports back-channel logout well, which is the channel FALH prefers. Set the
client's *Backchannel logout URL* to `https://falh.example.com/auth/backchannel-logout`
and turn on *Backchannel logout session required* so the token carries a `sid` — with it,
one session ends; without it, all of that person's sessions do.
