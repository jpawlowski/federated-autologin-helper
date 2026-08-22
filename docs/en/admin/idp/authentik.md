# Authentik

## The issuer path is unusual

Authentik puts each provider under its own path, and getting this wrong is the most common
first mistake:

```
FALH_OIDC_ISSUER=https://authentik.example.com/application/o/<application-slug>/
```

Note the trailing slash and the `application/o/` segment. Discovery lives at
`<issuer>/.well-known/openid-configuration`.

## Two providers

Create an OAuth2/OpenID provider for each, and an application in front of each.

**`falh-admin`** — client type *Confidential*, redirect URI
`https://falh.example.com/admin/callback`.

**`falh-extension`** — client type *Public*, redirect URIs:

- `https://<chrome-extension-id>.chromiumapp.org/`
- `https://<firefox-uuid>.extensions.allizom.org/`

## Groups need a scope mapping

Authentik does not emit groups by default. Add a scope mapping with the scope name
`groups` and an expression returning the user's group names:

```python
return {"groups": [group.name for group in request.user.all_groups()]}
```

Add that scope to both providers' selected scopes.

## Audience

Set the provider's audience to whatever you configure as `FALH_OIDC_EXT_AUDIENCE`, or the
token arrives with no audience the API can accept.

## Configuration

```
FALH_IDP_PRESET=authentik
FALH_OIDC_ISSUER=https://authentik.example.com/application/o/falh/
FALH_OIDC_ADMIN_CLIENT_ID=…
FALH_OIDC_ADMIN_CLIENT_SECRET=…
FALH_OIDC_EXT_CLIENT_ID=…
FALH_OIDC_EXT_AUDIENCE=falh-api
FALH_OIDC_GROUPS_CLAIM=groups
```

## Authentication strength

Authentik expresses this through authentication flows and stages rather than a standard
`acr` value. Construct one with a property mapping from the stages the user passed, then
match it with `FALH_ADMIN_REQUIRE_ACR`.

Read what actually arrives from the claims inspector on FALH's overview page. The
vocabulary here is yours to choose, so guessing at it is pointless.
