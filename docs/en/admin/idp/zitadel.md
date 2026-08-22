# Zitadel

Two Zitadel-specific things will otherwise cost you an afternoon each.

## Roles are object keys, not array values

Zitadel emits project roles like this:

```json
{
  "urn:zitadel:iam:org:project:roles": {
    "falh-admin":   {"012345": "example.com"},
    "falh-auditor": {"012345": "example.com"}
  }
}
```

The role names are the **keys**. Reading that as an array of strings finds nothing, and an
empty group list looks exactly like a permissions problem rather than a configuration one.

```
FALH_OIDC_GROUPS_CLAIM=urn:zitadel:iam:org:project:roles
FALH_OIDC_GROUPS_SHAPE=object_keys
```

The `entra` and `keycloak` presets get this wrong for Zitadel, so set
`FALH_IDP_PRESET=zitadel` and let it fill both in.

## Access tokens are opaque unless you ask for JWTs

By default Zitadel issues opaque bearer tokens, which cannot be validated without calling
back. In the application settings, set the auth token type to **JWT**.

If you cannot, FALH can fall back to introspection:

```
FALH_OIDC_TOKEN_VALIDATION=introspection
```

That costs a round trip per validation, which is why it is not the default.

## Applications

Create a project, then within it:

**`falh-admin`** — application type *Web*, authentication method *Basic*, redirect URI
`https://falh.example.com/admin/callback`.

**`falh-extension`** — application type *User Agent*, authentication method *None* with
PKCE, redirect URIs:

- `https://<chrome-extension-id>.chromiumapp.org/`
- `https://<firefox-uuid>.extensions.allizom.org/`

Add an API application in the **same project** so the audience is emitted; without it the
token carries nothing FALH can accept.

## Configuration

```
FALH_IDP_PRESET=zitadel
FALH_OIDC_ISSUER=https://example.zitadel.cloud
FALH_OIDC_ADMIN_CLIENT_ID=…
FALH_OIDC_ADMIN_CLIENT_SECRET=…
FALH_OIDC_EXT_CLIENT_ID=…
FALH_OIDC_EXT_AUDIENCE=<project id>
FALH_OIDC_GROUPS_CLAIM=urn:zitadel:iam:org:project:roles
FALH_OIDC_GROUPS_SHAPE=object_keys
```

## Authentication strength

Zitadel emits `amr` in the identity token. To require multi-factor:

```
FALH_ADMIN_REQUIRE_AMR=mfa
```

Check the exact values from the claims inspector first. FALH fails closed, so requiring a
value the provider never sends locks everybody out of the administration interface.
