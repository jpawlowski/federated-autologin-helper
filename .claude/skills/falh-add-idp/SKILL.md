---
name: falh-add-idp
description: Procedure for adding or fixing an identity provider preset in FALH (Keycloak, Microsoft Entra ID, Authentik, Authelia, Zitadel and others). Use when working on internal/oidc, claim extraction, audience or issuer handling, logout, or the per-provider setup documentation.
---

# Adding an identity provider

There are no per-provider code paths. Every difference maps onto configuration. If you
find yourself writing `if provider == …`, the abstraction is wrong — extend the axes
instead.

## Order of work — this order matters

1. **Stand the provider up** in `deploy/` as a compose profile, if it is self-hostable.
   Entra cannot be containerised; use the Entra-shaped mock plus a manual acceptance list.

2. **Capture a real token first.** Sign in, dump the decoded claims, redact them, commit
   as a fixture. This is tier C work: you cannot test-drive what you have not observed.

3. **Then test-drive the extractor** against that fixture. Everything from here is tier A.

## The four axes

**Groups.** Configure the claim path and shape:

```
FALH_OIDC_GROUPS_CLAIM = groups | roles | realm_access.roles | urn:zitadel:iam:org:project:roles
FALH_OIDC_GROUPS_SHAPE = string_array | space_delimited | object_keys | nested_array
```

Known shapes: Keycloak needs a mapper and may prefix with a full group path (`/it/admins`).
Entra emits object GUIDs, not names, and replaces the claim with `_claim_names` above the
group limit — detect that and fail with a clear message pointing at app roles, never a
silent empty list. Zitadel puts role names in object *keys*, not values.

**Validation.** JWT against JWKS by default. Some providers issue opaque tokens, so
RFC 7662 introspection is the fallback. Entra issues v1 tokens with issuer
`sts.windows.net` until `accessTokenAcceptedVersion` is `2` — the resulting failure looks
inexplicable, so the error message must name the cause.

**Audience.** Every provider needs an explicit step: Keycloak an audience mapper, Entra
an exposed API scope, Zitadel the API app in the same project, Authentik/Authelia a
provider entry.

**CORS and logout.** The token endpoint must answer extension origins, or
`FALH_OIDC_TOKEN_EXCHANGE=via_server` is used. For logout, prefer back-channel; store the
`sid` claim at sign-in or logout tokens cannot be mapped to a session.

## Rules

- Use only what the discovery metadata advertises. Never hardcode an endpoint.
- Degrade cleanly when a capability is absent; never assume it.
- PKCE, `state`, `nonce` (generated *and* verified), `azp`, exact redirect matching and
  RFC 9207 `iss` are mandatory regardless of provider.

## Finish

Write `docs/en/admin/idp/<provider>.md` with the exact clicks or YAML for both clients,
mappers and redirect URIs — including **both** extension IDs, store and self-hosted.
