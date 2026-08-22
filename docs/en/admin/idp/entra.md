# Microsoft Entra ID

Entra needs the most care of the five, and each of the points below has cost somebody an
afternoon.

## Prefer app roles over groups

The `groups` claim carries **object GUIDs, not names**, so your configuration ends up full
of identifiers nobody can read. Worse, above roughly 150 groups Entra replaces the claim
entirely with a pointer to Microsoft Graph.

FALH detects that replacement and says so rather than reporting "this user has no groups",
which would send you looking at permissions instead of at configuration. It does **not**
follow the pointer: that would need a Graph permission and another network call in the
sign-in path.

Define app roles on the FALH application instead. They are stable strings you choose, they
appear in the `roles` claim, and they have no overage behaviour:

```
FALH_OIDC_GROUPS_CLAIM=roles
```

## Set `accessTokenAcceptedVersion` to 2

In the application manifest. Until you do, Entra issues v1 tokens under the
`sts.windows.net` issuer, which does not match what discovery advertises — and validation
fails with no visible reason.

If you must accept both during a migration, list them:

```
FALH_OIDC_ACCEPT_ISSUERS=https://sts.windows.net/<tenant>/
```

## Register the extension under **Single-page application**

Not "Mobile and desktop applications". Only the SPA platform sends CORS headers from the
token endpoint, and the extension exchanges the authorization code itself. Registered as a
public desktop client, the exchange simply cannot complete.

Add both redirect URIs there:

- `https://<chrome-extension-id>.chromiumapp.org/`
- `https://<firefox-uuid>.extensions.allizom.org/`

If your tenant administrator will not allow the SPA platform, set
`FALH_OIDC_TOKEN_EXCHANGE=via_server` and FALH performs the exchange server-side. PKCE is
preserved either way.

Note also that SPA refresh tokens in Entra are short-lived and single-use. FALH does not
depend on refresh tokens — it re-authenticates silently against the provider session — so
this is not a problem, but it explains behaviour you may otherwise find puzzling.

## Expose an API for the audience

Under *Expose an API*, set the application ID URI to `api://<app-id>` and add a scope such
as `access_as_user`. Then:

```
FALH_OIDC_EXT_AUDIENCE=api://<app-id>
```

Without this the token has no audience FALH can accept.

## Conditional Access

This is how a Conditional Access policy applies to a non-Microsoft application. Define an
**authentication context** (`c1`…`c25`), bind a policy to it requiring the
*Phishing-resistant MFA* authentication strength, and:

```
FALH_ADMIN_ACR_VALUES=c1
FALH_ADMIN_REQUIRE_ACR=c1
```

FALH requests it through the `claims` parameter as Entra expects, and reads the result from
the `acrs` claim — note the plural, which is Entra-specific.

Continuous Access Evaluation is not available to third-party resources, so FALH cannot
subscribe to it. What it has instead is periodic re-validation of extension sessions, which
gives a comparable bounded window without the push.

## Configuration

```
FALH_IDP_PRESET=entra
FALH_OIDC_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0
FALH_OIDC_ADMIN_CLIENT_ID=<application id>
FALH_OIDC_ADMIN_CLIENT_SECRET=…
FALH_OIDC_EXT_CLIENT_ID=<extension application id>
FALH_OIDC_EXT_AUDIENCE=api://<app-id>
FALH_OIDC_GROUPS_CLAIM=roles
```

Pin a single tenant rather than using `common`: with `common` the issuer varies per tenant
and cannot be validated against a fixed value.
