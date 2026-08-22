# Configuration reference

Every setting is an environment variable prefixed `FALH_`. A test parses the source and
fails the build if a variable is read in code but missing from this page, so this list
cannot silently fall behind.

Values shown as *(none)* have no default and must be set when they apply.

## Server

| Variable | Default | Meaning |
|---|---|---|
| `FALH_ADDR` | `127.0.0.1:8080` | Address to listen on. FALH speaks plain HTTP and expects TLS to be terminated by a reverse proxy. |
| `FALH_PUBLIC_URL` | *(none)* | The externally reachable base URL. Used to build OIDC redirect URIs and as the WebAuthn relying party identifier. **Changing it invalidates every registered passkey**, so settle it before enrolling owners. |
| `FALH_TRUSTED_PROXIES` | *(none)* | Comma-separated addresses or CIDRs whose `X-Forwarded-For` header is believed. Without this the peer address is used. Trusting the header unconditionally would let anyone forge the client address in the audit log and sidestep rate limiting. |

## Storage

| Variable | Default | Meaning |
|---|---|---|
| `FALH_DATA_DIR` | `/data` | Directory holding the database. |
| `FALH_DATABASE_PATH` | `$FALH_DATA_DIR/falh.db` | Full path to the database file. |
| `FALH_BUSY_TIMEOUT_MS` | `5000` | How long a writer waits for the lock before failing. |

## Secret backend

| Variable | Default | Meaning |
|---|---|---|
| `FALH_SECRET_STORE` | `sqlite` | Where secret material lives: `sqlite`, `vault`, `openbao`, `azure-keyvault`, `aws-secretsmanager`, `onepassword`, `bitwarden`. |
| `FALH_KEY_PROVIDER` | `local` | How data keys are wrapped: `local`, `vault-transit`, `openbao-transit`, `aws-kms`, `azure-keyvault`. Only consulted when secrets are stored locally. |
| `FALH_SECRET_CACHE_TTL` | `5m` | How long externally held material may stay in memory. `0` disables caching, which is safest and slowest. Never cached to disk. |

The two are independent on purpose. Keeping ciphertext in SQLite while the key lives in a
KMS is a supported and often preferable combination — see
[ADR 0002](../development/adr/0002-separate-secret-store-and-key-provider.md).

## Vault and OpenBao

One driver serves both: OpenBao is an API-compatible fork, so only the address differs.
These apply when `FALH_SECRET_STORE` is `vault` or `openbao`, or `FALH_KEY_PROVIDER` is
`vault-transit` or `openbao-transit`.

| Variable | Default | Meaning |
|---|---|---|
| `FALH_VAULT_ADDR` | *(none)* | Base URL, for example `https://vault.example.com:8200`. |
| `FALH_VAULT_TOKEN` | *(none)* | Authenticates. Supply it through AppRole, Kubernetes auth or a JWT exchange — never from the FALH database, which would be circular. |
| `FALH_VAULT_MOUNT` | `secret` | KV v2 mount point. |
| `FALH_VAULT_PREFIX` | `falh` | Namespaces FALH's entries within the mount. |
| `FALH_VAULT_NAMESPACE` | *(none)* | Vault Enterprise tenant header. Ignored by OpenBao. |
| `FALH_TRANSIT_MOUNT` | `transit` | Transit engine mount, for the key provider. |
| `FALH_TRANSIT_KEY` | `falh` | Encryption key within it. |

The combination worth having is `FALH_SECRET_STORE=sqlite` with
`FALH_KEY_PROVIDER=vault-transit`: the ciphertext stays in your own database while the key
never leaves the KMS. No round trip per read once a data key is cached, and revoking the
key renders the whole database unreadable at once.

Startup fails without an address and token when a Vault-backed option is selected, rather
than succeeding and then failing on the first sign-in.

## Password managers

Secrets can live in a shared password manager vault, so that administrators rotate them in
the tool they already use and FALH picks the change up without being touched.

Entries carrying the FALH tag are discovered and listed as **found, not approved**. They do
nothing until an administrator confirms the mapping. After that, **value changes flow
through freely** — a rotated password takes effect immediately — while **a change to the
host or group requires re-approval**, because otherwise anyone able to edit the shared
vault could grant themselves access to any group by editing a text field. See
[ADR 0013](../development/adr/0013-discovery-with-approval-for-password-managers.md).

### Bitwarden and Vaultwarden

Reached through the `bw serve` sidecar. Vaultwarden is the only option that is both free
and the vault administrators actually use, which is why this exists despite the sidecar
being awkward.

| Variable | Default | Meaning |
|---|---|---|
| `FALH_BITWARDEN_ADDR` | *(none)* | Where `bw serve` listens. |
| `FALH_BITWARDEN_ORGANISATION` | *(none)* | Limits the search to one organisation. |
| `FALH_BITWARDEN_COLLECTION` | *(none)* | Limits it further, keeping FALH's entries separate from everything else in the vault. |

> **The `bw serve` port is an open vault door.** It authenticates nothing, so whoever
> reaches it has everything. Bind it to loopback or a container network and never publish
> it. FALH refuses an address that looks publicly reachable rather than starting.

Note also: the *Bitwarden Secrets Manager* is a different, paid product with a key-value
data model, no one-time-code fields, and no relationship to the vault people use.
Confusing the two loses the entire benefit of the integration.

### 1Password

Reached through Connect or a service account. Technically the cleanest of the three — a
documented REST API, no sidecar, read and write both — but it needs a Business
subscription, which is why it is not the recommended default for a project whose premise is
that it costs nothing to run.

| Variable | Default | Meaning |
|---|---|---|
| `FALH_ONEPASSWORD_ADDR` | *(none)* | Connect server address. |
| `FALH_ONEPASSWORD_TOKEN` | *(none)* | Connect or service account token. From the environment, never the database. |
| `FALH_ONEPASSWORD_VAULT` | *(none)* | The vault to use. **Give FALH one of its own**, shared with the administrators — a compromised token should not reach everything the organisation keeps. |

### Discovery

| Variable | Default | Meaning |
|---|---|---|
| `FALH_DISCOVERY_INTERVAL` | `15m` | How often the vault is polled. Only the mapping is read; no secret is fetched during discovery. |

Tag an entry `falh` and give it custom fields `falh-host`, `falh-group` and optionally
`falh-profile`. Where a plan offers no custom fields, tags of the form
`falh:host=app.intern` work instead.

## Local key provider

Exactly one source must be set when `FALH_SECRET_STORE=sqlite` and
`FALH_KEY_PROVIDER=local`.

| Variable | Default | Meaning |
|---|---|---|
| `FALH_MASTER_KEY` | *(none)* | The key encryption key, 32 bytes, base64 encoded. |
| `FALH_MASTER_KEY_FILE` | *(none)* | Path to a file containing the same. Preferred: a file does not appear in the process environment. |
| `FALH_MASTER_PASSPHRASE` | *(none)* | Passphrase to derive the key from, using Argon2id. At least 12 characters. |
| `FALH_MASTER_PASSPHRASE_SALT` | *(none)* | Salt for that derivation. Required with a passphrase, and must not change afterwards. |

> **Losing this key means losing every locally stored secret.** Keep it somewhere other
> than next to the backup, or a single compromised backup medium defeats the encryption
> entirely. See [Backup and restore](../operations/backup-and-restore.md).

## Retention and privacy

Retention is staged by event class so that a burst of routine traffic cannot push out the
rare, important entries. Size trimming never touches security events.

| Variable | Default | Meaning |
|---|---|---|
| `FALH_RETENTION_SECURITY_DAYS` | `730` | Break-glass sign-ins, reveals, role changes, purges, ACR refusals. Never trimmed for size. |
| `FALH_RETENTION_ACCESS_DAYS` | `90` | Credential releases and denials. Must not be longer than the security class. |
| `FALH_RETENTION_OPERATIONAL_DAYS` | `14` | Drift, escalation levels and similar. Aggregated afterwards. |
| `FALH_RETENTION_ROLLUP_DAYS` | `760` | Counters with no personal reference, kept long enough for a year-on-year comparison. |
| `FALH_USER_INACTIVITY_DAYS` | `180` | After this long without a sign-in, a principal record and its preferences are deleted. They are recreated on a next sign-in. |
| `FALH_DB_MAX_SIZE_MB` | `0` | Soft size ceiling. `0` means no size-based trimming. |
| `FALH_AUDIT_STORE_IP` | `truncated` | `full`, `truncated` (/24 and /48) or `none`. |

These figures are defaults, not advice. The retention period is a matter for your data
protection officer and, in a workplace deployment, for the works council.

## Extension

| Variable | Default | Meaning |
|---|---|---|
| `FALH_EXTENSION_ORIGINS` | *(none)* | Comma-separated extension origins permitted to call the API, such as `chrome-extension://<id>` and `moz-extension://<uuid>`. Only your own builds belong here. Note there are two identifiers, one for the store build and one for the self-hosted build; register whichever you deploy. |
| `FALH_EXTENSION_ID_CHROME` | *(none)* | The Chrome or Edge extension identifier. The enrollment page uses it to link straight into the extension's own setup page, so nobody has to type an address. Firefox needs no counterpart: it assigns a random per-profile UUID for `moz-extension://` URLs, which no page can construct — which is why Firefox takes one step more. |
| `FALH_ORGANISATION_LABEL` | *(none)* | Your organisation's name. Shown when the extension asks somebody to confirm adding this server, so they can see whose it is. |

Cookies are never used for the API, so `Access-Control-Allow-Credentials` stays off. The
bearer token and its proof of possession are the whole authentication, which is precisely
the ambient authority this avoids.

## Identity provider

Every endpoint comes from the discovery document; nothing is hard-coded. A capability the
provider does not advertise is skipped rather than assumed.

| Variable | Default | Meaning |
|---|---|---|
| `FALH_OIDC_ISSUER` | *(none)* | Issuer URL. Discovery runs against `<issuer>/.well-known/openid-configuration`. Authentik puts this under `/application/o/<slug>/`, which is easy to get wrong. |
| `FALH_OIDC_ADMIN_CLIENT_ID` | *(none)* | Confidential client for the administration interface. |
| `FALH_OIDC_ADMIN_CLIENT_SECRET` | *(none)* | Its secret. |
| `FALH_OIDC_EXT_CLIENT_ID` | *(none)* | Public client used by the browser extension with PKCE. |
| `FALH_OIDC_EXT_AUDIENCE` | *(none)* | What the API expects in a token: an `api://` identifier on Entra, a client or project identifier elsewhere. Every provider needs an explicit step to emit this, or the audience is something useless like `account`. |
| `FALH_OIDC_ACCEPT_ISSUERS` | *(none)* | Additional acceptable issuer values. Entra emits v1 tokens under `sts.windows.net` until `accessTokenAcceptedVersion` is `2`, and the resulting failure is otherwise inexplicable. |
| `FALH_OIDC_GROUPS_CLAIM` | `groups` | Claim carrying groups or roles. Keycloak often needs `realm_access.roles`; Zitadel uses `urn:zitadel:iam:org:project:roles`. |
| `FALH_OIDC_GROUPS_SHAPE` | `string_array` | `string_array`, `space_delimited` or `object_keys`. Zitadel puts role names in object *keys*, so an array-shaped reading finds nothing and looks like a permissions problem. |
| `FALH_IDP_PRESET` | *(none)* | `keycloak`, `entra`, `authentik`, `authelia` or `zitadel`. Fills sensible defaults for the above; each remains overridable. |

## Roles

Roles are derived from group claims on every request. **There is no role stored in the
database**, deliberately: it removes any path by which a compromised administration
session could widen its own reach. See
[ADR 0005](../development/adr/0005-roles-from-token-claims-only.md).

| Variable | Default | Meaning |
|---|---|---|
| `FALH_ROLE_OWNER_GROUPS` | *(none)* | Groups granting `owner`: everything, including passkeys, identity linking, hard deletion, key operations and reveal. |
| `FALH_ROLE_ADMIN_GROUPS` | *(none)* | Groups granting `admin`: day-to-day operation, but none of the above. |
| `FALH_ROLE_CREDMGR_GROUPS` | *(none)* | Groups granting `credential-manager`: the vault and profiles, but no personal usage data. |
| `FALH_ROLE_AUDITOR_GROUPS` | *(none)* | Groups granting `auditor`: read-only access to usage and security events. |

Matching is exact and case sensitive. Group values arrive verbatim — Keycloak may prefix a
full path, Entra sends object GUIDs — and a lenient comparison here would be an
authorization bug. Use the claims inspector on the overview page to read the exact values
your provider sends.

## Administration access

| Variable | Default | Meaning |
|---|---|---|
| `FALH_ADMIN_ACR_VALUES` | *(none)* | Requested in the authorization request, and on Entra also through the `claims` parameter as an authentication context. |
| `FALH_ADMIN_REQUIRE_ACR` | *(none)* | Accepted `acr` (or Entra `acrs`) values. **Fails closed**: if a requirement is set and the token carries no such claim, access is refused. |
| `FALH_ADMIN_REQUIRE_AMR` | *(none)* | Authentication methods that must all be present, e.g. `hwk`. Vocabulary differs between providers — read the actual value from the claims inspector rather than guessing. |
| `FALH_ADMIN_MAX_AGE` | *(none)* | Forces a fresh sign-in older than this, e.g. `15m`. |
| `FALH_ADMIN_ALLOW_REVEAL` | `false` | Allows displaying a stored secret. Off by default; when on, every use raises its own security event. |
| `FALH_IDENTITY_LINKING` | `strict_separate` | `strict_separate`, `manual_link` or `link_by_verified_email`. Automatic linking on an unverified address is a known route to taking over the highest role in a system, so the last option requires a verified address and is not the default. |

## Break-glass access

Local sign-in for owners when the identity provider is unavailable. Passkeys only, no
password, no recovery code. See
[ADR 0006](../development/adr/0006-break-glass-is-passkey-only.md).

| Variable | Default | Meaning |
|---|---|---|
| `FALH_BREAKGLASS_ENABLED` | `false` | Off by default. Requires `FALH_PUBLIC_URL`, because passkeys are bound to that host name. |
| `FALH_BREAKGLASS_ALLOWED_AAGUIDS` | *(none)* | Restricts which authenticator models may be enrolled. |
| `FALH_BREAKGLASS_ALLOWED_CIDRS` | *(none)* | Restricts which networks may sign in locally. |
| `FALH_BREAKGLASS_ROLE_MAX_AGE` | `720h` | How long the cached owner role stays usable. The identity provider is by definition unavailable here, so the snapshot is what authorises — bounding its age is what stops a departed owner keeping a working key. |
| `FALH_BREAKGLASS_FOUR_EYES` | `false` | Requires two distinct passkeys within a short window. |

**At least two owners must hold a passkey.** One is a single point of failure: a lost or
broken security key would lock the deployment out permanently. The interface warns
continuously below that floor.

## Reverse proxy mode

| Variable | Default | Meaning |
|---|---|---|
| `FALH_PROXY_CONFIG` | *(none)* | Path to a file describing proxied applications. Unset keeps the mode off, which is the default. |

This is the only arrangement where the password never reaches the browser, and therefore
the only one that closes the residual risk described in
[SECURITY.md](../../../SECURITY.md). FALH signs in to the application server-side and hands
the browser only the application's own session cookie.

It costs a per-application sign-in flow, and it cannot handle applications that sign in
through JavaScript — there is no browser on the server to run it — nor those emitting
absolute URLs to their own host. Use it for the handful of applications where the password
genuinely must not leave the server; the extension remains the general answer.

See [`deploy/examples/proxy.json`](../../../deploy/examples/proxy.json).

## Logging

| Variable | Default | Meaning |
|---|---|---|
| `FALH_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |
| `FALH_LOG_FORMAT` | `json` | `json` or `text`. |
