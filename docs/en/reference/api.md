# HTTP API

The interface the browser extension uses. Versioned under `/api/v1/`, with an explicit
capability list rather than implicit assumptions: the extension updates itself through
browser stores while servers are updated by whoever runs them, so the two drift apart
permanently.

## Authentication

Every endpoint except session establishment needs both:

```
Authorization: DPoP <access token>
DPoP: <proof>
```

The proof is a JWT signed by a key the client generated non-extractable, covering the method,
the URL and a hash of the token. **A token without its key is useless**, which is the whole
point of sender-constraining.

Cookies are never used here, and `Access-Control-Allow-Credentials` is off. The bearer token
plus its proof is the entire authentication; ambient authority is what this avoids.

CORS allows only the extension origins named in `FALH_EXTENSION_ORIGINS`.

## Endpoints

### `POST /api/v1/session`

Exchanges an identity token the extension obtained itself for a FALH session.

```json
{ "id_token": "…", "extension_id": "…", "extension_version": "0.1.0" }
```

```json
{
  "access_token": "…",
  "token_type": "DPoP",
  "expires_in": 300,
  "refresh_handle": "…",
  "roles": ["admin"],
  "capabilities": ["policy.v1", "credentials.v1", "telemetry.v1",
                   "preferences.v1", "stepup.rfc9470", "dpop.rfc9449"],
  "api_version": "v1"
}
```

### `POST /api/v1/session/refresh`

```json
{ "refresh_handle": "…" }
```

Handles are single-use. **Presenting a spent one revokes the entire chain**: a legitimate
client never does it, so it is the signature of a stolen handle being used alongside the real
one, and refusing the request alone would leave both parties signed in.

### `DELETE /api/v1/session`

Ends this session.

### `GET /api/v1/policy`

The hosts this person could obtain a credential for, with the profiles needed to act on them.
**No secrets.**

```json
{
  "api_version": "v1",
  "capabilities": ["…"],
  "entries": [
    { "host": "app.intern", "profile_id": "…", "mode": "default_confirm",
      "approved": true, "flow": { "steps": [] } }
  ]
}
```

Supports `If-None-Match`. The extension matches navigations against this **locally**: it
never asks whether a given site is covered, which is why visiting an unconfigured page
produces no network traffic at all, and why this poll looks identical whatever somebody is
browsing.

`mode` is downgraded to `default_confirm` where no approved profile exists, so immediate
sign-in cannot happen on a guess.

### `POST /api/v1/credentials`

```json
{ "host": "app.intern", "url": "https://app.intern/login", "profile_id": "…" }
```

```json
{
  "attempt_id": "…",
  "username": "service-account",
  "password": "…",
  "otp": "123456",
  "otp_valid_for_seconds": 22,
  "profile_id": "…"
}
```

**This is the moment that counts as usage.** The response sets `Cache-Control: no-store`.

`otp_valid_for_seconds` lets the extension wait for the next step rather than submit a dying
code — one that fails looks exactly like a wrong password and would pause a working
credential.

A credential requiring a stronger sign-in answers `401` with an RFC 9470 challenge:

```
WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="c1"
```

### `POST /api/v1/telemetry`

```json
{
  "attempt_id": "…",
  "credential_id": "…",
  "profile_id": "…",
  "outcome": "success",
  "failure_reason": "",
  "locator_ranks": [{ "step_index": 0, "rank": 1, "ok": true }]
}
```

Everything here follows from a credential the server already released. **There is no way to
report having seen a page**, and a test asserts that several plausible paths return 404 —
accepting one would make FALH a record of where people browse.

Locator ranks are aggregated on write. One row per flow step per sign-in would be the fastest
growing table in the system.

### `PUT /api/v1/preferences`

```json
{ "scope": "host", "host": "app.intern", "mode": "immediate" }
```

Which server to use when several are configured is deliberately **not** here: it stays in the
browser, because storing it would tell one organisation's server that another also holds
credentials for a host.

## Errors

```json
{ "error": "no_entitlement", "error_description": "no credential for this host is available to you" }
```

| Status | When |
|---|---|
| 400 | The request could not be read. |
| 401 | Not authenticated, the proof failed, the session was revoked, or a stronger sign-in is needed. |
| 403 | Authenticated but not entitled. |
| 429 | Rate limited. `Retry-After` is set. |
| 503 | The secret backend is unavailable. |

A `401` names its reason in `WWW-Authenticate` so the extension can tell "sign in again" from
"discard your key and start over" — `session_revoked` means the latter.

## Unauthenticated endpoints

| Path | Purpose |
|---|---|
| `GET /healthz` | The process is running. |
| `GET /readyz` | The database and the secret backend are usable. |
| `GET /metrics` | Prometheus. Nothing personal. |
| `POST /auth/backchannel-logout` | Signed logout tokens from the configured issuer only. |
| `GET /auth/frontchannel-logout` | Fallback; works only while third-party cookies do. |
| `POST /auth/ext/token` | Server-side code exchange, where a provider's token endpoint gives extension origins no CORS headers. |
