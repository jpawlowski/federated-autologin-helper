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

## Logging

| Variable | Default | Meaning |
|---|---|---|
| `FALH_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |
| `FALH_LOG_FORMAT` | `json` | `json` or `text`. |
