# Architecture

FALH is password-based SSO for legacy web applications: an administrator stores
credentials centrally, and authorization runs entirely through federated identities.

```
┌──────────────┐   OIDC (auth code + PKCE, public client)   ┌─────────────┐
│  Identity    │◀───────────────────────────────────────────│ falh-       │
│  provider    │   OIDC (auth code, confidential client)     │ extension   │
└──────┬───────┘◀──────────────────┐                        └──────┬──────┘
       │ JWKS                      │                    Bearer     │ + DPoP proof
       ▼                    ┌──────┴───────┐                       │
   ┌───────────────────────▶│ falh-server  │◀──────────────────────┘
                            │  Go, SQLite  │
                            └──────┬───────┘
                     SecretStore   │   KeyProvider
                    ┌──────────────┴──────────────┐
             SQLite (ciphertext)          local | Vault Transit |
             Vault / OpenBao              AWS KMS | Azure Key Vault
             Azure Key Vault
             AWS Secrets Manager
             1Password / Bitwarden
```

Each organisation hosts the server itself. The extension is a single publicly
distributed artifact that can talk to several servers; nothing is operated centrally.

## Package layout

| Package | Responsibility |
|---|---|
| `internal/clock` | Injected time and randomness. Nothing else calls `time.Now` or reads entropy. |
| `internal/config` | Environment parsing and validation. Every variable is documented, enforced by a test. |
| `internal/crypto` | Envelope encryption: per-secret data keys, AAD binding, rewrapping. |
| `internal/secrets` | `SecretStore` and `KeyProvider` — two orthogonal interfaces — plus `SecretRef` URIs. |
| `internal/store` | SQLite access, pragmas, embedded migrations, backup. |
| `internal/oidc` | Discovery, JWKS, claim extraction, provider presets, logout. |
| `internal/dpop`, `internal/extsession` | Sender-constrained sessions issued by FALH. |
| `internal/principal` | People, roles derived from claims, authentication bindings. |
| `internal/vault` | Entitlement resolution and TOTP computation. Stores nothing. |
| `internal/profiles` | Login profiles: the declarative flow schema and locator bundles. |
| `internal/audit`, `internal/privacy` | Event taxonomy, correlation, retention, export and erasure. |
| `internal/api`, `internal/admin`, `internal/httpx` | HTTP surfaces and middleware. |
| `internal/app` | Wiring. Dependency order lives here rather than being implied. |

## Ideas worth understanding before changing anything

**Two interfaces, not one.** Where a secret lives and how its key is protected are
separate questions. Keeping ciphertext in SQLite while the key stays inside a KMS is a
supported combination, and merging the interfaces would rule it out.
[ADR 0002](adr/0002-separate-secret-store-and-key-provider.md)

**The AAD binds a ciphertext to one row and one field.** Without it, someone with
database write access could move another user's password onto a credential they are
entitled to and have FALH decrypt it for them.
[ADR 0003](adr/0003-application-level-aead-instead-of-sqlcipher.md)

**Roles are never stored.** They are derived from identity provider claims on every
request, so there is no row a compromised admin session could change.
[ADR 0005](adr/0005-roles-from-token-claims-only.md)

**References are self-describing.** A partially migrated database stays readable because
routing follows the reference, not a global setting.

**The flow schema is data, never code.** Nothing the server sends is executed.
[ADR 0011](adr/0011-declarative-flow-schema.md)

## Where secrets travel

See [data-flow.md](data-flow.md) for the full path. In short: a secret exists in
plaintext only inside a request, in memory, on its way from the store to the browser. It
is never written to a log, never persisted outside a `SecretStore`, and never cached on
the client.
