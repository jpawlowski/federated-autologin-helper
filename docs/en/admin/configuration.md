# Configuration

Everything is an environment variable prefixed `FALH_`. The full list with defaults is in
[the configuration reference](../reference/configuration.md), which a test holds in step with
the code.

This page is what to think about rather than what to type.

## Settle first, because changing them later hurts

**`FALH_PUBLIC_URL`** becomes the WebAuthn relying party identifier. Passkeys are bound to it,
so moving FALH later invalidates every one and forces all owners to enrol again.

**The extension identifiers** go into the OIDC redirect URIs. There are two — store and
self-hosted — and whichever you deploy must be registered.

**`FALH_MASTER_KEY`**, where secrets are stored locally. Losing it loses every one of them.

## Choosing a secret backend

Two independent decisions, and the interesting combination is across them.

| Where secrets live | Where the key lives | Suits |
|---|---|---|
| `sqlite` | `local` | Simplest. One file, one key. |
| `sqlite` | `vault-transit` / `aws-kms` | **Often the best.** Data stays yours, the key never leaves the KMS, and revoking it kills the whole database at once. |
| `vault` / `openbao` | — | You already run one and want everything there. |
| `bitwarden` / `onepassword` | — | Administrators rotate passwords in the tool they already use. |

The second row is worth a moment: it costs no round trip per read once a data key is cached,
and it means a compromised database copy is inert without the KMS.

## Trusted proxies

```
FALH_TRUSTED_PROXIES=10.0.0.0/8
```

Without this, `X-Forwarded-For` is ignored entirely and the peer address is recorded — the
safe default. Believing it unconditionally would let anybody forge the address in the audit
trail and sidestep rate limiting by sending one header.

Name the addresses your proxy actually uses.

## Authentication strength

```
FALH_ADMIN_ACR_VALUES=c1
FALH_ADMIN_REQUIRE_ACR=c1
FALH_ADMIN_MAX_AGE=15m
```

FALH requests it **and verifies the result**, because a provider may decline to honour the
request and asking without checking would leave the requirement decorative.

It fails closed. Set it only once you have confirmed from the claims inspector that the value
actually arrives, or nobody will reach the interface.

## Retention

The defaults are short on purpose. The right figures are a matter for your data protection
officer and, in a workplace, your works council. See
[Retention and privacy](retention-and-privacy.md).

## Things off by default, and why

| Setting | Default | Why off |
|---|---|---|
| `FALH_BREAKGLASS_ENABLED` | `false` | Bypasses federation. Requires a deliberate act. |
| `FALH_ADMIN_ALLOW_REVEAL` | `false` | Displaying a stored secret widens what a compromised session is worth. |
| `FALH_IDENTITY_LINKING` | `strict_separate` | Automatic linking on an email is a known route to taking over the highest role. |
| `FALH_DB_MAX_SIZE_MB` | `0` | Size trimming should be a decision, not a surprise. |
| `FALH_PROXY_CONFIG` | unset | The proxy mode needs a per-application sign-in flow. |

## Secrets in configuration

Prefer the file forms. `FALH_MASTER_KEY_FILE` over `FALH_MASTER_KEY`: a file does not appear
in the process environment, where anything able to read `/proc` can find it.

The same applies to identity provider and vault credentials — mount them, do not export them.
