# Secret backends

Where secrets live and how the key that protects them is handled are **two independent
decisions**. Keeping them separate is what allows the combination worth having: your data
stays in your database, while the key never leaves your KMS.

```
FALH_SECRET_STORE = sqlite | vault | openbao | bitwarden | onepassword
FALH_KEY_PROVIDER = local  | vault-transit | openbao-transit
```

The key provider is consulted only when secrets are stored locally. See
[ADR 0002](../development/adr/0002-separate-secret-store-and-key-provider.md).

## What ends up in the database

| Combination | In SQLite | Key |
|---|---|---|
| `sqlite` + `local` | Ciphertext and a wrapped data key | Environment or file |
| `sqlite` + `vault-transit` | Ciphertext and a wrapped data key | **Never leaves the KMS** |
| `vault` / `openbao` | **A reference only** | In the vault |
| `bitwarden` / `onepassword` | **A reference and its approval state** | In the vault |

In no combination is a secret in the database in plaintext. That is a schema property rather
than a convention: the columns are named `*_ref` and hold nothing but opaque references.

## sqlite with a local key

The default. One file, one key.

Per-secret data keys, XChaCha20-Poly1305, with additional authenticated data binding each
ciphertext to one credential and one field. Without that binding, somebody with database write
access could move another user's password onto a credential they are entitled to and have FALH
decrypt it for them.

**Losing the key loses every secret.** Keep it somewhere other than next to the backup.

## sqlite with a KMS key — usually the best choice

```
FALH_SECRET_STORE=sqlite
FALH_KEY_PROVIDER=vault-transit
FALH_VAULT_ADDR=https://vault.example.com:8200
FALH_TRANSIT_KEY=falh
```

The ciphertext stays in your database and the key never leaves the KMS. No round trip per read
once a data key is cached, and revoking the key renders the entire database unreadable at once.

The health check confirms the key exists rather than only that the server answers: a reachable
Vault with the wrong mount would otherwise look healthy until the first sign-in.

## Vault or OpenBao

```
FALH_SECRET_STORE=openbao
FALH_VAULT_ADDR=https://bao.example.com:8200
FALH_VAULT_TOKEN=…
```

One driver serves both — OpenBao is an API-compatible fork, so only the address differs. That
is also why the free one is what exercises this path in CI.

The token comes from AppRole, Kubernetes auth or a JWT exchange, never from the FALH database:
a secret store's own credential living inside the thing it protects would be circular.

## Password managers

See [Password manager integration](password-managers.md). The short version: administrators
rotate passwords in the tool they already use, and an entry does nothing until somebody with a
FALH role approves what it is for.

## Changing your mind

```bash
falh-server secrets migrate --to openbao --dry-run
falh-server secrets migrate --to openbao
# then set FALH_SECRET_STORE=openbao and restart
falh-server secrets verify
```

The dry run changes nothing. The real run writes to the destination, reads it back, repoints
the reference and only then removes the source — so an interruption leaves a database that is
half migrated and entirely readable, which the self-describing references make safe.

Without a working migration, "you can change backend later" would be a claim with nothing
behind it, which is why it is a command rather than a runbook.

## Rotating the key

```bash
falh-server key rotate
```

Rewraps the data keys and leaves the ciphertext alone, so it takes seconds. Keep the previous
key until the rotation is confirmed and a fresh backup taken — a backup from before the
rotation still needs the old one.

## Checking

```bash
falh-server secrets verify
```

Resolves every stored reference rather than checking it exists. A reference that is present but
cannot be decrypted — a rotated key, a half-finished migration — is exactly what this surfaces,
and it will not show up any other way until somebody tries to sign in.
