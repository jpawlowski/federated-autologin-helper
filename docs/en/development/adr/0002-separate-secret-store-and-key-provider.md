# 0002 — Separate `SecretStore` and `KeyProvider` interfaces

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Secrets must be storable locally and in enterprise vaults. The usual mistake is to press
"where the secret lives" and "how the key is protected" into one abstraction.

## Decision

Two orthogonal interfaces. `SecretStore` decides where secret material lives.
`KeyProvider` decides how the data key is wrapped, and is used only by the SQLite store.

They are configured independently:

```
FALH_SECRET_STORE = sqlite | vault | openbao | azure-keyvault | aws-secretsmanager
                  | onepassword | bitwarden
FALH_KEY_PROVIDER = local  | vault-transit | openbao-transit | aws-kms | azure-keyvault
```

## Consequences

- The practically best combination becomes expressible: ciphertext stays local in SQLite
  while the key lives in the enterprise KMS and never leaves it. No network round trip
  per read, but revoking the key kills the whole database at once.
- New drivers are additive. A conformance suite exists before the first external driver,
  so every driver is written against existing tests.
- Two interfaces to document and keep coherent instead of one.
- `SecretRef` is a self-describing URI so a partially migrated database stays readable.

## Alternatives considered

**One combined interface.** Simpler to describe, but forces a false choice: either
everything local or everything remote, with no way to keep data local and keys remote.
