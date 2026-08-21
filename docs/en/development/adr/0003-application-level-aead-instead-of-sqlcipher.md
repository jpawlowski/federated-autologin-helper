# 0003 — Application-level AEAD instead of SQLCipher

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Secrets must not sit in the database in plaintext. SQLCipher encrypts the whole file and
is the obvious candidate.

## Decision

Per-field envelope encryption with XChaCha20-Poly1305 and a random 24-byte nonce. Each
secret gets its own data key, wrapped by the key provider. The additional authenticated
data is `credential_id || field_name || key_version`.

We use `modernc.org/sqlite` (pure Go) and do not use SQLCipher.

## Consequences

- The binary stays statically linked with `CGO_ENABLED=0`. SQLCipher would require cgo
  and give up the single static binary.
- The AAD binding is a property whole-file encryption cannot offer: a ciphertext is bound
  to exactly one row and one field. An attacker with database write access cannot swap
  ciphertexts between credentials to obtain someone else's password without decrypting it.
- Key rotation only rewraps data keys — it does not re-encrypt every secret.
- Metadata (hostnames, labels, timestamps) is not encrypted. Whole-file encryption would
  have covered it. Accepted: the sensitive material is the credential, and the audit
  value of readable metadata is real.

## Alternatives considered

**SQLCipher.** Covers metadata too, but needs cgo, and offers no per-field binding.
