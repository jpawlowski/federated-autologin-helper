---
name: falh-secret-handling
description: Non-negotiable rules for any code that touches credentials, TOTP seeds, tokens, or encryption keys in FALH. Use when working in internal/secrets, internal/crypto, internal/vault, internal/extsession, internal/dpop, the credential API handlers, or any extension code that receives credential values.
---

# Handling secrets in FALH

A secret here means a stored password, a TOTP seed, a derived TOTP code, a session token,
a refresh handle, or any key material. Everything below is a hard rule. Violating one is a
security bug, not a style issue.

## Never persist a secret outside a SecretStore

- Server: secrets exist as plaintext only inside a request's lifetime, in memory. They are
  never written to a table, a file, or a log.
- Extension: never `storage.local`, `storage.sync`, `storage.session`, IndexedDB, or
  cookies. `storage.session` holds the session token and only that, with
  `setAccessLevel(TRUSTED_CONTEXTS)` so content scripts cannot read it.
- IndexedDB holds exactly one thing: the non-extractable DPoP `CryptoKey` handle.

## Never log a secret

Not at debug level, not "temporarily", not in an error message wrapping a failed
decryption. When you need to debug a value, log its length or a hash prefix.

The production extension bundle strips `console` entirely.

## Encryption invariants

- Every secret gets its own random data key. XChaCha20-Poly1305, random 24-byte nonce.
- **AAD is always `credential_id || field_name || key_version`.** This binds a ciphertext
  to one row and one field. Omitting it allows an attacker with database write access to
  swap ciphertexts between credentials. There is no case where you skip it.
- The key encryption key is never stored in the database. Env or secret file only.
- Rotation rewraps data keys. It does not re-encrypt secrets.

## HTTP invariants

- Every response carrying a secret sets `Cache-Control: no-store`.
- Secrets travel in POST bodies. Never in a URL, a query string, or a header you define.
- Every credential request produces an audit entry — including denials, with a reason.
- The admin UI never renders a stored secret back. Fields are write-only. A reveal action
  exists only when explicitly enabled and raises its own security event.

## In the extension

- Fetch only after the content script has confirmed the form exists and fields are empty.
- Transport as `Uint8Array`, not `String`. Decode immediately before setting the field
  value, then `fill(0)` the buffer and drop the reference. JavaScript strings are
  immutable and cannot be wiped — this narrows the window, it does not close it.
- `fetch` with `cache: 'no-store'`.
- Clear flow state on completion, abort, tab close and navigation.

## When you add a code path that touches a secret

Write the negative test first, named `..._MustNot_...`, proving the secret does not reach
the place it must not reach. See CONTRIBUTING.md, tier A.
