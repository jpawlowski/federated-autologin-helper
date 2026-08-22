# Where a secret goes

The path a credential takes, and what is true at each step. This is the document to read
before changing anything on it.

```
  vault / database                server                          browser
 ┌─────────────────┐    ┌──────────────────────────┐    ┌────────────────────────┐
 │ ciphertext or   │    │                          │    │                        │
 │ a reference     │───▶│ 1 entitlement resolved   │    │                        │
 │                 │    │ 2 secret read            │    │                        │
 │ key elsewhere   │───▶│ 3 TOTP computed in RAM   │    │                        │
 └─────────────────┘    │ 4 released, audited      │───▶│ 5 held as bytes        │
                        │                          │    │ 6 written to the field │
                        │   plaintext exists only  │    │ 7 buffer zeroed        │
                        │   inside one request     │    │                        │
                        └──────────────────────────┘    └────────────────────────┘
```

## 1 — Entitlement, before anything is read

`vault.Resolver.Find` decides whether this person may have this credential, using the group
values recorded at their last sign-in and the subject on their bindings.

No secret is touched here. A refusal never reads one, so a denied request cannot leak
through timing or through an error carrying a value.

## 2 — The secret is read

`SecretStore.Get`. Where it comes from depends on the backend; that the plaintext exists only
for this request does not.

## 3 — The one-time code is computed

In memory, from the seed, and the seed is zeroed immediately. **The seed never leaves the
server.** This is the one guarantee that survives the residual risk of password vaulting:
somebody who reads a released password still cannot generate codes tomorrow.

## 4 — Release, and the audit entry

`credential_released` is written before the response goes out. This is the authoritative
record of usage, and the only stage the server observes itself.

The response sets `Cache-Control: no-store`. It carries the password, and nothing in between
may keep a copy.

## 5 — The extension holds it

In the background service worker, as bytes, in a local variable. Never in `storage.local`,
`storage.sync`, `storage.session`, IndexedDB or a cookie — a test asserts each.

It is fetched only after the content script has confirmed a sign-in form is present and its
fields are empty. Asking earlier would mean holding a secret while waiting for a page that
may never present one.

## 6 — Into the field

Passed to the content script over a single-use port, decoded from bytes at the last possible
moment, and written through the native value setter.

## 7 — And discarded

The byte array is zeroed and the reference dropped. **The string created by the assignment
survives until garbage collection** — JavaScript strings are immutable and cannot be wiped.
This narrows the window; it does not close it, and SECURITY.md says so.

## What must never happen

Each of these is enforced by a test, not by intention.

- A secret in a log, at any level, including inside an error wrapping a failed decryption.
- A secret in the administration interface, including in a `value` attribute.
- A secret in the policy response, which lists hosts and profiles only.
- A secret in a discovery listing, which reads metadata and not values.
- A secret in a recorded sign-in profile — the recorder notes that a field was typed into,
  never what was typed.
- A secret surviving a request in any server-side cache other than the short-TTL in-memory
  one for external backends, which is configurable to zero and never touches disk.

## Where it does not go at all

The reverse proxy mode. There, FALH signs in to the application server-side and the browser
receives only the application's own session cookie. Steps 5 to 7 do not happen, which is why
it is the only arrangement that closes the residual risk — and why it costs a per-application
sign-in flow.
