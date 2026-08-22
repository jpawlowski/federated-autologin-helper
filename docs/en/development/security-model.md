# Security model

What FALH defends, how, and where each guarantee stops. The [threat model](threat-model.md)
covers who and what; this covers the mechanisms.

## Standards this is written against

Verify the current version of each at the start of any significant work — these move.

| Area | Reference | Applied to |
|---|---|---|
| Verification | OWASP ASVS | Acceptance checklist; level 3 for the secret paths. |
| Web and API | OWASP Top 10, API Security Top 10 | Review framing. |
| OAuth and OIDC | OAuth 2.0 Security BCP (RFC 9700) | PKCE required, exact redirect matching, no implicit flow. |
| Step-up | RFC 9470 | Per-credential authentication requirements. |
| Auth methods | RFC 8176 | `amr` evaluation. |
| Proof of possession | RFC 9449 | Sender-constrained extension sessions. |
| Key thumbprints | RFC 7638 | Binding a session to a key. |
| Passkeys | W3C WebAuthn | Break-glass, discoverable credentials, user verification required. |
| TOTP | RFC 6238 | Code generation, tested against the published vectors. |
| Containers | CIS Docker Benchmark | Non-root, read-only root filesystem, no capabilities. |
| Supply chain | SLSA, SBOM | Provenance and dependency inventory per release. |

## Encryption

Envelope, per secret. Each gets its own data key; the data key is wrapped by a key provider
that may be local or a KMS. Rotation rewraps data keys and leaves the ciphertext alone.

The additional authenticated data is `credential_id ‖ field_name ‖ key_version`,
length-prefixed. Without it, somebody with database write access could move another user's
password ciphertext onto a credential they are entitled to and have FALH decrypt it for them.
Length prefixing keeps `("ab","c")` and `("a","bc")` apart, so the fields cannot be shuffled.

No SQLCipher: it needs cgo and would give up the static binary, and whole-file encryption
offers no per-field binding. Metadata is therefore not encrypted, which is an accepted trade.

## Authentication

**Administration** goes through the identity provider with PKCE, a verified nonce, exact
redirect matching and the RFC 9207 issuer check. The required authentication strength is
requested *and verified in the resulting token* — a provider may decline to honour
`acr_values`, and asking without checking would leave the requirement decorative. It fails
closed: a requirement with nothing in the token to judge it by is not met.

**The extension** runs its own PKCE flow and exchanges the result once for a FALH session:
a five-minute access token plus a rotating refresh handle. That makes revocation immediate
and ends the five providers' differing refresh semantics at the system boundary.

**Break-glass** is WebAuthn only, owners only, and authorises from the role snapshot taken at
the last federated sign-in — bounded by an age limit, because the provider is by definition
unavailable to contradict a stale one.

## Sender-constrained sessions

Every extension request carries a DPoP proof signed by a key generated non-extractable in the
browser. A stolen token is useless without it.

This proves *the same client that obtained the token is presenting it*. It does not prove the
client is our extension, and nothing can: a bundle can be unpacked, and a shared secret
compiled into it would be public.

Refresh handles are single-use. Presenting a spent one revokes the whole chain rather than
failing the request, because a legitimate client never does it and refusing alone would leave
thief and victim both signed in.

## Authorization

Roles come from identity provider claims on every request. **Nothing in the database holds a
role**, so privilege escalation through the interface is structurally absent rather than
merely forbidden. Security-critical switches live in environment configuration for the same
reason.

Every check runs server-side per endpoint. The templates use the same checks only to avoid
offering people buttons that would refuse them.

## Revocation

A `tokens_not_before` marker per principal invalidates everything issued earlier, across
every session. Back-channel logout is the primary channel from the provider; front-channel is
a fallback that works only while third-party cookies do; and periodic re-validation bounds how
long a signed-out session survives even where a provider sends nothing at all.

## In the browser

No secret in any storage API. Secrets travel as byte arrays and are zeroed after use — the
string created by assignment survives until garbage collection, which is stated rather than
glossed over.

The flow schema is data, never code: nothing the server sends is executed, which extension
store policy requires and which keeps a compromised server from running arbitrary script.

The extension enforces its own limits on the policy it receives, refusing patterns like `*`
or `*.com`, because it is the user's agent rather than the server's.

## Where each guarantee stops

Stated in [SECURITY.md](../../../SECURITY.md) and worth repeating: an authorized user can read
their own password, MFA is not independent for them, browser memory cannot be fully cleared,
and applications verifying `event.isTrusted` cannot be driven from a content script. The
reverse proxy mode is the only arrangement that changes the first two.
