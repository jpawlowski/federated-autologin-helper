# Testing

The policy is in [CONTRIBUTING.md](../../../CONTRIBUTING.md); this is how it plays out in
practice and why it is shaped that way.

## Three tiers, because one rule does not fit

**Tier A is test-first, no exceptions.** Pure, deterministic logic: crypto, TOTP, host
matching, claim extraction, authentication strength, entitlement, the permission matrix,
retention classification, locator ranking. Not coincidentally the same set where a bug is a
security bug.

**Tier B is tested before merge, in whatever order suits.** Adapters and persistence. The
conformance suites mean new drivers are written against tests that already exist, which is
test-first by construction without needing a rule.

**Tier C is explored, then pinned down.** Browser behaviour, the input ladder, identity
provider quirks. You cannot test-drive what you have not observed. The merge condition is
that what you found is frozen as a fixture and held by a test.

## Conformance suites

`internal/secrets/storetest` and `internal/secrets/keyprovider/keyprovidertest` hold the
behaviour every implementation must share. Wire a new driver in rather than writing a
parallel suite, and every other driver inherits whatever you add.

The key provider suite exists for one requirement that is easy to get wrong and invisible
when it is: a provider must authenticate the wrapped key. It flips every byte, because one
that authenticates part of a value is as good as one that authenticates none.

## Negative tests carry more weight

For a tool like this, what must *not* happen matters more than what must. Named
`..._MustNot_...` so they can be found and reviewed as a set:

```bash
grep -rn "MustNot" --include="*_test.go" | wc -l
```

The ones worth knowing about:

- A registration form or change-password dialog is never filled. Getting this wrong puts a
  live credential into a field about to overwrite it.
- A honeypot field is never filled.
- `page_matched` never reaches the server, and no endpoint would accept it.
- A token presented without its key is refused.
- A spent refresh handle revokes the whole chain.
- A wrong stored password pauses the credential; a changed login page does not.
- Size trimming never removes a security event.
- The recorder never captures what was typed.
- A forged `X-Forwarded-For` is not believed.
- An entitlement edit in a shared vault does not take effect on its own.

## Tests that guard documentation

Documentation drifts silently, so three tests hold it in place:

- Every `FALH_*` variable read in code must appear in the configuration reference.
- Every field the subject export can produce must appear in the data protection register.
- Every i18n key a template references must be defined.

Each has already caught real drift.

## Determinism

Clock and randomness are injected everywhere. `clock.NewFixed` gives a clock that stays put
until moved, which is what makes expiry, retention, rate limits and TOTP windows testable at
all. Nothing outside `internal/clock` calls `time.Now`.

## Fixtures, not mocks

For anything describing foreign behaviour — an identity provider's token shape, a sign-in
page's markup — record the real thing and commit it. A mock that freezes a wrong assumption
is worse than no test, because it passes.

## Integration tests

Skipped unless the environment names a target, so `go test ./...` stays fast and offline:

```bash
FALH_TEST_VAULT_ADDR=http://127.0.0.1:8200 \
FALH_TEST_VAULT_TOKEN=… \
  go test ./internal/secrets/...
```

CI runs these against an OpenBao container. It is API-compatible with HashiCorp Vault, so
one driver covers both and the free one exercises the Vault path without a licence.

## Extension tests

```bash
cd extension && npm test
```

Node's own test runner with jsdom. The detection tests run against a corpus of the shapes
real sign-in pages take, and the negative cases outnumber the positive ones.

## Coverage

Per package rather than globally: a single number invites padding with meaningless tests.
Security packages are held to 90%.

```bash
make cover
```

A pattern matching no package is reported as a failure, so a typo in the Makefile cannot
quietly disable the gate.

## Mutation testing

Weekly in CI, over the security packages. Coverage on an authorization check can be entirely
vacuous, and mutation testing is what exposes that.
