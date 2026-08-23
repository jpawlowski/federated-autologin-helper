# Contributing

## Where to start

The [development backlog](docs/en/development/backlog.md) lists what is missing, what is
unproven, and what is deliberately deferred — with enough detail to pick something up. The
largest gaps are the identity providers nobody has tested against a live server, and the
credential flow itself, which has never been driven in a browser.

Read [the architecture](docs/en/development/architecture.md) before substantial work, and
the ADRs in [`docs/en/development/adr/`](docs/en/development/adr/) before changing a
design. Overturning a decision recorded there means writing a new ADR and marking the old
one superseded — never editing it.

## Language

**Everything in this repository is written in English.** Code, identifiers, comments,
commit messages, issues, pull requests, documentation. No exceptions.

User-facing strings go through the i18n layer with English as the source language.
Translations live under `web/i18n/` and `docs/<lang>/`; English is `docs/en/`.

## Testing policy

Testing is tiered, because a blanket "TDD everywhere" fails where behaviour has to be
discovered before it can be specified.

### Tier A — test-first is mandatory

Pure, deterministic logic. **No production code without a failing test first.** This is
also, not coincidentally, the set where a bug is a security bug.

Envelope crypto and rewrapping · TOTP · `SecretRef` URIs · host matching · claim
extraction and overage detection · ACR/AMR evaluation · entitlement resolution · mode
resolution · the permission matrix · the owner floor · identity linking · retention
classification · locator ranking and instability heuristics · detection scoring.

### Tier B — tests before merge, order is yours

Adapters and persistence: SQLite access, individual `SecretStore` drivers, HTTP
handlers. Note that the `SecretStore` conformance suite exists before any external
driver does, so new drivers are written against existing tests either way.

### Tier C — explore first, then pin it down

Browser runtime behaviour, the input escalation ladder, identity provider quirks. You
cannot test-drive what you have not yet observed. **The merge condition is that what you
found is frozen as a fixture and held in place by a test.** Record a real token, redact
it, commit it, then test-drive the extractor against it.

### Practices

- **Clock and randomness are injected.** Never call `time.Now()` or read entropy
  directly outside the provider. TOTP windows, expiry, retention cut-offs, rate limits
  and typing jitter are all untestable otherwise.
- **Fixtures over mocks** for anything describing foreign behaviour. A mock that freezes
  a wrong assumption is worse than no test.
- **"Must not" tests are first class.** Name them `..._MustNot_...` or `..._Denies_...`
  so they can be found and reviewed as a set. Examples: a registration form must not be
  filled; `page_matched` must not appear as usage; `credential-manager` must not see
  personal usage data; size trimming must not touch security events; the recorder must
  not store entered values.
- **Property-based tests** where tables run out: host matching, locator resolution,
  envelope tamper resistance.
- **Coverage thresholds are per package**, not global. Security packages at 90%.

## Architecture decisions

Decisions with lasting consequences are recorded as ADRs in
[`docs/en/development/adr/`](docs/en/development/adr/README.md).

**If your change reverses a recorded decision, write a new ADR and mark the old one
superseded.** Do not edit the original. Reviewers will ask for this.

## Before you open a pull request

```bash
make check
```

This runs the formatter, linter, vulnerability scan, secret scan and the full test
suite with the race detector.

Test data must never contain real credentials.
