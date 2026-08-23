# Development backlog

What is known to be missing, unproven or deliberately deferred. Kept here rather than in
issues so that it survives a change of tooling and can be read alongside the code it
describes.

The rule for this file: an entry earns its place by being **specific enough to act on**. A
vague worry belongs in a discussion, not here. When an entry is done, delete it — the git
history is the record, not a list of ticked boxes.

## How to read the state of this project

Every phase of the implementation plan is committed, so the feature list is complete. That
is not the same as the software being finished: most of it has been exercised by its own
tests and by one browser-driven run, and very little of it has met a real deployment. The
gap between those two things is what this file is about.

---

## Blocking a 1.0

These are the things that stand between the current state and something anybody should run
in production.

### Verify each identity provider against a real instance

Only **Keycloak** has been driven end to end, by the run under [`e2e/`](../../../e2e). The
presets for Microsoft Entra ID, Authentik, Authelia and Zitadel are written from
documentation and have never met a live server.

Each one needs: a recorded token, redacted and frozen as a fixture; the claim path and
shape confirmed; the audience mapper confirmed; and the setup document under
[`admin/idp/`](../admin/idp/) walked through as written. The
[`falh-add-idp`](../../../.claude/skills/falh-add-idp/SKILL.md) skill describes the
procedure.

Entra cannot be containerised, so it needs a real tenant plus the mock provider the plan
calls for — one that issues Entra-shaped tokens, including GUID groups, the
`_claim_names` overage and both issuer versions.

### Drive the credential flow in a browser

The enrollment journey is covered. **The thing the product exists for is not**: detection,
the flow runner, the input escalation ladder and the banner have unit tests and have never
been driven against a real page.

The demo applications under [`deploy/demo/`](../../../deploy/demo) exist for this. What is
needed is the same treatment the enrollment flow got: the classic form, the multi-step
flow with a separate one-time-code screen, and the defensive fixture that checks
`isTrusted`, in both `confirm` and `immediate` modes.

Until that exists, treat the flow runner as unproven code that passes its own tests.

### Exercise the paths that only matter when something is wrong

Break-glass, session revocation, the maintenance run and backup and restore are all
written and unit-tested. None has been rehearsed. A recovery procedure nobody has walked
through is a procedure that does not work.

At minimum: stop the identity provider and sign in with a passkey; revoke a session and
watch the extension recover; run `maintain --now` over artificially aged data and confirm
the file actually shrinks; and restore a backup into an empty instance, including the
counter-check that the same backup yields nothing without the master key.

### Confirm the external backends against real services

Vault and OpenBao are exercised in CI. **Azure Key Vault, AWS Secrets Manager, 1Password
and Bitwarden/Vaultwarden are not.** Each needs a run against a real service, and the
password-manager drivers need the discovery-and-approval cycle walked through: an entry
appears, is approved, a password rotation flows through, and a group change does *not*
until it is approved again.

### Decide and fix the store extension identifiers

The self-hosted identifier is pinned. The store one is assigned on first upload, and until
that upload happens the documentation cannot name the redirect URI that store users will
need. This blocks any store listing, and the plan puts it at the start of that work for
exactly that reason.

---

## Known defects

### The enrollment page has an unreachable branch

`web/static/enrol.js` distinguishes "extension present but this server not configured" and
offers to add it. That state cannot occur: the handshake is answered only by a content
script registered for the origins of already-configured servers, so an answer implies the
server is configured. Two browser runs confirm it.

The install section covers the case instead, and its Chrome link reaches the same
confirmation. To remove: the `configure` section in
[`web/templates/enrol.html`](../../../web/templates/enrol.html), the branch and
`requestConfiguration()` in `web/static/enrol.js`, the `configure` case in
`extension/src/content/handshake.js`, the `enrol-configure` message in
`extension/src/background/coordinator.js`, and the `enrol.configure.*` keys in
`internal/i18n/locales/en.json`.

---

## Gaps in the gates

### The coverage gate does not pass

`make cover` fails: fifteen packages sit below the 90% the security-relevant ones are
supposed to hold. Two of them matter a great deal — `internal/oidc` at 40% and
`internal/secrets` at 31% — and both are places where an untested branch is a security
decision nobody has checked. `internal/principal` at 73% is the third.

The gate is also mis-aimed in one respect: `secrets/storetest` and
`keyprovider/keyprovidertest` are conformance suites *for* other packages and report 0%,
which is meaningless. They should be excluded rather than chased.

Note that this gate is deliberately not part of `make check`, so CI is green while it
fails. That was reasonable while the packages were empty. It is not any more, and the
honest options are to fix the coverage or to lower the threshold to what the project
actually intends to hold — not to leave a gate nobody runs.

### Firefox is not covered by the browser run

The journey runs in Chromium only, because Playwright can load an unpacked extension in
Chromium and nowhere else. Firefox is precisely the browser where the one-click path does
not exist — a page there cannot address the extension, since the `moz-extension://`
identifier is random per profile — so the fallback it falls back *to* is the one nobody
has watched work.

Covering it means driving Firefox through `web-ext` rather than Playwright, which is a
separate harness rather than a flag. Until then, the Firefox path is verified by hand and
should be walked through before any release.

### Two bundle checks exist twice

`.github/workflows/ci.yml` greps the built bundles for the debugger permission and for
surviving `console` calls. `extension/test/bundle.test.js` now asserts both, along with
four more. The inline steps should go, so that the rule lives in one place and fails
locally rather than only in CI.

---

## Deliberately deferred

Not defects. Recorded so that nobody spends an afternoon rediscovering the reasoning.

- **Shared Signals Framework (RISC/CAEP).** The right direction for revocation signals
  beyond sign-out, but support across providers is still uneven. The revocation mechanism
  it would feed already exists.
- **A second interface language.** The machinery is there and English is the source. A
  translation is worth having once the strings stop moving.
- **Directory lookup for personal credentials.** Binding on first use avoids it entirely
  at the scale this is built for. Revisit only if administrators are picking people out of
  thousands.

---

## Limitations that are not backlog items

These are properties of the design, not work waiting to be done. They are stated in
[`SECURITY.md`](../../../SECURITY.md) and in
[`adr/0001`](adr/0001-password-vaulting-with-accepted-residual-risk.md), and they are not
going to change:

- An authorized user can read their own password out of the form. Vaulting protects
  credentials from third parties and enables central rotation and revocation; it does not
  hide a password from the person being signed in with it.
- For that same user, MFA becomes a single factor, because the session and the one-time
  code come from the same place.
- An application that checks `isTrusted` on every event cannot be automated in Firefox,
  and in Chrome only with a visible debugger banner.
- CAPTCHA is handed to the user. Working around bot protection is not a goal.
