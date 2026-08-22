# Releasing

## Versioning

Semantic versioning. The number that matters most is the minor one: **a server supports the
two preceding minor versions of the extension**, because the extension updates itself
through browser stores while servers are updated by whoever runs them. Those two drift apart
permanently, not occasionally.

Anything that changes what the extension needs from the server is a new capability in
`/api/v1/policy`, not a breaking change. The extension asks rather than assumes, and
degrades visibly where a capability is absent.

## Cutting a release

```bash
git tag -s v0.2.0 -m "…"
git push origin v0.2.0
```

Signed tags. The release workflow builds static binaries for Linux and macOS, generates a
CycloneDX SBOM, attests build provenance from the workflow's own identity, and publishes the
artifacts.

FALH is a publicly distributed security tool and therefore a worthwhile target in its own
right. The provenance and the inventory are not ceremony.

## The extension: two bundles, not one

```bash
cd extension && npm run build
```

Produces four directories: Chrome and Firefox, each in a store and a self-hosted variant.

**The store bundles must not carry the `debugger` permission.** It is a reliable route to a
rejected listing, and the escalation level that needs it shows a visible banner to the person
using the browser, so no store build should be able to reach it. CI fails the build if either
store manifest carries it.

CI also fails if a `console` call survives into the shipped bundle. A stray debug line
printing a credential is exactly the accident that removes the possibility of.

### Store submission

Chrome Web Store and Firefox AMO, both unlisted. Two things reviewers look at:

**Broad host permissions.** The manifest requests none up front — access is granted per
origin from the policy the extension is given — which is both the honest design and much the
easier thing to justify.

**Remotely hosted code.** There is none. The flow schema is data interpreted by code that
ships in the bundle, and a test refuses anything script-shaped anywhere in a step. Say so in
the submission; it is the question that gets asked.

Firefox requires the source for a bundled extension. It is open source with a documented
`esbuild` invocation, so this is a link rather than a problem.

### Self-hosted

Chrome and Edge: sign the CRX and serve it with an `update_url`, referenced from the
[policy templates](../../../deploy/policies/). Firefox: sign through AMO for
self-distribution, which is free and does not require listing.

Pin the identifier — `key` in the Chrome manifest, `browser_specific_settings.gecko.id` in
the Firefox one — before anybody registers redirect URIs against it.

## Extension identifiers are not interchangeable

The store build and the self-hosted build have **different identifiers**, and the identifier
is part of the OIDC redirect URI. Deployments must register whichever they actually install.
Say which is which in the release notes; it is the first thing people get wrong.

## Before tagging

- `make check` clean, and `cd extension && npm test` clean.
- Integration tests against OpenBao pass.
- The container builds, and runs with a read-only root filesystem and no capabilities.
- A backup restores into a scratch instance and `secrets verify` reports no failures.
- The documentation checks pass: no undocumented configuration variable, no undocumented
  personal data field, no undefined i18n key.
- Anything in the changelog that changes a security property is stated as such.
