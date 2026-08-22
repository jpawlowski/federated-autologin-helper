# End-to-end run

```bash
make e2e            # starts everything, runs, stops everything
HEADED=1 npm test   # from this directory, to watch it happen
```

It builds the extension, starts Keycloak and the demo applications in Docker, runs FALH on
the host, and drives Chromium with the development bundle loaded.

Nothing here needs setting up and nothing here is a real secret: the realm, its two test
users and the master key are all fixed in the repository so that a fresh checkout runs.

## Why FALH runs on the host

In a container it reaches Keycloak as `keycloak:8080` while the browser reaches it as
`localhost:8180`, and the issuer in a token can only be one of the two. Whichever is
chosen, the other side rejects it.

## Why the development bundle

Everything that ships asks only for `https://` origins and asks the browser for them at
runtime. The local stack is plain http, and a permission prompt is a native window no
automation can answer. The development bundle grants localhost outright — and only
localhost, which `extension/test/bundle.test.js` enforces.

## Using your own identity provider instead

Point the server at it and skip the Keycloak container:

```bash
FALH_OIDC_ISSUER=https://auth.example.com/application/o/falh/ \
FALH_IDP_PRESET=authentik \
FALH_OIDC_ADMIN_CLIENT_ID=... FALH_OIDC_ADMIN_CLIENT_SECRET=... \
./scripts/dev-server.sh
```

The provider needs two clients and the redirect URIs from
[the Authentik setup guide](../docs/en/admin/idp/authentik.md), including
`https://<extension-id>.chromiumapp.org/` for the development bundle's pinned identifier.

The sign-in itself stays manual — nothing here types a real password. Run with `HEADED=1`,
sign in once, and the profile under `tmp/e2e-profile` keeps the session for later runs.

## What has actually been seen to pass

Everything up to and including the enrollment page offering the one-click setup, against a
real Keycloak: the discovery document, creating a credential with a launch address, and the
page building a setup link that names the extension actually running.

The last three — confirming on the extension's own page, coming back with nothing to do,
and refusing somebody without the group — are written but unproven. The first of them was
failing on the test's own handling of the setup link rather than on the product (following
it lands on the server's 404, so the link read as relative); navigating to that page works
in isolation, which the harness project shows. The assertion now names the link's shape
before following it, so the next failure will say what is wrong instead of showing a 404.

## Known gap this run does not cover

The page has a `configure` section for "extension present, server missing". It cannot be
reached: the handshake is only answered by a content script registered for the origins of
already-configured servers, so an answer implies the server is configured. The install
section covers that case instead, and its Chrome link leads to the same confirmation.
