# Local development

## Requirements

- Go (the version in `go.mod`)
- Node, for the extension bundle only
- SQLite command line tools, for inspecting a database by hand

## Building and testing

```bash
make build        # static binary into ./bin
make test         # go test -race ./...
make check        # everything the CI gate runs
```

## Running the server

Configuration comes from the environment; see
[the configuration reference](../reference/configuration.md).

```bash
export FALH_DATA_DIR=./tmp/data
export FALH_MASTER_KEY="$(head -c 32 /dev/urandom | base64)"
export FALH_LOG_FORMAT=text

./bin/falh-server migrate      # create the database and apply migrations
./bin/falh-server serve        # run the server
```

Keep that generated key. Losing it makes every locally stored secret unreadable, and
the server refuses to start against a database created with a different one — by design,
because the alternative is an unexplained failure during a sign-in much later.

## The whole thing, driven for you

```bash
make e2e
```

That builds the extension, starts Keycloak and the demo applications, runs FALH, drives a
real browser with the extension loaded through the whole portal-tile journey, and stops
everything again. It needs nothing set up and contains no real secret: the realm, its two
test users and the master key are fixed in the repository so that a fresh checkout runs.

`HEADED=1 npm test` from `e2e/` shows it happening, which is the fastest way to see what a
failure actually looks like. See [e2e/README.md](../../../e2e/README.md).

Worth knowing what this found on its first complete run, because none of it was visible
from the unit tests: a template filter that quoted every value on the enrollment page a
second time, a permission request for a scheme the manifest does not declare and which the
browser therefore refuses outright, a registration that followed the server list but not
the permission that arrives a moment later — and an enrollment flow that only worked for
administrators, because an ordinary employee was never issued a session at all.

## The whole thing in a browser

```bash
make dev                                    # demo applications and FALH, no identity provider
make dev-keycloak                           # ...plus Keycloak, with a realm and test users
make ext                                    # bundles, including dist/*-dev
```

`make dev-keycloak` runs FALH on the host rather than in a container. In a container it
would reach Keycloak as `keycloak:8080` while your browser reaches it as `localhost:8180`,
and the issuer in a token can only be one of the two — whichever is chosen, the other side
rejects every token.

Load the **development** bundle, not one of the others:

- Chrome or Edge: `chrome://extensions`, developer mode on, *Load unpacked*, pick
  `extension/dist/chrome-dev`.
- Firefox: `about:debugging` → *This Firefox* → *Load Temporary Add-on*, pick any file in
  `extension/dist/firefox-dev`.

It has to be that one. Everything that ships asks only for `https://` origins, on purpose,
and the local stack is plain http on localhost — a shipped bundle simply cannot be granted
access to it, and the symptom is an enrollment page that offers installation instructions
to somebody who already has the extension.

The Chrome development bundle also pins its identifier, which is why
`FALH_EXTENSION_ID_CHROME` is already filled in for you in `deploy/docker-compose.yml`. If
that pairing ever breaks, the enrollment page falls back to the Firefox instructions —
correct behaviour, and a useful hint about what is wrong.

Then, with an identity provider running (`make dev-keycloak`, which signs in as `tester`
with password `tester`), open:

```
http://localhost:8080/enrol?app=<credential-id>
```

which is what a portal tile points at. Without the extension you get the installation
steps; with it configured you are taken straight to the application. To watch the first
run, remove the server on the extension's options page and reload.

`ORGANISATION_LABEL` and the discovery document are visible at
`http://localhost:8080/.well-known/falh-configuration` — that is what the extension reads
to configure itself from an address alone.

## Inspecting the database

```bash
sqlite3 tmp/data/falh.db '.tables'
sqlite3 tmp/data/falh.db 'PRAGMA auto_vacuum;'   # must be 2 (incremental)
sqlite3 tmp/data/falh.db 'SELECT * FROM secret_blobs;'
```

The last one is worth running once: it shows ciphertext and nothing else. If you ever see
a readable secret there, that is a bug, and a serious one.

## Useful commands

```bash
./bin/falh-server secrets verify      # resolve every stored reference
./bin/falh-server secrets gc --dry-run
./bin/falh-server key rotate          # rewrap data keys; ciphertext untouched
./bin/falh-server backup --to ./tmp/backup.db
```

## Before you commit

`make check`. Note that `make cover` is separate: the coverage gate is strict and only
becomes meaningful once the packages it guards contain code.
