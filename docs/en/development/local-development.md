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
