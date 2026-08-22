# Upgrading

## The short version

```bash
falh-server backup --to /backups/before-upgrade.db
docker compose pull && docker compose up -d
docker compose logs falh | head -20
falh-server secrets verify
```

Migrations run automatically at startup, each in its own transaction, so a failure leaves the
database at the last complete version rather than halfway through one.

## Before

**Take a backup**, and confirm you still have the key it needs. A backup you cannot decrypt is
not a backup.

**Read the release notes** for anything marked as changing a security property.

**Check the version skew.** A server supports the two preceding minor versions of the
extension. Beyond that, roll the extension out first.

## The extension and the server drift apart by design

The extension updates itself through browser stores; the server updates when you update it.
That is not a temporary state to be managed away.

The extension asks the server what it supports rather than assuming, and degrades visibly
where something is missing — so an older server keeps working instead of failing in a way
nobody can explain. Within the supported window you do not have to coordinate the two.

## After

- `/readyz` returns 200.
- `falh-server secrets verify` reports no failures.
- One real sign-in works end to end.
- `falh_owners_with_passkey` is still two or more.

## Rolling back

Stop, restore the backup, start the previous image.

**Migrations are not reversed.** A newer schema will usually work with an older binary, but
that is not something to rely on: restoring the backup is the supported route, which is why
taking one first is not optional.

## Upgrading the extension

Store builds update themselves. Self-hosted builds update through the `update_url` in your
[policy templates](../../../deploy/policies/).

The identifier does not change between versions, so nothing at your identity provider needs
touching — unless you switch between the store and self-hosted builds, which **do** have
different identifiers and would need the new one registered.

## Upgrading the database engine

There is none to upgrade: SQLite is compiled in, and the format is stable across versions.
Nothing to do.

## Changing the secret backend

Not an upgrade step. See [Secret backends](../admin/secret-backends.md) — it has its own
command, its own dry run, and its own verification.
