# Backup and restore

## What has to survive

Two things, and they must not be kept together.

1. **The database** at `$FALH_DATA_DIR/falh.db`.
2. **The key encryption key** — `FALH_MASTER_KEY` or the file it points at.

The database on its own is inert. That is the point of encrypting it, and it is why the
key belongs somewhere else: a single compromised backup medium should not be enough.

With an external secret backend this reverses. The database holds only references, so its
backup is unremarkable, and continued access to the vault becomes the thing that decides
whether a restore works. Whichever applies to you belongs in your recovery notes.

## Taking a backup

```bash
falh-server backup --to /backups/falh-$(date +%F).db
```

**Do not copy the file with `cp`.** With write-ahead logging active that captures a torn
state: the main file without the log, which may be missing recent writes or be internally
inconsistent. The command uses `VACUUM INTO`, which produces a consistent copy while the
database is in use.

It refuses to overwrite an existing file, so a scripted backup cannot quietly replace a
good copy with a broken one.

## Restoring

```bash
# 1. Stop the server.
# 2. Put the backup where the database belongs.
cp /backups/falh-2026-08-22.db /data/falh.db

# 3. Provide the same key it was encrypted with.
export FALH_MASTER_KEY_FILE=/run/secrets/falh-master-key

# 4. Confirm every reference still resolves before anyone relies on it.
falh-server secrets verify
```

`secrets verify` reads every stored reference rather than checking it exists. A reference
that is present but cannot be decrypted — a rotated key, a half-finished migration — is
precisely the failure this is meant to surface, and it will not show up any other way
until somebody tries to sign in.

## Test the restore

A backup nobody has restored is a hypothesis.

Once, at deployment, and then on a recurring date: restore into a scratch instance, run
`secrets verify`, and complete one real sign-in. Note how long it took, because that is
the number somebody will ask for during an incident.

Worth doing at the same time: confirm the backup is inert without the key. Point a scratch
instance at it with a different key and watch it refuse to start. That is the property the
whole separation rests on, and it is cheap to check.

## Rotating the key

```bash
falh-server key rotate
```

This rewraps the data keys and leaves the ciphertext untouched, so it takes seconds rather
than rewriting the vault. Keep the previous key until the rotation has been confirmed and
a backup taken afterwards — a backup made before the rotation still needs the old one.

## What is not recoverable

**Break-glass passkeys.** They are bound to the host name and held by the authenticator;
nothing about them is in the backup and nothing can restore them. This is why two owners
must each hold one, and why enrolling a second is not optional.

If every owner loses their key, `falh-server breakglass enrol --i-am-locked-out` from a
shell on the container is the remaining route. It is recorded as a critical security event.
