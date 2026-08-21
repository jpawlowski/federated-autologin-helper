# 0004 — Single instance on SQLite, no high availability

- **Status:** accepted
- **Date:** 2026-08-22

## Context

SQLite has exactly one writer. A multi-replica deployment would need a different storage
engine.

## Decision

FALH runs as a single instance. This is a stated constraint, not an accident.

`auto_vacuum = INCREMENTAL` is set at database creation, WAL is enabled, and a nightly
maintenance job handles retention and incremental vacuuming.

## Consequences

- Deployment is one container and one volume. No cluster, no connection pooling concerns.
- An outage of the instance stops new logins. Cached entries in extensions continue only
  for their short TTL. For a tool of this kind that is acceptable; it must be stated in
  the operations documentation.
- If HA is ever required, the storage layer has to change — the `SecretStore` split
  means secrets themselves can already live elsewhere, but audit and sessions cannot.
- `auto_vacuum` cannot be changed later without a full `VACUUM`, which is why it is a
  phase 1 concern and not a hardening task.

## Alternatives considered

**PostgreSQL from the start.** Removes the constraint, adds an operational dependency
that contradicts "one binary, one file, low maintenance" for the target deployment size.
