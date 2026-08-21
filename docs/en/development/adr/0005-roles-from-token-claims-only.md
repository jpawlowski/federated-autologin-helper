# 0005 — Roles come from token claims only

- **Status:** accepted
- **Date:** 2026-08-22

## Context

FALH has four roles: `owner`, `admin`, `credential-manager`, `auditor`. If role
assignment lived in the database, an administrator who can edit configuration could
grant themselves owner — and the boundary between the roles would be cosmetic.

## Decision

Roles are derived from the identity provider's group claim on every request, through an
env-configured mapping:

```
FALH_ROLE_OWNER_GROUPS / _ADMIN_GROUPS / _CREDMGR_GROUPS / _AUDITOR_GROUPS
FALH_LOCAL_LOGIN_ROLES = owner
```

There is no role column. Security-critical switches (ACR requirement, break-glass
enable, reveal, four-eyes) live in environment configuration, never in the database.
Owner-exclusive capabilities are *actions*, not settings.

## Consequences

- Privilege escalation through the admin UI is not merely forbidden, it is structurally
  absent. There is no row to change.
- Role changes happen in the identity provider, which is also where offboarding happens.
  One place, not two.
- Break-glass needs a cached role snapshot, because the group claim cannot be read while
  the IdP is unreachable. The snapshot has a maximum age so a departed owner cannot use
  a stale key. See ADR 0006.
- Every permission check must be enforced server-side per endpoint. Hiding controls in
  the UI is not enforcement, and the permission matrix is covered by a table test.

## Alternatives considered

**Roles in the database, owner-managed.** More flexible for deployments without suitable
groups, but reintroduces exactly the escalation path this decision removes.
