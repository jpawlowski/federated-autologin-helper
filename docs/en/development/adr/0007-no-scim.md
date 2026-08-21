# 0007 — No SCIM provisioning

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Central user provisioning usually implies SCIM. The question is whether FALH needs it.

## Decision

No SCIM. Users are provisioned just-in-time from the token, which carries everything
FALH needs: subject, groups, display name.

Cleanup runs on absence of sign-in: after `FALH_USER_INACTIVITY_DAYS` (default 180) the
principal record and preferences are deleted, and would simply be recreated on a next
sign-in.

For personal credentials an administrator can bind an entry to an email or UPN, which is
resolved to a subject on that person's first sign-in — no directory lookup required.

## Consequences

- **Deprovisioning is already solved without it.** Authorization is entirely token-driven:
  no token, no access, immediately. What remains is records, which is a retention question.
- No second authentication surface, no exposed endpoint, no synchronisation state to keep
  consistent — all of which would work against the low-maintenance goal.
- The user list only contains people who have signed in at least once. Entitlement is
  group-based, so the administrator does not need a full roster; group membership is the
  identity provider's job to display.
- Email-based binding carries a caveat worth documenting: addresses are sometimes reused
  after someone leaves. The binding resolves once, and inactivity cleanup applies.

## Alternatives considered

**SCIM for a full roster.** Would only pay off with large-scale personal credentials and
an administrator picking from thousands of users. Even then a read-only directory query
is the smaller solution. Revisit if that situation arrives.
