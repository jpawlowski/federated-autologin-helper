# 0013 — Discovery with approval for password manager vaults

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Secrets can live in a shared password manager vault that administrators already use, so
rotation happens in a familiar tool. But an entry has to carry which domain and which
group it applies to — and if those fields are read straight from the vault, anyone who
can edit the vault can grant themselves access to any group.

## Decision

FALH discovers entries tagged `falh:` and lists them as **found, not approved**. They do
nothing until an administrator confirms the mapping once — host pattern, permitted group,
login profile.

After approval, **value changes flow through freely**: rotating the password in the vault
takes effect immediately with no interaction in FALH.

**Entitlement-relevant changes do not.** If host or group change on the vault entry, the
entry moves to "change pending approval" and keeps the previous mapping. A hash of those
fields, captured at approval, is what is compared.

## Consequences

- The intended benefit is preserved: administrators manage secrets in their password
  manager, and FALH picks up rotations without being touched.
- The authorization decision stays inside the role model instead of migrating into a free
  text field in a shared vault.
- Entries removed from the vault mark the credential `stale` rather than deleting it, so
  audit references survive.
- A polling loop and a state machine per discovered entry, which would not exist if the
  vault were only a value store.

## Alternatives considered

**Read host and group from the vault without approval.** Administrators would never need
to open FALH — and anyone with vault write access would hold an escalation path.

**Reference-only, mapping created in FALH.** No discovery logic at all, but every new
credential requires work in two systems.
