# Password manager integration

Secrets can live in a shared password manager vault instead of in FALH's own storage. The
benefit is real: administrators rotate a password in the tool they already use, and FALH
picks it up with no interaction at all.

## Which one

| | Free | Shared vault administrators already use | Notes |
|---|---|---|---|
| **Vaultwarden** | yes | yes | Needs the `bw serve` sidecar. The only option that is both. |
| **Bitwarden** | no | yes | Same driver, same sidecar. |
| **1Password** | no | yes | Cleanest integration: a REST API, no sidecar. Needs a Business subscription. |

Two things people get wrong here:

**The Bitwarden Secrets Manager is a different product.** It is paid, has a key-value data
model, no one-time-code fields, and no relationship to the vault your team uses. Picking it
loses the entire point of the integration.

**The `bw serve` port is an open vault door.** It authenticates nothing at all: whoever
reaches it has the complete vault. Bind it to loopback or a container network. FALH refuses
to start against an address that looks publicly reachable, which catches the mistake before
it matters rather than after.

## Setting an entry up

Tag it `falh`, and add custom fields:

| Field | Meaning |
|---|---|
| `falh-host` | Host pattern, such as `app.intern` or `*.intern`. |
| `falh-group` | The group entitled to it. |
| `falh-profile` | Optional sign-in profile. |

Where your plan offers no custom fields, tags of the form `falh:host=app.intern` work.

The user name, password and one-time-code secret come from the entry's ordinary fields —
nothing special is needed.

## Approval, and why

New entries appear in FALH as **found, not approved** and do nothing whatsoever. An
administrator confirms the host, group and profile once.

After that:

- **A rotated password takes effect immediately.** FALH reads the entry when a credential
  is requested; nothing is cached to disk and nothing needs updating here. This is the
  whole benefit.
- **A change to the host or group does not.** The entry moves to *change pending approval*
  and keeps its previous mapping until somebody looks at it.

That asymmetry is the point. Without it, anyone able to edit the shared vault could grant
themselves a credential for any group by typing into a text field — moving the
authorization decision out of FALH's role model and into a vault that, by design, several
people can edit.

A working credential is not broken while a change waits: the previous mapping stays in
force, because refusing outright would take a credential out of service over an edit
somebody may not have meant.

## When an entry disappears

It is marked **stale** rather than deleted, and stops being handed out. The credential
record stays so the audit trail still resolves, and an entry that vanished because somebody
was reorganising the vault can come back.

## The one-time-code secret

FALH reads the stored secret and computes the code itself, rather than asking the vault to
generate one. Two reasons: the seed is the thing that must stay server-side, and fetching a
live code per sign-in would put one on the network every time.

## Moving to or from a vault

```bash
falh-server secrets migrate --to bitwarden --dry-run
falh-server secrets migrate --to bitwarden
falh-server secrets verify
```

The dry run changes nothing. The real run writes to the destination, reads it back,
repoints the reference and only then removes the source — so an interruption leaves a
database that is half migrated and entirely readable.
