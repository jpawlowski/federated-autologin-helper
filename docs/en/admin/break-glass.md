# Break-glass access

Local sign-in for owners, for when the identity provider is unavailable or misconfigured.

**Passkeys only. No password, no recovery code, no fallback.** Adding one would put the
weakest link into a system built to remove passwords.

## What it is for

If your identity provider is down, or a configuration change there has locked everyone
out, FALH still has to be administrable — not least to fix the configuration. This path
bypasses federation, which makes it the highest-privilege capability in the system.
Everything about it is therefore deliberately narrow.

## Enabling it

```
FALH_BREAKGLASS_ENABLED=true
FALH_PUBLIC_URL=https://falh.example.com
```

`FALH_PUBLIC_URL` is required because passkeys are cryptographically bound to that host
name. **Settle it before enrolling anyone**: moving FALH to a different host later
invalidates every registered key and forces all owners to enrol again.

Optional restrictions:

```
FALH_BREAKGLASS_ALLOWED_CIDRS=10.0.0.0/8
FALH_BREAKGLASS_ALLOWED_AAGUIDS=<authenticator model>
FALH_BREAKGLASS_ROLE_MAX_AGE=720h
FALH_BREAKGLASS_FOUR_EYES=false
```

## At least two owners

**One owner is a single point of failure.** A lost, broken or reset security key would
lock the deployment out permanently. FALH therefore requires two owners each holding a
usable passkey, and warns continuously below that.

The floor is checked on all four paths that can breach it: deleting a passkey, removing
the owner role, disabling break-glass, and erasing a person. Where the breach comes from
the identity provider — someone removed from the owner group — FALH cannot block it, so it
warns instead.

Recommended: two owners, each with a primary and a backup key.

## The role snapshot

Break-glass runs when the identity provider cannot be reached, so the group claim cannot
be read. Authorization therefore uses the roles recorded at that person's **last
successful federated sign-in**.

That snapshot expires. Beyond `FALH_BREAKGLASS_ROLE_MAX_AGE` (30 days by default) the
sign-in is refused, with a message saying so. Without that bound, an owner who left the
organisation months ago would keep a working key indefinitely — precisely because the
identity provider is not available to contradict the snapshot.

An owner who signs in through the identity provider regularly will never notice this.

## What happens when the role is removed

Removing someone from the owner group disables their passkeys and ends their break-glass
sessions at their next federated sign-in. Their ordinary access continues with whatever
role remains.

The passkey record is disabled rather than deleted, so the audit trail stays intact; the
retention job removes it later.

## It is loud on purpose

Every break-glass sign-in raises a high-priority security event, appears on the security
events page, and is logged at warning level. Security events are retained longest and are
never removed to save space, so a busy period cannot push one out.

While signed in this way, the interface shows a banner on every page. Sessions are limited
to 30 minutes absolute, with no idle extension.

## Bootstrap

The first owner is enrolled from the command line, before any identity provider exists:

```bash
falh-server breakglass enrol --name "Jane Doe"
```

This prints a single-use registration link valid for 15 minutes. After that, further
command-line enrolment requires `--i-am-locked-out` and raises a critical security event.

Note plainly: shell access to the container is equivalent to full control of FALH,
break-glass or not. That is true of any such system, and it is why container access should
be as restricted as owner access.
