# Retention and privacy

Two separate concerns share one nightly job and follow different rules.

**Retention** limits how long personal data is kept. It is a legal matter, and the right
figures are your data protection officer's decision.

**Size trimming** limits how large the database grows. It is operational, and it never
touches security events.

## What is kept, and for how long

| Class | Contains | Default |
|---|---|---|
| Security | Break-glass sign-ins, reveals, role changes, purges, refused strength | 730 days |
| Access | Credential releases and denials | 90 days |
| Operational | Drift, detection failures | 14 days |
| Rollups | Personless counters | 760 days |
| Principals | People who have not signed in | 180 days |

Staged rather than one period, because a burst of routine traffic would otherwise push out
exactly the rare entries a record exists for.

Alongside the detailed events, personless counters are kept longer — "this credential was used
43 times in March" survives after the personal reference is gone, so the operational picture
outlives the retention cut-off.

## Inactive people

After 180 days without a sign-in, a person's record and preferences are deleted. They are
recreated on their next sign-in, so nothing is lost.

**This is the whole of deprovisioning cleanup.** Absence of a sign-in is the signal; no
directory synchronisation is involved, and none is needed — access itself stops the moment
the identity provider stops issuing a token.

The one exception: an owner who can still sign in locally is never removed, because that
could take the deployment below the floor that prevents permanent lockout.

## Size

```
FALH_DB_MAX_SIZE_MB=2048
```

Above the ceiling, the oldest operational then access entries are removed. **Security events
are never touched.**

Age alone is not enough: a spike in usage outpaces any period you pick. But letting that spike
erase a break-glass sign-in would defeat the point of keeping a record at all.

## Addresses

```
FALH_AUDIT_STORE_IP=truncated
```

`truncated` keeps the network (/24 and /48) and drops the host. That distinguishes "from the
office" from "from somewhere else", which is what investigations actually need, without
identifying a machine.

`full` and `none` are the other options.

## Running it

Nightly, jittered. Manually:

```bash
falh-server maintain --dry-run   # reports, changes nothing
falh-server maintain
```

The job also returns free pages to the filesystem. Without that step, deleting rows in SQLite
does not shrink the file — the pages go on a free list and get reused. If `maintain` reports
that pages were not reclaimed, the database was created without incremental auto-vacuum and
needs a full `VACUUM` once.

## Somebody's data

```bash
falh-server user export --sub <id>
```

Everything held about them, as JSON. Worth having ready rather than assembling under time
pressure.

```bash
falh-server user erase --sub <id>
```

**The ordinary path.** Their record and preferences go; the audit trail keeps its entries with
them replaced by a stable surrogate. The record of who reached which secret stays countable and
internally consistent while naming nobody.

```bash
falh-server user purge --sub <id> --reason "…"
```

Also removes the audit rows. Owner-only, and the reason is required — it is recorded, and it is
what makes the gap in the access log explicable. A record of the purge remains, carrying the
surrogate, the time, who and why.

Which is appropriate is a legal judgement rather than a technical one. Erasure rights are not
absolute, and an access log for a credential vault generally has a keeping interest of its own.
FALH provides both tools; your data protection officer decides.

## Before going live

These are behavioural and performance data relating to employees. In Germany that engages the
works council, and elsewhere whatever the local equivalent is. The defaults here are
deliberately short, but they are defaults rather than advice.

[The register](../reference/data-protection.md) lists every field held, why, and for how long
— written during implementation and held in place by a test, so it does not quietly fall
behind the code.
