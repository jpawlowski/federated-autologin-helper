# Data protection register

Every field of personal data FALH holds, why it holds it, and for how long. This is the
document a data protection officer or works council will ask for, and it is written during
implementation rather than reconstructed afterwards.

A test compares this page against the export produced by `falh-server user export`, so a
field added to the code without being listed here fails the build.

## Why any of this is held

FALH decides who may use which credential and records who did. Both require knowing who
somebody is. The records are also what makes misuse visible, which is the point of holding
them at all.

> These are behavioural and performance data relating to employees. In a German workplace
> that engages the works council, and elsewhere it engages whatever the local equivalent is.
> The defaults below are deliberately short; the right figures are a matter for your data
> protection officer and are not something this project can decide.

## What is held

### `principals` — one row per person who has signed in

| Field | Purpose | Retention |
|---|---|---|
| `id` | Internal identifier. | Until 180 days without a sign-in. |
| `display_name` | Shown in the administration interface. | As above. |
| `email` | Identifying a person, and binding a personal credential on first use. | As above. |
| `cached_roles_json` | Roles at the last sign-in, so break-glass can authorise without the identity provider. | As above. |
| `last_groups_json` | Raw group values, matched against credentials. | As above. |
| `last_seen_at` | Drives inactivity cleanup. | As above. |
| `last_acr`, `last_amr` | How they last authenticated, for the strength requirement. | As above. |
| `surrogate_id` | The stable replacement used after erasure. | Survives erasure by design. |

Records are created on first sign-in and deleted after `FALH_USER_INACTIVITY_DAYS`. They are
recreated on a next sign-in, so nothing is lost by deleting them — **absence of a sign-in is
the whole deprovisioning signal**, and no directory synchronisation is involved.

### `principal_bindings` — how somebody proves who they are

| Field | Purpose | Retention |
|---|---|---|
| `issuer`, `subject` | The federated identity. | With the principal. |
| `kind` | Whether this binding is a federated identity or a passkey. | With the principal. |
| `webauthn_credential_id`, `public_key`, `aaguid` | A registered passkey. Public key material only. | With the principal. |
| `last_used_at`, `disabled_at`, `disabled_reason` | Investigating a break-glass sign-in, and why a passkey stopped working. | With the principal. |

### `admin_sessions` and `ext_sessions`

| Field | Purpose | Retention |
|---|---|---|
| `ip`, `client_ip` | Investigating misuse. | With the session; swept on expiry. |
| `ua`, `ext_id`, `ext_version` | Diagnosing browser-specific failures. | As above. |
| `created_at`, `last_used_at` | Session lifetime enforcement. | As above. |

### `login_attempts` — who used which credential

| Field | Purpose | Retention |
|---|---|---|
| `principal_id` | Who. | 90 days by default. |
| `credential_id`, `host` | What, and where. | As above. |
| `ts_requested`, `ts_released`, `ts_outcome` | When. | As above. |
| `stage`, `outcome`, `failure_reason` | Whether it worked, and why not. | As above. |
| `client_ip` | Where from. Truncated by default. | As above. |

**Visiting a page is not recorded.** There is no endpoint that would accept such a report and
a test asserts it, because that would make FALH a record of where people browse.

### `audit_log` — the event stream

| Field | Purpose | Retention |
|---|---|---|
| `ts` | When it happened. | By class: security 730 days, access 90, operational 14. |
| `actor_principal_id`, `actor_label` | Who acted. | As above. |
| `event_class` | Which retention class the entry falls into. | As above. |
| `client_ip` | Where from. Truncated by default. | As above. |
| `action`, `result`, `detail` | What happened. | As above. |

Security events outlive the rest and are never removed to save space, so a busy period cannot
push out a break-glass sign-in.

### `user_preferences`

| Field | Purpose | Retention |
|---|---|---|
| `principal_id`, `scope`, `host`, `mode` | Whether the banner signs in immediately or waits. | With the principal. |
| `updated_at` | When the preference was last changed. | With the principal. |

**Which server to use when several are configured is deliberately not here.** It stays in the
browser: storing it would tell one organisation's server that another also holds credentials
for a host, which is none of its business.

## What is not held

- Browsing history, or any record of visiting a page FALH does not act on.
- The content of any page.
- Anything typed during a profile recording — the recorder notes that a field was filled,
  never with what.
- Any telemetry sent to this project. The extension talks only to the servers it is
  configured with.

## Minimising what is held

```
FALH_AUDIT_STORE_IP=truncated   # /24 and /48. Or `none`.
```

The address is the most sensitive field here, and most investigations need the network rather
than the host.

Alongside the detailed records, personless counters are kept longer, so the operational
picture survives after the personal reference is gone.

## Access

| Role | Sees |
|---|---|
| `owner`, `admin` | Everything below, plus management. |
| `auditor` | Usage and security events, read only. Intended for a works council or security officer. |
| `credential-manager` | The health of credentials and profiles. **No personal usage data.** |

## Rights

```bash
falh-server user export --sub <id>    # everything held, as JSON
falh-server user erase  --sub <id>    # remove the record, pseudonymise the trail
falh-server user purge  --sub <id> --reason "..."
```

`erase` is the ordinary path. Personal records go; the audit trail keeps its entries with the
person replaced by their surrogate, so it stays countable and internally consistent while
naming nobody.

`purge` also removes the audit rows. It is owner-only and requires a reason, and leaves behind
a record of itself carrying the surrogate, the time, who and why — an unexplained gap in an
access log is worse than the gap.

Which is appropriate is a legal judgement, not one this project makes. Erasure rights are not
absolute, and an access log for a credential vault generally has a keeping interest of its
own.
