# Audit events

## Two records, not one

`audit_log` is the raw, append-only stream. Nothing updates a row in it.

`login_attempts` is the correlated view: one row per credential request, carrying it through
its stages. It is written from the same events and never edited independently.

## Retention classes

Each action belongs to exactly one class, derived from the action rather than supplied by the
caller — so a new call site cannot accidentally give an event the wrong lifetime. An action
missing from the mapping is a build failure, not a silent default.

| Class | Contains | Default | Trimmed for size |
|---|---|---|---|
| `security` | Break-glass, reveals, role changes, purges, refused strength | 730 days | **Never** |
| `access` | Credential releases and denials, administration actions | 90 days | Yes |
| `operational` | Drift, detection failures, pauses | 14 days | Yes |

Security events are exempt from size trimming because a burst of routine traffic would
otherwise push out exactly the entries a protocol exists for.

## The stages of an attempt

Only the server-observed stages are authoritative. This distinction is the point of the
taxonomy.

| Stage | Meaning | Observed by |
|---|---|---|
| `credential_requested` | The extension asked. | Server |
| `credential_denied` | Refused, with a reason. | Server |
| `credential_released` | **The secret left the server. This is usage.** | Server |
| `login_outcome` | What happened next. | **The extension** |

**Visiting a page is not a stage.** There is no way to report one and no endpoint that would
accept it, because that would make FALH a record of where people browse.

An outcome that never arrives is written down as `undetermined` after a timeout, not
dropped: the server released a secret and does not know what followed, and a usage report
that quietly omitted those would understate what was handed out.

## Denial reasons

| Reason | Meaning |
|---|---|
| `no_credential` | Nothing is configured for this host. |
| `no_entitlement` | Something is, but not for this person. |
| `credential_disabled` | Switched off by an administrator. |
| `credential_paused` | Paused after repeated failures; the stored secret is probably stale. |
| `rate_limited` | Too many requests. |
| `token_invalid` | The session is not valid. |
| `acr_insufficient` | This credential needs a stronger sign-in. |
| `revoked` | The session was ended. |

The first two are separate on purpose: they send an administrator to different places.

## Failure reasons

| Reason | Means | Pauses the credential |
|---|---|---|
| `bad_credentials` | The stored password is wrong. | **Yes** |
| `totp_rejected` | The one-time code was refused. | **Yes** |
| `form_not_found` | No sign-in form was recognised. | No |
| `locator_failed` | A field could not be found. | No |
| `timeout` | The page did not respond. | No |
| `user_cancelled` | Somebody stopped it. | No |
| `page_error` | Something else went wrong. | No |

Only a wrong secret pauses anything. Pausing on a detection failure would take a working
credential out of service because somebody redesigned a login page — and the two arrive
looking identical unless they are told apart deliberately.

## Actions

**Security class.** `break_glass_sign_in`, `break_glass_enrol`, `passkey_disabled`,
`secret_revealed`, `session_revoked`, `authentication_strength_refused`, `rate_limited`,
`principal_erased`, `principal_purged`, `identity_linked`, `role_snapshot_stale`,
`backend_unavailable`.

**Access class.** `credential_requested`, `credential_denied`, `credential_released`,
`login_outcome`, `admin_sign_in`, `admin_sign_out`, `credential_create`, `credential_update`,
`credential_delete`, `profile_approve`.

**Operational class.** `locator_drift`, `detection_failed`, `credential_paused`.

## Adding one

1. Add the constant in `internal/audit/events.go`.
2. Add it to `classOf`. Leaving it out fails a test rather than defaulting quietly.
3. If it is worth investigating after the fact, it belongs in `security`.
4. Extend the taxonomy table above.

## Forwarding

`FALH_AUDIT_RETENTION_*` controls how long entries stay. Where a SIEM holds them instead,
they can be exported before removal:

```
FALH_AUDIT_EXPORT_BEFORE_PURGE=/var/log/falh/expired
```

Compressed JSONL, written before anything is deleted.
