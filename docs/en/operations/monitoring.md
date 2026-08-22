# Monitoring

`/metrics` serves the Prometheus text format. Nothing there is derived from an individual:
labels name configuration, never a person, so scraping this cannot become a way to watch
somebody.

## What to alert on

| Metric | Why it matters |
|---|---|
| `falh_secret_backend_up` | Zero means sign-ins are failing everywhere. With an external backend this is the single most important signal, because nothing else looks wrong. |
| `falh_owners_with_passkey` | Below two, one lost security key locks the deployment out permanently. Alert, do not merely graph. |
| `falh_break_glass_signins_total` | Any increase means somebody bypassed the identity provider. Legitimate during an outage, and worth a question every other time. |
| `falh_credentials_paused` | Each one is a stored secret that has gone stale. Unnoticed, it looks to users like the application is broken. |
| `falh_database_size_bytes` | Compare against `FALH_DB_MAX_SIZE_MB`. Approaching it means retention is being outpaced. |

## What to watch

| Metric | Reading it |
|---|---|
| `falh_credentials_released_total` | Actual usage. A secret left the server for each one. |
| `falh_credentials_denied_total` | Refusals. A steady rate is normal — people visit sites they are not entitled to. A jump usually means a group changed. |
| `falh_signins_failed_total` | Reported by the extension. Rising alongside `falh_credentials_paused` means stale secrets; rising without it usually means an application was rebuilt. |
| `falh_signins_undetermined_total` | A secret was released and no outcome ever arrived. A small number is ordinary; a large one suggests extensions are being closed mid-flow. |
| `falh_rate_limited_total` | Sustained non-zero is worth investigating rather than raising the limit. |
| `falh_table_rows` | Growth per table. `audit_log` outpacing the others means retention is too generous for the volume. |

## Logs

Structured, `FALH_LOG_FORMAT=json` by default. Levels worth routing:

- **warn** — a break-glass sign-in, a credential paused, an over-broad host pattern
  refused, free pages not reclaimed.
- **error** — the secret backend unreachable, a failed audit write, a panic recovered.

**No secret ever reaches a log.** Not at debug level, not inside an error wrapping a failed
decryption. If you find one, it is a bug and a serious one — please report it.

## Suggested alert rules

```yaml
- alert: FALHSecretBackendDown
  expr: falh_secret_backend_up == 0
  for: 2m
  annotations:
    summary: "FALH cannot reach its secret backend; sign-ins are failing"

- alert: FALHOwnerFloorBreached
  expr: falh_owners_with_passkey < 2
  for: 15m
  annotations:
    summary: "Fewer than two owners can sign in locally; one lost key locks FALH out permanently"

- alert: FALHBreakGlassUsed
  expr: increase(falh_break_glass_signins_total[10m]) > 0
  annotations:
    summary: "Somebody signed in to FALH bypassing the identity provider"

- alert: FALHCredentialsPaused
  expr: falh_credentials_paused > 0
  for: 1h
  annotations:
    summary: "A stored credential has gone stale and needs replacing"
```
