# Deployment

FALH is one static binary, one SQLite file and one container. It runs as a single
instance by design — see [ADR 0004](../development/adr/0004-single-instance-sqlite.md).

## Topology

```
        TLS terminated here
 ┌──────────────────────┐        ┌──────────────┐
 │  reverse proxy       │──HTTP──│  falh-server │──volume──▶ /data/falh.db
 │  (Traefik, nginx,    │        └──────────────┘
 │   Caddy, …)          │                │
 └──────────────────────┘                └──────▶ identity provider (OIDC)
```

FALH speaks plain HTTP and expects TLS in front of it. That is a deliberate choice: your
proxy already has certificate handling, and duplicating it inside the application is one
more thing to get wrong.

### Tell FALH which proxy to believe

```
FALH_TRUSTED_PROXIES=10.0.0.0/8
```

**Without this, `X-Forwarded-For` is ignored entirely** and the peer address is recorded.
That is the safe default: believing the header unconditionally would let anybody forge the
address in the audit trail and sidestep per-address rate limiting by sending one header.

Set it to the addresses your proxy actually uses, not to everything.

## Minimal production configuration

```bash
FALH_PUBLIC_URL=https://falh.example.com
FALH_ADDR=0.0.0.0:8080
FALH_TRUSTED_PROXIES=10.0.0.0/8
FALH_DATA_DIR=/data

FALH_MASTER_KEY_FILE=/run/secrets/falh-master-key

FALH_OIDC_ISSUER=https://idp.example.com/realms/example
FALH_OIDC_ADMIN_CLIENT_ID=falh-admin
FALH_OIDC_ADMIN_CLIENT_SECRET=…
FALH_OIDC_EXT_CLIENT_ID=falh-extension
FALH_IDP_PRESET=keycloak

FALH_ROLE_OWNER_GROUPS=falh-owners
FALH_ROLE_ADMIN_GROUPS=falh-admins

FALH_ADMIN_REQUIRE_AMR=hwk
FALH_BREAKGLASS_ENABLED=true

FALH_EXTENSION_ORIGINS=chrome-extension://…,moz-extension://…
```

`FALH_MASTER_KEY_FILE` is preferred over `FALH_MASTER_KEY`: a file does not appear in the
process environment, where anything that can read `/proc` can find it.

## Settle the host name first

`FALH_PUBLIC_URL` becomes the WebAuthn relying party identifier, and **passkeys are
cryptographically bound to it**. Moving FALH to a different host later invalidates every
registered key and forces all owners to enrol again.

Decide it before enrolling anyone. If you may want to move between subdomains later,
consider whether the registrable domain rather than the host is the right identifier — at
the cost of widening where those passkeys are valid.

## Generating the key

```bash
head -c 32 /dev/urandom | base64
```

**Losing this key means losing every locally stored secret.** Keep it somewhere other than
next to the backup, or one compromised backup medium defeats the encryption entirely. See
[Backup and restore](backup-and-restore.md).

If secrets live in an external vault instead, this reverses: the database becomes
uninteresting and access to the vault becomes the thing to protect.

## First start

```bash
docker run --rm -v falh-data:/data --env-file falh.env \
  ghcr.io/jpawlowski/falh-server migrate
```

The first start writes a key check value and reads it back on every subsequent start.
Booting with the wrong key then fails immediately, naming the setting to look at, rather
than surfacing hours later as an unexplained authentication error during a sign-in.

## Enrol the first owner

Before any identity provider is configured, the first owner is created from the command
line:

```bash
docker compose exec falh falh-server breakglass enrol --name "Jane Doe"
```

This prints a single-use registration link valid for fifteen minutes.

**Enrol a second owner immediately.** One is a single point of failure: a lost, broken or
reset security key would lock the deployment out permanently. FALH warns continuously
below two.

Note plainly: shell access to the container is equivalent to owner access, break-glass or
not. Restrict it accordingly.

## Container hardening

The image is distroless with no shell and runs as a non-root user. Worth adding:

```yaml
read_only: true
tmpfs: [/tmp]
cap_drop: [ALL]
security_opt: [no-new-privileges:true]
```

The volume at `/data` must stay writable; everything else can be read-only.

## Health and readiness

| Path | Meaning |
|---|---|
| `/healthz` | The process is running. |
| `/readyz` | The database **and the secret backend** are usable. A reachable database with an unusable backend is not a deployment that can serve anything. |
| `/metrics` | Prometheus text format. See [Monitoring](monitoring.md). |

## Local development stack

```bash
docker compose -f deploy/docker-compose.yml --profile keycloak up
```

Identity providers sit behind profiles because starting four at once is slow and
pointless. Three demonstration applications come up alongside: a plain form, a
username-first flow ending in a split one-time code, and one that actively resists being
filled — the last exists to show where the escalation ladder stops.

The secrets in that file are fixed so a fresh checkout works without setup. Every one of
them would be a serious mistake to carry into production.
