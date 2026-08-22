# Roles and access

## The four roles

| Role | May do |
|---|---|
| **owner** | Everything. Exclusively: manage passkeys, link identities, hard-delete a person, rotate keys and migrate backends, reveal a stored secret where that is enabled at all. |
| **admin** | Everything operational: credentials, login profiles, the learning mode, usage and security reports, the people list, pseudonymised erasure. **Not** passkeys, hard deletion or key operations. |
| **credential-manager** | Credentials and login profiles only, including the learning mode. Sees the operational health of those objects — paused, failing, drifting — but **no personal usage data**. |
| **auditor** | Read-only: usage, security events, export. No management, no access to credentials. |

Anyone signed in without one of these is an ordinary user. The extension works for them;
the administration interface does not.

## Where roles come from

**Group claims from your identity provider, evaluated on every request.** There is no role
stored in FALH's database, which means there is nothing here a compromised administration
session could change to widen its own reach.

```
FALH_ROLE_OWNER_GROUPS=falh-owners
FALH_ROLE_ADMIN_GROUPS=falh-admins,it-leads
FALH_ROLE_CREDMGR_GROUPS=falh-credential-managers
FALH_ROLE_AUDITOR_GROUPS=works-council,security-office
```

To change someone's role, change their group membership in the identity provider. That is
also where offboarding happens, so there is one place to look rather than two.

### Matching is exact

Group values arrive verbatim. Keycloak may send `/it/admins` with a full path prefix;
Entra sends object GUIDs rather than names. A lenient comparison here would be an
authorization bug, so `FALH-OWNERS`, ` falh-owners` and `falh-owners-readonly` all fail to
match `falh-owners`.

**Use the claims inspector** on the overview page: sign in, read the exact values your
provider sent, and configure those. Guessing at prefixes and capitalisation is the most
common reason a new deployment refuses everybody.

A group mapped to two roles is refused at startup. It is almost always a copy-and-paste
mistake, and it silently grants more than intended.

## Authentication strength

Administration touches secrets, so the sign-in can be required to reach a given strength:

```
FALH_ADMIN_ACR_VALUES=c1          # requested in the authorization request
FALH_ADMIN_REQUIRE_ACR=c1         # required in the resulting token
FALH_ADMIN_REQUIRE_AMR=hwk        # methods that must be present
FALH_ADMIN_MAX_AGE=15m            # force a fresh sign-in
```

FALH asks for it **and verifies the result**. A provider may decline to honour
`acr_values`, and asking without checking would leave the requirement decorative.

**This fails closed.** If a requirement is configured and the token carries no `acr` or
`amr` claim at all, access is refused. Treating an absent claim as acceptable would
silently disable the control on any provider that does not emit it — the failure nobody
notices.

Note the honest limit: `acr` and `amr` are assertions by your identity provider, not
cryptographic proof. FALH can trust them exactly as far as you trust the provider. The
vocabulary also differs between vendors — one calls a security key `hwk`, another `fido`,
another `phr` — which is why the accepted values are configuration rather than built in.

### Per-credential step-up

A particularly sensitive credential can carry its own requirement. If the extension's
session does not meet it, the API answers with an RFC 9470 challenge and the extension
signs in again at the required strength. Everyday credentials are unaffected.

## Sessions

Sessions are stored server-side, so revoking one takes effect immediately rather than at
the next expiry. The cookie carries an opaque identifier; what is stored is a digest of
it, so reading the database does not yield a working cookie.

Idle timeout is 30 minutes and the absolute limit is 8 hours. Activity slides the idle
window but never the absolute one — a background tab cannot keep a session alive
indefinitely.

**Ending someone's sessions** from the people page also sets a not-before marker, which
invalidates everything issued to them earlier, including extension sessions.
