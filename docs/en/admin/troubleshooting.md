# Troubleshooting

Ordered by how often each actually happens.

## Everybody can sign in but nobody has access

The group mapping does not match what your identity provider sends.

**Read the claims inspector** on the overview page. It shows the exact values from your own
token. Configure `FALH_ROLE_*_GROUPS` from those.

Matching is exact and case sensitive, because a lenient comparison here would be an
authorization bug rather than a convenience. All of these fail to match `falh-owners`:

- `FALH-OWNERS`
- `/falh-owners` — Keycloak with full group paths on
- `falh-owners ` — a trailing space
- A GUID — Entra sends object identifiers, not names

## Nobody can reach the administration interface

An authentication strength requirement that never arrives. FALH fails closed: if
`FALH_ADMIN_REQUIRE_ACR` or `_AMR` is set and the token carries nothing to judge it by, access
is refused.

The claims inspector shows what arrives. If the `acr` or `amr` row is empty, your provider is
not sending it and the requirement can never be met.

## The extension does nothing at all

In order:

1. **Is a server configured?** Open the extension's options. In an unmanaged browser somebody
   has to add one.
2. **Has the browser allowed it to read the site?** Same page, under *Sites this extension can
   act on*. Grant access there.
3. **Is the host in the policy?** Same list. If not, no credential is configured for it.
4. **Was the pattern refused?** Under *Refused patterns*. The extension refuses anything too
   broad, whatever a server sends.

If the site is not covered, the extension makes no network request at all — that is by design,
so there is nothing in a log to look for.

## "The sign-in was refused"

The stored password is out of date. The credential is paused automatically after repeated
failures, which is what stops FALH submitting it until the account locks.

Replace the secret on its page and press *Resume*.

`falh_credentials_paused` in the metrics is worth alerting on: unnoticed, this looks to users
like the application is broken.

## "This page has changed and could not be filled in"

The application was rebuilt. Check the profile's drift indicator: if it is relying on
lower-ranked locators, learn it again.

Note this does **not** pause the credential. A changed login page is not a wrong password, and
conflating them would take a working credential out of service.

## The extension cannot fill a particular application

It probably resists being filled. Try raising the profile's escalation level to
`synthetic_keys`.

If it checks `event.isTrusted`, nothing a content script does will work. Chrome can produce
genuine events through the debugger interface, but only in a self-hosted build and with a
visible banner. Otherwise set the final commit step to `manual`: the fields are still filled
and only the last click is the person's, which keeps most of the benefit.

## Sign-in fails with no visible reason (Entra)

Almost certainly `accessTokenAcceptedVersion`. Until it is `2` in the app manifest, Entra
issues tokens under `sts.windows.net`, which does not match discovery. See
[the Entra page](idp/entra.md).

## The extension cannot exchange its authorization code

The provider's token endpoint is not answering extension origins with CORS headers.

- **Keycloak**: add the origins under *Web Origins*.
- **Entra**: the redirect URIs must be under the **Single-page application** platform.

Or set `FALH_OIDC_TOKEN_EXCHANGE=via_server` and FALH performs the exchange.

## The server will not start

**"the configured key does not open this database"** — a different key than the one it was
created with. The message names the setting. This check exists so a wrong key fails now rather
than surfacing hours later during a sign-in.

**"BREAKGLASS_ENABLED requires PUBLIC_URL"** — passkeys bind to that host name.

**"VAULT_ADDR is required for this backend"** — refused at startup rather than on the first
sign-in.

**"is not usable: …"** — the secret backend did not answer. `/readyz` reports the same thing.

## The database keeps growing

Run `falh-server maintain` and read what it says. If it reports that free pages were not
reclaimed, the database was created without incremental auto-vacuum: deleting rows moves pages
to a free list and never shrinks the file. A one-off full `VACUUM` fixes it.

## Nobody can sign in locally

Fewer than two owners hold a passkey, or the role snapshot has aged out.

Break-glass authorises from the roles recorded at the last federated sign-in, and refuses a
snapshot older than 30 days — otherwise somebody who left months ago would keep a working key.
An owner who signs in through the identity provider regularly never sees this.

If every owner has lost their key, `falh-server breakglass enrol --i-am-locked-out` from the
container remains. It is recorded as a critical security event.

## Reading the logs

```bash
docker compose logs falh | grep -E "level=(WARN|ERROR)"
```

`warn` covers break-glass sign-ins, paused credentials, refused host patterns and unreclaimed
pages. `error` covers an unreachable backend and failed audit writes.

**No secret is ever logged.** If you find one, that is a bug and a serious one — please report
it.
