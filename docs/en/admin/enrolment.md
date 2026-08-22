# Setting people up from your application portal

The way people actually arrive: a tile in your identity provider's portal — Entra My Apps,
the Keycloak account console, Authentik's library — pointing at FALH. From there everything
should happen without asking them anything, and they should end up in the application they
clicked.

## The tile

```
https://falh.example.com/enrol?app=<credential id>
```

Copy the identifier from the credential's page. That is all the tile needs.

**The parameter names a credential, never a URL.** A parameter that could carry a URL would
be an open redirect, and at exactly the moment somebody is being asked to trust this. FALH
resolves the identifier to an address it holds, and refuses if that address falls outside
the credential's own host pattern.

## Give credentials a launch address

```
https://app.intern/start
```

Optional but worth doing. Without one, an exact host pattern is enough — FALH sends people
to `https://app.intern/`. A wildcard pattern is not: `*.intern` names a set, and guessing a
member of it is how somebody ends up on the wrong system. Those credentials need an address
or the tile has nowhere to lead.

## What happens

**Managed browsers: nothing to do.** Policy has already configured the extension, the page
recognises that, and it forwards straight to the application. People see a moment of
"just a moment" and then their application.

**Chrome or Edge, unmanaged: one confirmation.** The page offers the store link, then a link
straight into the extension's own setup page with your server already filled in. They press
*Add this server*, the browser asks about access, and they are through.

**Firefox, unmanaged: one paste.** Firefox assigns a random per-profile UUID to extension
pages, so no web page can link to one. The extension opens its setup page itself on
installation, and the enrollment page offers your address with a copy button.

**Extension present, server missing:** just the confirmation. This happens when somebody
already has the extension for another organisation.

## Why the page pauses first

It cannot detect the extension. There is no mechanism that works in both browsers: Chrome
can be probed because the server knows the extension identifier, but Firefox's is random per
profile, and `externally_connectable` needs fixed domains in the manifest — which an
extension serving any number of self-hosted servers does not have.

So the page calls out and waits about a second and a half. Silence is treated as "not ready",
which covers both "not installed" and "installed but not allowed to read this page". Those
need the same guidance anyway, so nothing is lost by not distinguishing them.

What answers is a small script the extension registers for the addresses of the servers it
has been given — not the one that fills in sign-in forms, which only ever runs on hosts a
server's policy names, and a FALH server's own address is not one of those.

That registration takes effect from the next page load onwards, so somebody who installs in
another tab and comes back finds the page reloading itself once rather than answering in
place.

## What makes this safe to click

**The page can only ever propose its own address.** The extension refuses a proposal naming
anything else.

**The confirmation belongs to the extension.** It is drawn on an extension-owned page that a
website cannot imitate, and it names the organisation, the server and the identity provider.
A hostile site can at most offer to add itself, on a page that says so plainly.

**The browser asks separately** before the extension can read anything.

**The remembered target is single-use, expires in twenty minutes, and is tied to the person
it was issued to.** A link left in a browser history or pasted into a chat is worthless.

**Entitlement is checked twice** — when the target is remembered and again when it is
redeemed. The first is so somebody is not walked through an entire installation only to be
refused at the end; the second is because a group can change in between, and that is the
check that decides.

## The configuration document

```
GET https://falh.example.com/.well-known/falh-configuration
```

Public, unauthenticated, and no secrets: the issuer, client identifier, audience and your
organisation's name. It is what lets the extension be set up from an address alone, rather
than from four things somebody has to be given.

It does reveal that your organisation runs FALH and which identity provider you use. That is
the price of the flow above; if it is not one you want to pay, configure the extension by
policy and do not publish a tile.

## Setting it up

```
FALH_PUBLIC_URL=https://falh.example.com
FALH_ORGANISATION_LABEL=Example Ltd
FALH_EXTENSION_ID_CHROME=<the identifier of the build you deploy>
```

The Chrome identifier is what allows the one-click path there. **The store build and the
self-hosted build have different identifiers** — use whichever you actually deploy, or the
link goes nowhere.
