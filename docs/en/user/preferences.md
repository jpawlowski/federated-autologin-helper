# Your settings

Open them from your browser's extensions page. There is very little to configure, which is
deliberate.

## Servers

In a managed browser this is set by your organisation and you cannot change it. Otherwise
you add the address of your organisation's FALH server yourself, along with the identity
provider details they give you.

Several can be configured at once — useful if you work for more than one organisation. Each
is completely separate: its own sign-in, its own key, its own list of applications. Nothing
is shared between them.

## Sites this extension can act on

The list of every application each configured server covers, and whether your browser has
allowed the extension to read it.

This is worth looking at once. It is the complete answer to "what can this thing see", and
your browser enforces it rather than the extension: if a server adds new applications, your
browser asks you before the extension can read any of them.

## Refused patterns

Usually empty. If something appears here, a server asked the extension to watch something
too broad — every site on the internet, or an entire top-level domain — and the extension
refused.

It is shown rather than hidden because a server asking for that is either misconfigured or
should not be trusted, and either way somebody should see it.

## Remembered choices

Where more than one organisation has configured the same site, your choice of which account
to use is remembered here.

**These never leave your browser.** Telling one organisation's server that another also
covers a site would be none of its business.

*Ask again* undoes one; *Forget all choices* undoes the lot.
