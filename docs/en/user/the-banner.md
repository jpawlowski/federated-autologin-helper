# The sign-in bar

The narrow bar at the top of the page is the extension's entire interface. There is no
toolbar icon and no pop-up.

It sits at the top rather than next to the login fields on purpose: that space is already
contested by password managers, your browser's own autofill and passkey prompts, and adding
a fourth thing to it would make all of them worse.

## What it shows

**"Sign in"** with a button — press it and the fields are filled and submitted.

**Signing you in…** — it is working. On a multi-step sign-in it will keep going across each
screen.

**"Fields filled. Please press the sign-in button yourself."** — some applications are
configured so the last click is yours. Everything is filled in; press their button.

**"Sign in with:"** and two or more names — more than one organisation has configured this
site, and only you know which account you want. Tick *Remember for this site* and you will
not be asked again. That choice never leaves your browser.

**A message in red** — something did not work. See [What this does](what-is-falh.md).

## Making it go away

Press `Escape`. It stays gone for the rest of your time on that tab.

## Signing in automatically

Where your organisation allows it, the bar offers *Always sign in automatically here*.
Tick it and the extension stops asking on that site.

Some applications are deliberately set to always ask. That is usually because signing in
automatically does not work reliably there, or because somebody decided the last step should
be a person's.

## If a site offers a passkey

The bar offers a button rather than acting, and says the site has a passkey. Use the
passkey: it is better than what this extension does.
