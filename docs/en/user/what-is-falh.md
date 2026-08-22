# What this does

Some of the applications you use every day are too old to work with the single sign-on
everybody else uses. Rather than asking you to keep a separate password for each, your
organisation stores them centrally, and this extension fills them in for you.

## What you will see

A narrow bar at the top of the page on applications your organisation has set this up for.
Depending on how it is configured, it either signs you in straight away, or offers a button
so you decide.

Everywhere else it does nothing at all, and there is no way for you to tell it is installed.

## What it does not do

**It does not watch where you browse.** The extension holds a list of the applications your
organisation configured, and checks each page against that list inside your own browser. On
any other site it sends nothing anywhere — not a request, not a record, nothing. The list
itself is fetched on a timer that looks identical whatever you are doing.

**It does not need your password.** You sign in once with your normal work account. The
application passwords are held by your organisation's server and you never have to know
them.

**It does not interfere with your password manager.** It deliberately never puts anything
in or next to a login field, because that space already has enough competing for it. If a
site offers a passkey, the extension stands back and offers only a button, because a passkey
is better than what it does.

## What your organisation can see

That you used a stored credential, when, for which application, and whether the sign-in
worked. **Not** that you visited a page — opening an application without signing in leaves
no record anywhere.

The [details of what is recorded](../reference/data-protection.md) are written down, and in
many places your works council will have been involved in agreeing them.

## If something goes wrong

The bar will say what happened. Common ones:

- *"The sign-in was refused."* The stored password is probably out of date. Your
  administrator has already been told; you do not need to report it.
- *"This page has changed and could not be filled in."* The application was updated. Also
  already reported.
- *"No sign-in form was recognised."* Sign in by hand this time.

Nothing here stops you signing in yourself. The extension is a convenience, not a gate.
