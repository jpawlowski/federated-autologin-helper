# Login profiles and the learning mode

A profile describes how to sign in to one application. Many applications need none at all:
detection handles a password field, the text field before it, and a one-time-code field
without help.

What a profile adds is **immediate sign-in**. Without one, the banner may only ever offer a
button, because nothing has reviewed which form was found.

## When you need one

- Detection finds nothing. Some applications hide their fields inside closed shadow roots,
  which nothing can reach from outside.
- The sign-in spans several screens in an order detection cannot infer.
- The application resists being filled and needs a higher input level.
- You want immediate sign-in rather than a button.

The administration interface flags applications where detection failed, so you find out
without waiting for somebody to raise a ticket.

## Learning one

1. Open **Login profiles → Learn a profile** and give the host.
2. Open the application in the same browser. The extension shows a recorder bar instead of
   the usual one.
3. **Sign in by hand**, normally.
4. Assign a role to each field in the recorder bar — user name, password, one-time code.
   Roles are suggested, never guessed silently: a wrong guess puts a password into whatever
   field it landed on.
5. Submit. The draft appears in the interface for review.

### Nothing you type is recorded

You are signing in with a real credential, and capturing it would create a second copy of the
vault in a table nobody thinks of as one.

The recorder notes *that* a field was filled and in what order, never *with what*. Password
fields are excluded explicitly, the server refuses a recording carrying values anyway, and a
test proves neither the password nor the user name reaches the profile. Both are needed:
intent alone stops being true the moment somebody edits the recorder.

## Why it does not break on the next release

A profile does not store one selector per field. Each element is described several
independent ways in descending durability — the `autocomplete` attribute, then a stable
identifier, then a test attribute, then ARIA, then the visible label, then the position.

At sign-in time they are tried in order. When the top one stops matching, the next takes over
and the sign-in still works — and which rank succeeded is reported, so the interface can warn
that a profile is **drifting** before it becomes an outage.

Generated identifiers like `:r7:` or `mui-4821` are recorded but demoted: they look stable in
a snapshot and change on the next build.

## The dry run

Before approving, run it. The profile is executed up to but not including the submit, and
reports which locator found each element.

Worth doing every time. It is the difference between finding out now and finding out when
somebody cannot sign in.

## Approving

Approval is what allows immediate sign-in. Until then the profile can be used, but only
behind a button.

Every version is kept, so a change that turns out badly can be rolled back.

## Sign-in modes

| Mode | Behaviour |
|---|---|
| `forced_immediate` | Signs in without asking. Users cannot turn it off. |
| `default_immediate` | Signs in, but users may switch to a button. |
| `default_confirm` | Offers a button; users may switch to immediate. **The default.** |
| `forced_confirm` | Always a button. Users cannot change it. |
| `disabled` | Does nothing here. |

`forced_confirm` is for applications where automatic sign-in does not work reliably, or where
somebody decided the last step should be a person's.

Whatever the mode, **immediate never applies without an approved profile**.

## Applications that resist

Some deliberately make themselves hard to fill. FALH escalates through three levels,
verifying after each and going higher only where a defence is demonstrably in play.

The honest limit: an application checking `event.isTrusted` on every event cannot be driven
from a content script at all. Chrome can produce genuine events through the debugger
interface, but that shows a visible banner and is excluded from store builds; Firefox has no
equivalent.

For those, FALH fills the fields and leaves the last click to the person. Most of the benefit
survives — nobody has to know or type the password.
