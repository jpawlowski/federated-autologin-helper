# Flow schema

A sign-in profile describes how to sign in to one application: a sequence of steps, each
locating elements through a bundle of alternatives.

**It is data, never code.** Nothing a server sends is executed. An expression language would
be more flexible and would also be remotely hosted code — forbidden by extension store
policy, and it would let a compromised server run anything in the browser. A validator
refuses anything script-shaped anywhere in a step, and refuses an unrecognised operation
rather than skipping it, because skipping would fill some fields and submit anyway.

## Shape

```json
{
  "steps": [
    { "await": { "locator": [...], "timeout_ms": 8000, "stable_frames": 2 } },
    { "fill": { "role": "username", "locator": [...] } },
    { "commit": { "locator": [...], "strategy": "click", "mode": "auto" } },
    { "await_transition": { "any_of": ["url_change"] } },
    { "fill": { "role": "password", "locator": [...], "input_strategy": "synthetic_keys" } },
    { "commit": { "strategy": "request_submit", "mode": "manual" } },
    { "assert_success": { "absent": ["input[type=\"password\"]"] } }
  ]
}
```

## Steps

### `await`

Waits for an element to appear, settle and become usable. Not merely present: a single-page
application often renders a field and then moves it, and filling mid-animation loses the
value. `stable_frames` is how many frames its position must hold.

### `fill`

| Field | Meaning |
|---|---|
| `role` | `username`, `password` or `totp`. |
| `locator` | The bundle, in descending durability. |
| `input_strategy` | Highest escalation level allowed. Default `synthetic_keys`. |
| `split_across_inputs` | For a code across several single-character fields. |
| `locators` | One bundle per field when split. |
| `needs_focus` | Focus before filling. Off by default, since focusing opens password manager dropdowns. |

### `commit`

| Field | Meaning |
|---|---|
| `strategy` | `click`, `request_submit` or `enter_key`. |
| `mode` | `auto`, `auto_if_enabled` or `manual`. |
| `wait_for_enabled_ms` | How long to wait for a disabled button. |
| `dwell_ms` | Minimum pause before submitting. |

`mode` is per step, so "continue automatically but let me press the final button myself" is
expressible. A `manual` step is a pause rather than an ending: the flow waits for the real
click and carries on.

`form.submit()` is deliberately absent. It bypasses validation and every submit handler,
which breaks precisely the applications this exists for.

### `await_transition`

Waits for the page to move on: `url_change`, `locator_appears`, `locator_disappears`. A
single-page application transitions without a navigation, so waiting for a load would hang.

### `keypad`

For applications rendering an on-screen number pad instead of a field. `map` associates each
digit with a locator bundle, and the digits are clicked in turn. The recorder captures
exactly this click sequence, which is what makes it supportable at all.

### `assert_success`

Checks the sign-in actually worked, by URL or by the absence of an element.

**Without it a wrong password and a changed form look identical**, and FALH would keep
submitting a stale credential until the account behind it locks.

## Locator bundles

Several independent ways to find one element, tried in order:

| Rank | Kind | Why here |
|---|---|---|
| 1 | `autocomplete` | Standardised, and survives redesigns. |
| 2 | `id` / `name` | Stable when written by a person; demoted when generated. |
| 3 | `data-testid` and friends | Deliberately stable, where present. |
| 4 | ARIA role and label | Tied to meaning rather than markup. |
| 5 | Visible label text | Changes with wording, not structure. |
| 6 | Structural path | Last resort. |

The first resolving to **exactly one visible element** wins. More than one counts as no
match: guessing between two candidates is how a password reaches the wrong field.

Which rank succeeded is reported, so a profile relying increasingly on lower ranks shows up
as drift before it becomes an outage.

Generated identifiers — `:r7:`, `mui-4821`, `ember1234`, a GUID — are recorded but demoted:
they look stable in a snapshot and change on the next build.

## Input escalation

| Level | Technique | Defeats | Costs |
|---|---|---|---|
| `native_setter` | Native value setter plus events | Framework value tracking | Nothing; invisible to password managers |
| `synthetic_keys` | Full key sequence per character | Keystroke listeners, read-only-until-focus, timing checks | Opens password manager dropdowns |
| `cdp_input` | Genuine events via the debugger | `event.isTrusted` checks | Chrome only, visible banner, excluded from store builds |

Each level is verified after filling and escalates only when a defence is demonstrably in
play, because the higher levels give up what the lower ones have.

An application checking `isTrusted` on every event cannot be driven from a content script at
all. In Chrome that leaves the debugger path with its visible banner; in Firefox there is no
equivalent. FALH then fills what it can and leaves the last click to the person, which keeps
most of the benefit.

## Approval

Immediate sign-in requires an **approved** profile. Detection alone may only ever offer a
button — nothing has reviewed which form it found, and the policy downgrades the mode
accordingly.
