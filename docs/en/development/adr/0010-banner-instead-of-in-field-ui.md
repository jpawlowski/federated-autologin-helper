# 0010 — Banner instead of in-field UI

- **Status:** accepted
- **Date:** 2026-08-22

## Context

Password managers, the browser's own autofill bar and passkey conditional UI all compete
for the space in and around login fields. They already interfere with each other.

## Decision

**FALH never renders anything in, on, or over an input field.** Interaction happens in a
top banner inside a closed shadow root with a full CSS reset.

Supporting rules:

- Fields are filled **without** calling `focus()` — focus is precisely what triggers
  password manager dropdowns. A per-profile `needs_focus` flag exists for applications
  that require it.
- Values are set through the native `HTMLInputElement.value` setter, then `input` and
  `change` are dispatched. Synthetic keystrokes are not the default.
- `blur()` afterwards, so no foreign dropdown is left open.
- If a field carries `autocomplete="… webauthn"`, a passkey conditional UI request is
  active and FALH offers only the banner button — the passkey must stay usable.
- No script is injected into the MAIN world.

## Consequences

- FALH coexists with password managers instead of competing with them.
- The extension gains UI it was originally not meant to have. Confined to the banner plus
  a small options page.
- Escalation levels L2 and L3 need focus and keystrokes, which conflicts with this rule.
  Resolved by escalating only where a defence is demonstrably in play, then cleaning up
  with `blur()` and `Escape`. The conflict is real and is documented, not hidden.

## Alternatives considered

**An icon inside the field, like a password manager.** Familiar to users, and the single
most reliable way to collide with every other tool in that space.
