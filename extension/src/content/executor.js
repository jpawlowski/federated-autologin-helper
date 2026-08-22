// The executor: one instruction at a time, no state, no decisions.
//
// It is re-injected after every navigation, which is exactly why it must not hold
// anything. Multi-page sign-in flows are the common case in the applications FALH exists
// for, and a state machine living in the page would be destroyed halfway through each
// one. The background keeps the state; this side only carries out primitives.

import { resolve, isVisible, queryDeep } from "./locator.js";
import { fill, fillSplit, fillEditable, useKeypad, wipe, LEVELS } from "./input.js";
import { detect, detectOneTimeCodeStep } from "./detect.js";

/** Which locator rank each step resolved with, reported back as telemetry. */
const ranksUsed = [];

export function collectedRanks() {
  return ranksUsed.splice(0, ranksUsed.length);
}

/** Runs one instruction. */
export async function execute(instruction) {
  switch (instruction.op) {
    case "detect":
      return doDetect();
    case "await":
      return doAwait(instruction);
    case "fill":
      return doFill(instruction);
    case "commit":
      return doCommit(instruction);
    case "await_transition":
      return doAwaitTransition(instruction);
    case "keypad":
      return doKeypad(instruction);
    case "assert_success":
      return doAssertSuccess(instruction);
    default:
      return { ok: false, error: `unknown instruction ${instruction.op}` };
  }
}

/**
 * Looks for a sign-in form and reports what it found.
 *
 * Also reports whether the fields are empty. A form somebody has already started filling
 * is left alone: overwriting what a person typed is worse than doing nothing.
 */
function doDetect() {
  const found = detect() ?? detectOneTimeCodeStep();
  if (!found) return { ok: false, reason: "form_not_found" };

  const empty = fieldsAreEmpty(found.elements);
  const passkey = passkeyConditionalUIActive();

  return {
    ok: true,
    kind: found.kind,
    empty,
    passkeyAvailable: passkey,
    has: {
      username: Boolean(found.elements.username),
      password: Boolean(found.elements.password),
      totp: Boolean(found.elements.totp),
      submit: Boolean(found.elements.submit),
    },
    fields: found.fields,
    submit: found.submit,
  };
}

function fieldsAreEmpty(elements) {
  for (const element of [elements.username, elements.password]) {
    if (element && element.value !== "") return false;
  }
  return true;
}

/**
 * Reports whether the page has asked for a passkey.
 *
 * The `webauthn` token in autocomplete means a conditional-UI request is in flight. FALH
 * stands back in that case: a passkey is better than what FALH does, and competing for
 * the field would break it.
 */
function passkeyConditionalUIActive() {
  for (const input of queryDeep(document, "input[autocomplete]")) {
    if ((input.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).includes("webauthn")) {
      return true;
    }
  }
  return false;
}

/** Waits for an element to appear, settle and become usable. */
async function doAwait({ locator, timeoutMs = 8000, stableFrames = 2 }) {
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    const { element, rank } = resolve(locator);
    if (element && isVisible(element) && !element.disabled) {
      // Settled, not merely present. A single-page application often renders a field
      // and then moves it, and filling mid-animation loses the value.
      if (await isStable(element, stableFrames)) {
        if (rank) ranksUsed.push({ rank, ok: true });
        return { ok: true, rank };
      }
    }
    await nextFrame();
  }

  return { ok: false, reason: "locator_failed" };
}

async function isStable(element, frames) {
  let previous = element.getBoundingClientRect();
  for (let i = 0; i < frames; i++) {
    await nextFrame();
    const current = element.getBoundingClientRect();
    if (current.width !== previous.width || current.height !== previous.height ||
        current.top !== previous.top || current.left !== previous.left) {
      return false;
    }
    previous = current;
  }
  return true;
}

/**
 * Fills a field.
 *
 * The value arrives as a byte array, is used, and is overwritten immediately. What
 * survives is the string the assignment had to create — unavoidable in JavaScript, and
 * stated plainly rather than glossed over.
 */
async function doFill({ locator, value, split, maxLevel, needsFocus }) {
  const bytes = Uint8Array.from(value);

  try {
    if (split) {
      const elements = split.map((bundle) => resolve(bundle).element).filter(Boolean);
      if (elements.length < bytes.length) return { ok: false, reason: "locator_failed" };
      const result = await fillSplit(elements, bytes, { maxLevel, needsFocus });
      return { ok: result.ok, reason: result.ok ? undefined : "locator_failed", level: result.level };
    }

    const { element, rank } = resolve(locator);
    if (!element) return { ok: false, reason: "locator_failed" };
    if (rank) ranksUsed.push({ rank, ok: true });

    if (element.isContentEditable) {
      const result = await fillEditable(element, bytes);
      return { ok: result.ok, level: result.level, rank };
    }

    const result = await fill(element, bytes, { maxLevel, needsFocus });
    return {
      ok: result.ok,
      reason: result.ok ? undefined : "locator_failed",
      level: result.level,
      escalated: result.attempts.length > 1,
      rank,
    };
  } finally {
    wipe(bytes);
  }
}

/**
 * Presses the button, or reports that the person must.
 *
 * `form.submit()` is never used: it bypasses validation and every submit handler, which
 * breaks precisely the single-page applications this has to work with.
 */
async function doCommit({ locator, strategy = "click", mode = "auto", waitForEnabledMs = 5000, dwellMs = 400 }) {
  const { element, rank } = resolve(locator ?? []);

  if (mode === "manual") {
    if (!element) return { ok: true, handedOver: true };
    // Wait for the person, then carry on with the rest of the flow. A manual step is a
    // pause, not an ending.
    await waitForClick(element);
    return { ok: true, handedOver: false, clickedByUser: true };
  }

  if (element && element.disabled) {
    const enabled = await waitUntilEnabled(element, waitForEnabledMs);
    if (!enabled) {
      // Clicking a disabled button does nothing and hides the real problem. Handing
      // over says what actually happened.
      if (mode === "auto_if_enabled") return { ok: true, handedOver: true };
      return { ok: false, reason: "timeout" };
    }
  }

  // A form filled in three milliseconds is itself a signal some applications act on.
  await pause(dwellMs);

  if (rank) ranksUsed.push({ rank, ok: true });

  switch (strategy) {
    case "click":
      if (!element) return { ok: false, reason: "locator_failed" };
      element.click();
      return { ok: true };

    case "request_submit": {
      const form = element?.closest?.("form") ?? document.querySelector("form");
      if (!form) return { ok: false, reason: "locator_failed" };
      // requestSubmit runs validation and fires the submit event; submit() does neither.
      form.requestSubmit?.(element instanceof HTMLButtonElement ? element : undefined);
      return { ok: true };
    }

    case "enter_key": {
      const target = element ?? document.activeElement;
      if (!target) return { ok: false, reason: "locator_failed" };
      for (const type of ["keydown", "keypress", "keyup"]) {
        target.dispatchEvent(new KeyboardEvent(type, { key: "Enter", code: "Enter", keyCode: 13, bubbles: true }));
      }
      return { ok: true };
    }

    default:
      return { ok: false, error: `unknown strategy ${strategy}` };
  }
}

function waitForClick(element) {
  return new Promise((resolve) => {
    element.addEventListener("click", () => resolve(), { once: true });
  });
}

async function waitUntilEnabled(element, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!element.disabled) return true;
    await nextFrame();
  }
  return false;
}

/**
 * Waits for the page to move on.
 *
 * Single-page applications transition without a navigation, so waiting for a load would
 * hang forever. Any of the named signals counts.
 */
async function doAwaitTransition({ anyOf = ["locator_appears", "locator_disappears"], locator, timeoutMs = 10000 }) {
  const startUrl = location.href;
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (anyOf.includes("url_change") && location.href !== startUrl) return { ok: true, via: "url_change" };

    if (locator) {
      const { element } = resolve(locator);
      if (anyOf.includes("locator_appears") && element) return { ok: true, via: "locator_appears" };
      if (anyOf.includes("locator_disappears") && !element) return { ok: true, via: "locator_disappears" };
    }
    await pause(100);
  }
  return { ok: false, reason: "timeout" };
}

/** Clicks an on-screen keypad, digit by digit. */
async function doKeypad({ map, value }) {
  const bytes = Uint8Array.from(value);
  try {
    return await useKeypad(map, bytes, (bundle) => resolve(bundle));
  } finally {
    wipe(bytes);
  }
}

/**
 * Checks whether the sign-in actually worked.
 *
 * Without this a wrong password and a changed form look identical, and FALH would keep
 * submitting a stale credential until the account behind it locks.
 */
async function doAssertSuccess({ urlMatches, absent = [], timeoutMs = 10000 }) {
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (urlMatches && new RegExp(urlMatches).test(location.href)) return { ok: true };

    if (absent.length > 0) {
      const stillThere = absent.some((selector) => {
        try {
          return [...queryDeep(document, selector)].some(isVisible);
        } catch {
          return false;
        }
      });
      if (!stillThere) return { ok: true };
    }
    await pause(200);
  }

  // Still on the sign-in form after all that. The most likely explanation by far is that
  // the stored password is wrong, and saying so lets the server pause the credential
  // instead of retrying into a lockout.
  return { ok: false, reason: "bad_credentials" };
}

function nextFrame() {
  return new Promise((resolve) => requestAnimationFrame(() => resolve()));
}

function pause(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export { LEVELS };
