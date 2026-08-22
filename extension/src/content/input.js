// Filling a field, and escalating when an application resists.
//
// Three levels, tried in order, with the result verified after each. Escalation happens
// only where a defence is demonstrably in play, because the higher levels give up
// properties the lower ones have: L1 touches nothing a password manager reacts to, L2
// does, and L3 is visible to the person using the browser.
//
// The honest limit: a page that checks event.isTrusted cannot be driven from a content
// script at all. That property is read-only, and the isolated world has its own
// prototypes, so patching the page's Event is not possible either. Only the debugger
// interface produces genuine events, and it is Chrome-only and shows a banner.

export const LEVELS = {
  NATIVE_SETTER: "native_setter",
  SYNTHETIC_KEYS: "synthetic_keys",
  CDP_INPUT: "cdp_input",
};

const ORDER = [LEVELS.NATIVE_SETTER, LEVELS.SYNTHETIC_KEYS, LEVELS.CDP_INPUT];

/**
 * The native value setter, captured once.
 *
 * Assigning to element.value directly does not update React's internal value tracker, so
 * the change event it dispatches is deduplicated away and the framework never sees the
 * input. Going through the prototype setter updates the tracker, which is why this
 * indirection exists at all.
 */
const nativeSetters = {
  input: Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set,
  textarea: Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")?.set,
};

function setNative(element, value) {
  const setter = element instanceof HTMLTextAreaElement ? nativeSetters.textarea : nativeSetters.input;
  if (setter) setter.call(element, value);
  else element.value = value;
}

/**
 * Fills a field, escalating until it holds and the form accepts it.
 *
 * `secret` is a byte array rather than a string wherever it can be. JavaScript strings
 * are immutable and cannot be wiped; keeping the value as bytes until the last moment
 * narrows the window in which a copy exists, though it cannot close it.
 */
export async function fill(element, secretBytes, options = {}) {
  const {
    maxLevel = LEVELS.SYNTHETIC_KEYS,
    needsFocus = false,
    typingDelayMs = 25,
    cdp = null,
  } = options;

  const limit = ORDER.indexOf(maxLevel);
  const attempts = [];

  for (let i = 0; i <= limit; i++) {
    const level = ORDER[i];
    if (level === LEVELS.CDP_INPUT && !cdp) break;

    await apply(level, element, secretBytes, { needsFocus, typingDelayMs, cdp });

    const held = verify(element, secretBytes);
    attempts.push({ level, ok: held });
    if (held) return { ok: true, level, attempts };
  }

  return { ok: false, level: null, attempts };
}

async function apply(level, element, secretBytes, { needsFocus, typingDelayMs, cdp }) {
  const value = decode(secretBytes);

  switch (level) {
    case LEVELS.NATIVE_SETTER:
      // No focus. Focusing is precisely what opens a password manager's dropdown, and
      // this level exists to be invisible to them.
      if (needsFocus) element.focus?.();
      setNative(element, value);
      element.dispatchEvent(new Event("input", { bubbles: true }));
      element.dispatchEvent(new Event("change", { bubbles: true }));
      break;

    case LEVELS.SYNTHETIC_KEYS:
      await typeCharacterByCharacter(element, value, typingDelayMs);
      break;

    case LEVELS.CDP_INPUT:
      await cdp.insertText(value);
      break;
  }

  // Whatever level ran, leave nothing focused: a dropdown left open sits over the next
  // field and blocks it.
  element.blur?.();
}

/**
 * A full key sequence per character.
 *
 * This is what convinces fields that watch for typing, buttons that only enable after a
 * keystroke, and fields that stay read-only until a real interaction. The jitter is not
 * decoration: a form filled in three milliseconds is itself a signal some applications
 * act on.
 */
async function typeCharacterByCharacter(element, value, delayMs) {
  element.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true }));
  element.dispatchEvent(new MouseEvent("mousedown", { bubbles: true }));
  element.focus?.();
  element.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));

  setNative(element, "");

  for (const character of value) {
    const init = { key: character, bubbles: true, cancelable: true };
    element.dispatchEvent(new KeyboardEvent("keydown", init));
    element.dispatchEvent(new InputEvent("beforeinput", { data: character, inputType: "insertText", bubbles: true, cancelable: true }));

    setNative(element, element.value + character);
    element.dispatchEvent(new InputEvent("input", { data: character, inputType: "insertText", bubbles: true }));
    element.dispatchEvent(new KeyboardEvent("keyup", init));

    await pause(delayMs + Math.random() * delayMs);
  }

  element.dispatchEvent(new Event("change", { bubbles: true }));
}

/** Reports whether the value actually took. */
function verify(element, secretBytes) {
  return element.value === decode(secretBytes);
}

/**
 * Distributes a one-time code across several single-character fields.
 *
 * Common enough that treating it as an edge case would leave a great many applications
 * unusable. Each field gets its own events, because these are usually wired to advance
 * focus on input.
 */
export async function fillSplit(elements, codeBytes, options = {}) {
  const code = decode(codeBytes);
  if (elements.length < code.length) return { ok: false, level: null, attempts: [] };

  for (let i = 0; i < code.length; i++) {
    const result = await fill(elements[i], encode(code[i]), options);
    if (!result.ok) return result;
  }
  return { ok: true, level: LEVELS.NATIVE_SETTER, attempts: [] };
}

/** Fills a contenteditable region, which has no value property at all. */
export async function fillEditable(element, secretBytes) {
  const value = decode(secretBytes);

  element.focus?.();
  element.dispatchEvent(new InputEvent("beforeinput", { data: value, inputType: "insertText", bubbles: true, cancelable: true }));
  element.textContent = value;
  element.dispatchEvent(new InputEvent("input", { data: value, inputType: "insertText", bubbles: true }));
  element.blur?.();

  return { ok: element.textContent === value, level: LEVELS.NATIVE_SETTER, attempts: [] };
}

/**
 * Clicks a digit-by-digit on-screen keypad.
 *
 * Some applications, banking ones especially, render a keypad instead of a field. The
 * recorder captures exactly this click sequence, which is what makes it supportable at
 * all.
 */
export async function useKeypad(keypadMap, codeBytes, resolveKey) {
  const code = decode(codeBytes);

  for (const character of code) {
    const bundle = keypadMap[character];
    if (!bundle) return { ok: false, reason: `no key mapped for ${character}` };

    const { element } = resolveKey(bundle);
    if (!element) return { ok: false, reason: `the key for ${character} was not found` };

    element.click();
    await pause(40 + Math.random() * 60);
  }
  return { ok: true };
}

const decoder = new TextDecoder();
const encoder = new TextEncoder();

function decode(bytes) {
  return bytes instanceof Uint8Array ? decoder.decode(bytes) : String(bytes);
}

function encode(value) {
  return encoder.encode(value);
}

/**
 * Overwrites a byte array once it is no longer needed.
 *
 * This is why secrets travel as bytes at all. It does not reach the string the value had
 * to become to be assigned, which survives until garbage collection — stated plainly in
 * SECURITY.md rather than glossed over.
 */
export function wipe(bytes) {
  if (bytes instanceof Uint8Array) bytes.fill(0);
}

function pause(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
