// Locator bundles: several independent ways to find the same element.
//
// Comparable tools record one CSS selector per field. That selector breaks the first time
// the application is rebuilt, and it breaks abruptly. Here every element is described
// several ways in descending order of durability, tried in turn, and which rank succeeded
// is reported — so a profile degrades and announces itself instead of failing.
//
// See ADR 0008.

/** Rank order. Lower is more durable. */
export const RANKS = {
  AUTOCOMPLETE: 1,
  ID_OR_NAME: 2,
  TEST_ATTRIBUTE: 3,
  ARIA: 4,
  LABEL_TEXT: 5,
  STRUCTURAL: 6,
};

/**
 * Patterns that mark a generated identifier.
 *
 * A framework-generated id looks stable in a snapshot and changes on the next build. It
 * is recorded, so the bundle still has it, but demoted below things that survive.
 */
const GENERATED_ID = [
  /^:r[0-9a-z]+:$/i,            // React useId
  /^ember\d+$/i,
  /^mui-\d+$/i,
  /^[0-9a-f]{8}-[0-9a-f]{4}-/i, // a GUID
  /^[0-9a-f]{16,}$/i,           // a long hex blob
  /^[A-Za-z0-9+/]{20,}={0,2}$/, // something base64-shaped
  /\d{6,}/,                     // a long run of digits
];

/** Reports whether an identifier looks generated rather than written by a person. */
export function looksGenerated(value) {
  if (!value) return true;
  return GENERATED_ID.some((pattern) => pattern.test(value));
}

/** Builds the bundle describing an element. */
export function describe(element, root = document) {
  const locators = [];

  const autocomplete = element.getAttribute?.("autocomplete");
  if (autocomplete && autocomplete !== "off") {
    locators.push({ rank: RANKS.AUTOCOMPLETE, kind: "autocomplete", value: autocomplete, tag: element.tagName });
  }

  for (const attribute of ["id", "name"]) {
    const value = element.getAttribute?.(attribute);
    if (value && !looksGenerated(value)) {
      locators.push({ rank: RANKS.ID_OR_NAME, kind: attribute, value });
    } else if (value) {
      // Kept, but ranked last: better than nothing when everything else has changed.
      locators.push({ rank: RANKS.STRUCTURAL, kind: attribute, value, unstable: true });
    }
  }

  for (const attribute of ["data-testid", "data-test", "data-qa", "data-cy"]) {
    const value = element.getAttribute?.(attribute);
    if (value) locators.push({ rank: RANKS.TEST_ATTRIBUTE, kind: attribute, value });
  }

  const ariaLabel = element.getAttribute?.("aria-label");
  if (ariaLabel) {
    locators.push({ rank: RANKS.ARIA, kind: "aria-label", value: ariaLabel, role: element.getAttribute("role") });
  }

  const label = labelTextFor(element, root);
  if (label) {
    locators.push({ rank: RANKS.LABEL_TEXT, kind: "label", value: label, type: element.type ?? "" });
  }

  const path = structuralPath(element);
  if (path) locators.push({ rank: RANKS.STRUCTURAL, kind: "path", value: path });

  locators.sort((a, b) => a.rank - b.rank);
  return locators;
}

/**
 * Resolves a bundle, returning the element and the rank that found it.
 *
 * A locator matching more than one visible element is treated as no match. Guessing
 * between two candidates is how a password ends up in the wrong field.
 */
export function resolve(bundle, root = document) {
  for (const locator of bundle ?? []) {
    const matches = candidatesFor(locator, root).filter(isVisible);
    if (matches.length === 1) {
      return { element: matches[0], rank: locator.rank, locator };
    }
  }
  return { element: null, rank: null, locator: null };
}

function candidatesFor(locator, root) {
  const all = (selector) => {
    try {
      return [...queryDeep(root, selector)];
    } catch {
      return [];
    }
  };

  switch (locator.kind) {
    case "autocomplete":
      return all(`input[autocomplete~="${cssEscape(locator.value)}"]`);
    case "id":
      return all(`#${cssEscape(locator.value)}`);
    case "name":
      return all(`[name="${cssEscape(locator.value)}"]`);
    case "data-testid":
    case "data-test":
    case "data-qa":
    case "data-cy":
      return all(`[${locator.kind}="${cssEscape(locator.value)}"]`);
    case "aria-label":
      return all(`[aria-label="${cssEscape(locator.value)}"]`);
    case "label":
      return byLabelText(root, locator.value);
    case "path":
      return all(locator.value);
    default:
      return [];
  }
}

/**
 * Queries through open shadow roots as well as the light DOM.
 *
 * Components hide their form fields inside shadow roots routinely, and a plain
 * querySelectorAll simply does not see them. Closed roots stay unreachable, which is one
 * of the cases the learning mode exists for.
 */
export function* queryDeep(root, selector) {
  const scope = root.shadowRoot ?? root;
  yield* scope.querySelectorAll?.(selector) ?? [];

  const walker = (scope.querySelectorAll?.("*") ?? []);
  for (const element of walker) {
    if (element.shadowRoot) yield* queryDeep(element.shadowRoot, selector);
  }
}

function byLabelText(root, text) {
  const wanted = normalise(text);
  const found = [];

  for (const label of queryDeep(root, "label")) {
    if (normalise(label.textContent) !== wanted) continue;
    const control = label.control ?? (label.htmlFor ? root.getElementById?.(label.htmlFor) : null);
    if (control) found.push(control);
  }
  return found;
}

/** Reads the visible label for a control, however it is associated. */
export function labelTextFor(element, root = document) {
  const id = element.getAttribute?.("id");
  if (id) {
    for (const label of queryDeep(root, `label[for="${cssEscape(id)}"]`)) {
      const text = normalise(label.textContent);
      if (text) return text;
    }
  }

  const wrapping = element.closest?.("label");
  if (wrapping) {
    const text = normalise(wrapping.textContent);
    if (text) return text;
  }

  const labelledBy = element.getAttribute?.("aria-labelledby");
  if (labelledBy && root.getElementById) {
    const text = normalise(root.getElementById(labelledBy)?.textContent);
    if (text) return text;
  }

  return "";
}

/** A last-resort path relative to the nearest form or landmark. */
function structuralPath(element) {
  const parts = [];
  let node = element;

  while (node && node.nodeType === 1 && parts.length < 8) {
    if (node.tagName === "FORM" || node.tagName === "BODY") {
      parts.unshift(node.tagName.toLowerCase());
      break;
    }
    const parent = node.parentElement;
    if (!parent) break;

    const siblings = [...parent.children].filter((c) => c.tagName === node.tagName);
    const index = siblings.indexOf(node) + 1;
    parts.unshift(siblings.length > 1 ? `${node.tagName.toLowerCase()}:nth-of-type(${index})` : node.tagName.toLowerCase());
    node = parent;
  }

  return parts.length > 0 ? parts.join(" > ") : "";
}

/**
 * Reports whether an element is actually on the page and usable.
 *
 * Hidden fields matter twice over: they are not what a person would fill, and some are
 * honeypots whose whole purpose is to catch something that fills everything.
 */
export function isVisible(element) {
  if (!element || element.nodeType !== 1) return false;
  if (element.disabled || element.readOnly) return false;
  if (element.type === "hidden") return false;

  const style = element.ownerDocument?.defaultView?.getComputedStyle?.(element);
  if (style) {
    if (style.display === "none" || style.visibility === "hidden" || style.visibility === "collapse") return false;
    if (Number(style.opacity) === 0) return false;
  }

  const box = element.getBoundingClientRect?.();
  if (box && (box.width === 0 || box.height === 0)) return false;

  return true;
}

function normalise(text) {
  return String(text ?? "").replace(/\s+/g, " ").trim().toLowerCase();
}

function cssEscape(value) {
  if (globalThis.CSS?.escape) return CSS.escape(value);
  return String(value).replace(/["\\]/g, "\\$&");
}
