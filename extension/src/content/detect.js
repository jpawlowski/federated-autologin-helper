// Heuristic detection of a sign-in form.
//
// Most applications need no profile at all: a password field, the text field before it,
// and sometimes a one-time-code field are enough. What matters as much as finding them is
// refusing to act where acting would do damage — a registration form, a change-password
// dialog, a search box, a honeypot.

import { queryDeep, isVisible, describe, labelTextFor } from "./locator.js";

/** Words that suggest a field is for signing in. Both languages FALH ships in. */
const USERNAME_WORDS = [
  "user", "username", "login", "logon", "signin", "account", "email", "e-mail", "mail",
  "benutzer", "benutzername", "anmeld", "kennung", "konto", "nutzer",
];

/** Words that mark a form as being about creating or changing, not signing in. */
const REGISTRATION_WORDS = [
  "register", "registration", "sign up", "signup", "create account", "new password",
  "confirm password", "repeat password", "current password", "change password",
  "registrieren", "neues passwort", "passwort wiederholen", "passwort ändern", "bestätigen",
];

/**
 * Finds the sign-in form on a page.
 *
 * Returns null when there is nothing to act on, which is the common and correct outcome.
 */
export function detect(root = document) {
  const passwords = [...queryDeep(root, 'input[type="password"]')].filter(isVisible);
  if (passwords.length === 0) return detectUsernameOnlyStep(root);

  // Two visible password fields is a registration or change-password form, near enough
  // always. Filling one would put a live credential into a field that is about to
  // overwrite it.
  if (passwords.length > 1) return null;

  const password = passwords[0];
  if (isNewPassword(password)) return null;

  const container = formContainerOf(password);
  if (looksLikeRegistration(container)) return null;

  const username = findUsername(container, password, root);
  const totp = findOneTimeCode(container, root);
  const submit = findSubmit(container, root);

  return {
    kind: "single-step",
    container,
    fields: {
      username: username ? describe(username, root) : null,
      password: describe(password, root),
      totp: totp ? describeOneTimeCode(totp, root) : null,
    },
    submit: submit ? describe(submit, root) : null,
    elements: { username, password, totp, submit },
  };
}

/**
 * Recognises the first step of a username-first flow: a text field and a continue button,
 * with the password on a later screen.
 */
function detectUsernameOnlyStep(root) {
  const candidates = [...queryDeep(root, "input")].filter(
    (input) => isVisible(input) && isTextual(input) && !isSearch(input),
  );
  if (candidates.length !== 1) return null;

  const field = candidates[0];
  if (!scoresAsUsername(field, root)) return null;

  const container = formContainerOf(field);
  if (looksLikeRegistration(container)) return null;

  const submit = findSubmit(container, root);
  if (!submit) return null;

  return {
    kind: "username-first",
    container,
    fields: { username: describe(field, root), password: null, totp: null },
    submit: describe(submit, root),
    elements: { username: field, password: null, totp: null, submit },
  };
}

/** Recognises a one-time-code screen shown after the password. */
export function detectOneTimeCodeStep(root = document) {
  const totp = findOneTimeCode(root, root);
  if (!totp) return null;

  const container = formContainerOf(totp.fields?.[0] ?? totp.field);
  const submit = findSubmit(container, root);

  return {
    kind: "totp-step",
    container,
    fields: { username: null, password: null, totp: describeOneTimeCode(totp, root) },
    submit: submit ? describe(submit, root) : null,
    elements: { username: null, password: null, totp, submit },
  };
}

function isNewPassword(field) {
  const autocomplete = (field.getAttribute("autocomplete") ?? "").toLowerCase();
  return autocomplete.includes("new-password");
}

function looksLikeRegistration(container) {
  if (!container) return false;
  const text = (container.textContent ?? "").toLowerCase();
  return REGISTRATION_WORDS.some((word) => text.includes(word));
}

function formContainerOf(element) {
  return element?.closest?.("form") ?? element?.parentElement ?? null;
}

function findUsername(container, password, root) {
  const scope = container ?? root;
  const candidates = [...queryDeep(scope, "input")].filter(
    (input) => isVisible(input) && isTextual(input) && !isSearch(input),
  );
  if (candidates.length === 0) return null;

  // autocomplete is standardised and by far the strongest signal available.
  const declared = candidates.find((input) =>
    (input.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).includes("username"),
  );
  if (declared) return declared;

  const scored = candidates
    .map((input) => ({ input, score: usernameScore(input, root) }))
    .filter((c) => c.score > 0)
    .sort((a, b) => b.score - a.score);
  if (scored.length > 0) return scored[0].input;

  // Fall back to position: the last textual field before the password is what a person
  // would have filled.
  const ordered = [...queryDeep(root, "input")].filter(isVisible);
  const passwordIndex = ordered.indexOf(password);
  for (let i = passwordIndex - 1; i >= 0; i--) {
    if (isTextual(ordered[i]) && !isSearch(ordered[i])) return ordered[i];
  }
  return null;
}

function scoresAsUsername(field, root) {
  return usernameScore(field, root) > 0;
}

function usernameScore(input, root) {
  const haystack = [
    input.getAttribute("name"),
    input.getAttribute("id"),
    input.getAttribute("placeholder"),
    input.getAttribute("aria-label"),
    labelTextFor(input, root),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  let score = 0;
  for (const word of USERNAME_WORDS) {
    if (haystack.includes(word)) score += 2;
  }
  if (input.type === "email") score += 3;
  if ((input.getAttribute("autocomplete") ?? "").includes("email")) score += 2;
  return score;
}

/**
 * Finds where a one-time code goes.
 *
 * Two shapes occur. A single six-character field, and six single-character fields — the
 * second is common enough that treating it as an edge case would leave a great many
 * applications unusable.
 */
function findOneTimeCode(container, root) {
  const scope = container ?? root;

  const declared = [...queryDeep(scope, 'input[autocomplete~="one-time-code"]')].filter(isVisible);
  if (declared.length === 1) return { field: declared[0], fields: null };
  if (declared.length > 1) return { field: null, fields: declared };

  const numeric = [...queryDeep(scope, "input")].filter((input) => {
    if (!isVisible(input) || !isTextual(input) || isSearch(input)) return false;
    const maxLength = Number(input.getAttribute("maxlength") ?? 0);
    const inputMode = (input.getAttribute("inputmode") ?? "").toLowerCase();
    const pattern = input.getAttribute("pattern") ?? "";
    return maxLength === 6 || (maxLength === 1 && inputMode === "numeric") ||
      inputMode === "numeric" || /^\[?0-9/.test(pattern);
  });

  const singleCharacter = numeric.filter((input) => Number(input.getAttribute("maxlength")) === 1);
  if (singleCharacter.length >= 4) return { field: null, fields: singleCharacter };

  const sixCharacter = numeric.find((input) => Number(input.getAttribute("maxlength")) === 6);
  if (sixCharacter) return { field: sixCharacter, fields: null };

  return null;
}

function describeOneTimeCode(totp, root) {
  if (totp.fields) {
    return {
      split: true,
      bundles: totp.fields.map((field) => describe(field, root)),
    };
  }
  return { split: false, bundles: [describe(totp.field, root)] };
}

function findSubmit(container, root) {
  const scope = container ?? root;

  const explicit = [...queryDeep(scope, 'button[type="submit"], input[type="submit"]')].filter(isVisible);
  if (explicit.length > 0) return explicit[0];

  const buttons = [...queryDeep(scope, "button, [role=button]")].filter(isVisible);
  const wanted = ["sign in", "log in", "login", "continue", "next", "submit",
    "anmelden", "einloggen", "weiter", "absenden"];

  for (const button of buttons) {
    const text = (button.textContent ?? "").trim().toLowerCase();
    if (wanted.some((word) => text.includes(word))) return button;
  }
  return buttons[0] ?? null;
}

function isTextual(input) {
  const type = (input.getAttribute("type") ?? "text").toLowerCase();
  return ["text", "email", "tel", "number", ""].includes(type);
}

/** Search boxes are the single most common false positive. */
function isSearch(input) {
  const type = (input.getAttribute("type") ?? "").toLowerCase();
  if (type === "search") return true;
  if (input.getAttribute("role") === "search") return true;

  const name = (input.getAttribute("name") ?? "").toLowerCase();
  if (name === "q" || name === "query" || name === "search" || name === "suche") return true;

  return input.closest?.("[role=search]") != null;
}
