// The recorder.
//
// An administrator signs in by hand and the interaction is captured as a sequence of
// steps described by locator bundles. Not a snapshot of selectors: a snapshot breaks the
// first time the application is rebuilt, whereas a sequence degrades and says so.
//
// **No entered value is ever recorded.** The administrator is signing in with a real
// credential, and capturing what they typed would create a second copy of the vault in a
// table nobody thinks of as one. Every field below is derived from the element, never
// from its contents — and the server refuses a recording that carries a value anyway,
// because intent alone stops being true the moment somebody edits this file.

import { describe, isVisible } from "./locator.js";

const steps = [];
let recording = false;
let lastFocused = null;

/**
 * How close together two commit signals must be to count as one action.
 *
 * A single button press produces a click, a submit and sometimes an Enter key, and
 * recording all three would make the replay submit repeatedly.
 */
const COMMIT_DEDUPE_MS = 300;
let lastCommitAt = 0;

/** Begins recording. */
export function start() {
  if (recording) return;
  recording = true;
  steps.length = 0;
  lastCommitAt = 0;

  document.addEventListener("focusin", onFocus, true);
  document.addEventListener("input", onInput, true);
  document.addEventListener("click", onClick, true);
  document.addEventListener("submit", onSubmit, true);
  document.addEventListener("keydown", onKeyDown, true);
  window.addEventListener("beforeunload", onNavigate, true);
}

/** Stops recording and returns the draft. */
export function stop() {
  recording = false;
  document.removeEventListener("focusin", onFocus, true);
  document.removeEventListener("input", onInput, true);
  document.removeEventListener("click", onClick, true);
  document.removeEventListener("submit", onSubmit, true);
  document.removeEventListener("keydown", onKeyDown, true);
  window.removeEventListener("beforeunload", onNavigate, true);

  return { steps: steps.slice(), host: location.hostname };
}

/** The steps recorded so far, for the live list in the recorder banner. */
export function progress() {
  return steps.map((step, index) => ({
    index,
    kind: step.kind,
    role: step.role ?? null,
    describedAs: step.describedAs,
  }));
}

/** Assigns a role to a recorded step. The administrator does this in the banner. */
export function assignRole(index, role) {
  if (steps[index] && steps[index].kind === "fill") steps[index].role = role;
}

function onFocus(event) {
  lastFocused = event.target;
}

/**
 * Records that a field was typed into.
 *
 * Note what is absent: event.target.value. It is not read, not stored, not passed on. The
 * step records which field and in what order, and nothing else.
 */
function onInput(event) {
  const element = event.target;
  if (!isFillable(element)) return;

  const existing = steps.findLast((step) => step.kind === "fill" && step.element === element);
  if (existing) return; // one step per field, however many keystrokes it took

  steps.push({
    kind: "fill",
    element,
    role: guessRole(element),
    locator: describe(element),
    describedAs: friendlyName(element),
    // Single-character fields in a row are a split one-time code, which needs one step
    // covering all of them rather than six separate ones.
    splitCandidate: Number(element.getAttribute("maxlength")) === 1,
  });
}

function onClick(event) {
  const element = event.target.closest?.("button, [role=button], input[type=submit], a");
  if (!element || !isVisible(element)) return;

  lastCommitAt = Date.now();
  steps.push({
    kind: "commit",
    element,
    strategy: "click",
    locator: describe(element),
    describedAs: friendlyName(element),
  });
}

/**
 * Records a submit that was not caused by a click we already recorded.
 *
 * Clicking a submit button fires click and then submit, and recording both would make the
 * replay press the button and then submit the form again. The click is kept because it is
 * the more compatible strategy: some applications only react to the button.
 */
function onSubmit(event) {
  if (Date.now() - lastCommitAt < COMMIT_DEDUPE_MS) return;

  lastCommitAt = Date.now();
  steps.push({
    kind: "commit",
    element: event.target,
    strategy: "request_submit",
    locator: describe(event.target),
    describedAs: "the form",
  });
}

function onKeyDown(event) {
  if (event.key !== "Enter") return;
  if (!isFillable(event.target)) return;
  if (Date.now() - lastCommitAt < COMMIT_DEDUPE_MS) return;

  lastCommitAt = Date.now();
  steps.push({
    kind: "commit",
    element: event.target,
    strategy: "enter_key",
    locator: describe(event.target),
    describedAs: "Enter",
  });
}

/**
 * Records that the page moved on.
 *
 * Multi-page flows are the common case in the applications FALH exists for, and without
 * a transition step the replay would try to fill the second page's fields on the first.
 */
function onNavigate() {
  steps.push({ kind: "await_transition", anyOf: ["url_change"], describedAs: "the page changes" });
}

function isFillable(element) {
  if (!element || element.nodeType !== 1) return false;
  if (element.isContentEditable) return true;
  const tag = element.tagName;
  return tag === "INPUT" || tag === "TEXTAREA";
}

/**
 * Suggests a role from the element itself.
 *
 * A suggestion only — the administrator confirms or changes it in the banner. Guessing
 * silently would put a password into whatever field the guess landed on.
 */
function guessRole(element) {
  const type = (element.getAttribute("type") ?? "").toLowerCase();
  if (type === "password") return "password";

  const autocomplete = (element.getAttribute("autocomplete") ?? "").toLowerCase();
  if (autocomplete.includes("one-time-code")) return "totp";
  if (autocomplete.includes("username") || autocomplete.includes("email")) return "username";

  if (Number(element.getAttribute("maxlength")) === 6) return "totp";
  return null;
}

/** A human-readable name for the step list, derived from the element, never its value. */
function friendlyName(element) {
  const label = element.getAttribute?.("aria-label") ??
    element.getAttribute?.("placeholder") ??
    element.getAttribute?.("name") ??
    element.getAttribute?.("id");
  if (label) return label;

  const text = (element.textContent ?? "").trim();
  if (text && text.length < 40) return text;

  return element.tagName?.toLowerCase() ?? "field";
}

/**
 * Converts the recording into a flow.
 *
 * The element references used during recording are dropped here: they are live DOM nodes,
 * meaningless once the page is gone, and keeping them would be the easiest way for a
 * value to escape by accident.
 */
export function toFlow(draft) {
  const flow = { steps: [] };
  const splitRun = [];

  const flushSplit = () => {
    if (splitRun.length === 0) return;
    flow.steps.push({
      fill: {
        role: splitRun[0].role ?? "totp",
        locator: splitRun[0].locator,
        split_across_inputs: true,
        locators: splitRun.map((step) => step.locator),
      },
    });
    splitRun.length = 0;
  };

  for (const step of draft.steps) {
    if (step.kind === "fill" && step.splitCandidate) {
      splitRun.push(step);
      continue;
    }
    flushSplit();

    switch (step.kind) {
      case "fill":
        flow.steps.push({
          fill: { role: step.role ?? "username", locator: step.locator },
        });
        break;
      case "commit":
        flow.steps.push({
          commit: { locator: step.locator, strategy: step.strategy, mode: "auto" },
        });
        break;
      case "await_transition":
        flow.steps.push({ await_transition: { any_of: step.anyOf } });
        break;
    }
  }
  flushSplit();

  // Without this a wrong password and a changed form look identical, and FALH would keep
  // submitting a stale credential until the account behind it locks.
  flow.steps.push({ assert_success: { absent: ['input[type="password"]'] } });

  return flow;
}
