// The banner.
//
// FALH renders nothing in, on or over an input field. That space is already contested by
// password managers, the browser's own autofill bar and passkey conditional UI, and they
// interfere with each other without our help. A bar at the top of the page belongs to
// nobody else. See ADR 0010.
//
// It lives in a closed shadow root with a complete reset, so page styles cannot reach it
// and page scripts cannot reach into it.

const HOST_ID = "falh-banner-host";

let host = null;
let shadow = null;
let dismissed = false;

/** Removes the banner. */
export function hide() {
  host?.remove();
  host = null;
  shadow = null;
}

/**
 * Shows the banner.
 *
 * `state` decides what it offers: a button, a server choice, a progress note, or an
 * explanation of why nothing will happen automatically.
 */
export function show(state, handlers = {}) {
  if (dismissed) return;
  ensureHost();
  render(state, handlers);
}

function ensureHost() {
  if (host?.isConnected) return;

  host = document.createElement("div");
  host.id = HOST_ID;
  // Closed: page scripts cannot walk into it, and nothing here leaks out.
  shadow = host.attachShadow({ mode: "closed" });

  const style = document.createElement("style");
  style.textContent = STYLES;
  shadow.append(style);

  const bar = document.createElement("div");
  bar.className = "bar";
  bar.setAttribute("role", "status");
  shadow.append(bar);

  document.documentElement.append(host);

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && host) {
      dismissed = true;
      hide();
    }
  }, { once: false });
}

function render(state, handlers) {
  const bar = shadow.querySelector(".bar");
  bar.replaceChildren();

  const label = document.createElement("span");
  label.className = "label";
  label.textContent = "FALH";
  bar.append(label);

  switch (state.kind) {
    case "choose-server":
      renderServerChoice(bar, state, handlers);
      break;
    case "offer":
      renderOffer(bar, state, handlers);
      break;
    case "working":
      renderMessage(bar, state.message ?? "Signing you in…");
      break;
    case "manual":
      // The flow filled what it could and the rest is deliberately left to the person.
      renderMessage(bar, state.message ?? "Fields filled. Please press the sign-in button yourself.");
      break;
    case "problem":
      renderMessage(bar, state.message, true);
      break;
    default:
      hide();
  }
}

/**
 * Asks which organisation's credential to use.
 *
 * Only ever shown when more than one server genuinely covers this site. Choosing for
 * somebody would mean handing one organisation's credential to a site another
 * organisation also configured.
 */
function renderServerChoice(bar, state, handlers) {
  const question = document.createElement("span");
  question.className = "text";
  question.textContent = "Sign in with:";
  bar.append(question);

  for (const candidate of state.candidates ?? []) {
    const button = document.createElement("button");
    button.textContent = candidate.label;
    button.addEventListener("click", () => {
      handlers.onChooseServer?.(candidate.id, remember.checked);
    });
    bar.append(button);
  }

  const rememberLabel = document.createElement("label");
  rememberLabel.className = "remember";
  const remember = document.createElement("input");
  remember.type = "checkbox";
  rememberLabel.append(remember, document.createTextNode("Remember for this site"));
  bar.append(rememberLabel);

  const note = document.createElement("span");
  note.className = "note";
  note.textContent = "Stays in this browser.";
  bar.append(note);
}

function renderOffer(bar, state, handlers) {
  const text = document.createElement("span");
  text.className = "text";
  text.textContent = state.account
    ? `Sign in as ${state.account}`
    : `Sign in with ${state.server ?? "FALH"}`;
  bar.append(text);

  const signIn = document.createElement("button");
  signIn.textContent = "Sign in";
  signIn.addEventListener("click", () => handlers.onSignIn?.());
  bar.append(signIn);

  if (state.canRemember) {
    const always = document.createElement("label");
    always.className = "remember";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.addEventListener("change", () => handlers.onAlways?.(checkbox.checked));
    always.append(checkbox, document.createTextNode("Always sign in automatically here"));
    bar.append(always);
  }

  if (state.passkeyAvailable) {
    // A passkey is better than what FALH does. Saying so is more useful than quietly
    // competing with it.
    const note = document.createElement("span");
    note.className = "note";
    note.textContent = "This site also offers a passkey.";
    bar.append(note);
  }
}

function renderMessage(bar, message, isProblem = false) {
  const text = document.createElement("span");
  text.className = isProblem ? "text problem" : "text";
  text.textContent = message;
  bar.append(text);
}

const STYLES = `
:host { all: initial; }
.bar {
  position: fixed;
  top: 0; left: 0; right: 0;
  z-index: 2147483647;
  display: flex;
  align-items: center;
  gap: 0.75rem;
  padding: 0.4rem 0.9rem;
  font: 13px/1.4 system-ui, -apple-system, "Segoe UI", sans-serif;
  color: #14181f;
  background: #eef3fa;
  border-bottom: 1px solid #c3d3e8;
  box-shadow: 0 1px 4px rgba(0, 0, 0, 0.08);
}
@media (prefers-color-scheme: dark) {
  .bar { color: #e6e9ee; background: #1c2634; border-bottom-color: #2e3742; }
}
.label {
  font-weight: 600;
  letter-spacing: 0.02em;
  opacity: 0.7;
}
.text { flex: 0 1 auto; }
.text.problem { color: #a8231f; }
@media (prefers-color-scheme: dark) { .text.problem { color: #f08b86; } }
button {
  font: inherit;
  padding: 0.2rem 0.7rem;
  border: 1px solid #1f5fa8;
  border-radius: 4px;
  background: #1f5fa8;
  color: #fff;
  cursor: pointer;
}
.remember {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
  opacity: 0.85;
}
.note { margin-left: auto; opacity: 0.6; font-size: 0.9em; }
`;
