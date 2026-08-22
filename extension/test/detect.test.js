// Detection, against the shapes real sign-in pages actually take.
//
// The negative cases carry more weight than the positive ones. Filling a registration
// form or a honeypot does real damage; failing to fill a sign-in form merely means
// somebody types it themselves.

import { test, before } from "node:test";
import assert from "node:assert/strict";
import { JSDOM } from "jsdom";

let detect, detectOneTimeCodeStep, describe, resolve, looksGenerated;

before(async () => {
  // The modules read DOM globals at import time, so the environment comes first.
  installDOM("<html><body></body></html>");
  ({ detect, detectOneTimeCodeStep } = await import("../src/content/detect.js"));
  ({ describe, resolve, looksGenerated } = await import("../src/content/locator.js"));
});

function installDOM(html) {
  const dom = new JSDOM(html, { url: "https://app.intern/login" });
  globalThis.window = dom.window;
  globalThis.document = dom.window.document;
  globalThis.HTMLInputElement = dom.window.HTMLInputElement;
  globalThis.HTMLTextAreaElement = dom.window.HTMLTextAreaElement;
  globalThis.HTMLButtonElement = dom.window.HTMLButtonElement;
  globalThis.Element = dom.window.Element;
  globalThis.CSS = dom.window.CSS;
  // jsdom reports zero-sized boxes for everything, which the visibility check would
  // treat as hidden. Sizes are supplied so the check exercises the parts that matter.
  dom.window.Element.prototype.getBoundingClientRect = function () {
    const hidden = this.style?.display === "none" || this.hidden || this.type === "hidden";
    return hidden
      ? { width: 0, height: 0, top: 0, left: 0 }
      : { width: 200, height: 30, top: 10, left: 10 };
  };
  return dom;
}

function load(html) {
  installDOM(`<html><body>${html}</body></html>`);
  return globalThis.document;
}

test("finds a plain sign-in form", () => {
  load(`
    <form>
      <label for="u">User name</label><input id="u" name="username" type="text">
      <label for="p">Password</label><input id="p" name="password" type="password">
      <button type="submit">Sign in</button>
    </form>`);

  const found = detect();
  assert.ok(found, "no form was found");
  assert.equal(found.kind, "single-step");
  assert.equal(found.elements.username.id, "u");
  assert.equal(found.elements.password.id, "p");
  assert.ok(found.elements.submit);
});

test("prefers the autocomplete attribute over anything else", () => {
  load(`
    <form>
      <input name="tenant" type="text">
      <input name="whatever" type="text" autocomplete="username">
      <input type="password" autocomplete="current-password">
      <button type="submit">Sign in</button>
    </form>`);

  const found = detect();
  assert.equal(found.elements.username.name, "whatever");
});

test("recognises a username-first step with no password field", () => {
  load(`
    <form>
      <label for="u">Email address</label><input id="u" type="email">
      <button type="submit">Continue</button>
    </form>`);

  const found = detect();
  assert.ok(found);
  assert.equal(found.kind, "username-first");
});

test("recognises a one-time code split across six fields", () => {
  // Extremely common, and treating it as an edge case would leave many applications
  // unusable.
  load(`
    <form>
      ${[...Array(6)].map((_, i) => `<input id="d${i}" type="text" maxlength="1" inputmode="numeric">`).join("")}
      <button type="submit">Verify</button>
    </form>`);

  const found = detectOneTimeCodeStep();
  assert.ok(found, "the split code fields were not recognised");
  assert.equal(found.fields.totp.split, true);
  assert.equal(found.fields.totp.bundles.length, 6);
});

test("must not fill a registration form", () => {
  // Two password fields, and filling the first would put a live credential into a field
  // that is about to overwrite it.
  load(`
    <form>
      <h1>Create your account</h1>
      <input name="username" type="text">
      <input name="password" type="password" autocomplete="new-password">
      <input name="confirm" type="password" autocomplete="new-password">
      <button type="submit">Register</button>
    </form>`);

  assert.equal(detect(), null);
});

test("must not fill a change-password dialog", () => {
  load(`
    <form>
      <h2>Change password</h2>
      <input name="current" type="password" autocomplete="current-password">
      <input name="next" type="password" autocomplete="new-password">
      <button type="submit">Save</button>
    </form>`);

  assert.equal(detect(), null);
});

test("must not treat a search box as a user name", () => {
  load(`
    <form role="search"><input name="q" type="search"></form>
    <form>
      <input name="login" type="text">
      <input name="password" type="password">
      <button type="submit">Sign in</button>
    </form>`);

  const found = detect();
  assert.equal(found.elements.username.name, "login");
});

test("must not fill a hidden honeypot field", () => {
  // A field nobody can see, present precisely to catch something that fills everything.
  load(`
    <form>
      <input name="email_address" type="text" style="display:none">
      <input name="username" type="text">
      <input name="password" type="password">
      <button type="submit">Sign in</button>
    </form>`);

  const found = detect();
  assert.equal(found.elements.username.name, "username");
});

test("must not act where there is no password field and no username step", () => {
  load(`<main><p>Welcome</p><a href="/somewhere">A link</a></main>`);
  assert.equal(detect(), null);
});

test("locator bundles are built in order of durability", () => {
  const doc = load(`
    <form>
      <label for="u">User name</label>
      <input id="u" name="username" type="text" autocomplete="username" data-testid="login-user">
      <input type="password">
    </form>`);

  const bundle = describe(doc.getElementById("u"), doc);
  assert.equal(bundle[0].kind, "autocomplete", "autocomplete should rank first");
  assert.ok(bundle.some((l) => l.kind === "data-testid"));
  assert.ok(bundle.some((l) => l.kind === "label"));
  assert.ok(bundle.some((l) => l.kind === "path"));
});

test("a generated identifier is demoted rather than trusted", () => {
  assert.equal(looksGenerated(":r7:"), true);
  assert.equal(looksGenerated("mui-4821"), true);
  assert.equal(looksGenerated("ember1234"), true);
  assert.equal(looksGenerated("3f2b1c9d-1111-2222-3333-444455556666"), true);
  assert.equal(looksGenerated("username"), false);
  assert.equal(looksGenerated("login-form-user"), false);
});

test("removing the top-ranked locator falls through to the next", () => {
  // This is what makes a profile degrade instead of breaking outright.
  const doc = load(`
    <form>
      <label for="u">User name</label>
      <input id="u" name="username" type="text" autocomplete="username">
      <input type="password">
    </form>`);

  const field = doc.getElementById("u");
  const bundle = describe(field, doc);

  const first = resolve(bundle, doc);
  assert.equal(first.element, field);
  assert.equal(first.rank, 1);

  field.removeAttribute("autocomplete");
  const second = resolve(bundle, doc);
  assert.equal(second.element, field, "the next locator did not take over");
  assert.ok(second.rank > 1, "the reported rank did not fall");
});

test("an ambiguous locator matches nothing", () => {
  // Guessing between two candidates is how a password ends up in the wrong field.
  const doc = load(`
    <form>
      <input name="username" type="text">
      <input name="username" type="text">
      <input type="password">
    </form>`);

  const result = resolve([{ rank: 2, kind: "name", value: "username" }], doc);
  assert.equal(result.element, null);
});
