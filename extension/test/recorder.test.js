// The recorder must never capture what was typed.

import { test, before } from "node:test";
import assert from "node:assert/strict";
import { JSDOM } from "jsdom";

let recorder;

before(async () => {
  const dom = new JSDOM(`<html><body>
    <form>
      <label for="u">User name</label><input id="u" name="username" autocomplete="username">
      <label for="p">Password</label><input id="p" name="password" type="password">
      <button id="go" type="submit">Sign in</button>
    </form>
  </body></html>`, { url: "https://app.intern/login" });

  globalThis.window = dom.window;
  globalThis.document = dom.window.document;
  globalThis.Element = dom.window.Element;
  globalThis.CSS = dom.window.CSS;
  globalThis.location = dom.window.location;
  dom.window.Element.prototype.getBoundingClientRect = () => ({ width: 200, height: 30, top: 10, left: 10 });

  recorder = await import("../src/content/recorder.js");
});

test("a recording must not contain anything that was typed", () => {
  recorder.start();

  const username = document.getElementById("u");
  const password = document.getElementById("p");

  // A real sign-in, with a real credential — which is exactly the situation that makes
  // capturing values dangerous.
  username.value = "service-account";
  username.dispatchEvent(new window.Event("input", { bubbles: true }));
  password.value = "hunter2-very-secret";
  password.dispatchEvent(new window.Event("input", { bubbles: true }));
  document.getElementById("go").dispatchEvent(new window.MouseEvent("click", { bubbles: true }));

  const draft = recorder.stop();
  const flow = recorder.toFlow(draft);
  const serialised = JSON.stringify(flow);

  assert.ok(!serialised.includes("hunter2"), `the password reached the recording:\n${serialised}`);
  assert.ok(!serialised.includes("service-account"), `the user name reached the recording:\n${serialised}`);

  // Live DOM nodes must not survive into the flow either: they are meaningless once the
  // page is gone and are the easiest route for a value to escape by accident.
  assert.ok(!serialised.includes('"element"'), "element references survived into the flow");
});

test("a recording captures the sequence and the locators", () => {
  recorder.start();

  const username = document.getElementById("u");
  username.value = "someone";
  username.dispatchEvent(new window.Event("input", { bubbles: true }));
  document.getElementById("go").dispatchEvent(new window.MouseEvent("click", { bubbles: true }));

  const flow = recorder.toFlow(recorder.stop());

  const kinds = flow.steps.map((s) => Object.keys(s)[0]);
  assert.deepEqual(kinds, ["fill", "commit", "assert_success"]);

  // Several independent locators, so the profile degrades rather than breaking.
  assert.ok(flow.steps[0].fill.locator.length > 1);
  assert.equal(flow.steps[0].fill.role, "username");
});

test("a password field is suggested as the password role", () => {
  recorder.start();

  const password = document.getElementById("p");
  password.value = "x";
  password.dispatchEvent(new window.Event("input", { bubbles: true }));

  const flow = recorder.toFlow(recorder.stop());
  assert.equal(flow.steps[0].fill.role, "password");
});

test("the recording always ends with a success check", () => {
  // Without it a wrong password and a changed form look identical, and FALH would keep
  // submitting a stale credential until the account locks.
  recorder.start();
  const flow = recorder.toFlow(recorder.stop());
  assert.equal(Object.keys(flow.steps.at(-1))[0], "assert_success");
});

test("one button press produces one commit step", () => {
  // A click on a submit button also fires submit, and often Enter as well. Recording
  // each would make the replay submit the form repeatedly.
  recorder.start();

  const button = document.getElementById("go");
  button.dispatchEvent(new window.MouseEvent("click", { bubbles: true }));
  document.querySelector("form").dispatchEvent(new window.Event("submit", { bubbles: true }));

  const flow = recorder.toFlow(recorder.stop());
  const commits = flow.steps.filter((s) => "commit" in s);

  assert.equal(commits.length, 1, `recorded ${commits.length} commit steps for one button press`);
  assert.equal(commits[0].commit.strategy, "click", "the click should win: some applications only react to the button");
});
