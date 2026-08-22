// Arriving from a portal tile, in a real browser, with the real extension.
//
// This is the run that would have caught the handshake never being answered: every part of
// it passed its own tests while the whole did nothing.

import { test, expect, signIn } from "../fixtures.js";
import { SERVER, TESTER, OUTSIDER } from "../stack.js";

// The demo application. Deliberately 127.0.0.1 and not localhost, so the credential's host
// pattern cannot accidentally also match FALH itself and hide a matching mistake.
const APP = "http://127.0.0.1:8091/";
const APP_HOST = "127.0.0.1";

let credentialId;

test.describe.configure({ mode: "serial" });

test("the discovery document says everything the extension needs", async ({ page }) => {
  const response = await page.request.get(`${SERVER}/.well-known/falh-configuration`);
  expect(response.ok()).toBeTruthy();

  const config = await response.json();
  expect(config).toMatchObject({
    server: SERVER,
    label: "FALH development",
    api_version: "v1",
    client_id: "falh-extension",
  });
  expect(config.issuer).toContain("/realms/falh");

  // The point of the document: an address is enough, nothing else has to be typed.
  expect(config.audience).toBe("falh-api");
});

test("an administrator can give a credential a launch address", async ({ page }) => {
  await signIn(page, TESTER);

  await page.goto(`${SERVER}/admin/credentials`);
  await page.fill("#label", "Demo, classic");
  await page.fill("#host_pattern", APP_HOST);
  await page.fill("#launch_url", APP);
  await page.fill("#allowed_group", "it-admins");
  await page.fill("#username", "demo");
  await page.fill("#password", "demo-password");
  await page.click("button[type=submit], input[type=submit]");

  await expect(page).toHaveURL(/\/admin\/credentials/);
  const link = page.locator('a[href^="/admin/credentials/"]').first();
  credentialId = (await link.getAttribute("href")).split("/").pop();
  expect(credentialId).toBeTruthy();
});

test("a fresh browser is offered the one-click setup, not a form", async ({ page, extensionId }) => {
  await page.goto(`${SERVER}/enrol?app=${credentialId}`);

  // Nothing is configured yet, so nothing can answer: the page waits out its deadline and
  // shows what to do about it. This is also the state a browser without the extension is
  // in, which is why both get the same guidance.
  await expect(page.locator("#install")).toBeVisible();
  await expect(page.locator("#step-chrome")).toBeVisible();

  // The link the server built has to name the extension actually running here. When these
  // disagree the page silently falls back to the Firefox instructions, which works but
  // costs a step nobody should be paying.
  const setup = await page.locator("#setup-link").getAttribute("href");
  expect(setup).toContain(`chrome-extension://${extensionId}/enrol.html`);
  expect(setup).toContain(`server=${encodeURIComponent(SERVER)}`);
});

test("confirming on the extension's own page sets the server up and leads to the app", async ({ page }) => {
  await page.goto(`${SERVER}/enrol?app=${credentialId}`);
  await expect(page.locator("#install")).toBeVisible();

  const setup = await page.locator("#setup-link").getAttribute("href");
  await page.goto(setup);

  // The confirmation names whose server this is, on a page a website cannot draw.
  await expect(page.locator("#organisation")).toHaveText("FALH development");
  await expect(page.locator("#server")).toHaveText(SERVER);
  await page.click("#confirm");

  await expect(page.locator("#done")).toBeVisible();
  await page.click("#go");

  // The redirect the server chose from a credential identifier, never from a parameter.
  await page.waitForURL(APP);
});

test("coming back needs no steps at all", async ({ page }) => {
  await page.goto(`${SERVER}/enrol?app=${credentialId}`);

  // The handshake is answered now, so the page redeems the target and goes, without ever
  // showing the install guidance.
  await page.waitForURL(APP);
  await expect(page.locator("#install")).toHaveCount(0);
});

test("somebody without the group must not be sent to the application", async ({ page }) => {
  await page.goto(`${SERVER}/admin/logout`).catch(() => {});
  await page.context().clearCookies();

  await signIn(page, OUTSIDER);
  await page.goto(`${SERVER}/enrol?app=${credentialId}`);

  // Said before an installation rather than after one, and it must not become a redirect.
  await expect(page.locator(".banner-danger")).toBeVisible();
  expect(page.url()).toContain("/enrol");
});
