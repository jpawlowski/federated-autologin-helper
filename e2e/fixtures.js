// A browser with the extension in it.
//
// launchPersistentContext, not launch: an extension needs a real profile directory, and
// the service worker that answers the enrollment page only exists in one.

import { test as base, chromium, expect } from "@playwright/test";
import { extensionDir, profileDir, KEYCLOAK, SERVER } from "./stack.js";

export const test = base.extend({
  // One browser for the whole file, not one per test.
  //
  // The journey being described is one person in one browser: they set the extension up,
  // and then they come back. Restarting the browser between those two would not be
  // testing the same thing — a content-script registration made in one session is not
  // reliably there in the next, and reading that as a product fault cost an afternoon.
  extensionContext: [async ({}, use) => {
    const context = await chromium.launchPersistentContext(profileDir, {
      channel: "chromium",
      headless: !process.env.HEADED,
      args: [
        `--disable-extensions-except=${extensionDir}`,
        `--load-extension=${extensionDir}`,
        // Chrome's own password manager offers to generate and to save, in a native
        // bubble drawn over the page. Playwright waits for a button to be clickable and
        // that bubble makes it never so — a click that hangs until the test times out,
        // with the form filled in and nothing sent. Which is the same collision the
        // product spends a whole design decision avoiding, arriving from the other side.
        "--disable-features=PasswordGeneration,PasswordManagerOnboarding,AutofillServerCommunication",
        "--password-store=basic",
      ],
    });
    await use(context);
    await context.close();
  }, { scope: "worker" }],

  // The extension's own identifier, read from the service worker rather than assumed, so
  // a mismatch with what the server was told shows up here instead of as a silent
  // fallback to the Firefox instructions.
  extensionId: [async ({ extensionContext }, use) => {
    let [worker] = extensionContext.serviceWorkers();
    if (!worker) worker = await extensionContext.waitForEvent("serviceworker");
    await use(new URL(worker.url()).host);
  }, { scope: "worker" }],

  page: async ({ extensionContext }, use) => {
    const page = extensionContext.pages()[0] ?? (await extensionContext.newPage());
    await use(page);
  },
});

export { expect };

/** Signs in through Keycloak from wherever the browser has landed. */
export async function completeSignIn(page, who) {
  if (page.url().startsWith(KEYCLOAK)) {
    await page.fill("#username", who.username);
    await page.fill("#password", who.password);
    await page.click("#kc-login, input[type=submit]");
  }
  await page.waitForURL((url) => url.toString().startsWith(SERVER));
}

/** Signs in by way of the administration interface. */
export async function signIn(page, who) {
  await page.goto(`${SERVER}/admin/login`);
  await completeSignIn(page, who);
}
