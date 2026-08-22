// A browser with the extension in it.
//
// launchPersistentContext, not launch: an extension needs a real profile directory, and
// the service worker that answers the enrollment page only exists in one.

import { test as base, chromium, expect } from "@playwright/test";
import { extensionDir, profileDir, KEYCLOAK, SERVER } from "./stack.js";

export const test = base.extend({
  context: async ({}, use) => {
    const context = await chromium.launchPersistentContext(profileDir, {
      channel: "chromium",
      headless: !process.env.HEADED,
      args: [
        `--disable-extensions-except=${extensionDir}`,
        `--load-extension=${extensionDir}`,
      ],
    });
    await use(context);
    await context.close();
  },

  // The extension's own identifier, read from the service worker rather than assumed, so
  // a mismatch with what the server was told shows up here instead of as a silent
  // fallback to the Firefox instructions.
  extensionId: async ({ context }, use) => {
    let [worker] = context.serviceWorkers();
    if (!worker) worker = await context.waitForEvent("serviceworker");
    await use(new URL(worker.url()).host);
  },

  page: async ({ context }, use) => {
    const page = context.pages()[0] ?? (await context.newPage());
    await use(page);
  },
});

export { expect };

/** Signs in through Keycloak, if the sign-in page appears at all. */
export async function signIn(page, who) {
  await page.goto(`${SERVER}/admin/login`);
  if (page.url().startsWith(KEYCLOAK)) {
    await page.fill("#username", who.username);
    await page.fill("#password", who.password);
    await page.click("#kc-login, input[type=submit]");
  }
  await page.waitForURL((url) => url.toString().startsWith(SERVER));
}
