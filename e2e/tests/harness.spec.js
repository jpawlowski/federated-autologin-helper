// That the harness itself works.
//
// Separate from the flow tests and needing no identity provider, so that "the extension
// did not load" and "the sign-in failed" cannot be confused for one another — which is
// most of the cost of a browser test that breaks.

import { test, expect } from "../fixtures.js";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { extensionDir } from "../stack.js";

test("the browser really has the extension in it", async ({ extensionId }) => {
  // A service worker with a chrome-extension:// origin only exists if it loaded.
  expect(extensionId).toMatch(/^[a-p]{32}$/);
});

test("the loaded extension is the one the server was told about", async ({ extensionId }) => {
  // The pinned manifest key is what lets the enrollment page link straight into the
  // extension. When it drifts, the page quietly falls back to the Firefox instructions —
  // correct, but a step nobody should be paying, and easy to miss by hand.
  expect(extensionId).toBe(process.env.FALH_EXTENSION_ID_CHROME
    ?? "iclmaeignbocnggidccllnhdibpojnnb");
});

test("the development bundle can read the local stack without being asked", async ({ extensionContext }) => {
  const manifest = JSON.parse(await readFile(join(extensionDir, "manifest.json"), "utf8"));
  expect(manifest.host_permissions).toContain("http://localhost/*");

  // Granted at install, so nothing here waits on a native dialog it cannot click.
  const worker = extensionContext.serviceWorkers()[0];
  const granted = await worker.evaluate(() =>
    chrome.permissions.contains({ origins: ["http://localhost/*"] }));
  expect(granted).toBe(true);
});
