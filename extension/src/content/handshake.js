// Answering the enrollment page.
//
// This runs on a configured server's own origin, registered from the background — not on
// the credential-flow injection path, which fires only for hosts a policy names and would
// therefore never reach a FALH server's own address.
//
// Registration needs the browser to have granted access to that origin, which is itself
// the point: a page cannot make the extension speak to it. The page can only ever propose
// the origin it is served from, and the extension confirms on its own interface. A hostile
// site can at most offer to add itself as a server, which the person then sees named on a
// page that site cannot draw.

import { runtime } from "../common/browser.js";
import { identifierFor } from "../common/origin.js";

const origin = window.location.origin;

window.addEventListener("message", async (event) => {
  // Same window, same origin. A message from an iframe or another origin is not from the
  // page we are answering.
  if (event.source !== window || event.origin !== origin) return;

  switch (event.data?.falh) {
    case "hello":
      await answer(event.data, "here", async () => {
        const reply = await ask("enrol-status");
        return {
          configured: Boolean(reply?.configured),
          managed: Boolean(reply?.managed),
          version: runtime.runtime.getManifest().version,
        };
      });
      break;

    case "configure":
      await answer(event.data, "configured", async () => ({
        ok: Boolean((await ask("enrol-configure"))?.ok),
      }));
      break;
  }
});

/**
 * Replies to one question, but only about this page's own origin.
 *
 * A page must not be able to ask about a different server: anything else is either a
 * mistake or an attempt to learn about somebody else's configuration.
 */
async function answer(message, kind, build) {
  if (identifierFor(message.server) !== origin) return;
  window.postMessage({ falh: kind, ...(await build()) }, origin);
}

function ask(type) {
  return runtime.runtime.sendMessage({ type, server: origin }).catch(() => null);
}
