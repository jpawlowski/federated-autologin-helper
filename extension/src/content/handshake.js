// Answering the enrollment page.
//
// This runs on a FALH server's own origin — and only once the browser has granted access to
// it, which is itself the point: a page cannot make the extension speak to it, and the
// browser decides whether the extension may read the page at all.
//
// The page can only ever propose the origin it is served from, and the extension confirms
// on its own interface. A hostile site can at most offer to add itself as a server, which
// the person then sees named on a page that site cannot draw.

import { runtime } from "../common/browser.js";

const origin = window.location.origin;

window.addEventListener("message", async (event) => {
  // Same window, same origin. A message from an iframe or another origin is not from the
  // page we are answering.
  if (event.source !== window || event.origin !== origin) return;

  const message = event.data;
  if (typeof message !== "object" || message === null) return;

  switch (message.falh) {
    case "hello":
      await answerPresence(message);
      break;
    case "configure":
      await answerConfigure(message);
      break;
  }
});

async function answerPresence(message) {
  // A page must not be able to ask about a different server. It can only speak for the
  // origin it is served from, and anything else is either a mistake or an attempt.
  if (!sameOrigin(message.server)) return;

  const reply = await runtime.runtime.sendMessage({ type: "enrol-status", server: origin })
    .catch(() => null);

  window.postMessage({
    falh: "here",
    configured: Boolean(reply?.configured),
    managed: Boolean(reply?.managed),
    version: runtime.runtime.getManifest().version,
  }, origin);
}

async function answerConfigure(message) {
  if (!sameOrigin(message.server)) return;

  const result = await runtime.runtime.sendMessage({ type: "enrol-configure", server: origin })
    .catch(() => null);

  window.postMessage({ falh: "configured", ok: Boolean(result?.ok) }, origin);
}

function sameOrigin(candidate) {
  try {
    return new URL(candidate).origin === origin;
  } catch {
    return false;
  }
}
