// The content script: a thin, re-injectable executor.
//
// It holds no state and makes no decisions. Both would be destroyed by a page load, and
// multi-page sign-in flows are exactly the case that has to keep working — so the state
// machine lives in the background and this side only carries out one instruction at a
// time.
//
// Detection, the banner and the filling strategies arrive in the next phase.

import { runtime } from "../common/browser.js";

/** Guards against being injected twice into the same document. */
if (!globalThis.__falhExecutorLoaded) {
  globalThis.__falhExecutorLoaded = true;
  start();
}

async function start() {
  const reply = await runtime.runtime.sendMessage({ type: "state" });
  if (!reply?.ok || !reply.state) return;

  // Phase 4 stops here: the page has been recognised and the background knows what it
  // would do. Nothing is filled and nothing is displayed yet.
  if (reply.state.status === "awaiting-server-choice") {
    // The banner will ask. Until it exists, doing nothing is the correct behaviour:
    // guessing which organisation's credential to use would be worse than waiting.
    return;
  }
}
