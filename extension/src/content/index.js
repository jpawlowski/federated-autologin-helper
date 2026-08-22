// The content script.
//
// It answers instructions and draws the banner. Every decision — which server, whether to
// sign in immediately, what the next step is — is made in the background, because a page
// load destroys everything here and multi-page sign-in flows are the common case.

import { runtime } from "../common/browser.js";
import { execute, collectedRanks } from "./executor.js";
import * as banner from "./banner.js";

// Answering the enrollment page is a side effect of being injected on a FALH origin. It
// registers a listener and otherwise does nothing.
import "./handshake.js";

if (!globalThis.__falhExecutorLoaded) {
  globalThis.__falhExecutorLoaded = true;
  start().catch(() => {
    // A page that cannot be worked with is not an error worth surfacing to anyone.
  });
}

async function start() {
  const reply = await send({ type: "state" });
  const state = reply?.state;
  if (!state) return;

  switch (state.status) {
    case "awaiting-server-choice":
      // More than one organisation configured this site. Choosing for somebody would
      // mean handing one organisation's credential to a site another also covers.
      banner.show({ kind: "choose-server", candidates: state.candidates }, {
        onChooseServer: async (serverId, remember) => {
          const chosen = await send({ type: "choose-server", serverId, remember });
          if (chosen?.ok) await proceed(chosen.state);
        },
      });
      return;

    case "ready":
      await proceed(state);
      return;

    case "needs-permission":
      banner.show({
        kind: "problem",
        message: "This site is configured, but the extension has not been allowed to read it. Open the extension's options to grant access.",
      });
      return;
  }
}

async function proceed(state) {
  const found = await execute({ op: "detect" });

  if (!found.ok) {
    banner.show({ kind: "problem", message: "No sign-in form was recognised on this page." });
    await send({ type: "report", outcome: "aborted", failureReason: "form_not_found" });
    await send({ type: "cooldown" });
    return;
  }

  if (!found.empty) {
    // Somebody has already started typing. Overwriting that is worse than doing nothing.
    banner.hide();
    return;
  }

  // A passkey is better than what FALH does. Offering a button rather than acting keeps
  // it usable.
  const immediate = state.mode === "forced_immediate" ||
    (state.mode === "default_immediate" && !found.passkeyAvailable);

  if (!immediate) {
    banner.show({
      kind: "offer",
      server: state.server?.label,
      canRemember: state.mode?.startsWith("default_"),
      passkeyAvailable: found.passkeyAvailable,
    }, {
      onSignIn: () => runFlow(state, found),
      onAlways: (checked) => send({ type: "preference", mode: checked ? "immediate" : "confirm" }),
    });
    return;
  }

  await runFlow(state, found);
}

async function runFlow(state, found) {
  banner.show({ kind: "working" });

  const credential = await send({ type: "request-credentials" });
  if (!credential?.ok) {
    banner.show({ kind: "problem", message: credential?.error ?? "The credential was refused." });
    return;
  }

  const plan = await send({ type: "plan", detected: found, credential: credential.credential });
  if (!plan?.ok) {
    banner.show({ kind: "problem", message: plan?.error ?? "No usable sign-in plan." });
    return;
  }

  let outcome = "success";
  let failureReason = "";
  let handedOver = false;

  for (const instruction of plan.instructions) {
    const result = await execute(instruction);

    if (result.handedOver) {
      handedOver = true;
      banner.show({ kind: "manual" });
      continue;
    }
    if (!result.ok) {
      outcome = "failed";
      failureReason = result.reason ?? "page_error";
      break;
    }
  }

  await send({
    type: "report",
    outcome,
    failureReason,
    locatorRanks: collectedRanks(),
  });

  if (outcome === "failed") {
    banner.show({ kind: "problem", message: describeFailure(failureReason) });
    await send({ type: "cooldown" });
  } else if (!handedOver) {
    banner.hide();
  }
}

function describeFailure(reason) {
  switch (reason) {
    case "bad_credentials":
      return "The sign-in was refused. The stored password may be out of date — your administrator has been told.";
    case "form_not_found":
    case "locator_failed":
      return "This page has changed and could not be filled in. Your administrator has been told.";
    case "timeout":
      return "The page did not respond in time.";
    default:
      return "The sign-in could not be completed.";
  }
}

function send(message) {
  return runtime.runtime.sendMessage(message).catch(() => null);
}
