// The decision layer: what to do when a page the policy names is opened.
//
// Phase 4 takes this as far as deciding and injecting. The flow itself — detection,
// filling, the escalation ladder — arrives with the content script in the next phase.

import { runtime, readManaged } from "../common/browser.js";
import { hostOf, bestMatch } from "../common/policy.js";
import { servers, resolveServer, rememberChoice, serverFor } from "./servers.js";
import { policyFor } from "./policy-sync.js";
import { granted } from "./permissions.js";
import { accessTokenFor, endSession } from "./auth.js";
import { proofFor } from "./dpop.js";
import { plan, shouldWaitForNextCode } from "./flow-runner.js";

/** Per-tab flow state. Lives here, not in the page, so it survives navigation. */
const tabs = new Map();

/** Stops a tab being retried in a loop after something goes wrong. */
const COOLDOWN_MS = 60_000;

export async function onNavigation(tabId, url, frameId) {
  const managed = await readManaged();
  if (managed.killSwitch) return;

  const host = hostOf(url);
  if (!host) return;

  const state = tabs.get(tabId);
  if (state?.cooldownUntil > Date.now() && state.host === host) return;

  const candidates = await candidatesFor(host);
  if (candidates.length === 0) {
    // The common case, and the important one: no match means no request, no record and
    // no trace anywhere. Visiting an unconfigured site is invisible to every server.
    tabs.delete(tabId);
    return;
  }

  // The browser decides whether we may read this page at all, and it asks the person
  // before the answer can change.
  if ((await granted([host])).length === 0) {
    tabs.set(tabId, { host, status: "needs-permission" });
    return;
  }

  const resolved = await resolveServer(candidates, host);

  tabs.set(tabId, {
    host,
    url,
    frameId,
    status: resolved.needsChoice ? "awaiting-server-choice" : "ready",
    candidates: resolved.needsChoice ? candidates.map(describe) : undefined,
    chosen: resolved.server ?? null,
  });

  await injectExecutor(tabId, frameId);
}

async function candidatesFor(host) {
  const found = [];
  for (const server of await servers()) {
    const policy = await policyFor(server);
    const entry = bestMatch(policy?.entries, host);
    if (entry) found.push({ server, entry, policy });
  }
  return found;
}

function describe({ server, entry }) {
  return {
    id: server.id,
    label: server.label ?? server.url,
    approved: entry.approved,
    mode: entry.mode,
  };
}

/** The identifier of the registered handshake script, so it can be updated in place. */
const HANDSHAKE_SCRIPT_ID = "falh-enrolment-handshake";

/**
 * Registers the enrollment handshake on the origins of the configured servers.
 *
 * It cannot ride along with the executor: that is injected only for hosts a server's
 * policy names, and a FALH server's own address is not one of them — so on the browser
 * this feature exists for, the page would never be answered at all.
 *
 * Only origins the browser has already granted are registered. An origin it has not is
 * indistinguishable, from the page's side, from an extension that is not installed — and
 * both need the same guidance, so nothing is lost by not distinguishing them.
 */
export async function syncHandshakeScript() {
  const scripting = runtime.scripting;
  if (!scripting?.registerContentScripts) return;

  // Asked about by origin, not by host: the scheme is known here, and it is the scheme the
  // script would be registered for.
  const configured = await servers();
  const permitted = new Set(await granted(configured.map((s) => s.id)));
  const matches = configured.filter((s) => permitted.has(s.id)).map((s) => `${s.id}/*`);

  const existing = await scripting
    .getRegisteredContentScripts({ ids: [HANDSHAKE_SCRIPT_ID] })
    .catch(() => []);

  try {
    if (matches.length === 0) {
      if (existing.length > 0) await scripting.unregisterContentScripts({ ids: [HANDSHAKE_SCRIPT_ID] });
      return;
    }

    const script = {
      id: HANDSHAKE_SCRIPT_ID,
      js: ["handshake.js"],
      matches,
      // The page asks as soon as it loads and postMessage is not buffered, so a listener
      // registered any later simply misses the question.
      runAt: "document_start",
      persistAcrossSessions: true,
    };

    if (existing.length > 0) await scripting.updateContentScripts([script]);
    else await scripting.registerContentScripts([script]);
  } catch {
    // Nothing here is worth reporting: the page falls back to its install guidance, which
    // is the correct outcome for a browser that cannot answer.
  }
}

async function injectExecutor(tabId, frameId) {
  try {
    await runtime.scripting.executeScript({
      target: { tabId, frameIds: [frameId] },
      files: ["content.js"],
    });
  } catch {
    // A page the extension may not touch — a browser page, a store page — is not an
    // error worth reporting.
  }
}

/** Handles a message from a content script or the options page. */
export async function handleMessage(message, sender) {
  switch (message?.type) {
    case "state":
      return { ok: true, state: publicState(tabs.get(sender?.tab?.id)) };

    case "choose-server":
      return chooseServer(sender?.tab?.id, message.serverId, message.remember);

    case "request-credentials":
      return requestCredentials(sender?.tab?.id, message);

    case "plan":
      return buildPlan(sender?.tab?.id, message);

    case "preference":
      return storePreference(sender?.tab?.id, message.mode);

    case "report":
      return report(sender?.tab?.id, message);

    case "enrol-status":
      return enrolStatus(message.server);

    case "enrol-configure":
      return enrolConfigure(message.server);

    case "cooldown": {
      const state = tabs.get(sender?.tab?.id);
      if (state) state.cooldownUntil = Date.now() + COOLDOWN_MS;
      return { ok: true };
    }

    default:
      return { ok: false, error: "unknown message" };
  }
}

function publicState(state) {
  if (!state) return null;
  // Deliberately narrow: the content script runs in a page and is told what it needs to
  // display, never anything about other servers or sessions.
  return {
    status: state.status,
    host: state.host,
    candidates: state.candidates,
    server: state.chosen ? { label: state.chosen.server.label ?? state.chosen.server.url } : null,
    mode: state.chosen?.entry?.mode,
    approved: state.chosen?.entry?.approved ?? false,
    profile: state.chosen?.entry?.flow ?? null,
  };
}

async function chooseServer(tabId, serverId, remember) {
  const state = tabs.get(tabId);
  if (!state) return { ok: false, error: "no active page" };

  const candidates = await candidatesFor(state.host);
  const chosen = candidates.find((c) => c.server.id === serverId);
  if (!chosen) return { ok: false, error: "that server no longer covers this site" };

  state.chosen = chosen;
  state.status = "ready";
  state.candidates = undefined;

  if (remember) await rememberChoice(state.host, serverId);
  return { ok: true, state: publicState(state) };
}

/**
 * Fetches a credential.
 *
 * Called only once the content script has confirmed a login form is present and its
 * fields are empty. Asking earlier would mean holding a secret in memory while waiting
 * for a page that may never present one.
 */
async function requestCredentials(tabId, message) {
  const state = tabs.get(tabId);
  if (!state?.chosen) return { ok: false, error: "no server selected for this page" };

  const { server, entry } = state.chosen;
  const token = await accessTokenFor(server);
  if (!token) return { ok: false, error: "not signed in" };

  const url = server.url.replace(/\/$/, "") + "/api/v1/credentials";
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `DPoP ${token}`,
      DPoP: await proofFor(server.id, "POST", url, token),
    },
    body: JSON.stringify({
      host: state.host,
      url: state.url,
      profile_id: entry.profile_id ?? "",
    }),
    // Nothing about a credential response may be reused from a cache.
    cache: "no-store",
  });

  if (response.status === 401) {
    const problem = await response.json().catch(() => ({}));
    if (problem.error === "session_revoked") {
      await endSession(server.id);
      return { ok: false, error: "your session was ended; sign in again", terminal: true };
    }
    if (problem.error === "insufficient_user_authentication") {
      return { ok: false, error: "this credential needs a stronger sign-in", stepUp: true };
    }
    return { ok: false, error: "not signed in" };
  }
  if (!response.ok) {
    const problem = await response.json().catch(() => ({}));
    return { ok: false, error: problem.error_description ?? "the credential was refused" };
  }

  const credential = await response.json();
  state.attemptId = credential.attempt_id;
  state.credentialId = credential.credential_id;

  return { ok: true, credential };
}

/**
 * Reports whether this server is already set up, and whether policy put it there.
 *
 * Answering at all requires the browser to have granted access to the asking origin, so
 * this cannot be used to enumerate anything: a page that has not been permitted never gets
 * a content script to relay the question.
 */
async function enrolStatus(origin) {
  const match = await serverFor(origin);
  return { ok: true, configured: Boolean(match), managed: Boolean(match?.managed) };
}

/**
 * Opens the extension's own setup page for a proposed server.
 *
 * The confirmation deliberately does not happen here. A page can ask; only an
 * extension-owned page can present the question, and a website cannot draw one of those.
 */
async function enrolConfigure(origin) {
  await runtime.tabs.create({
    url: runtime.runtime.getURL(`enrol.html#server=${encodeURIComponent(origin)}`),
  });
  return { ok: true };
}

/**
 * Builds the instruction list for this page.
 *
 * The credential lives in this function and in the instructions it returns. Nothing
 * retains it: the tab state holds identifiers, never values.
 */
async function buildPlan(tabId, message) {
  const state = tabs.get(tabId);
  if (!state?.chosen) return { ok: false, error: "no server selected for this page" };

  const entry = state.chosen.entry;
  const credential = message.credential ?? {};

  // A code with two seconds left produces a failure indistinguishable from a wrong
  // password, which would pause a perfectly good credential.
  if (shouldWaitForNextCode(credential.otp_valid_for_seconds)) {
    await new Promise((resolve) => setTimeout(resolve, (credential.otp_valid_for_seconds + 1) * 1000));
    const refreshed = await requestCredentials(tabId, message);
    if (refreshed.ok) return buildPlan(tabId, { ...message, credential: refreshed.credential });
  }

  return plan({
    profile: entry.approved ? entry.flow : null,
    detected: message.detected,
    credential: {
      username: credential.username,
      password: credential.password,
      otp: credential.otp,
    },
    approved: Boolean(entry.approved),
  });
}

/** Records how the banner should behave here in future. */
async function storePreference(tabId, mode) {
  const state = tabs.get(tabId);
  if (!state?.chosen) return { ok: true };

  const { server } = state.chosen;
  const token = await accessTokenFor(server);
  if (!token) return { ok: true };

  const url = server.url.replace(/\/$/, "") + "/api/v1/preferences";
  await fetch(url, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      Authorization: `DPoP ${token}`,
      DPoP: await proofFor(server.id, "PUT", url, token),
    },
    body: JSON.stringify({ scope: "host", host: state.host, mode }),
    cache: "no-store",
  }).catch(() => {});

  return { ok: true };
}

/** Passes an outcome back to the server that released the credential. */
async function report(tabId, message) {
  const state = tabs.get(tabId);
  if (!state?.chosen) return { ok: true };

  const { server } = state.chosen;
  const token = await accessTokenFor(server);
  if (!token) return { ok: true };

  const url = server.url.replace(/\/$/, "") + "/api/v1/telemetry";
  await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `DPoP ${token}`,
      DPoP: await proofFor(server.id, "POST", url, token),
    },
    // Only what follows from a credential this server released. There is no way to
    // report having merely seen a page, and no endpoint that would accept one.
    body: JSON.stringify({
      attempt_id: state.attemptId ?? "",
      credential_id: state.credentialId ?? "",
      profile_id: state.chosen.entry.profile_id ?? "",
      outcome: message.outcome,
      failure_reason: message.failureReason ?? "",
      locator_ranks: message.locatorRanks ?? [],
    }),
    cache: "no-store",
  }).catch(() => {
    // Telemetry is best effort. Failing to report must never break a sign-in.
  });

  return { ok: true };
}
