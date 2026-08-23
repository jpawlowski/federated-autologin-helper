// The background entry point.
//
// Everything the extension decides happens here. The content script is a thin executor
// that gets injected into a page when there is something to do; it holds no state and
// makes no decisions, because a page load would destroy both.

import { runtime, lockDownSessionStorage, readManaged } from "../common/browser.js";
import { hostOf, bestMatch } from "../common/policy.js";
import { servers, resolveServer, SERVERS_KEY } from "./servers.js";
import { policyFor } from "./policy-sync.js";
import { granted } from "./permissions.js";
import { onNavigation, handleMessage, syncHandshakeScript } from "./coordinator.js";

runtime.runtime.onInstalled.addListener(async (details) => {
  await lockDownSessionStorage();
  await syncHandshakeScript();

  // On a fresh install, open the setup page.
  //
  // This is what makes Firefox workable at all: a web page there cannot link to an
  // extension page, because the moz-extension:// UUID is random per profile. So the
  // extension has to bring somebody here itself. A managed browser already has its
  // servers from policy and needs none of this.
  if (details.reason !== "install") return;

  const managed = await readManaged();
  if (managed.servers?.length > 0) return;

  await runtime.runtime.openOptionsPage?.();
});

runtime.runtime.onStartup?.addListener(async () => {
  await lockDownSessionStorage();
  await syncHandshakeScript();
});

// Whoever changes the server list — the options page, the setup page, enterprise policy —
// the registration follows. Watching the store rather than wrapping every writer means a
// new writer cannot forget to do it.
runtime.storage.onChanged.addListener((changes, area) => {
  if (area === "managed" || (area === "local" && SERVERS_KEY in changes)) {
    syncHandshakeScript().catch(() => {});
  }
});

// The registration depends on two things, not one: a server being configured, and the
// browser having granted access to it. Setting a server up does both, in that order, so
// watching only the first registered nothing — the permission arrived a moment too late
// and nothing looked again.
runtime.permissions.onAdded?.addListener(() => {
  syncHandshakeScript().catch(() => {});
});
runtime.permissions.onRemoved?.addListener(() => {
  syncHandshakeScript().catch(() => {});
});

// A page load is the only thing that starts anything. Nothing polls tabs, and nothing
// looks at a page the policy does not name.
runtime.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  await onNavigation(details.tabId, details.url, details.frameId);
});

// Single-page applications transition without a page load, so history changes count too.
runtime.webNavigation.onHistoryStateUpdated?.addListener(async (details) => {
  if (details.frameId !== 0) return;
  await onNavigation(details.tabId, details.url, details.frameId);
});

runtime.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender).then(sendResponse).catch((error) => {
    sendResponse({ ok: false, error: String(error?.message ?? error) });
  });
  // Keeps the channel open for the asynchronous reply.
  return true;
});

/**
 * Reports what the extension would do for a URL, without doing it.
 *
 * The options page uses this to show a person exactly which sites each server can act on,
 * which is the transparency counterpart to the permissions the browser enforces.
 */
export async function inspect(url) {
  const managed = await readManaged();
  if (managed.killSwitch) return { active: false, reason: "disabled by policy" };

  const host = hostOf(url);
  if (!host) return { active: false, reason: "not a web page" };

  const candidates = [];
  for (const server of await servers()) {
    const policy = await policyFor(server);
    const entry = bestMatch(policy?.entries, host);
    if (entry) candidates.push({ server, entry });
  }

  if (candidates.length === 0) {
    // Nothing happens, and nothing is sent anywhere.
    return { active: false, reason: "no configured server covers this site" };
  }

  const permitted = await granted([host]);
  const resolved = await resolveServer(candidates, host);

  return {
    active: true,
    host,
    hasPermission: permitted.length > 0,
    ...resolved,
  };
}
