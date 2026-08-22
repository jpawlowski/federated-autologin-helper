// The configured servers, and the choice of which to use when more than one applies.
//
// Each server is entirely independent: its own identity provider client, its own
// proof-of-possession key, its own session, its own policy. Nothing is shared, because
// sharing any of it would make the compromise of one server the compromise of all.

import { readLocal, writeLocal, readManaged } from "../common/browser.js";
import { identifierFor } from "../common/origin.js";

/** The storage key the configured servers live under. Watched, so registrations follow. */
export const SERVERS_KEY = "falh.servers";
const CHOICES_KEY = "falh.serverChoices";

/**
 * Returns every configured server: those set by policy in a managed browser, and those
 * the person added themselves.
 *
 * Policy-provided entries cannot be edited or removed from the options page. In an
 * unmanaged browser there simply are none, which is why the options page exists at all.
 */
export async function servers() {
  const managed = await readManaged();
  const local = await readLocal(SERVERS_KEY, []);

  const fromPolicy = (managed.servers ?? []).map((s) => ({
    ...s,
    id: identifierFor(s.url),
    managed: true,
  }));
  const fromUser = local.map((s) => ({ ...s, id: identifierFor(s.url), managed: false }));

  // A policy entry wins over a hand-added one for the same URL.
  const byId = new Map();
  for (const server of [...fromUser, ...fromPolicy]) byId.set(server.id, server);
  return [...byId.values()];
}

/** The configured server for an origin, or null. One definition, three callers. */
export async function serverFor(url) {
  const id = identifierFor(url);
  return (await servers()).find((s) => s.id === id) ?? null;
}

export async function addServer(server) {
  const local = await readLocal(SERVERS_KEY, []);
  const id = identifierFor(server.url);
  const without = local.filter((s) => identifierFor(s.url) !== id);
  await writeLocal(SERVERS_KEY, [...without, server]);
}

export async function removeServer(url) {
  const local = await readLocal(SERVERS_KEY, []);
  const id = identifierFor(url);
  await writeLocal(SERVERS_KEY, local.filter((s) => identifierFor(s.url) !== id));
  await forgetChoicesFor(id);
}

/**
 * Remembers which server to use for a site when several hold credentials for it.
 *
 * **This never leaves the browser.** Storing it on a server would tell that server that
 * another one also holds credentials for the same host — information about a different
 * organisation entirely, and none of its business.
 */
export async function rememberChoice(host, serverId) {
  const choices = await readLocal(CHOICES_KEY, {});
  choices[host] = serverId;
  await writeLocal(CHOICES_KEY, choices);
}

export async function choiceFor(host) {
  const choices = await readLocal(CHOICES_KEY, {});
  return choices[host] ?? null;
}

/** Undoes a remembered choice, so the question is asked again. */
export async function forgetChoice(host) {
  const choices = await readLocal(CHOICES_KEY, {});
  delete choices[host];
  await writeLocal(CHOICES_KEY, choices);
}

export async function allChoices() {
  return readLocal(CHOICES_KEY, {});
}

export async function forgetAllChoices() {
  await writeLocal(CHOICES_KEY, {});
}

async function forgetChoicesFor(serverId) {
  const choices = await readLocal(CHOICES_KEY, {});
  for (const [host, id] of Object.entries(choices)) {
    if (id === serverId) delete choices[host];
  }
  await writeLocal(CHOICES_KEY, choices);
}

/**
 * Decides which server to use for a host.
 *
 * One candidate: use it, no question. Several: use the remembered choice if there is one,
 * otherwise report that a choice is needed so the banner can ask. A remembered server
 * that no longer has credentials falls back to asking again rather than failing quietly.
 */
export async function resolveServer(candidates, host) {
  if (candidates.length === 0) return { server: null, needsChoice: false };
  if (candidates.length === 1) return { server: candidates[0], needsChoice: false };

  const remembered = await choiceFor(host);
  if (remembered) {
    const match = candidates.find((c) => c.server.id === remembered);
    if (match) return { server: match, needsChoice: false };
    // The remembered server no longer offers this site. Asking again is better than
    // silently using a different one.
    await forgetChoice(host);
  }

  return { server: null, needsChoice: true, candidates };
}
