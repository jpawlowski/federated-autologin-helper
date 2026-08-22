// Fetching and caching each server's policy.
//
// The policy is the list of hosts a person could obtain a credential for. It is fetched
// periodically and matched locally, which is what makes the anti-tracking property hold:
// the extension never asks a server whether a given site is covered, so visiting an
// unconfigured page produces no network traffic at all.
//
// The poll itself looks identical whatever the person is browsing.

import { readSession, writeSession, readLocal, writeLocal } from "../common/browser.js";
import { sanitisePolicy } from "../common/policy.js";
import { accessTokenFor, endSession } from "./auth.js";
import { proofFor } from "./dpop.js";

const POLICY_KEY = "falh.policies";
const REFUSED_KEY = "falh.refusedPatterns";

/** How long a cached policy is used before being refreshed. */
const MAX_AGE_MS = 5 * 60 * 1000;

/** Returns the cached policy for a server, refreshing it when stale. */
export async function policyFor(server) {
  const cached = (await readSession(POLICY_KEY, {}))[server.id];
  if (cached && Date.now() - cached.fetchedAt < MAX_AGE_MS) return cached;

  try {
    return await refreshPolicy(server, cached);
  } catch {
    // A server that cannot be reached should not stop the ones that can. The stale
    // policy keeps working until it ages out.
    return cached ?? null;
  }
}

export async function refreshPolicy(server, cached) {
  const token = await accessTokenFor(server);
  if (!token) return cached ?? null;

  const url = server.url.replace(/\/$/, "") + "/api/v1/policy";
  const headers = {
    Authorization: `DPoP ${token}`,
    DPoP: await proofFor(server.id, "GET", url, token),
  };
  if (cached?.etag) headers["If-None-Match"] = cached.etag;

  const response = await fetch(url, { headers, cache: "no-store" });

  if (response.status === 304 && cached) {
    return storePolicy(server.id, { ...cached, fetchedAt: Date.now() });
  }
  if (response.status === 401) {
    // The server tells us why. A revoked session means discarding the key and starting
    // again rather than retrying with something that will never work.
    await endSession(server.id);
    return null;
  }
  if (!response.ok) throw new Error(`policy request failed: ${response.status}`);

  const body = await response.json();
  const { accepted, refused } = sanitisePolicy(body.entries);

  if (refused.length > 0) {
    // Surfaced in the options page rather than swallowed: a server sending patterns
    // this broad is either misconfigured or should not be trusted, and either way
    // someone should see it.
    await recordRefused(server.id, refused);
  }

  return storePolicy(server.id, {
    entries: accepted,
    capabilities: body.capabilities ?? [],
    apiVersion: body.api_version,
    etag: response.headers.get("ETag"),
    fetchedAt: Date.now(),
  });
}

async function storePolicy(serverId, policy) {
  const all = await readSession(POLICY_KEY, {});
  all[serverId] = policy;
  await writeSession(POLICY_KEY, all);
  return policy;
}

async function recordRefused(serverId, refused) {
  const all = await readLocal(REFUSED_KEY, {});
  all[serverId] = refused;
  await writeLocal(REFUSED_KEY, all);
}

export async function refusedPatterns() {
  return readLocal(REFUSED_KEY, {});
}

/**
 * Reports whether a server offers a capability.
 *
 * The extension updates itself through a browser store while servers are updated by
 * whoever runs them, so the two drift apart permanently. Asking rather than assuming is
 * what keeps an older server working instead of failing in a way nobody can explain.
 */
export function hasCapability(policy, capability) {
  return (policy?.capabilities ?? []).includes(capability);
}
