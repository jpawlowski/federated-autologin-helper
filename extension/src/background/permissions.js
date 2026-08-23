// Host permissions, requested per origin rather than held for everything.
//
// The manifest asks for no host access at all. What the extension may read is derived
// from the policies it has been given, and granted by the person or by enterprise policy.
//
// This is the strongest of the anti-tracking guarantees, because the browser enforces it
// rather than our code: if a server's policy grows to cover new sites, the browser asks
// before the extension can read any of them. A silent expansion is not possible.

import { runtime } from "../common/browser.js";

/**
 * The pattern to ask the browser for.
 *
 * A full address keeps its own scheme. A bare host — which is how a server's policy names
 * one — becomes https, because that is the only scheme the manifest declares as optional.
 * Asking for `*://host/*` is refused outright: it covers http as well, and a request has
 * to be a subset of what the manifest allows. That refusal is silent enough to look like
 * somebody declining a prompt they were never shown.
 */
function requestPattern(host) {
  if (host.includes("://")) {
    try {
      const url = new URL(host);
      return `${url.protocol}//${url.host}/*`;
    } catch {
      // Fall through and treat it as a host pattern.
    }
  }
  return `https://${host}/*`;
}

/**
 * The patterns that would each count as access to this host.
 *
 * Both schemes for a bare host, because holding one of them is access. Only https can be
 * asked for, but a managed browser can be given either by policy, and a development build
 * holds http for localhost — reporting those as "not permitted" would be wrong.
 */
function heldPatterns(host) {
  const asked = requestPattern(host);
  if (host.includes("://")) return [asked];
  return [asked, `http://${host}/*`];
}

/** Reports which of these hosts the extension may already read. */
export async function granted(hosts) {
  const results = await Promise.all(
    hosts.map(async (host) => {
      const held = await Promise.all(
        heldPatterns(host).map((origin) => runtime.permissions.contains({ origins: [origin] })),
      );
      return { host, ok: held.some(Boolean) };
    }),
  );
  return results.filter((r) => r.ok).map((r) => r.host);
}

export async function missing(hosts) {
  const have = new Set(await granted(hosts));
  return hosts.filter((h) => !have.has(h));
}

/**
 * Asks for access to specific hosts.
 *
 * Must be called from a user gesture, so it belongs to the options page rather than to
 * background processing. That constraint is the browser's, and it is the right one: the
 * moment the set of readable sites grows is exactly the moment a person should be told.
 */
export async function request(hosts) {
  if (hosts.length === 0) return true;
  return runtime.permissions.request({ origins: hosts.map(requestPattern) });
}

/** Gives back access to hosts no configured server covers any more. */
export async function pruneTo(hosts) {
  const wanted = new Set(hosts.flatMap(heldPatterns));
  const current = await runtime.permissions.getAll();

  const stale = (current.origins ?? []).filter(
    (origin) => origin !== "https://*/*" && !wanted.has(origin),
  );
  if (stale.length === 0) return 0;

  await runtime.permissions.remove({ origins: stale });
  return stale.length;
}
