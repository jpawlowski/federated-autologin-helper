// Host permissions, requested per origin rather than held for everything.
//
// The manifest asks for no host access at all. What the extension may read is derived
// from the policies it has been given, and granted by the person or by enterprise policy.
//
// This is the strongest of the anti-tracking guarantees, because the browser enforces it
// rather than our code: if a server's policy grows to cover new sites, the browser asks
// before the extension can read any of them. A silent expansion is not possible.

import { runtime } from "../common/browser.js";

/** Turns a host pattern into the match pattern the browser understands. */
function matchPattern(host) {
  return host.startsWith("*.") ? `*://${host}/*` : `*://${host}/*`;
}

/** Reports which of these hosts the extension may already read. */
export async function granted(hosts) {
  const results = await Promise.all(
    hosts.map(async (host) => ({
      host,
      ok: await runtime.permissions.contains({ origins: [matchPattern(host)] }),
    })),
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
  return runtime.permissions.request({ origins: hosts.map(matchPattern) });
}

/** Gives back access to hosts no configured server covers any more. */
export async function pruneTo(hosts) {
  const wanted = new Set(hosts.map(matchPattern));
  const current = await runtime.permissions.getAll();

  const stale = (current.origins ?? []).filter(
    (origin) => origin !== "https://*/*" && !wanted.has(origin),
  );
  if (stale.length === 0) return 0;

  await runtime.permissions.remove({ origins: stale });
  return stale.length;
}
