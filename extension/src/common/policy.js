// Host matching and the limits the extension places on a server's policy.
//
// The matching rules are the same as the server's, and deliberately reimplemented here
// rather than trusted: the extension is the user's agent. A server asking it to act on
// every site on the internet should not be obeyed simply because it asked.

/**
 * Endings that must never be wildcarded. Not the full public suffix list — the extension
 * only needs to refuse the obviously catastrophic cases.
 */
const PUBLIC_SUFFIXES = new Set([
  "com", "org", "net", "edu", "gov", "int", "mil",
  "de", "uk", "fr", "nl", "eu", "io", "co", "ch", "at", "us", "info",
]);

/** The most host patterns a single server may ask the extension to watch. */
export const MAX_PATTERNS = 500;

/**
 * Reports whether a host is covered by a pattern.
 *
 * Comparison is label-wise. A string suffix would accept evil-app.intern for the pattern
 * app.intern, which is the bypass this exists to prevent.
 */
export function matchHost(pattern, host) {
  const p = String(pattern ?? "").trim().toLowerCase();
  const h = String(host ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!p || !h) return false;

  if (p.startsWith("*.")) {
    const suffix = p.slice(2);
    if (!suffix) return false;
    // The wildcard stands for at least one label: *.intern covers app.intern, not
    // intern itself.
    return h.endsWith("." + suffix) && h.length > suffix.length + 1;
  }
  return h === p;
}

/** Ranks a pattern so the most specific match wins when several apply. */
export function specificity(pattern) {
  const p = String(pattern ?? "").trim().toLowerCase();
  const labels = p.split(".").length;
  return p.startsWith("*.") ? labels : 1000 + labels;
}

/**
 * Reports why a pattern is unacceptable, or null when it is fine.
 *
 * This runs on every policy the extension receives. A server that sends something too
 * broad gets it refused and surfaced in the options page, not applied.
 */
export function patternProblem(pattern) {
  const p = String(pattern ?? "").trim().toLowerCase();

  if (!p) return "empty";
  if (p === "*" || p === "*.") return "would match every site";
  if (p.includes("/")) return "contains a path";
  if (p.includes(":")) return "contains a port or scheme";
  if (p.startsWith(".")) return "starts with a dot";
  if (/[\^$\\[\]()+?|]/.test(p)) return "looks like a regular expression";

  const wildcard = p.startsWith("*.");
  const body = wildcard ? p.slice(2) : p;
  if (body.includes("*")) return "has a wildcard other than a leading *.";

  const labels = body.split(".");
  if (labels.some((l) => l === "")) return "has an empty label";

  if (wildcard) {
    // The rule is not how many labels but whether they are all public suffixes.
    // *.intern is normal on a private network; *.com is not, and neither is *.co.uk.
    if (labels.every((l) => PUBLIC_SUFFIXES.has(l))) return "covers a whole public suffix";
  } else if (labels.length < 2) {
    return "is not a host name";
  }
  return null;
}

/**
 * Filters a server's policy down to what the extension is willing to act on, and reports
 * what was refused so the options page can show it.
 */
export function sanitisePolicy(entries) {
  const accepted = [];
  const refused = [];

  for (const entry of entries ?? []) {
    if (accepted.length >= MAX_PATTERNS) {
      refused.push({ host: entry?.host, reason: `more than ${MAX_PATTERNS} patterns` });
      continue;
    }
    const problem = patternProblem(entry?.host);
    if (problem) {
      refused.push({ host: entry?.host, reason: problem });
      continue;
    }
    accepted.push(entry);
  }
  return { accepted, refused };
}

/** Finds the best matching entry for a host, or null. */
export function bestMatch(entries, host) {
  let best = null;
  for (const entry of entries ?? []) {
    if (!matchHost(entry.host, host)) continue;
    if (!best || specificity(entry.host) > specificity(best.host)) best = entry;
  }
  return best;
}

/** Extracts the host from a URL, or null when it is not one we act on. */
export function hostOf(url) {
  try {
    const parsed = new URL(url);
    // Only pages. Anything else is not a login form.
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    return parsed.hostname;
  } catch {
    return null;
  }
}
