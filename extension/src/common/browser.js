// A thin compatibility layer over the two extension runtimes.
//
// Chrome exposes `chrome`, Firefox exposes both `browser` and `chrome`. Promises are
// available on both for the APIs used here, so the only real difference is the global
// name.

export const runtime = globalThis.browser ?? globalThis.chrome;

export const BROWSER = typeof __FALH_BROWSER__ === "string" ? __FALH_BROWSER__ : "chrome";

/** True when this build may use the debugger-based input path. */
export const ALLOW_DEBUGGER =
  typeof __FALH_ALLOW_DEBUGGER__ === "boolean" ? __FALH_ALLOW_DEBUGGER__ : false;

/**
 * The redirect URL the identity provider must have registered.
 *
 * Only the extension with this exact identifier can receive the redirect, which is what
 * ties the sign-in flow to our extension rather than to anything else claiming to be it.
 */
export function redirectURL() {
  return runtime.identity.getRedirectURL();
}

/** Reads a value from local storage, which never holds a secret. */
export async function readLocal(key, fallback) {
  const stored = await runtime.storage.local.get(key);
  return stored[key] ?? fallback;
}

export async function writeLocal(key, value) {
  await runtime.storage.local.set({ [key]: value });
}

/**
 * Session storage is memory-backed and does not survive a browser restart, which is why
 * tokens live here and nowhere else. Restricting the access level keeps content scripts
 * out of it: a script running in a page must never be able to read a token.
 */
export async function readSession(key, fallback) {
  const stored = await runtime.storage.session.get(key);
  return stored[key] ?? fallback;
}

export async function writeSession(key, value) {
  await runtime.storage.session.set({ [key]: value });
}

export async function clearSession(key) {
  await runtime.storage.session.remove(key);
}

/** Restricts session storage to privileged contexts. Chrome only; harmless elsewhere. */
export async function lockDownSessionStorage() {
  try {
    await runtime.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  } catch {
    // Firefox has no such setting and does not expose session storage to content
    // scripts in the first place.
  }
}

/** Reads the policy-provided configuration, if this browser is managed. */
export async function readManaged() {
  try {
    return await runtime.storage.managed.get(null);
  } catch {
    return {};
  }
}
