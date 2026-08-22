// Sign-in against an identity provider, and the FALH session that follows it.
//
// The extension runs its own PKCE flow rather than relying on the server's cookie. The
// redirect URL belongs to this extension identifier and nothing else can receive it,
// which ties the flow to us at the browser level.
//
// What comes back from the provider is exchanged once for a FALH session: a short-lived
// access token plus a refresh handle the server can revoke immediately.

import { runtime, redirectURL, readSession, writeSession, clearSession } from "../common/browser.js";
import { proofFor, discardKey } from "./dpop.js";

const SESSION_KEY = "falh.sessions";

function base64url(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function pkcePair() {
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, challenge: base64url(digest) };
}

/** Reads the provider's metadata. Nothing is hard-coded; every endpoint comes from here. */
async function discover(issuer) {
  const url = issuer.replace(/\/$/, "") + "/.well-known/openid-configuration";
  const response = await fetch(url, { cache: "no-store" });
  if (!response.ok) throw new Error(`the identity provider at ${issuer} did not answer discovery`);
  return response.json();
}

/**
 * Signs in interactively, or silently when the provider session still exists.
 *
 * Silent first: someone already signed in at their identity provider should not be asked
 * again, and a silent attempt costs nothing when it fails.
 */
export async function signIn(server, { interactive = false, acrValues = null } = {}) {
  const metadata = await discover(server.issuer);
  const { verifier, challenge } = await pkcePair();
  const state = base64url(crypto.getRandomValues(new Uint8Array(16)));
  const nonce = base64url(crypto.getRandomValues(new Uint8Array(16)));

  const authUrl = new URL(metadata.authorization_endpoint);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", server.clientId);
  authUrl.searchParams.set("redirect_uri", redirectURL());
  authUrl.searchParams.set("scope", server.scope ?? "openid profile email");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("nonce", nonce);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  if (!interactive) authUrl.searchParams.set("prompt", "none");
  if (acrValues) authUrl.searchParams.set("acr_values", acrValues);

  const redirected = await runtime.identity.launchWebAuthFlow({
    url: authUrl.toString(),
    interactive,
  });
  if (!redirected) throw new Error("the sign-in was cancelled");

  const returned = new URL(redirected);
  if (returned.searchParams.get("state") !== state) {
    throw new Error("the sign-in response could not be matched to this request");
  }
  // RFC 9207: when the provider echoes its issuer, checking it closes the mix-up attack
  // where a response from one provider is replayed against another.
  const issuerEcho = returned.searchParams.get("iss");
  if (issuerEcho && issuerEcho !== metadata.issuer) {
    throw new Error("the sign-in response came from an unexpected issuer");
  }
  const error = returned.searchParams.get("error");
  if (error) throw new Error(`the identity provider refused: ${error}`);

  const code = returned.searchParams.get("code");
  if (!code) throw new Error("the identity provider returned no authorization code");

  const tokens = await exchangeCode(server, metadata, code, verifier);
  return establishSession(server, tokens.id_token);
}

/**
 * Exchanges the authorization code.
 *
 * Directly against the provider by default. Where the provider's token endpoint does not
 * answer extension origins with CORS headers — Entra unless the redirect URIs are
 * registered under the single-page application platform — the server performs the
 * exchange instead. PKCE is preserved either way.
 */
async function exchangeCode(server, metadata, code, verifier) {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectURL(),
    client_id: server.clientId,
    code_verifier: verifier,
  });

  if (server.tokenExchange !== "via_server") {
    try {
      const response = await fetch(metadata.token_endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
        cache: "no-store",
      });
      if (response.ok) return response.json();
    } catch {
      // A CORS failure is indistinguishable from a network failure here, so falling
      // through to the server is the only way to tell them apart in practice.
    }
  }

  const response = await fetch(server.url.replace(/\/$/, "") + "/auth/ext/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
    cache: "no-store",
  });
  if (!response.ok) throw new Error("the authorization code could not be exchanged");
  return response.json();
}

/** Exchanges a verified identity token for a FALH session. */
async function establishSession(server, idToken) {
  const url = server.url.replace(/\/$/, "") + "/api/v1/session";
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      DPoP: await proofFor(server.id, "POST", url, ""),
    },
    body: JSON.stringify({
      id_token: idToken,
      extension_id: runtime.runtime.id,
      extension_version: runtime.runtime.getManifest().version,
    }),
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`${server.label ?? server.url} refused the sign-in`);
  }

  const grant = await response.json();
  await storeSession(server.id, {
    accessToken: grant.access_token,
    refreshHandle: grant.refresh_handle,
    expiresAt: Date.now() + grant.expires_in * 1000,
    capabilities: grant.capabilities ?? [],
    apiVersion: grant.api_version,
  });
  return grant;
}

/** Returns a usable access token, refreshing or re-authenticating as needed. */
export async function accessTokenFor(server) {
  const session = await sessionFor(server.id);

  // A minute of headroom, so a token does not expire between being read and being used.
  if (session?.accessToken && session.expiresAt > Date.now() + 60_000) {
    return session.accessToken;
  }

  if (session?.refreshHandle) {
    try {
      return await refresh(server, session.refreshHandle);
    } catch {
      // A refused refresh means the session is gone: revoked, swept, or the handle was
      // replayed. Either way the key that identified it must go too.
      await endSession(server.id);
    }
  }

  // Silent first. Someone already signed in at their provider should not be prompted.
  try {
    const grant = await signIn(server, { interactive: false });
    return grant.access_token;
  } catch {
    return null;
  }
}

async function refresh(server, handle) {
  const url = server.url.replace(/\/$/, "") + "/api/v1/session/refresh";
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      DPoP: await proofFor(server.id, "POST", url, ""),
    },
    body: JSON.stringify({ refresh_handle: handle }),
    cache: "no-store",
  });

  if (!response.ok) throw new Error("the session could not be refreshed");

  const grant = await response.json();
  await storeSession(server.id, {
    accessToken: grant.access_token,
    refreshHandle: grant.refresh_handle,
    expiresAt: Date.now() + grant.expires_in * 1000,
    capabilities: grant.capabilities ?? [],
    apiVersion: grant.api_version,
  });
  return grant.access_token;
}

/** Discards everything belonging to a session, key included. */
export async function endSession(serverId) {
  const all = await readSession(SESSION_KEY, {});
  delete all[serverId];
  if (Object.keys(all).length === 0) {
    await clearSession(SESSION_KEY);
  } else {
    await writeSession(SESSION_KEY, all);
  }
  await discardKey(serverId);
}

export async function sessionFor(serverId) {
  const all = await readSession(SESSION_KEY, {});
  return all[serverId] ?? null;
}

async function storeSession(serverId, session) {
  const all = await readSession(SESSION_KEY, {});
  all[serverId] = session;
  // Session storage only: memory-backed, gone on restart, and out of reach of content
  // scripts.
  await writeSession(SESSION_KEY, all);
}
