// The proof-of-possession key, one per configured server.
//
// The key is generated non-extractable, so neither our own code nor anything that manages
// to run in the extension can read the private half out. That is what makes a stolen
// token useless: it can only be presented alongside a proof, and only this browser can
// produce one.
//
// The handle lives in IndexedDB because it must survive the service worker being shut
// down, which happens constantly under MV3. What is stored is the CryptoKey handle, not
// key material.

const DB_NAME = "falh-keys";
const STORE = "dpop";

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function withStore(mode, fn) {
  const db = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const result = fn(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(result.result ?? result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

/** Returns the key pair for a server, generating one on first use. */
export async function keyFor(serverId) {
  const existing = await withStore("readonly", (store) => store.get(serverId));
  if (existing?.privateKey) return existing;

  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    // Not exportable. Deliberate and load-bearing: an attacker who can run code in the
    // extension can use the key but cannot take it away.
    false,
    ["sign", "verify"],
  );

  await withStore("readwrite", (store) => store.put(pair, serverId));
  return pair;
}

/**
 * Discards the key for a server.
 *
 * Called whenever a session ends for any reason: signing out, a revocation reported by
 * the server, or a refused refresh. A new session gets a new key, so a session that was
 * ended cannot be resurrected with the key it used.
 */
export async function discardKey(serverId) {
  await withStore("readwrite", (store) => store.delete(serverId));
}

function base64url(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function publicJWK(pair) {
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  // Only the members RFC 7638 includes, in the order it fixes. Anything else changes the
  // thumbprint and invalidates every session bound to it.
  return { kty: "EC", crv: jwk.crv, x: jwk.x, y: jwk.y };
}

/**
 * Builds a proof for one request.
 *
 * The proof covers the method and URL, so it cannot be lifted onto a different request,
 * and carries a hash of the access token when there is one, so it cannot be reused with
 * a different token.
 */
export async function proofFor(serverId, method, url, accessToken) {
  const pair = await keyFor(serverId);
  const jwk = await publicJWK(pair);

  const header = { typ: "dpop+jwt", alg: "ES256", jwk };
  const claims = {
    htm: method,
    // Query and fragment are excluded by the specification.
    htu: url.split(/[?#]/)[0],
    iat: Math.floor(Date.now() / 1000),
    jti: base64url(crypto.getRandomValues(new Uint8Array(16))),
  };

  if (accessToken) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(accessToken));
    claims.ath = base64url(digest);
  }

  const encoder = new TextEncoder();
  const encode = (value) => base64url(encoder.encode(JSON.stringify(value)));
  const signed = `${encode(header)}.${encode(claims)}`;

  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    pair.privateKey,
    encoder.encode(signed),
  );

  return `${signed}.${base64url(signature)}`;
}
