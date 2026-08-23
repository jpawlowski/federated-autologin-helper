// The extension's own setup page.
//
// It exists because confirmation must happen somewhere a website cannot draw. The page that
// sent somebody here can propose a server; it cannot present the confirmation, and cannot
// make it look like something else.
//
// Chrome and Edge arrive with the server in the fragment, so there is nothing to type.
// Firefox cannot be linked to from a web page — it assigns a random per-profile UUID for
// moz-extension:// URLs — so it opens on installation and asks for the address instead.

import { addServer, serverFor } from "../background/servers.js";
import { request } from "../background/permissions.js";

const $ = (id) => document.getElementById(id);

/** Reads the proposal out of the fragment, which never reaches a server log. */
function proposalFromFragment() {
  const params = new URLSearchParams(window.location.hash.slice(1));
  const server = params.get("server");
  return server ? { server, target: params.get("target") } : null;
}

/**
 * Fetches the server's public configuration.
 *
 * This is what keeps setup down to an address: the issuer, client identifier and audience
 * all come from here, so nobody has to be given three more things to type.
 */
async function discover(origin) {
  const response = await fetch(new URL("/.well-known/falh-configuration", origin), {
    cache: "no-store",
  });
  if (!response.ok) throw new Error("That address did not answer as a FALH server.");

  const config = await response.json();
  if (!config.issuer || !config.client_id) {
    throw new Error("That server's configuration is incomplete.");
  }
  return config;
}

function fail(message) {
  $("problem").textContent = message;
  $("problem").hidden = false;
}

function show(section) {
  for (const id of ["proposal", "manual", "done"]) $(id).hidden = id !== section;
}

/**
 * The last panel: what happened, and the way on to the application if there is one.
 *
 * The link is the one place the extension turns an opaque token into a navigation, so it
 * is built here and nowhere else.
 */
function showDone(text, origin, target) {
  $("done-text").textContent = text;
  if (target) {
    const go = $("go");
    go.href = new URL(`/enrol/target/${encodeURIComponent(target)}`, origin).toString();
    go.hidden = false;
  }
  show("done");
}

let pending = null;

async function propose(origin, target) {
  let config;
  try {
    config = await discover(origin);
  } catch (error) {
    fail(error.message);
    show("manual");
    return;
  }

  pending = { origin, target, config };

  $("server").textContent = config.server ?? origin;
  $("organisation").textContent = config.label ?? "—";
  $("issuer").textContent = config.issuer;
  show("proposal");
}

$("confirm").addEventListener("click", async () => {
  if (!pending) return;
  $("confirm").disabled = true;

  const { origin, config, target } = pending;

  await addServer({
    url: config.server ?? origin,
    label: config.label,
    issuer: config.issuer,
    clientId: config.client_id,
    audience: config.audience,
  });

  // The browser asks about reading the server itself. Applications the policy names are
  // requested afterwards, from the options page, once the policy has been fetched — asking
  // for a list nobody has seen yet would be a worse prompt.
  //
  // The whole origin, not just the host: the scheme is known here, and asking for both
  // would be asking for more than this server will ever need.
  await request([origin]);

  showDone(`${config.label ?? origin} added.`, origin, target);
});

$("cancel").addEventListener("click", () => {
  window.close();
});

$("look-up").addEventListener("click", async () => {
  const raw = $("address").value.trim();
  if (!raw) return;

  let origin;
  try {
    origin = new URL(raw.startsWith("http") ? raw : `https://${raw}`).origin;
  } catch {
    fail("That does not look like an address.");
    return;
  }
  $("problem").hidden = true;
  await propose(origin, null);
});

async function start() {
  const proposal = proposalFromFragment();

  if (!proposal) {
    show("manual");
    return;
  }

  let origin;
  try {
    origin = new URL(proposal.server).origin;
  } catch {
    show("manual");
    return;
  }

  // Already configured: say so rather than proposing it again.
  if (await serverFor(origin)) {
    showDone("This server is already set up.", origin, proposal.target);
    return;
  }

  await propose(origin, proposal.target);
}

start();
