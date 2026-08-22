// The enrollment page.
//
// A web page cannot detect a browser extension in a way that works across browsers. Chrome
// can be probed through web_accessible_resources because the server knows the identifier;
// Firefox assigns a random per-profile UUID that a page cannot construct, and has no
// externally_connectable — which is ruled out anyway, since it needs fixed domains in the
// manifest and this extension serves any number of self-hosted servers.
//
// So: call out, and wait. A silent extension is treated exactly like an absent one, because
// "not installed" and "installed but not permitted here" need the same guidance.

const config = JSON.parse(document.getElementById("enrol-config").textContent);

// Long enough for a content script to be injected and answer on a slow machine, short
// enough not to feel like a hang. Guessing before this elapses would flash install
// instructions at somebody who needs none.
const HANDSHAKE_TIMEOUT_MS = 1500;

// Adding a server opens a confirmation the person has to read, so this waits far longer.
const CONFIGURE_TIMEOUT_MS = 30_000;

const SECTIONS = ["ready", "configure", "install", "managed"];
const heading = document.getElementById("heading");
const lede = document.getElementById("lede");

/** Shows one section, and takes the page's heading from that same section. */
function show(section) {
  for (const id of SECTIONS) {
    document.getElementById(id).hidden = id !== section;
  }
  heading.textContent = document.querySelector(`#${section} h2`).textContent;
  lede.textContent = document.querySelector(`#${section} p`).textContent;
}

/**
 * Asks the extension's content script something, and resolves with its answer.
 *
 * The origin and source checks are the actual trust boundary here, which is why there is
 * one copy of them rather than one per question.
 */
function ask(outgoing, expected, timeoutMs) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      window.removeEventListener("message", onMessage);
      resolve(null);
    }, timeoutMs);

    function onMessage(event) {
      // Only our own page's content script. A message from an iframe or another origin
      // is not an answer to this.
      if (event.source !== window || event.origin !== window.location.origin) return;
      if (event.data?.falh !== expected) return;

      clearTimeout(timer);
      window.removeEventListener("message", onMessage);
      resolve(event.data);
    }

    window.addEventListener("message", onMessage);
    window.postMessage(outgoing, window.location.origin);
  });
}

const handshake = () =>
  ask({ falh: "hello", server: config.server }, "here", HANDSHAKE_TIMEOUT_MS);

// The page can only ever propose its own origin, and the extension confirms in its own
// interface. A hostile site can at most offer to add itself.
const requestConfiguration = async () =>
  Boolean((await ask({ falh: "configure", server: config.server }, "configured", CONFIGURE_TIMEOUT_MS))?.ok);

function continueToApp() {
  if (!config.token) {
    // Set up without a particular destination, which is a perfectly good outcome.
    show("ready");
    return;
  }
  window.location.href = `/enrol/target/${encodeURIComponent(config.token)}`;
}

function prepareInstallStep() {
  // Only Firefox needs different instructions. Everything else is handed the same store
  // link and the same one-click setup, including browsers we have not heard of.
  const isFirefox = navigator.userAgent.includes("Firefox/");

  document.getElementById("store-link").href = isFirefox
    ? "https://addons.mozilla.org/firefox/addon/federated-autologin-helper/"
    : "https://chromewebstore.google.com/detail/federated-autologin-helper";

  // Chrome can be handed a link straight into the extension's own setup page, with the
  // server in the fragment so it never reaches a server log. Firefox cannot: the page has
  // no way to address the extension, so the address is offered for copying instead.
  if (isFirefox || !config.setupURL) {
    document.getElementById("step-firefox").hidden = false;
  } else {
    document.getElementById("setup-link").href = config.setupURL;
    document.getElementById("step-chrome").hidden = false;
  }
}

document.getElementById("copy")?.addEventListener("click", async () => {
  await navigator.clipboard.writeText(config.server);
  document.getElementById("copy").textContent = "✓";
});

document.getElementById("continue")?.addEventListener("click", (event) => {
  event.preventDefault();
  continueToApp();
});

document.getElementById("add")?.addEventListener("click", async () => {
  const button = document.getElementById("add");
  button.disabled = true;
  if (await requestConfiguration()) {
    continueToApp();
  } else {
    button.disabled = false;
  }
});

/**
 * Comes back to this page once after installing elsewhere.
 *
 * Re-asking would not help: the extension registers its listener for this origin when the
 * server is configured, and a registration only takes effect on the next page load. So the
 * page reloads itself — once, so an abandoned tab cannot loop.
 */
function recheckOnReturn() {
  const onVisible = () => {
    if (document.visibilityState !== "visible") return;
    document.removeEventListener("visibilitychange", onVisible);
    window.location.reload();
  };
  document.addEventListener("visibilitychange", onVisible);
}

async function start() {
  const answer = await handshake();

  if (!answer) {
    // Absent, or present without access to this origin. Both need the same steps, so
    // there is nothing to gain by distinguishing them even if we could.
    prepareInstallStep();
    show("install");
    recheckOnReturn();
    return;
  }

  if (!answer.configured) {
    show("configure");
    return;
  }

  if (!config.token) {
    // Nowhere to go, so say who set this up rather than offering a pointless button.
    show(answer.managed ? "managed" : "ready");
    return;
  }

  // Nothing to do at all, so do not make anybody click through a page saying so.
  continueToApp();
}

start();
