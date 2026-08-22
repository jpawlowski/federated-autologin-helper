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

const heading = document.getElementById("heading");
const lede = document.getElementById("lede");

function show(section) {
  for (const id of ["ready", "configure", "install", "managed"]) {
    document.getElementById(id).hidden = id !== section;
  }
}

function setTitle(title, body) {
  heading.textContent = title;
  lede.textContent = body;
}

/** Sends the extension's own content script a question, and resolves with its answer. */
function handshake() {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      window.removeEventListener("message", onMessage);
      resolve(null);
    }, HANDSHAKE_TIMEOUT_MS);

    function onMessage(event) {
      // Only our own page's content script. A message from an iframe or another origin
      // is not an answer to this.
      if (event.source !== window || event.origin !== window.location.origin) return;
      if (event.data?.falh !== "here") return;

      clearTimeout(timer);
      window.removeEventListener("message", onMessage);
      resolve(event.data);
    }

    window.addEventListener("message", onMessage);
    window.postMessage({ falh: "hello", server: config.server }, window.location.origin);
  });
}

/** Asks the extension to add this server, and waits for it to confirm. */
function requestConfiguration() {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      window.removeEventListener("message", onMessage);
      resolve(false);
    }, 30_000);

    function onMessage(event) {
      if (event.source !== window || event.origin !== window.location.origin) return;
      if (event.data?.falh !== "configured") return;

      clearTimeout(timer);
      window.removeEventListener("message", onMessage);
      resolve(Boolean(event.data.ok));
    }

    window.addEventListener("message", onMessage);
    // The page can only ever propose its own origin, and the extension confirms in its
    // own interface. A hostile site can at most offer to add itself.
    window.postMessage({ falh: "configure", server: config.server }, window.location.origin);
  });
}

function continueToApp() {
  if (!config.token) {
    // Set up without a particular destination, which is a perfectly good outcome.
    setTitle(
      document.querySelector("#ready h2").textContent,
      document.querySelector("#ready p").textContent,
    );
    return;
  }
  window.location.href = `/enrol/target/${encodeURIComponent(config.token)}`;
}

function browserFamily() {
  const agent = navigator.userAgent;
  if (agent.includes("Firefox/")) return "firefox";
  if (agent.includes("Edg/")) return "chrome";
  if (agent.includes("Chrome/")) return "chrome";
  return "other";
}

function prepareInstallStep() {
  const family = browserFamily();
  const store = document.getElementById("store-link");

  store.href = family === "firefox"
    ? "https://addons.mozilla.org/firefox/addon/federated-autologin-helper/"
    : "https://chromewebstore.google.com/detail/federated-autologin-helper";

  // Chrome can be handed a link straight into the extension's own setup page, with the
  // server in the fragment so it never reaches a server log. Firefox cannot: the page has
  // no way to address the extension, so the address is offered for copying instead.
  if (family === "firefox" || !config.setupURL) {
    document.getElementById("step-firefox").hidden = false;
  } else {
    const setup = document.getElementById("setup-link");
    setup.href = config.setupURL;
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

async function start() {
  const answer = await handshake();

  if (!answer) {
    // Absent, or present without access to this origin. Both need the same steps, so
    // there is nothing to gain by distinguishing them even if we could.
    prepareInstallStep();
    setTitle(
      document.querySelector("#install h2").textContent,
      document.querySelector("#install p").textContent,
    );
    show("install");

    // Somebody who installs in another tab and comes back should not have to press
    // anything. Keep asking quietly.
    const poll = setInterval(async () => {
      const later = await handshake();
      if (!later) return;
      clearInterval(poll);
      afterHandshake(later);
    }, 2000);
    return;
  }

  afterHandshake(answer);
}

function afterHandshake(answer) {
  if (answer.configured) {
    show("ready");
    setTitle(
      document.querySelector("#ready h2").textContent,
      document.querySelector("#ready p").textContent,
    );
    // Nothing to do at all, so do not make anybody click through a page saying so.
    continueToApp();
    return;
  }

  if (answer.managed) {
    show("managed");
    return;
  }

  show("configure");
  setTitle(
    document.querySelector("#configure h2").textContent,
    document.querySelector("#configure p").textContent,
  );
}

start();
