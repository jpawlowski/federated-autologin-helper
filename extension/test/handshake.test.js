// The enrollment handshake, from the page's side.
//
// What matters here is what the page must *not* be able to do: speak for a server other
// than its own origin, or have its proposal accepted by anything but the extension's own
// interface.

import { test, before } from "node:test";
import assert from "node:assert/strict";
import { JSDOM } from "jsdom";

let sent;

before(async () => {
  const dom = new JSDOM("<html><body></body></html>", { url: "https://falh.example.com/enrol" });
  globalThis.window = dom.window;
  globalThis.document = dom.window.document;
  globalThis.URL = dom.window.URL;

  sent = [];
  globalThis.browser = {
    runtime: {
      id: "test-extension",
      getManifest: () => ({ version: "0.1.0" }),
      sendMessage: async (message) => {
        sent.push(message);
        if (message.type === "enrol-status") return { ok: true, configured: false, managed: false };
        if (message.type === "enrol-configure") return { ok: true };
        return null;
      },
    },
  };

  await import("../src/content/handshake.js");
});

function post(data, origin = "https://falh.example.com") {
  window.dispatchEvent(new window.MessageEvent("message", {
    data, origin, source: window,
  }));
}

function nextReply() {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      window.removeEventListener("message", listener);
      resolve(null);
    }, 60);
    function listener(event) {
      if (!event.data?.falh || event.data.falh === "hello" || event.data.falh === "configure") return;
      clearTimeout(timer);
      window.removeEventListener("message", listener);
      resolve(event.data);
    }
    window.addEventListener("message", listener);
  });
}

test("answers a page asking whether the extension is here", async () => {
  const reply = nextReply();
  post({ falh: "hello", server: "https://falh.example.com" });

  const answer = await reply;
  assert.ok(answer, "no answer was posted back");
  assert.equal(answer.falh, "here");
  assert.equal(answer.configured, false);
  assert.equal(answer.version, "0.1.0");
});

test("a page must not be able to ask about a different server", async () => {
  // A page can only ever speak for the origin it is served from. Anything else is either
  // a mistake or an attempt to learn about somebody else's configuration.
  sent.length = 0;
  const reply = nextReply();
  post({ falh: "hello", server: "https://evil.example.com" });

  assert.equal(await reply, null, "a foreign server name was answered");
  assert.equal(sent.length, 0, "the background was asked about a foreign server");
});

test("a page must not be able to propose a different server", async () => {
  sent.length = 0;
  const reply = nextReply();
  post({ falh: "configure", server: "https://evil.example.com" });

  assert.equal(await reply, null);
  assert.equal(sent.length, 0, "a foreign server was proposed to the background");
});

test("a message from another origin is ignored", async () => {
  sent.length = 0;
  const reply = nextReply();
  post({ falh: "hello", server: "https://falh.example.com" }, "https://evil.example.com");

  assert.equal(await reply, null);
  assert.equal(sent.length, 0);
});

test("a proposal for the page's own origin is relayed, not acted on", async () => {
  // The relay opens the extension's own setup page. The confirmation happens there,
  // because a website cannot draw one of those.
  sent.length = 0;
  const reply = nextReply();
  post({ falh: "configure", server: "https://falh.example.com" });

  const answer = await reply;
  assert.equal(answer.falh, "configured");
  assert.deepEqual(sent, [{ type: "enrol-configure", server: "https://falh.example.com" }]);
});

test("rubbish is ignored", async () => {
  sent.length = 0;
  for (const data of [null, "hello", 42, {}, { falh: "unknown" }]) {
    post(data);
  }
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(sent.length, 0);
});
