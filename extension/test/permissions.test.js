// What the extension asks the browser for.
//
// The rule that makes this worth testing: a request must be a subset of what the manifest
// declares as optional, and the manifest declares https only. Asking for `*://host/*`
// covers http as well, so the browser refuses the whole request — silently enough that it
// looks like somebody declined a prompt they were never shown.

import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";

let permissions;
let asked;
let held;

before(async () => {
  globalThis.chrome = {
    permissions: {
      contains: async ({ origins }) => origins.every((o) => held.has(o)),
      request: async ({ origins }) => {
        asked.push(...origins);
        return true;
      },
      getAll: async () => ({ origins: [...held] }),
      remove: async ({ origins }) => {
        for (const o of origins) held.delete(o);
        return true;
      },
    },
  };
  permissions = await import("../src/background/permissions.js");
});

beforeEach(() => {
  asked = [];
  held = new Set(["https://*/*"]);
});

test("a bare host is asked for over https only", async () => {
  await permissions.request(["app.intern"]);
  assert.deepEqual(asked, ["https://app.intern/*"]);
});

test("a request must not name a scheme the manifest does not declare", async () => {
  // `*://` is the shape that gets the whole request refused.
  await permissions.request(["app.intern", "https://falh.example.com"]);
  assert.ok(!asked.some((o) => o.startsWith("*://")), `asked for ${asked.join(", ")}`);
});

test("a full address is asked for with its own scheme", async () => {
  await permissions.request(["http://localhost:8080"]);
  assert.deepEqual(asked, ["http://localhost:8080/*"]);
});

test("holding either scheme for a host counts as access", async () => {
  // A managed browser can be given either by policy, and a development build holds http
  // for localhost. Reporting those as not permitted would stop the extension acting on a
  // site it can plainly read.
  held = new Set(["http://app.intern/*"]);
  assert.deepEqual(await permissions.granted(["app.intern"]), ["app.intern"]);

  held = new Set(["https://app.intern/*"]);
  assert.deepEqual(await permissions.granted(["app.intern"]), ["app.intern"]);
});

test("an origin is reported by the scheme it was granted under", async () => {
  held = new Set(["http://localhost:8080/*"]);
  assert.deepEqual(await permissions.granted(["http://localhost:8080"]), ["http://localhost:8080"]);
  assert.deepEqual(await permissions.granted(["https://localhost:8080"]), []);
});

test("a host nothing was granted for is reported as missing", async () => {
  held = new Set();
  assert.deepEqual(await permissions.granted(["app.intern"]), []);
  assert.deepEqual(await permissions.missing(["app.intern"]), ["app.intern"]);
});

test("giving back access must not drop a host still in use", async () => {
  held = new Set(["https://*/*", "https://keep.intern/*", "https://drop.intern/*"]);
  const removed = await permissions.pruneTo(["keep.intern"]);
  assert.equal(removed, 1);
  assert.ok(held.has("https://keep.intern/*"), "removed a host that is still configured");
  assert.ok(!held.has("https://drop.intern/*"));
  // The blanket optional permission is not ours to take back.
  assert.ok(held.has("https://*/*"));
});
