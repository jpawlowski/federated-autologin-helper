// What each bundle is allowed to contain.
//
// These are the checks that would otherwise be caught by a store reviewer, or not at all:
// a permission that gets a listing rejected, or a development convenience that quietly
// ships. Both are easy to add and invisible afterwards, so they are asserted rather than
// remembered.

import { test, before } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { promisify } from "node:util";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const SHIPPED = ["chrome-store", "chrome-self-hosted", "firefox-store", "firefox-self-hosted"];
const DEV = ["chrome-dev", "firefox-dev"];

const manifests = new Map();
const sources = new Map();

before(async () => {
  await promisify(execFile)("node", ["build.mjs"], { cwd: root });

  for (const variant of [...SHIPPED, ...DEV]) {
    const dir = join(root, "dist", variant);
    manifests.set(variant, JSON.parse(await readFile(join(dir, "manifest.json"), "utf8")));
    sources.set(variant, await Promise.all(
      ["background.js", "content.js", "handshake.js", "options.js", "enrol.js"]
        .map((f) => readFile(join(dir, f), "utf8")),
    ).then((parts) => parts.join("\n")));
  }
});

test("a shipped bundle must not ask for a plain-http origin", () => {
  // The development bundle exists precisely so this stays true: the local stack runs over
  // http, and letting that leak into a real bundle would widen what every installation can
  // read.
  for (const variant of SHIPPED) {
    assert.deepEqual(
      manifests.get(variant).optional_host_permissions,
      ["https://*/*"],
      `${variant} asks for more than https`,
    );
  }
});

test("the development bundle is the only one that names localhost", () => {
  for (const variant of DEV) {
    const hosts = manifests.get(variant).host_permissions ?? [];
    assert.ok(hosts.includes("http://localhost/*"), `${variant} cannot reach the local stack`);
  }
});

test("a store bundle must not carry the debugger permission", () => {
  // A reliable route to a rejected listing, and the escalation level that needs it is only
  // ever used where the extension is distributed by hand.
  for (const variant of ["chrome-store", "firefox-store"]) {
    const optional = manifests.get(variant).optional_permissions ?? [];
    assert.ok(!optional.includes("debugger"), `${variant} would be rejected for this`);
  }
});

test("a shipped bundle must not take a host permission up front", () => {
  // What the extension may read follows from the policy it has been given, and is granted
  // per origin by the browser. A manifest-level grant would make that promise untrue.
  //
  // The development bundle is the deliberate exception, and only for localhost: the
  // permission prompt is a native window no unattended run can answer.
  for (const variant of SHIPPED) {
    assert.deepEqual(manifests.get(variant).host_permissions ?? [], [],
      `${variant} takes host access without asking`);
  }
  for (const variant of DEV) {
    const hosts = manifests.get(variant).host_permissions ?? [];
    assert.ok(hosts.every((h) => h.includes("localhost") || h.includes("127.0.0.1")),
      `${variant} takes host access beyond the local stack: ${hosts.join(", ")}`);
  }
});

test("only the development bundle pins an identifier", () => {
  // A pinned key in a store build would fight the identifier the store assigns.
  for (const variant of SHIPPED) {
    assert.ok(!("key" in manifests.get(variant)), `${variant} pins an extension identifier`);
  }
});

test("nothing that ships can be told apart from what was tested", () => {
  // console is dropped from every bundle, so a stray debug line cannot print a credential.
  for (const variant of [...SHIPPED, ...DEV]) {
    assert.ok(!/console\.(log|debug|info)\(/.test(sources.get(variant)),
      `${variant} still contains console output`);
  }
});
