// The extension's own limits on what a server may ask it to do.
//
// These rules are reimplemented here rather than trusted from the server, because the
// extension is the user's agent. The tests are therefore about refusing things, not
// accepting them.

import { test } from "node:test";
import assert from "node:assert/strict";

import { matchHost, specificity, patternProblem, sanitisePolicy, bestMatch, hostOf, MAX_PATTERNS }
  from "../src/common/policy.js";

test("matchHost compares labels, not string suffixes", () => {
  assert.equal(matchHost("app.intern", "app.intern"), true);
  assert.equal(matchHost("app.intern", "APP.INTERN"), true);
  assert.equal(matchHost("*.intern", "app.intern"), true);
  assert.equal(matchHost("*.intern", "deep.app.intern"), true);

  // The bypass this exists to prevent. A string suffix comparison would accept every
  // one of these.
  assert.equal(matchHost("app.intern", "evil-app.intern"), false);
  assert.equal(matchHost("app.intern", "notapp.intern"), false);
  assert.equal(matchHost("app.intern", "app.internal"), false);
  assert.equal(matchHost("app.intern", "app.intern.evil.com"), false);
  assert.equal(matchHost("*.intern", "evil.intern.example.com"), false);

  // The wildcard stands for at least one label.
  assert.equal(matchHost("*.intern", "intern"), false);
});

test("a more specific pattern outranks a broader one", () => {
  assert.ok(specificity("app.intern") > specificity("*.intern"));
  assert.ok(specificity("*.team.intern") > specificity("*.intern"));
});

test("patternProblem refuses patterns that are too broad or malformed", () => {
  const refused = {
    "*": "everything",
    "*.": "bare wildcard",
    "*.com": "public suffix",
    "*.de": "country suffix",
    "*.co.uk": "two-level public suffix",
    "": "empty",
    "https://app.intern": "scheme",
    "app.intern/login": "path",
    "app.intern:8443": "port",
    "^app\\.intern$": "regular expression",
    "app.*.intern": "wildcard in the middle",
    ".intern": "leading dot",
    "intern": "single label",
  };
  for (const [pattern, why] of Object.entries(refused)) {
    assert.notEqual(patternProblem(pattern), null, `${why}: ${pattern} should be refused`);
  }
});

test("patternProblem accepts ordinary internal and external patterns", () => {
  // *.intern is entirely normal on a private network. The rule is whether every label
  // is a public suffix, not how many labels there are.
  for (const pattern of ["app.intern", "*.intern", "*.team.example.com", "legacy.example.com"]) {
    assert.equal(patternProblem(pattern), null, `${pattern} should be accepted`);
  }
});

test("sanitisePolicy drops what it refuses and reports why", () => {
  const { accepted, refused } = sanitisePolicy([
    { host: "app.intern" },
    { host: "*" },
    { host: "*.com" },
    { host: "other.intern" },
  ]);

  assert.deepEqual(accepted.map((e) => e.host), ["app.intern", "other.intern"]);
  assert.equal(refused.length, 2);
  // Surfaced rather than swallowed: a server sending these is misconfigured at best.
  assert.ok(refused.every((r) => typeof r.reason === "string" && r.reason.length > 0));
});

test("sanitisePolicy caps how many patterns a server may impose", () => {
  const entries = Array.from({ length: MAX_PATTERNS + 10 }, (_, i) => ({ host: `h${i}.intern` }));
  const { accepted, refused } = sanitisePolicy(entries);

  assert.equal(accepted.length, MAX_PATTERNS);
  assert.equal(refused.length, 10);
});

test("bestMatch picks the most specific entry", () => {
  const entries = [{ host: "*.intern" }, { host: "app.intern" }];
  assert.equal(bestMatch(entries, "app.intern").host, "app.intern");
  assert.equal(bestMatch(entries, "other.intern").host, "*.intern");
  assert.equal(bestMatch(entries, "elsewhere.example.com"), null);
});

test("hostOf ignores anything that is not a web page", () => {
  assert.equal(hostOf("https://app.intern/login"), "app.intern");
  assert.equal(hostOf("http://app.intern"), "app.intern");
  assert.equal(hostOf("chrome://settings"), null);
  assert.equal(hostOf("about:blank"), null);
  assert.equal(hostOf("file:///etc/passwd"), null);
  assert.equal(hostOf("not a url"), null);
});
