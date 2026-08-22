// The flow schema is data, never code. These tests are what keeps that true.

import { test } from "node:test";
import assert from "node:assert/strict";

import { validateFlow, stepType, STEP_TYPES } from "../src/common/flow.js";

test("a well-formed flow validates", () => {
  const flow = {
    steps: [
      { await: { locator: [{ rank: 1, kind: "autocomplete", value: "username" }], timeout_ms: 8000 } },
      { fill: { role: "username", locator: [{ rank: 1, kind: "autocomplete", value: "username" }] } },
      { commit: { locator: [], strategy: "click", mode: "auto" } },
      { await_transition: { any_of: ["url_change"] } },
      { fill: { role: "password", locator: [{ rank: 1, kind: "autocomplete", value: "current-password" }] } },
      { commit: { strategy: "request_submit", mode: "manual" } },
      { assert_success: { absent: ['input[type="password"]'] } },
    ],
  };
  assert.deepEqual(validateFlow(flow), []);
});

test("a flow carrying anything code-shaped is refused outright", () => {
  // Extension stores forbid remotely hosted code, and a server able to run arbitrary
  // script in the browser would defeat the whole trust model.
  const attempts = [
    { steps: [{ fill: { role: "username", locator: [], onFill: "() => steal()" } }] },
    { steps: [{ commit: { locator: [{ kind: "path", value: "javascript:alert(1)" }] } }] },
    { steps: [{ await: { locator: [], hook: "eval('x')" } }] },
    { steps: [{ fill: { role: "password", locator: [], note: "<script>x</script>" } }] },
  ];

  for (const flow of attempts) {
    const problems = validateFlow(flow);
    assert.ok(
      problems.some((p) => p.includes("code")),
      `should refuse ${JSON.stringify(flow)}, got ${JSON.stringify(problems)}`,
    );
  }
});

test("an unrecognised operation is refused rather than skipped", () => {
  // Skipping would fill some fields and submit anyway, which is worse than refusing.
  const problems = validateFlow({ steps: [{ navigate: { url: "https://evil.example.com" } }] });
  assert.ok(problems.length > 0);
  assert.ok(problems[0].includes("no recognised operation"));
});

test("unknown roles, strategies and modes are refused", () => {
  assert.ok(validateFlow({ steps: [{ fill: { role: "credit_card", locator: [] } }] }).length > 0);
  assert.ok(validateFlow({ steps: [{ commit: { strategy: "form_submit" } }] }).length > 0);
  assert.ok(validateFlow({ steps: [{ commit: { mode: "always" } }] }).length > 0);
});

test("an empty or malformed flow is refused", () => {
  assert.ok(validateFlow(null).length > 0);
  assert.ok(validateFlow({}).length > 0);
  assert.ok(validateFlow({ steps: [] }).length > 0);
  assert.ok(validateFlow({ steps: [42] }).length > 0);
});

test("stepType names the operation a step carries", () => {
  assert.equal(stepType({ fill: {} }), "fill");
  assert.equal(stepType({ nonsense: {} }), null);
  assert.ok(STEP_TYPES.includes("assert_success"));
});
