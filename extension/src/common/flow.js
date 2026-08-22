// The flow schema.
//
// **This is data, never code.** Nothing a server sends is executed: every step is a named
// operation the extension already implements. An expression language would be far more
// flexible and would also be remotely hosted code, which extension stores forbid and
// which would make a compromised server able to run anything in the browser.
//
// See ADR 0011. The validator below is what keeps that true rather than intended.

export const STEP_TYPES = [
  "await",
  "fill",
  "commit",
  "await_transition",
  "keypad",
  "assert_success",
];

export const ROLES = ["username", "password", "totp"];

export const COMMIT_STRATEGIES = ["click", "request_submit", "enter_key"];

/**
 * Commit modes.
 *
 * Per step, not per profile: "continue automatically, but let me press the final sign-in
 * button myself" is a common and reasonable thing to want.
 */
export const COMMIT_MODES = ["auto", "auto_if_enabled", "manual"];

/**
 * Validates a flow.
 *
 * Strict on purpose. Anything unrecognised is refused rather than skipped, because a step
 * type this build does not know about may be the one that matters, and silently omitting
 * it would fill some fields and submit anyway.
 */
export function validateFlow(flow) {
  const problems = [];

  if (!flow || typeof flow !== "object") return ["the flow is not an object"];
  if (!Array.isArray(flow.steps)) return ["the flow has no steps"];
  if (flow.steps.length === 0) return ["the flow has no steps"];
  if (flow.steps.length > 40) problems.push("the flow has an implausible number of steps");

  flow.steps.forEach((step, index) => {
    const where = `step ${index}`;

    if (!step || typeof step !== "object") {
      problems.push(`${where} is not an object`);
      return;
    }

    const type = Object.keys(step).find((key) => STEP_TYPES.includes(key));
    if (!type) {
      problems.push(`${where} has no recognised operation (${Object.keys(step).join(", ")})`);
      return;
    }

    const body = step[type];
    switch (type) {
      case "fill":
        if (!ROLES.includes(body?.role)) problems.push(`${where}: unknown role ${body?.role}`);
        if (!Array.isArray(body?.locator)) problems.push(`${where}: no locator bundle`);
        break;
      case "commit":
        if (body?.strategy && !COMMIT_STRATEGIES.includes(body.strategy)) {
          problems.push(`${where}: unknown strategy ${body.strategy}`);
        }
        if (body?.mode && !COMMIT_MODES.includes(body.mode)) {
          problems.push(`${where}: unknown mode ${body.mode}`);
        }
        break;
      case "await":
        if (!Array.isArray(body?.locator)) problems.push(`${where}: no locator bundle`);
        break;
      case "keypad":
        if (!body?.map || typeof body.map !== "object") problems.push(`${where}: no keypad map`);
        break;
    }

    // A flow carrying anything that looks like code is refused outright, whatever else
    // is wrong with it.
    if (containsExecutable(step)) {
      problems.push(`${where}: contains something that looks like code, which flows must never carry`);
    }
  });

  return problems;
}

/**
 * Looks for anything script-shaped anywhere in a step.
 *
 * Belt and braces alongside the whitelist above: if a future step type ever grows a field
 * that could carry an expression, this catches it before it is executed by anything.
 */
function containsExecutable(value, depth = 0) {
  if (depth > 8) return false;

  if (typeof value === "function") return true;
  if (typeof value === "string") {
    return /\bjavascript:|<script\b|\beval\s*\(|\bFunction\s*\(|=>/i.test(value);
  }
  if (Array.isArray(value)) return value.some((item) => containsExecutable(item, depth + 1));
  if (value && typeof value === "object") {
    return Object.values(value).some((item) => containsExecutable(item, depth + 1));
  }
  return false;
}

/** Reports which step type a step carries. */
export function stepType(step) {
  return Object.keys(step ?? {}).find((key) => STEP_TYPES.includes(key)) ?? null;
}
