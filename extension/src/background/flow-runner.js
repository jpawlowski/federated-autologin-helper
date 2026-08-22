// Turning a credential and either a profile or a detection result into instructions.
//
// The plan is built here and handed over one instruction at a time. The content script
// never holds a credential longer than the step that uses it, and never decides anything.
//
// Where an approved profile exists its steps are used verbatim. Where there is none, a
// plan is derived from what detection found — and that plan may only ever end in a button
// the person presses, never an automatic submit, because nothing has reviewed it.

import { validateFlow, stepType } from "../common/flow.js";
import { LEVELS } from "../common/levels.js";

const encoder = new TextEncoder();

/**
 * Builds the instruction list.
 *
 * `credential` is consumed here: its values are encoded into the instructions and the
 * caller drops its own copy immediately afterwards.
 */
export function plan({ profile, detected, credential, approved }) {
  if (profile) {
    const problems = validateFlow(profile);
    if (problems.length > 0) {
      // A flow that does not validate is refused entirely rather than partly run.
      // Filling some fields and submitting anyway is worse than doing nothing.
      return { ok: false, error: `the sign-in profile is not usable: ${problems[0]}` };
    }
    return { ok: true, instructions: fromProfile(profile, credential) };
  }

  return { ok: true, instructions: fromDetection(detected, credential, approved) };
}

function fromProfile(profile, credential) {
  const instructions = [];

  for (const step of profile.steps) {
    const type = stepType(step);
    const body = step[type];

    switch (type) {
      case "await":
        instructions.push({ op: "await", locator: body.locator, timeoutMs: body.timeout_ms, stableFrames: body.stable_frames });
        break;

      case "fill":
        instructions.push({
          op: "fill",
          locator: body.locator,
          split: body.split_across_inputs ? body.locators : null,
          value: bytesFor(body.role, credential),
          maxLevel: body.input_strategy ?? LEVELS.SYNTHETIC_KEYS,
          needsFocus: Boolean(body.needs_focus),
        });
        break;

      case "commit":
        instructions.push({
          op: "commit",
          locator: body.locator,
          strategy: body.strategy ?? "click",
          mode: body.mode ?? "auto",
          waitForEnabledMs: body.wait_for_enabled_ms,
          dwellMs: body.dwell_ms,
        });
        break;

      case "await_transition":
        instructions.push({ op: "await_transition", anyOf: body.any_of, locator: body.locator, timeoutMs: body.timeout_ms });
        break;

      case "keypad":
        instructions.push({ op: "keypad", map: body.map, value: bytesFor(body.role, credential) });
        break;

      case "assert_success":
        instructions.push({ op: "assert_success", urlMatches: body.url_matches, absent: body.absent });
        break;
    }
  }

  return instructions;
}

/**
 * Derives a plan from what detection found.
 *
 * Note the commit mode. Without an approved profile nothing has reviewed which button
 * this is, so the person presses it. Immediate sign-in is a property of a reviewed
 * profile, not of a good guess.
 */
function fromDetection(detected, credential, approved) {
  const instructions = [];
  const fields = detected.fields ?? {};

  if (fields.username && credential.username) {
    instructions.push({
      op: "fill",
      locator: fields.username,
      value: encoder.encode(credential.username),
      maxLevel: LEVELS.SYNTHETIC_KEYS,
    });
  }

  if (fields.password && credential.password) {
    instructions.push({
      op: "fill",
      locator: fields.password,
      value: encoder.encode(credential.password),
      maxLevel: LEVELS.SYNTHETIC_KEYS,
    });
  }

  if (fields.totp && credential.otp) {
    instructions.push({
      op: "fill",
      locator: fields.totp.split ? null : fields.totp.bundles[0],
      split: fields.totp.split ? fields.totp.bundles : null,
      value: encoder.encode(credential.otp),
      maxLevel: LEVELS.SYNTHETIC_KEYS,
    });
  }

  if (detected.submit) {
    instructions.push({
      op: "commit",
      locator: detected.submit,
      strategy: "click",
      mode: approved ? "auto" : "manual",
    });
  }

  if (approved) {
    instructions.push({
      op: "assert_success",
      absent: ['input[type="password"]'],
    });
  }

  return instructions;
}

function bytesFor(role, credential) {
  switch (role) {
    case "username":
      return encoder.encode(credential.username ?? "");
    case "password":
      return encoder.encode(credential.password ?? "");
    case "totp":
      return encoder.encode(credential.otp ?? "");
    default:
      return encoder.encode("");
  }
}

/**
 * Reports whether a one-time code has enough life left to be worth submitting.
 *
 * Submitting a code with two seconds on it produces a failure indistinguishable from a
 * wrong password, which would pause a perfectly good credential.
 */
export function shouldWaitForNextCode(validForSeconds) {
  return typeof validForSeconds === "number" && validForSeconds > 0 && validForSeconds < 3;
}
