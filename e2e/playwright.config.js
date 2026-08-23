// The end-to-end run.
//
// It brings up Keycloak and the demo applications, starts FALH on the host, builds the
// extension and drives a real browser with it loaded. Everything it starts, it stops.
//
// Why a real browser and not a mock: the two mechanisms this exercises — a content script
// registered for an origin the browser has granted, and a page-to-extension handshake with
// a deadline — have no meaningful test double. Both were wrong in ways only a browser
// would have shown.
//
// Starting the stack is a project dependency rather than a global setup, so that the
// harness checks can run on their own. When a browser test breaks, the first question is
// always whether the extension loaded at all, and answering it should not require Docker.

import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  // The flow crosses a sign-in and an extension installation. Generous, because a failure
  // here should mean something is broken, not that a container was slow to start.
  timeout: 120_000,
  expect: { timeout: 15_000 },
  // One at a time: they share one server, one database and one browser profile.
  workers: 1,
  fullyParallel: false,
  reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : [["list"]],
  use: {
    baseURL: "http://localhost:8080",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },

  projects: [
    // The bundle both the harness checks and the journey read.
    { name: "build", testMatch: /build\.setup\.js/ },

    // Needs no Docker: `npx playwright test --project=harness`.
    { name: "harness", testMatch: /harness\.spec\.js/, dependencies: ["build"] },

    { name: "stack", testMatch: /stack\.setup\.js/, dependencies: ["build"], teardown: "stack:down" },
    { name: "stack:down", testMatch: /stack\.teardown\.js/ },

    { name: "flow", testMatch: /enrolment\.spec\.js/, dependencies: ["stack"] },
  ],
});
