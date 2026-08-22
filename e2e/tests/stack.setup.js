// Brings the world up, once, before the flow tests.

import { test } from "@playwright/test";
import { rm, writeFile } from "node:fs/promises";
import {
  buildExtension, startContainers, startServer, profileDir, dataDir, pidFile,
} from "../stack.js";

test("start everything", async () => {
  test.setTimeout(600_000);

  // A profile carried over would hold a signed-in session, and the run would then pass
  // without ever exercising the sign-in it is supposed to cover.
  await rm(profileDir, { recursive: true, force: true });
  await rm(dataDir, { recursive: true, force: true });

  await buildExtension();
  await startContainers();
  const server = await startServer();

  // Teardown runs in its own process, so the handle travels through the filesystem.
  await writeFile(pidFile, String(server.pid));
});
