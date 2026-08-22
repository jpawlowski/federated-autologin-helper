// Takes it down again, whether the run passed or not.

import { test } from "@playwright/test";
import { readFile, rm } from "node:fs/promises";
import { stopContainers, stopServer, pidFile } from "../stack.js";

test("stop everything", async () => {
  test.setTimeout(300_000);

  const pid = Number(await readFile(pidFile, "utf8").catch(() => 0));
  if (pid) stopServer({ pid });
  await rm(pidFile, { force: true });

  await stopContainers();
});
