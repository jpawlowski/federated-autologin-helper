// Builds the extension the run drives.
//
// Its own project, because both the harness checks and the journey need the bundle but
// only the journey needs Docker. Folding the build into the stack made the harness depend
// on a container it never touches — and left it reading a manifest that was not there.

import { test } from "@playwright/test";
import { buildExtension } from "../stack.js";

test("build the extension", async () => {
  test.setTimeout(300_000);
  await buildExtension();
});
