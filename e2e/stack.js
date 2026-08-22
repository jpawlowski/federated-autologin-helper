// Starting and stopping everything the run needs.
//
// Kept apart from the tests so that a failure to start reads as a failure to start, rather
// than as the first test failing for reasons that have nothing to do with it.

import { spawn, execFile } from "node:child_process";
import { openSync, readFileSync } from "node:fs";
import { rm, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

export const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
export const dataDir = join(repoRoot, "tmp", "e2e-data");
export const profileDir = join(repoRoot, "tmp", "e2e-profile");
export const extensionDir = join(repoRoot, "extension", "dist", "chrome-dev");
export const pidFile = join(repoRoot, "tmp", "e2e-server.pid");
export const serverLog = join(repoRoot, "tmp", "e2e-server.log");

export const SERVER = "http://localhost:8080";
export const KEYCLOAK = "http://localhost:8180";

// Imported with the realm. Fixed on purpose: a test that needs a secret from somewhere
// else is a test nobody runs.
export const TESTER = { username: "tester", password: "tester" };
export const OUTSIDER = { username: "outsider", password: "outsider" };

/** Polls a URL until it answers, so the run does not start against a half-open port. */
export async function waitFor(url, what, attempts = 90) {
  for (let i = 0; i < attempts; i++) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      // Not up yet.
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error(`${what} did not answer at ${url} in time`);
}

export async function buildExtension() {
  await run("npm", ["run", "build"], { cwd: join(repoRoot, "extension") });
}

export async function startContainers() {
  await run("./scripts/dev-stack.sh", ["up"], { cwd: repoRoot, timeout: 300_000 });
}

export async function stopContainers() {
  await run("./scripts/dev-stack.sh", ["down"], { cwd: repoRoot }).catch(() => {});
}

/**
 * Starts FALH from a fresh database.
 *
 * Fresh because the run creates a credential and asserts on what is entitled to what; a
 * database carried over from a previous attempt would make a failure depend on history.
 */
export async function startServer() {
  await rm(dataDir, { recursive: true, force: true });
  await mkdir(dataDir, { recursive: true });
  await mkdir(dirname(pidFile), { recursive: true });

  // Into a file, not a pipe. The tests run in a different process from the one that
  // starts the server, and a pipe to a process that has since exited kills the writer —
  // which looked exactly like the server refusing connections for no reason.
  const log = openSync(serverLog, "w");
  const server = spawn("./scripts/dev-server.sh", [], {
    cwd: repoRoot,
    env: { ...process.env, FALH_DATA_DIR: dataDir, FALH_LOG_LEVEL: "info" },
    stdio: ["ignore", log, log],
    detached: true,
  });
  server.unref();

  try {
    await waitFor(`${SERVER}/readyz`, "FALH");
  } catch (error) {
    throw new Error(`${error.message}\n\n--- ${serverLog} ---\n${readFileSync(serverLog, "utf8")}`);
  }
  return server;
}

export function stopServer(server) {
  if (!server?.pid) return;
  // The script execs go run, which spawns the binary: killing the group gets all of them.
  try {
    process.kill(-server.pid, "SIGTERM");
  } catch {
    // Already gone.
  }
}
