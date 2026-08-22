// Bundles the extension.
//
// More than one variant, because the store build must not carry the debugger permission:
// it is a reliable route to a rejected listing, and the escalation level that needs it is
// only ever used by deployments that distribute the extension themselves.
//
// The dev variants exist for the local stack, which runs over http on localhost. Everything
// shipped asks only for https origins, deliberately — so a build that also asks for
// http://localhost has to be its own thing rather than a flag on the real ones.
//
// esbuild is the only build dependency. Content scripts cannot use ES module imports in
// Chrome, which is the reason a bundler is needed at all.

import { build, context } from "esbuild";
import { mkdir, readFile, writeFile, cp, rm } from "node:fs/promises";
import { join } from "node:path";

const watch = process.argv.includes("--watch");

const targets = [
  { browser: "chrome", manifest: "manifest.chrome.json", allowDebugger: false, suffix: "store" },
  { browser: "chrome", manifest: "manifest.chrome.json", allowDebugger: true, suffix: "self-hosted" },
  { browser: "firefox", manifest: "manifest.firefox.json", allowDebugger: false, suffix: "store" },
  { browser: "firefox", manifest: "manifest.firefox.json", allowDebugger: true, suffix: "self-hosted" },
  { browser: "chrome", manifest: "manifest.chrome.json", allowDebugger: true, suffix: "dev", dev: true },
  { browser: "firefox", manifest: "manifest.firefox.json", allowDebugger: true, suffix: "dev", dev: true },
];

// The local stack serves plain http, which nothing shipped is allowed to ask for.
const DEV_ORIGINS = ["http://localhost/*", "http://127.0.0.1/*"];

// Pins the unpacked extension's identifier, so the server's FALH_EXTENSION_ID_CHROME can be
// written down once instead of read off chrome://extensions on every machine. The matching
// private key does not exist anywhere: only packaging a CRX would need it.
const DEV_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA6EXU33VElaRSftKAjcLFIcmZPVHqZ562S5W4cbmW9pcsXiNV2Dp22uSsp+PaG4BIc8yQaINoioyrlf9aRrBiM17HiqU4Bq5JQC1gq4HG0RflwdCjK1JuxUgNUZ83ALwOL3lRgkWxMImRkIfIp2JbhMYzemo4XC3kx7Ot88ljMMoZTrj2qeZPWZ3LEEabYuTm4o/vMwEFvqT5SORhl+EhPmc0qNOQEUMttQoq7FtFhX6NYndrbwM1bHD3UFGxYCAX7gKS3aFg0RGOh+VpFXnMOe/oJv2OIbxQelL8fIGKgaAYcP9xw/Kb1sXfD4P4wcwCjWLflB8wzHnGiwMFPVpUnQIDAQAB";

const entryPoints = {
  background: "src/background/index.js",
  content: "src/content/index.js",
  handshake: "src/content/handshake.js",
  options: "src/options/options.js",
  enrol: "src/options/enrol.js",
};

async function buildTarget(target) {
  const outDir = join("dist", `${target.browser}-${target.suffix}`);
  await rm(outDir, { recursive: true, force: true });
  await mkdir(outDir, { recursive: true });

  const options = {
    entryPoints: Object.entries(entryPoints).map(([name, file]) => ({ in: file, out: name })),
    bundle: true,
    format: "esm",
    target: ["chrome120", "firefox121"],
    outdir: outDir,
    // console is stripped from what ships. A stray debug line printing a credential is
    // exactly the accident this removes the possibility of.
    drop: ["console", "debugger"],
    legalComments: "none",
    define: {
      "__FALH_ALLOW_DEBUGGER__": String(target.allowDebugger),
      "__FALH_BROWSER__": JSON.stringify(target.browser),
    },
    minify: true,
    sourcemap: false,
  };

  if (watch) {
    const ctx = await context(options);
    await ctx.watch();
    console.log(`watching ${outDir}`);
    return;
  }

  await build(options);

  const manifest = JSON.parse(await readFile(target.manifest, "utf8"));
  if (!target.allowDebugger) {
    manifest.optional_permissions = (manifest.optional_permissions ?? []).filter((p) => p !== "debugger");
  }
  if (target.dev) {
    // Granted outright rather than asked for. The browser's permission prompt is a native
    // window that no automation can click, so an unattended run would stop dead at it —
    // and asking a developer to click it on every fresh profile is the thing this bundle
    // exists to avoid. It stays a request in everything that ships, where it is the
    // strongest guarantee the extension has.
    manifest.host_permissions = [...manifest.host_permissions, ...DEV_ORIGINS];
    manifest.name += " (development)";
    if (target.browser === "chrome") manifest.key = DEV_KEY;
  }
  manifest.version = JSON.parse(await readFile("package.json", "utf8")).version;
  await writeFile(join(outDir, "manifest.json"), JSON.stringify(manifest, null, 2));

  await cp("src/options/options.html", join(outDir, "options.html"));
  await cp("src/options/options.css", join(outDir, "options.css"));
  await cp("src/options/enrol.html", join(outDir, "enrol.html"));
  await cp("src/content/banner.css", join(outDir, "banner.css"));
  await cp("managed_schema.json", join(outDir, "managed_schema.json"));

  console.log(`built ${outDir}${target.allowDebugger ? " (with debugger support)" : ""}`);
}

for (const target of targets) {
  await buildTarget(target);
}
