// Bundles the extension into two variants.
//
// Two, not one, because the store build must not carry the debugger permission: it is a
// reliable route to a rejected listing, and the escalation level that needs it is only
// ever used by deployments that distribute the extension themselves.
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
];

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
