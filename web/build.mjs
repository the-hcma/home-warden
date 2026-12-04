// Bundle the browser TypeScript into app/api/static/dist/.
//
// The Python FastAPI server mounts that directory at `/static/`, so the
// resulting URL for the entrypoint is `/static/dist/main.js`.
//
// Usage:
//   node build.mjs           # one-shot build
//   node build.mjs --watch   # rebuild on change (dev only)
//
// The build is intentionally tiny and dependency-light: just esbuild + tsc.
// `pnpm run typecheck` runs `tsc --noEmit`; this script only emits.
//
// Mirrors the-hcma/domesti-bot's web/build.mjs (the-hcma/home-warden#55's
// adopted structural model).

import { build, context } from "esbuild";
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..");
const outdir = path.join(repoRoot, "app", "api", "static", "dist");

const watch = process.argv.includes("--watch");

function readCommitSha() {
  try {
    return execFileSync("git", ["rev-parse", "--short", "HEAD"], {
      cwd: repoRoot,
      encoding: "utf8",
    }).trim();
  } catch {
    // No .git available (e.g. a packaged/tarball checkout) -- the About
    // view falls back to this rather than failing the build.
    return "unknown";
  }
}

const commitSha = readCommitSha();

// Record which commit the bundle was stamped with, next to the bundle. scripts/lib/web-ui-config compares it with the
// checkout's HEAD, so a deploy that changes only the backend still rebuilds and the About panel shows the live commit.
// Written by a plugin when a build ends without errors, so a failed or interrupted build never leaves an old bundle
// under a new stamp, in one-shot and watch mode alike.
/** @type {import("esbuild").Plugin} */
const commitStampPlugin = {
  name: "commit-stamp",
  setup(b) {
    b.onEnd((result) => {
      if (result.errors.length === 0) {
        mkdirSync(outdir, { recursive: true });
        writeFileSync(path.join(outdir, "commit-sha"), `${commitSha}\n`);
      }
    });
  },
};

/** @type {import("esbuild").BuildOptions} */
const options = {
  entryPoints: [path.join(here, "src", "main.ts")],
  outdir,
  outExtension: { ".js": ".js" },
  bundle: true,
  format: "esm",
  target: ["es2022"],
  platform: "browser",
  sourcemap: true,
  minify: !watch,
  logLevel: "info",
  plugins: [commitStampPlugin],
  legalComments: "none",
  // Stable filename; index.html refers to /static/dist/main.js by name.
  // Hashing/cache-busting is a later-PR concern once there are real assets.
  entryNames: "[name]",
  define: {
    __COMMIT_SHA__: JSON.stringify(commitSha),
  },
};

if (watch) {
  const ctx = await context(options);
  await ctx.watch();
  console.log(`[esbuild] watching → ${path.relative(repoRoot, outdir)}`);
} else {
  await build(options);
  console.log(`[esbuild] built → ${path.relative(repoRoot, outdir)}`);
}
