#!/usr/bin/env node
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, join, relative, resolve } from "node:path";

/**
 * Zero-dependency sidecar bundler for OpenCowork (Node >= 22.6).
 *
 * Uses Node 22's built-in `stripTypeScriptTypes` to emit plain `.mjs` modules
 * under `dist/sidecar/` so desktop launchers (Windows/macOS/Linux) can run the
 * control plane WITHOUT `--experimental-strip-types`.
 */
const ROOT = resolve(process.cwd());
const OUT_DIR = join(ROOT, "dist", "sidecar");
const SOURCE_ROOTS = ["apps/cli/src", "packages"];
const SKIP_DIRS = new Set(["node_modules", "dist", "target", ".git", "bin"]);

if (typeof stripTypeScriptTypes !== "function") {
  throw new Error("ERR_NODE_VERSION: Node.js >= 22.6 with module.stripTypeScriptTypes is required.");
}

function rewriteTsSpecifiers(code) {
  // Rewrite relative static and dynamic import/export specifiers ending in .ts -> .mjs
  return code.replace(
    /((?:from|import\s*\()\s*["'])(\.{1,2}\/[^"']+)\.ts(["'])/g,
    "$1$2.mjs$3",
  );
}

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full, out);
    } else if (st.isFile()) {
      out.push(full);
    }
  }
  return out;
}

rmSync(OUT_DIR, { recursive: true, force: true });
mkdirSync(OUT_DIR, { recursive: true });

let tsCount = 0;
let assetCount = 0;

for (const relRoot of SOURCE_ROOTS) {
  const absRoot = join(ROOT, relRoot);
  if (!existsSync(absRoot)) continue;
  for (const file of walk(absRoot)) {
    const rel = relative(ROOT, file);
    if (rel.startsWith("packages/egress-proxy/")) continue;
    if (!rel.includes("/src/")) continue;
    if (file.endsWith(".test.ts") || file.endsWith(".d.ts")) continue;

    if (file.endsWith(".ts")) {
      const raw = readFileSync(file, "utf8");
      const stripped = stripTypeScriptTypes(raw, { mode: "strip" });
      const rewritten = rewriteTsSpecifiers(stripped);
      const dest = join(OUT_DIR, rel.replace(/\.ts$/, ".mjs"));
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, rewritten, "utf8");
      tsCount += 1;
    } else if (file.endsWith(".py") || file.endsWith(".json")) {
      const dest = join(OUT_DIR, rel);
      mkdirSync(dirname(dest), { recursive: true });
      cpSync(file, dest);
      assetCount += 1;
    }
  }
}

// Copy Web UI & sample plugin assets
const extraAssets = [
  ["apps/web/index.html", "apps/web/index.html"],
  ["plugins/weekly-brief", "plugins/weekly-brief"],
];
for (const [srcRel, dstRel] of extraAssets) {
  const srcAbs = join(ROOT, srcRel);
  if (!existsSync(srcAbs)) continue;
  const dstAbs = join(OUT_DIR, dstRel);
  mkdirSync(dirname(dstAbs), { recursive: true });
  cpSync(srcAbs, dstAbs, { recursive: true });
  assetCount += 1;
}

const rootPkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
writeFileSync(
  join(OUT_DIR, "package.json"),
  JSON.stringify(
    {
      name: "open-cowork-sidecar",
      version: rootPkg.version,
      private: true,
      type: "module",
      license: "Apache-2.0",
      main: "apps/cli/src/main.mjs",
      engines: { node: ">=22.12.0" },
    },
    null,
    2,
  ) + "\n",
  "utf8",
);

console.log(`Built OpenCowork sidecar -> ${OUT_DIR} (${tsCount} .mjs modules, ${assetCount} asset entries)`);
