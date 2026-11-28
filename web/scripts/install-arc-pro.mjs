#!/usr/bin/env node
// Installs the licensed Arc Pro components listed in arc-pro.json into src/components/arc-pro/.
//
// Arc Pro source must never be committed (src/components/arc-pro/ is git-ignored), so CI and every
// developer run this once after `pnpm install`:
//
//   ARC_PRO_TOKEN=... pnpm arc:pro        (or put ARC_PRO_TOKEN=... in web/.env.local)
//
// Steps:
//   1. `npx shadcn@latest add @uiarc-pro/<name>...` with the token in the environment. The @uiarc-pro registry
//      in components.json sends it as `Authorization: Bearer ${ARC_PRO_TOKEN}`. Free Arc dependencies land in
//      the normal free folder (src/components/arc/); free files that already exist are restored afterwards.
//   2. Each Pro item's folder is moved from src/components/arc/<name> (components) or
//      src/components/arc/blocks/<name> (blocks) to src/components/arc-pro/<name>.
//   3. Relative imports in the moved files that pointed into the Arc tree (for example "../lib/motion-tokens"
//      or "../../segmented-control/segmented-control") are rewritten to "@/components/arc/..." (or
//      "@/components/arc-pro/..." when the target is another Pro item), so they resolve from the new folder.
//
//   4. The strings listed in arc-pro.l10n.json are replaced, so the hard-coded English labels read in Chinese.
//
// `--relink-only` skips step 1 and 2 and only rewrites imports and strings in src/components/arc-pro/, which is useful
// when the Pro files were copied in by hand.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const freeDir = path.join(root, "src/components/arc");
const proDir = path.join(root, "src/components/arc-pro");
const relinkOnly = process.argv.includes("--relink-only");

function fail(message) {
  console.error(`arc:pro: ${message}`);
  process.exit(1);
}

function readNames() {
  const file = path.join(root, "arc-pro.json");
  let names;
  try {
    names = JSON.parse(readFileSync(file, "utf8"));
  } catch (error) {
    fail(`cannot read ${path.relative(root, file)}: ${error.message}`);
  }
  if (!Array.isArray(names) || names.some(name => typeof name !== "string" || !/^[a-z0-9-]+$/.test(name))) {
    fail("arc-pro.json must be a JSON array of component names, for example [\"radar-chart\"]");
  }
  return names;
}

/** ARC_PRO_TOKEN from the environment, else from web/.env.local. The value is never printed. */
function readToken() {
  if (process.env.ARC_PRO_TOKEN) return process.env.ARC_PRO_TOKEN;
  const envFile = path.join(root, ".env.local");
  if (existsSync(envFile)) {
    for (const line of readFileSync(envFile, "utf8").split(/\r?\n/)) {
      const match = line.match(/^\s*(?:export\s+)?ARC_PRO_TOKEN\s*=\s*(.*)\s*$/);
      if (match) {
        const value = match[1].replace(/^(['"])(.*)\1$/, "$2").trim();
        if (value) return value;
      }
    }
  }
  return null;
}

/** Every file under dir, as absolute paths. */
function filesUnder(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? filesUnder(full) : [full];
  });
}

function install(names, token) {
  const npx = process.platform === "win32" ? "npx.cmd" : "npx";
  // --overwrite keeps the CLI from asking about each free file a Pro item also ships (a question nobody
  // answers in CI). The free files already in the tree are the committed ones, so they are put back after.
  const args = ["-y", "shadcn@latest", "add", ...names.map(name => `@uiarc-pro/${name}`), "-y", "--overwrite"];
  const kept = filesUnder(freeDir).map(file => [file, readFileSync(file)]);
  console.log(`arc:pro: installing ${names.join(", ")}`);
  const result = spawnSync(npx, args, { cwd: root, stdio: ["ignore", "inherit", "inherit"], env: { ...process.env, ARC_PRO_TOKEN: token } });
  for (const [file, content] of kept) {
    if (!existsSync(file) || !readFileSync(file).equals(content)) writeFileSync(file, content);
  }
  if (result.error) fail(`could not run shadcn: ${result.error.message}`);
  if (result.status !== 0) fail(`shadcn exited with code ${result.status}. Check that ARC_PRO_TOKEN is valid.`);
}

/** Moves each Pro item's folder out of the free tree. */
function relocate(names) {
  mkdirSync(proDir, { recursive: true });
  for (const name of names) {
    const candidates = [path.join(freeDir, name), path.join(freeDir, "blocks", name)];
    const source = candidates.find(dir => existsSync(dir) && statSync(dir).isDirectory());
    const target = path.join(proDir, name);
    if (!source) {
      if (existsSync(target)) continue; // Already relocated by an earlier run.
      fail(`shadcn did not create a folder for ${name} (looked in ${candidates.map(c => path.relative(root, c)).join(" and ")})`);
    }
    rmSync(target, { recursive: true, force: true });
    renameSync(source, target);
  }
  const blocks = path.join(freeDir, "blocks");
  if (existsSync(blocks) && readdirSync(blocks).length === 0) rmSync(blocks, { recursive: true });
}

const IMPORT = /(\bfrom\s+|\bimport\s*\(\s*|\bimport\s+)(["'])(\.\.\/[^"']+)\2/g;

/** Rewrites "../x" imports that escape the item folder to the alias of the Arc tree they meant. */
function relink(names) {
  const proItems = new Set(existsSync(proDir) ? readdirSync(proDir) : []);
  let changed = 0;
  for (const name of names) {
    const dir = path.join(proDir, name);
    if (!existsSync(dir)) fail(`missing ${path.relative(root, dir)}`);
    for (const file of readdirSync(dir)) {
      if (!/\.(tsx?|css)$/.test(file)) continue;
      const full = path.join(dir, file);
      const text = readFileSync(full, "utf8");
      const next = text.replace(IMPORT, (_all, lead, quote, spec) => {
        const rest = spec.replace(/^(\.\.\/)+/, "").replace(/^blocks\//, "");
        const first = rest.split("/")[0];
        const base = proItems.has(first) && !existsSync(path.join(freeDir, first)) ? "@/components/arc-pro" : "@/components/arc";
        return `${lead}${quote}${base}/${rest}${quote}`;
      });
      if (next !== text) {
        writeFileSync(full, next);
        changed += 1;
      }
    }
  }
  console.log(`arc:pro: relinked imports in ${changed} file(s)`);
}

/**
 * Applies arc-pro.l10n.json: the few English strings the Pro items hard-code, replaced with Chinese.
 * The file maps "<item>/<file>" to [from, to] pairs. Only short UI strings live there, never Pro source.
 * A pair that matches nothing means the upstream text changed, so it is reported instead of skipped quietly.
 */
function localize() {
  const file = path.join(root, "arc-pro.l10n.json");
  if (!existsSync(file)) return;
  let table;
  try {
    table = JSON.parse(readFileSync(file, "utf8"));
  } catch (error) {
    fail(`cannot read ${path.relative(root, file)}: ${error.message}`);
  }
  let applied = 0;
  const missed = [];
  for (const [target, pairs] of Object.entries(table)) {
    const full = path.join(proDir, target);
    if (!existsSync(full)) {
      missed.push(`${target}: file not found`);
      continue;
    }
    let text = readFileSync(full, "utf8");
    for (const [from, to] of pairs) {
      if (text.includes(from)) {
        text = text.split(from).join(to);
        applied += 1;
      } else if (!text.includes(to)) {
        missed.push(`${target}: ${JSON.stringify(from)}`);
      }
    }
    writeFileSync(full, text);
  }
  console.log(`arc:pro: localized ${applied} string(s)`);
  for (const line of missed) console.warn(`arc:pro: warning: l10n entry matched nothing, update arc-pro.l10n.json (${line})`);
}

const names = readNames();
if (!relinkOnly) {
  const token = readToken();
  if (!token) {
    fail("ARC_PRO_TOKEN is not set. Export it or add ARC_PRO_TOKEN=<token> to web/.env.local (git-ignored), then run `pnpm arc:pro` again.");
  }
  install(names, token);
  relocate(names);
}
relink(names);
localize();
console.log(`arc:pro: done. Pro components are in ${path.relative(root, proDir)}/ (git-ignored).`);
