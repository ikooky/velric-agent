#!/usr/bin/env node
/**
 * Render README.md's "## 功能" section from the command registry, or check that
 * the on-disk section matches (`--check`, used by bootstrap.sh --verify).
 *
 *   node scripts/gen-readme-commands.ts           rewrite the section in place
 *   node scripts/gen-readme-commands.ts --check   exit 1 when the section drifted
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
// Same loader the CLI uses: resolves .js specifiers to .ts sources.
const module = await import("node:module");
const { resolve } = await import(new URL("./ts-loader.mjs", import.meta.url).href);
if (typeof module.registerHooks === "function") module.registerHooks({ resolve });
else module.register(new URL("./ts-loader.mjs", import.meta.url));
const { GROUPS, handlerDoc } = await import("../src/cli/registry.js");

const README = join(root, "README.md");
const START = "<!-- commands:start -->";
const END = "<!-- commands:end -->";

const render = (): string => {
  const out: string[] = [START, "## 功能", "", "按组列出，与 `velric-agent help` 同源（每个 handler 的 `command()` spec）；本节由 `scripts/gen-readme-commands.ts` 生成。", ""];
  for (const g of GROUPS) {
    out.push(`**${g.title} — ${g.summary}**`);
    for (const [cmd, fn] of Object.entries(g.handlers)) {
      const doc = handlerDoc(cmd, fn);
      out.push(`- \`${doc.usage}\` — ${doc.desc}`);
    }
    out.push("");
  }
  out.push(END);
  return out.join("\n");
};

const current = readFileSync(README, "utf8");
const a = current.indexOf(START);
const b = current.indexOf(END);
if (a < 0 || b < 0 || b < a) {
  console.error("README.md lacks the <!-- commands:start --> … <!-- commands:end --> markers");
  process.exit(2);
}
const next = current.slice(0, a) + render() + current.slice(b + END.length);
if (process.argv.includes("--check")) {
  if (next !== current) {
    console.error("README command section is out of date — run: node scripts/gen-readme-commands.ts");
    process.exit(1);
  }
  console.log("README command section in sync");
} else {
  writeFileSync(README, next);
  console.log("README command section rewritten");
}
