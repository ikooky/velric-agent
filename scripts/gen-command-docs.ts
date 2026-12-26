#!/usr/bin/env node
/**
 * Generate skill reference docs from the command registry, or validate they are in sync.
 *
 *   node scripts/gen-command-docs.ts --write   (re)write references/categories/<group>/README.md + tools/<cmd>.md
 *   node scripts/gen-command-docs.ts --check          exit 1 when a generated file drifted or a validation fails
 *   node scripts/gen-command-docs.ts --check --docs-only   only the drift check (bootstrap gate while playbooks are being written)
 *
 * --check validations:
 *   1. every command has ≥1 playbook and every playbook anchor exists in references/playbooks/<file>
 *   2. META.playbooks reference only the 10 known playbook files
 *   3. no `console.error("usage: …")` inside a handler contradicts the command's declared usage
 *   4. SKILL.md (repo root) contains no command-table rows — the entry routes to categories, it does not list commands
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const module_ = await import("node:module");
const { resolve } = await import(new URL("./ts-loader.mjs", import.meta.url).href);
if (typeof module_.registerHooks === "function") module_.registerHooks({ resolve });
else module_.register(new URL("./ts-loader.mjs", import.meta.url));
const { loadGroups, handlerDoc } = await import("../src/cli/registry.js");
const GROUPS = await loadGroups();
const { META } = await import("../src/cli/meta.js");

const REFS = join(root, "references");
const PLAYBOOKS_DIR = join(REFS, "playbooks");
const CATS = join(REFS, "categories");
const KNOWN_PLAYBOOKS = ["external-attack-surface", "web-application", "api-security", "authn", "business-logic", "transport", "backend-services", "mobile-application", "binary-reverse", "reporting-workflow"];
const COMMON_FLAGS = "--proxy URL · --proxy-pool FILE · --rps N · --cookie STR · --timeout MS · --run-id ID · --observation-ledger-root DIR";

/** `<a id="x">` or `## … {#x}` or `## x` heading slugs in a markdown file. */
const anchorsOf = (md: string): Set<string> => {
  const out = new Set<string>();
  for (const m of md.matchAll(/<a id="([^"]+)"/g)) out.add(m[1]);
  for (const m of md.matchAll(/^#+\s+(.+?)\s*\{#([^}]+)\}\s*$/gm)) out.add(m[2]);
  for (const m of md.matchAll(/^#+\s+(.+?)\s*$/gm)) out.add(m[1].trim().toLowerCase().replace(/[^\p{L}\p{N}\s-]/gu, "").replace(/\s+/g, "-"));
  return out;
};

/** Parse a usage line into positionals, required flags, optional flags. */
const parseUsage = (usage: string) => {
  const pos: string[] = [], flags: { name: string; arg?: string; optional: boolean }[] = [];
  const toks = usage.replace(/^[a-z0-9-]+\s+/, "").match(/<[^<>]+(\([^)]*\))?[^<>]*>|\[[^\]]*\]|\S+/g) ?? [];
  let optional = false;
  for (const t of toks) {
    if (t.startsWith("[")) { optional = true; }
    const inner = t.replace(/^\[|\]$/g, "");
    if (inner.startsWith("--")) {
      const [name, ...rest] = inner.split(/\s+/);
      flags.push({ name, arg: rest.join(" ") || undefined, optional });
    } else if (inner.startsWith("<")) pos.push(inner);
  }
  return { pos, flags };
};

const anchorsCache = new Map<string, Set<string>>();
const anchors = (file: string): Set<string> | null => {
  const p = join(PLAYBOOKS_DIR, `${file}.md`);
  if (!existsSync(p)) return null;
  if (!anchorsCache.has(file)) anchorsCache.set(file, anchorsOf(readFileSync(p, "utf8")));
  return anchorsCache.get(file)!;
};

// ---------- validation ----------
const DOCS_ONLY = process.argv.includes("--docs-only") || process.argv.includes("--write");
const errors: string[] = [];
for (const g of GROUPS) {
  if (DOCS_ONLY) break;
  for (const [cmd, fn] of Object.entries(g.handlers)) {
    const doc = handlerDoc(cmd, fn);
    if (!doc.playbooks?.length) errors.push(`${cmd}: no playbooks`);
    for (const ref of doc.playbooks ?? []) {
      const [file, anchor] = ref.split("#");
      if (!KNOWN_PLAYBOOKS.includes(file)) errors.push(`${cmd}: unknown playbook ${file}`);
      const a = anchors(file);
      if (a === null) errors.push(`${cmd}: playbook file missing references/playbooks/${file}.md`);
      else if (anchor && !a.has(anchor)) errors.push(`${cmd}: anchor #${anchor} not found in ${file}.md`);
    }
  }
}
// 3. handler-internal usage strings must match the declared usage (extra-required guards print the same line)
const commandFiles = GROUPS.flatMap((g) => readdirSync(join(root, "src/commands", g.id)).map((f) => join(root, "src/commands", g.id, f)));
for (const f of DOCS_ONLY ? [] : commandFiles) {
  const src = readFileSync(f, "utf8");
  for (const m of src.matchAll(/console\.error\("usage: velric-agent ([^"]+)"\)/g)) {
    const printed = m[1];
    const cmd = printed.split(/\s+/)[0];
    const g = GROUPS.find((x) => x.handlers[cmd]);
    const declared = g ? handlerDoc(cmd, g.handlers[cmd]!).usage : undefined;
    if (declared !== printed) errors.push(`${cmd}: in-handler usage "${printed}" ≠ declared "${declared}"`);
  }
}
// 4. SKILL.md must not carry command-table rows
const skillMd = DOCS_ONLY ? "" : readFileSync(join(root, "SKILL.md"), "utf8");
for (const line of skillMd.split("\n")) if (/^\|\s*`?velric-agent\s+[a-z]/.test(line)) errors.push(`SKILL.md carries a command-table row: ${line.slice(0, 60)}`);

// ---------- render ----------
const files = new Map<string, string>();
for (const g of GROUPS) {
  const readme: string[] = [`# ${g.title}（${g.id}）— ${g.summary}`, "", "## Golden Path", "", "| 场景 | 主命令链 | 何时不用 |", "|---|---|---|"];
  for (const [a, b, c] of g.goldenPath) readme.push(`| ${a} | ${b} | ${c} |`);
  readme.push("", "## 命令", "");
  for (const [cmd, fn] of Object.entries(g.handlers)) readme.push(`- [${cmd}](tools/${cmd}.md) — ${handlerDoc(cmd, fn).desc}`);
  readme.push("");
  files.set(join(CATS, g.id, "README.md"), readme.join("\n"));

  for (const [cmd, fn] of Object.entries(g.handlers)) {
    const doc = handlerDoc(cmd, fn);
    const usage = doc.usage!;
    const { pos, flags } = parseUsage(usage);
    const cmdSrc = `src/commands/${g.id}/${cmd}.ts`;
    const cmdText = readFileSync(join(root, cmdSrc), "utf8");
    const domainMods = [
      ...[...cmdText.matchAll(/^import \{[^}]*\} from "\.\.\/\.\.\/(domain|application|strategies)\/([A-Za-z]+)\.js";/gm)].map((x) => `src/${x[1]}/${x[2]}.ts`),
      ...[...cmdText.matchAll(/import\("[^"]*\/(domain|application|strategies)\/([A-Za-z]+)\.js"\)/g)].map((x) => `src/${x[1]}/${x[2]}.ts`),
    ];
    const pbLinks = (doc.playbooks ?? []).map((p) => { const [f, a] = p.split("#"); return `[${f}.md${a ? `#${a}` : ""}](../../playbooks/${f}.md${a ? `#${a}` : ""})`; }).join(" · ");
    const out: string[] = [
      `# ${cmd}`, "",
      `${g.id} · ${doc.desc}`, "",
      `**Playbooks**: ${pbLinks}`, "",
      "## Usage", "", "`velric-agent " + usage + "`", "",
    ];
    if (pos.length) out.push(`位置参数：${pos.map((p) => `\`${p}\``).join(" ")}`, "");
    const req = flags.filter((f) => !f.optional), opt = flags.filter((f) => f.optional);
    if (req.length) out.push(`必填 flags：${req.map((f) => `\`${f.name}${f.arg ? ` ${f.arg}` : ""}\``).join(" ")}`, "");
    if (opt.length) out.push(`可选 flags：${opt.map((f) => `\`${f.name}${f.arg ? ` ${f.arg}` : ""}\``).join(" ")}`, "");
    out.push(`通用：${COMMON_FLAGS}`, "", "## Output", "", doc.outputs ?? "", "");
    out.push(`**Exit**: ${doc.exitNote ?? "0 命中 / 1 运行无发现 / 2 用法错"}`, "", "## Handler", "", `\`${cmdSrc}\` → ${[...new Set(domainMods)].map((d) => `\`${d}\``).join(" → ")}`, "");
    files.set(join(CATS, g.id, "tools", `${cmd}.md`), out.join("\n"));
  }
}

// ---------- write / check ----------
const drift: string[] = [];
for (const [path, content] of files) {
  if (!process.argv.includes("--write") && (!existsSync(path) || readFileSync(path, "utf8") !== content)) drift.push(path.replace(root + "/", ""));
}
if (process.argv.includes("--write")) {
  for (const [path, content] of files) { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, content); }
  console.log(`wrote ${files.size} files`);
  // stale generated files (command renamed/removed)
  for (const g of GROUPS) {
    const dir = join(CATS, g.id, "tools");
    if (existsSync(dir)) for (const f of readdirSync(dir)) if (f.endsWith(".md") && !g.handlers[f.slice(0, -3)]) { errors.push(`stale generated file references/categories/${g.id}/tools/${f} — delete it`); }
  }
}
for (const d of drift) errors.push(`out of date: ${d}`);
if (errors.length) { console.error(errors.join("\n")); process.exit(1); }
if (!process.argv.includes("--write")) console.log(`command docs in sync (${files.size} files)`);
