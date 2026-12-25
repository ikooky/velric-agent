/**
 * Codemod: wrap every `"<cmd>": async (ctx) => {…}` handler in src/cli/groups/*.ts as
 *   "<cmd>": command({ usage, desc, run: async (ctx) => {…} })
 *
 * - `usage` comes from the DOCS table (the single source `help` renders today); the handler's own
 *   `console.error("usage: …")` + `return 2` line is deleted (the wrapper prints the usage and
 *   enforces the positional count).
 * - Handlers whose usage check has EXTRA conditions (e.g. `|| !roles`) keep that check as a
 *   `required` guard inside `run` — only the pure "missing positional" branch is removed.
 * - `desc` comes from DOCS.
 * - The DOCS import in registry.ts is left for the final cleanup pass.
 *
 * Usage: node scripts/codemod-command.mjs <group.ts> <registry.ts>
 */
import ts from "typescript";
import { readFileSync, writeFileSync } from "node:fs";

const [groupFile, registryFile] = process.argv.slice(2);
const regSrc = readFileSync(registryFile, "utf8");
const DOCS = new Map();
for (const m of regSrc.matchAll(/^\s*"([a-z0-9-]+)":\s*\{\s*usage:\s*"((?:[^"\\]|\\.)*)",\s*desc:\s*"((?:[^"\\]|\\.)*)"\s*\},/gm)) {
  DOCS.set(m[1], { usage: m[2], desc: m[3] });
}

const src = readFileSync(groupFile, "utf8");
const sf = ts.createSourceFile(groupFile, src, ts.ScriptTarget.ESNext, true, ts.ScriptKind.TS);
const edits = [];
const text = (n) => n.getText(sf);

const visit = (node) => {
  // PropertyAssignment inside an object literal whose key is a string and value is an arrow function
  if (ts.isPropertyAssignment(node) && ts.isStringLiteral(node.name)) {
    const cmd = node.name.text;
    const doc = DOCS.get(cmd);
    if (doc && ts.isArrowFunction(node.initializer)) {
      const body = node.initializer.body;
      if (ts.isBlock(body)) {
        const stmts = body.statements;
        // Find the usage-check statement: `if (!a || !b) { console.error("usage: …"); return 2; }`
        let usageIdx = -1; let usageConds = null;
        for (let i = 0; i < Math.min(4, stmts.length); i++) {
          const st = stmts[i];
          if (ts.isIfStatement(st) && /console\.error\(\s*["']usage:/.test(text(st))) {
            usageIdx = i; usageConds = text(st.expression); break;
          }
        }
        const start = node.initializer.getStart(sf); // "async (ctx) =>"
        const bodyStart = body.getStart(sf);          // "{"
        const bodyEnd = body.getEnd();                // "}"
        // Body text with the usage statement blanked out (keep line structure so offsets stay valid).
        let bodyText = src.slice(bodyStart + 1, bodyEnd - 1);
        const off = bodyStart + 1;
        // 3) Remove the usage-check statement (the wrapper prints the usage / enforces the count).
        if (usageIdx >= 0) {
          const st = stmts[usageIdx];
          bodyText = bodyText.slice(0, st.getStart(sf) - off) + bodyText.slice(st.getEnd() - off);
        }
        // 1) Positional destructuring: the wrapper guarantees the first N exist → assert non-null.
        const destr = stmts.find((st) => ts.isVariableStatement(st) && /const \[.*\] = positional/.test(text(st)));
        const posCount = (doc.usage.replace(/\[.*$/, "").match(/<[^>]+>/g) ?? []).length;
        // (positional is `readonly string[]` without noUncheckedIndexedAccess: no narrowing help needed)
        // 2) Extra required conditions (`|| !roles`) survive as a guard inside run.
        const posNames = new Set(destr ? [...destr.declarationList.declarations[0].name.elements].map((d) => d.name.getText(sf).replace(/!$/, "")) : []);
        const condVars = [...(usageConds ?? "").matchAll(/!(\w+)/g)].map((m) => m[1]);
        const extraRequired = condVars.filter((v) => !posNames.has(v));
        const guard = extraRequired.length ? `\n    if (${extraRequired.map((v) => `!${v}`).join(" || ")}) { console.error("usage: velric-agent ${doc.usage.replace(/"/g, '\\"')}"); return 2; }` : "";
        const replacement = `command({ usage: ${JSON.stringify(doc.usage)}, desc: ${JSON.stringify(doc.desc)}, run: async (ctx) => {${bodyText.replace(/^\n/, "").replace(/\n[ \t]*$/, "\n")}${guard ? "\n" + guard : ""}\n  } })`;
        edits.push({ start, end: node.initializer.getEnd(), text: replacement });
        return;
      }
    }
  }
  ts.forEachChild(node, visit);
};
visit(sf);

let out = src;
for (const e of edits.sort((a, b) => b.start - a.start)) out = out.slice(0, e.start) + e.text + out.slice(e.end);
if (edits.length && !/import \{[^}]*\bcommand\b[^}]*\} from "\.\.\/shared\.js"/.test(out)) {
  out = out.replace(/import type \{ Ctx \} from "\.\.\/shared\.js";/, 'import { command, type Ctx } from "../shared.js";');
  if (!/\bcommand\b.*from "\.\.\/shared\.js"/.test(out)) out = `import { command } from "../shared.js";\n` + out;
}
writeFileSync(groupFile, out);
console.log(`${groupFile}: ${edits.length} handlers wrapped`);
