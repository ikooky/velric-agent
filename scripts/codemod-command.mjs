/**
 * Codemod: wrap every `"<cmd>": async (ctx) => {…}` handler in src/cli/groups/*.ts as
 *   "<cmd>": command({ usage, desc, run: async (ctx) => {…} })
 *
 * - `usage` / `desc` come from the DOCS table in registry.ts (today's single source for `help`).
 * - The handler's own usage check `if (!a || !b || <extra>) { console.error("usage: …"); return 2; }`
 *   is rewritten IN PLACE: the `!positional` operands are dropped (the wrapper owns them); whatever
 *   remains (`typeof x !== "string"`, `!roles`, …) stays as the new condition so its type narrowing
 *   still holds for the body. When nothing remains the statement is deleted.
 *
 * Usage: node scripts/codemod-command.mjs <group.ts> <registry.ts>
 */
import ts from "typescript";
import { readFileSync, writeFileSync } from "node:fs";

const [groupFile, registryFile] = process.argv.slice(2);
const DOCS = new Map();
for (const m of readFileSync(registryFile, "utf8").matchAll(/^\s*"([a-z0-9-]+)":\s*\{\s*usage:\s*"((?:[^"\\]|\\.)*)",\s*desc:\s*"((?:[^"\\]|\\.)*)"\s*\},/gm)) {
  DOCS.set(m[1], { usage: m[2], desc: m[3] });
}

const src = readFileSync(groupFile, "utf8");
const sf = ts.createSourceFile(groupFile, src, ts.ScriptTarget.ESNext, true, ts.ScriptKind.TS);
const text = (n) => n.getText(sf);
const handlerEdits = [];
let wrapped = 0;

const flatOr = (n) => ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.BarBarToken ? [...flatOr(n.left), ...flatOr(n.right)] : [n];

const visit = (node) => {
  if (ts.isPropertyAssignment(node) && ts.isStringLiteral(node.name)) {
    const cmd = node.name.text;
    const doc = DOCS.get(cmd);
    if (doc && ts.isArrowFunction(node.initializer) && ts.isBlock(node.initializer.body)) {
      const body = node.initializer.body;
      const off = body.getStart(sf) + 1;
      let bodyText = src.slice(off, body.getEnd() - 1);
      const stmts = [...body.statements];
      const destrIdx = stmts.findIndex((st) => ts.isVariableStatement(st) && /const \[[^\]]*\] = positional/.test(text(st)));
      const posNames = new Set(destrIdx >= 0 ? [...stmts[destrIdx].declarationList.declarations[0].name.elements].map((d) => d.name.getText(sf)) : []);
      const usageIdx = stmts.findIndex((st) => ts.isIfStatement(st) && /console\.error\(\s*["']usage:/.test(text(st)));

      // Collect the two body edits and apply them back-to-front so earlier offsets stay valid.
      const bodyEdits = [];
      // Required positionals = every <…> that appears before the first top-level `[` (a `[` right after a space).
      const posCount = (doc.usage.replace(/\s\[.*$/, "").match(/<[^>]+>/g) ?? []).length;
      if (destrIdx >= 0 && posCount > 0) {
        // With noUncheckedIndexedAccess the body needs a tuple cast (a `!` is not allowed in a binding pattern).
        const init = stmts[destrIdx].declarationList.declarations[0].initializer;
        const tuple = Array.from({ length: posCount }, () => "string").join(", ") + ", ...string[]";
        bodyEdits.push({ at: init.getEnd() - off, text: ` as [${tuple}]` });
      }
      if (usageIdx >= 0) {
        const st = stmts[usageIdx];
        const parts = flatOr(st.expression);
        const keep = parts.filter((p) => { const m = /^!(\w+)$/.exec(text(p).replace(/\s+/g, "")); return !(m && posNames.has(m[1])); });
        const replacementStmt = keep.length
          ? `if (${keep.map(text).join(" || ")}) { console.error("usage: velric-agent ${doc.usage.replace(/"/g, '\\"')}"); return 2; }`
          : "";
        bodyEdits.push({ at: st.getStart(sf) - off, end: st.getEnd() - off, text: replacementStmt });
      }
      for (const e of bodyEdits.sort((x, y) => y.at - x.at)) bodyText = bodyText.slice(0, e.at) + e.text + bodyText.slice(e.end ?? e.at);
      const replacement = `command({ usage: ${JSON.stringify(doc.usage)}, desc: ${JSON.stringify(doc.desc)}, run: async (ctx) => {${bodyText.replace(/^\n/, "").replace(/\n[ \t]*$/, "\n")}  } })`;
      handlerEdits.push({ start: node.initializer.getStart(sf), end: node.initializer.getEnd(), text: replacement });
      wrapped++;
      return;
    }
  }
  ts.forEachChild(node, visit);
};
visit(sf);

let out = src;
for (const e of handlerEdits.sort((a, b) => b.start - a.start)) out = out.slice(0, e.start) + e.text + out.slice(e.end);
if (wrapped && !/import \{[^}]*\bcommand\b[^}]*\} from "\.\.\/shared\.js"/.test(out)) {
  out = out.replace(/import type \{ Ctx \} from "\.\.\/shared\.js";/, 'import { command, type Ctx } from "../shared.js";');
  if (!/\bcommand\b[^;]*from "\.\.\/shared\.js"/.test(out)) out = `import { command } from "../shared.js";\n` + out;
}
writeFileSync(groupFile, out);
console.log(`${groupFile}: ${wrapped} handlers wrapped`);
