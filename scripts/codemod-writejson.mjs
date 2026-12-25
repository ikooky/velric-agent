/**
 * Codemod: replace the hand-rolled
 *   const body = JSON.stringify(<doc>, null, 2);
 *   const path = join(<root>, "<name>");
 *   await writeFile(path, body[, "utf8"]);
 *   … artifacts: [{ path, bytes: Buffer.byteLength(body) }]
 * with
 *   const <a> = await writeJson(<root>, "<name>", <doc>);
 *   … artifacts: [<a>]
 * and drop the now-unused mkdir(join) + writeFile/mkdir/join imports when unreferenced.
 *
 * Only touches statements inside ONE function body, matched as a consecutive
 * triple (stringify / path / writeFile) within a small window.
 */
import ts from "typescript";
import { readFileSync, writeFileSync } from "node:fs";

const files = process.argv.slice(2);
let total = 0;
for (const file of files) {
  const src = readFileSync(file, "utf8");
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.ESNext, true, ts.ScriptKind.TS);
  const edits = [];
  const varNames = new Set();
  const usedAfter = new Map(); // varName -> count of identifier uses outside the replaced span

  const isStr = (n) => ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n);
  const text = (n) => n.getText(sf);

  const visit = (node) => {
    if (!ts.isBlock(node) && !ts.isSourceFile(node)) { ts.forEachChild(node, visit); return; }
    const stmts = node.statements ?? [];
    for (let i = 0; i < stmts.length; i++) {
      const s1 = stmts[i];
      // const body = JSON.stringify(<doc>, null, 2)
      if (!ts.isVariableStatement(s1)) continue;
      const d1 = s1.declarationList.declarations[0];
      if (!d1 || !ts.isIdentifier(d1.name) || !d1.initializer || !ts.isCallExpression(d1.initializer)) continue;
      if (text(d1.initializer.expression) !== "JSON.stringify") continue;
      const doc = d1.initializer.arguments[0];
      if (!doc) continue;
      const bodyVar = d1.name.text;
      // within the next 3 statements: const path = join(<root>, "<name>");
      let s2 = null, rootExpr = null, name = null, pathVar = null;
      for (let j = Math.max(0, i - 8); j < Math.min(i + 9, stmts.length); j++) {
        if (j === i) continue;
        const s = stmts[j];
        if (!ts.isVariableStatement(s)) continue;
        const d = s.declarationList.declarations[0];
        if (!d?.initializer || !ts.isCallExpression(d.initializer) || text(d.initializer.expression) !== "join") continue;
        const [r, n] = d.initializer.arguments;
        if (!n || !isStr(n)) continue;
        s2 = s; rootExpr = r; name = n.text; pathVar = ts.isIdentifier(d.name) ? d.name.text : null; break;
      }
      if (!s2) continue;
      // next: await writeFile(pathVar, bodyVar[, "utf8"])
      let s3 = null;
      for (let j = i + 1; j < Math.min(i + 5, stmts.length); j++) {
        const s = stmts[j];
        if (s === s1 || s === s2) continue;
        let call = null;
        if (ts.isExpressionStatement(s)) call = ts.isAwaitExpression(s.expression) ? s.expression.expression : s.expression;
        else if (ts.isVariableStatement(s) && s.declarationList.declarations[0]?.initializer && ts.isAwaitExpression(s.declarationList.declarations[0].initializer)) call = s.declarationList.declarations[0].initializer.expression;
        if (!call || !ts.isCallExpression(call)) continue;
        if (text(call.expression) !== "writeFile") continue;
        const [p, b] = call.arguments;
        if (text(p) !== pathVar || text(b) !== bodyVar) continue;
        s3 = s; break;
      }
      if (!s3) continue;
      // Replace the whole span [s1 .. s3] (inclusive, keeping any statements in between verbatim).
      const aName = "artifact";
      // Replace the earliest..latest of the three statements; keep anything between verbatim.
      const lo = Math.min(s1.getStart(sf), s2.getStart(sf), s3.getStart(sf));
      const hi = Math.max(s1.getEnd(), s2.getEnd(), s3.getEnd());
      const between = [];
      for (let j = 0; j < stmts.length; j++) { const st = stmts[j]; const a = st.getStart(sf); if (a > lo && a < hi && st !== s1 && st !== s2 && st !== s3) between.push(text(st)); }
      const spanText = `const ${aName} = await writeJson(${text(rootExpr)}, ${JSON.stringify(name)}, ${text(doc)});` + between.map((t) => "\n" + t).join("");
      edits.push({ start: lo, end: hi, text: spanText });
      varNames.add(bodyVar); varNames.add(pathVar ?? ""); varNames.add(aName);
      usedAfter.set("__span__", { bodyVar, pathVar, aName, start: s1.getStart(sf), end: s3.getEnd() });
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);

  if (!edits.length) continue;
  let out = src;
  for (const e of edits.sort((a, b) => b.start - a.start)) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  const { bodyVar, pathVar, aName } = usedAfter.get("__span__");
  // artifacts: [{ path, bytes: Buffer.byteLength(body) }] → [aName]; also artifacts.push({...}) → push(aName)
  out = out.replace(new RegExp(`\\[\\s*\\{\\s*path\\s*,\\s*bytes:\\s*Buffer\\.byteLength\\(${bodyVar}\\)\\s*\\}\\s*\\]`), `[${aName}]`);
  out = out.replace(new RegExp(`\\{\\s*path\\s*,\\s*bytes:\\s*Buffer\\.byteLength\\(${bodyVar}\\)\\s*\\}`, "g"), aName);
  out = out.replace(new RegExp(`\\{\\s*path:\\s*${pathVar}\\s*,\\s*bytes:\\s*Buffer\\.byteLength\\(${bodyVar}\\)\\s*\\}`, "g"), aName);
  // imports
  if (/\bwriteJson\b/.test(out) && !/import \{[^}]*\bwriteJson\b[^}]*\} from "\.\.\/core\/artifacts\.js"/.test(out)) {
    out = out.replace(/import \{([^}]*)\} from "\.\.\/core\/artifacts\.js";/, (m, names) => `import {${names.trim() ? " " + names.trim() + (/,?\s*$/.test(names) ? "" : ",") : ""} writeJson } from "../core/artifacts.js";`);
    if (!/from "\.\.\/core\/artifacts\.js"/.test(out)) out = `import { writeJson } from "../core/artifacts.js";\n` + out;
  }
  // drop unused fs/path imports
  const fsImport = out.match(/import \{([^}]*)\} from "node:fs\/promises";/);
  if (fsImport) {
    const keep = fsImport[1].split(",").map((s) => s.trim()).filter(Boolean).filter((n) => new RegExp(`\\b${n}\\(`).test(out.replace(fsImport[0], "")));
    out = keep.length ? out.replace(fsImport[0], `import { ${keep.join(", ")} } from "node:fs/promises";`) : out.replace(fsImport[0] + "\n", "");
  }
  const pathImport = out.match(/import \{([^}]*)\} from "node:path";/);
  if (pathImport) {
    const keep = pathImport[1].split(",").map((s) => s.trim()).filter(Boolean).filter((n) => new RegExp(`\\b${n}\\(`).test(out.replace(pathImport[0], "")));
    out = keep.length ? out.replace(pathImport[0], `import { ${keep.join(", ")} } from "node:path";`) : out.replace(pathImport[0] + "\n", "");
  }
  out = out.replace(/^\s*await mkdir\([^\n]*recursive: true[^\n]*\);\n/m, "");
  writeFileSync(file, out);
  console.log(`${file}: ${edits.length}`); total += edits.length;
}
console.log(`total: ${total}`);
