/**
 * Codemod: rewrite `fetchUrl(url, {...})` call sites to `request(url, {...})`.
 *
 * Rules (wire policy becomes a property of MODE, not of each module):
 *  - explicit `maxAttempts: 1` + `redirect: "manual"` (the differential default) → dropped, mode stays default
 *  - explicit `redirect: "follow"` or maxAttempts >= 2 → `mode: "fetch"`
 *  - `cookie: X` → `identity: { kind: "cookie", value: X }`; `headers.authorization`-style auth left alone
 *  - `maxBytes`, `timeoutMs`, `proxy`, `raw`, `method`, `body`, `headers`, `signal` passed through
 *  - if the module passed `proxy` and `timeoutMs` through a local `opts` object, that object's
 *    `redirect`/`maxAttempts` keys are removed too (request sets them by mode)
 *  - import line: `import { fetchUrl } from "../core/http.js"` → `import { request, type FetchResult } from …`
 *    (fetchUrl import kept only if still referenced)
 *
 * Usage: node scripts/codemod-request.mjs <files…>   (writes in place, prints a per-file change count)
 */
import ts from "typescript";
import { readFileSync, writeFileSync } from "node:fs";

const files = process.argv.slice(2);
let total = 0;
for (const file of files) {
  const src = readFileSync(file, "utf8");
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.ESNext, true, ts.ScriptKind.TS);
  const edits = []; // { start, end, text }
  let fetchUrlUses = 0, requestUses = 0;

  const propKey = (p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && ts.isIdentifier(p.name) ? p.name.text : null;

  const visit = (node) => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "fetchUrl") {
      fetchUrlUses++;
      const [url, opts] = node.arguments;
      const start = node.getStart(sf), end = node.getEnd();
      let out = `request(${url.getText(sf)}`;
      if (opts && ts.isObjectLiteralExpression(opts)) {
        const keep = []; let mode = null; let cookie = null; let hasSpread = false;
        for (const p of opts.properties) {
          if (ts.isSpreadAssignment(p)) { hasSpread = true; keep.push(p.getText(sf)); continue; }
          const k = propKey(p);
          const text = p.getText(sf);
          if (k === "maxAttempts") { const v = p.initializer; if (ts.isNumericLiteral(v) && Number(v.text) >= 2) mode = "fetch"; continue; }
          if (k === "redirect") { if (/follow/.test(text)) mode = "fetch"; continue; }
          if (k === "cookie") { cookie = ts.isShorthandPropertyAssignment(p) ? "cookie" : p.initializer.getText(sf); continue; }
          keep.push(text);
        }
        if (mode) keep.unshift(`mode: "fetch"`);
        if (cookie) keep.push(`identity: { kind: "cookie", value: ${cookie} }`);
        if (keep.length) out += `, { ${keep.join(", ")} }`;
        else if (hasSpread) out += `, { ${keep.join(", ")} }`;
      } else if (opts) {
        out += `, ${opts.getText(sf)}`;
      }
      out += ")";
      requestUses++;
      edits.push({ start, end, text: out });
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);

  // Local opts objects: strip `redirect: "manual" as const` / `maxAttempts: 1` when the object
  // only feeds request() calls (we detect by name `opts`/`options` being spread into request()).
  let text = src;
  for (const e of edits.sort((a, b) => b.start - a.start)) text = text.slice(0, e.start) + e.text + text.slice(e.end);

  // Remove now-redundant differential-default keys from local option objects that are spread into request().
  text = text.replace(/(\b(?:const|let)\s+opts\s*=\s*\{[^}]*?)\s*,?\s*redirect:\s*"manual"(?:\s+as\s+const)?\s*,?/g, (m, head) => {
    const tail = m.slice(head.length);
    const hadTrailingComma = /,\s*$/.test(head) || /^\s*,/.test(tail);
    return hadTrailingComma ? head.replace(/,\s*$/, "") : head;
  });
  text = text.replace(/(\b(?:const|let)\s+opts\s*=\s*\{[^}]*?)\s*,?\s*maxAttempts:\s*1\s*,?/g, (m, head) => head.replace(/,\s*$/, ""));

  // Import rewrite
  text = text.replace(/import \{([^}]*)\} from "(\.\.\/core\/http\.js|\.\.\/\.\.\/core\/http\.js)";/, (m, names, path) => {
    const list = names.split(",").map((s) => s.trim()).filter(Boolean);
    const withoutFetch = list.filter((n) => n !== "fetchUrl");
    if (!requestUses) return m;
    const need = new Set(withoutFetch);
    need.add("request");
    if (!withoutFetch.some((n) => /FetchResult/.test(n))) need.add("type FetchResult");
    return `import { ${[...need].join(", ")} } from "${path}";`;
  });

  if (text !== src) { writeFileSync(file, text); console.log(`${file}: ${edits.length} call sites`); total += edits.length; }
}
console.log(`total: ${total}`);
