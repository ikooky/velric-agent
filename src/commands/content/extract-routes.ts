import { command } from "../../cli/shared.js";

export default command({ usage: "extract-routes <jsdir> <outdir>", desc: "routes from JS corpus", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [jsDir, dir] = positional as [string, string, ...string[]];

const { readJsCorpus } = await import("../../application/harvest.js");
const { writeArtifact } = await import("../../core/artifacts.js");
const { classifyPaths, extractPathLiterals, extractRoutes } = await import(
  "../../domain/endpoints.js"
);
const corpus = await readJsCorpus(jsDir);
if (corpus.length === 0) {
  console.error(`no .js files under ${jsDir}`);
  return 1;
}
const api = new Set<string>();
const other = new Set<string>();
const routes = new Set<string>();
for (const f of corpus) {
  const c = classifyPaths(extractPathLiterals(f.text));
  for (const p of c.api) api.add(p);
  for (const p of c.other) other.add(p);
  for (const r of extractRoutes(f.text)) routes.add(r);
}
await writeArtifact(dir, "api_static.txt", [...api].sort().join("\n"));
await writeArtifact(dir, "paths_other.txt", [...other].sort().join("\n"));
await writeArtifact(dir, "routes.txt", [...routes].sort().join("\n"));
out({ files: corpus.length, api: api.size, other: other.size, routes: routes.size });
return 0;
} });
