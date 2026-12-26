import { command } from "../../cli/shared.js";

export default command({ usage: "redirect-traverse <url> <outdir> --params a,b", desc: "open redirect + path traversal encodings (Location analysis, passwd oracle)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeRedirectTraversal } = await import("../../domain/redirectTraverse.js");
const strList2 = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
const r = await probeRedirectTraversal({ baseUrl: url, params: strList2(flags.params), pathTraversal: flags["trav-path"] === true, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ redirectProbed: r.redirectProbed, externalRedirects: r.redirectFindings.length, traversalProbed: r.traversalProbed, traversalHits: r.traversalFindings.length, redirectFindings: r.redirectFindings.slice(0, 10), artifacts: r.artifacts });
return r.redirectFindings.length || r.traversalFindings.length ? 0 : 1;
} });
