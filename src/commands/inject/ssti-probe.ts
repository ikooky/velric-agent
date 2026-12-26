import { command } from "../../cli/shared.js";

export default command({ usage: "ssti-probe <url> <outdir> --param q", desc: "SSTI canary arithmetic (11 engine grammars, 49-reflection verdict)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeSsti } = await import("../../domain/sstiProbe.js");
const r = await probeSsti({ url, param: String(flags.param ?? "q"), in: typeof flags.in === "string" ? (flags.in === "body" ? "body" : "query") : "query", method: typeof flags.method === "string" ? flags.method : undefined, bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, confirmed: r.confirmed.length, detail: r.confirmed, artifacts: r.artifacts });
return r.confirmed.length ? 0 : 1;
} });
