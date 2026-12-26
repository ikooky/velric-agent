import { command } from "../../cli/shared.js";

export default command({ usage: "cors-deep <url> <outdir>", desc: "CORS exploitability matrix (reflection × credentials, preflight)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeCorsDeep } = await import("../../domain/corsDeep.js");
const strListC = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
const r = await probeCorsDeep({ url, subdomains: strListC(flags.subdomains), outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, exploitable: r.exploitable.length, detail: r.exploitable, preflightMethods: r.preflightMethods, artifacts: r.artifacts });
return r.exploitable.length ? 0 : 1;
} });
