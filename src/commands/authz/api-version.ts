import { command } from "../../cli/shared.js";

export default command({ usage: "api-version <versioned-api-url> <outdir>", desc: "API version authz drift (v0..v4 downgrade leaks)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeApiVersion } = await import("../../domain/apiVersion.js");
const strListV = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
const r = await probeApiVersion({ url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), extraPrefixes: strListV(flags.prefixes), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, leaks: r.leaks.length, detail: r.leaks.slice(0, 10), artifacts: r.artifacts });
return r.leaks.length ? 0 : 1;
} });
