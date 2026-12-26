import { command } from "../../cli/shared.js";

export default command({ usage: "pass-policy <url> <outdir> --body-template T", desc: "password policy surface (10-tier weak acceptance)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probePassPolicy } = await import("../../domain/passPolicy.js");
const r = await probePassPolicy({ url, bodyTemplate: String(flags["body-template"] ?? "{}"), outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, weakAccepted: r.weakAccepted.length, detail: r.weakAccepted.slice(0, 10), artifacts: r.artifacts });
return r.weakAccepted.length ? 0 : 1;
} });
