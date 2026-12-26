import { command } from "../../cli/shared.js";

export default command({ usage: "path-auth-bypass <protectedUrl> <outdir>", desc: "path-confusion filter bypass (20 vector matrix, soft-404 calibrated)", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probePathBypass } = await import("../../domain/pathAuthBypass.js");
const r = await probePathBypass({ protectedUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ denied: r.denied, bypassed: r.bypassed, variants: r.variants, artifacts: r.artifacts });
return r.bypassed.length ? 0 : 1;
} });
