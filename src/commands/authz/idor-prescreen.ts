import { command } from "../../cli/shared.js";

export default command({ usage: "idor-prescreen <params_merged.json> <outdir>", desc: "IDOR candidate prescreen", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [mergedFile, dir] = positional as [string, string, ...string[]];

const { prescreenIdor } = await import("../../domain/authProbe.js");
const r = await prescreenIdor({ mergedFile, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags) });
out(r);
// prescreen hit = a variant returned a different response than the original; same-response / 404-on-variant are misses.
return r.candidates.some((c) => c.verdict === "different-response") ? 0 : 1;
} });
