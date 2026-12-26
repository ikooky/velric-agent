import { command } from "../../cli/shared.js";

export default command({ usage: "paths <baseUrl> <outdir>", desc: "sensitive paths w/ soft-404 calibration", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [base, dir] = positional as [string, string, ...string[]];

const { probePaths } = await import("../../domain/pathProbe.js");
const r = await probePaths({ baseUrl: base, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags) });
out(r);
return r.found.length ? 0 : 1;
} });
