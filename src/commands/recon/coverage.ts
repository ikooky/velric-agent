import { command } from "../../cli/shared.js";

export default command({ usage: "coverage <baseUrl> <outdir>", desc: "interactive coverage enumeration", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [b, dir] = positional as [string, string, ...string[]];

const { runCoverage } = await import("../../domain/coverage.js");
out(await runCoverage({ baseUrl: b, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, chromiumPath: typeof flags.chromium === "string" ? flags.chromium : undefined, maxClicksPerCategory: num(flags.max), proxy: await resolveProxy(flags) }));
return 0;
} });
