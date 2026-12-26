import { command } from "../../cli/shared.js";

export default command({ usage: "auth-probe <api_merged.txt> <outdir>", desc: "anonymous vs auth access mapping", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [endpointsFile, dir] = positional as [string, string, ...string[]];

const { probeAuth } = await import("../../domain/authProbe.js");
out(await probeAuth({ endpointsFile, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags) }));
return 0;
} });
