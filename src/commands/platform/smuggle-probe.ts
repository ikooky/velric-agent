import { command } from "../../cli/shared.js";

export default command({ usage: "smuggle-probe <baseUrl> <outdir>", desc: "request-smuggling differential", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [b, dir] = positional as [string, string, ...string[]];

const { probeSmuggle } = await import("../../domain/smuggle.js");
const r = await probeSmuggle({ baseUrl: b, outputRoot: dir, proxy: await resolveProxy(flags) });
out(r);
return r.differentials.length ? 0 : 1;
} });
