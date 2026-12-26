import { command } from "../../cli/shared.js";

export default command({ usage: "cors <baseUrl> <outdir>", desc: "CORS misconfiguration probe", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [base, dir] = positional as [string, string, ...string[]];

const { probeCors } = await import("../../domain/cors.js");
const r = await probeCors({ baseUrl: base, outputRoot: dir, proxy: await resolveProxy(flags) });
out(r);
return r.misconfigured ? 0 : 1;
} });
