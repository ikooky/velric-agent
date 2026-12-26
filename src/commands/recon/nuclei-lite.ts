import { command } from "../../cli/shared.js";

export default command({ usage: "nuclei-lite <baseUrl> <outdir>", desc: "template matcher (panels/leaks)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [b, dir] = positional as [string, string, ...string[]];

const { runNucleiLite } = await import("../../domain/nucleiLite.js");
const r = await runNucleiLite({ baseUrl: b, outputRoot: dir, proxy: await resolveProxy(flags) });
out(r);
return r.matched.length ? 0 : 1;
} });
