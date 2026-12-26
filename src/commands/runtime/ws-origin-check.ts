import { command } from "../../cli/shared.js";

export default command({ usage: "ws-origin-check <wsUrl> <outdir>", desc: "WS cross-origin check (CSWSH)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [u, dir] = positional as [string, string, ...string[]];

const { probeWsOrigin } = await import("../../domain/wsOrigin.js");
const r = await probeWsOrigin({ url: u, outputRoot: dir });
out(r);
return r.vulnerable ? 0 : 1;
} });
