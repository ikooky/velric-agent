import { command } from "../../cli/shared.js";

export default command({ usage: "fingerprint <baseUrl> <outdir>", desc: "WAF/CDN id + method enum + cookie audit", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [base, dir] = positional as [string, string, ...string[]];

const { fingerprint } = await import("../../domain/fingerprint.js");
out(await fingerprint({ baseUrl: base, outputRoot: dir, proxy: await resolveProxy(flags) }));
return 0;
} });
