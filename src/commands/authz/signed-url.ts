import { command } from "../../cli/shared.js";

export default command({ usage: "signed-url <signedUrl> <outdir>", desc: "signed-URL enforcement (signature/expiry strip, key case, dot-segment)", run: async (ctx) => {    const { positional, flags, out, num, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeSignedUrl } = await import("../../domain/signedUrl.js");
const r = await probeSignedUrl({ url, outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ signed: r.signed, exploitable: r.exploitable, cases: r.cases, artifacts: r.artifacts });
return r.exploitable ? 0 : 1;
} });
