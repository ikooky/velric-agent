import { command } from "../../cli/shared.js";

export default command({ usage: "deser-surface <url> <outdir> [--params a,b] [--cookie-name C]", desc: "deserialization surface (Java/PHP/pickle/YAML, ViewState MAC)", run: async (ctx) => {    const { positional, flags, out, num, jarr, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeDeser } = await import("../../domain/deserSurface.js");
const r = await probeDeser({ url, outputRoot: dir, params: jarr(flags, "params"), cookieName: typeof flags["cookie-name"] === "string" ? flags["cookie-name"] : undefined, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ passive: r.passive, viewState: r.viewState, exploitable: r.exploitable, probes: r.probes, artifacts: r.artifacts });
return r.exploitable.length ? 0 : 1;
} });
