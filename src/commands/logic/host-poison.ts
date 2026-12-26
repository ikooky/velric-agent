import { command } from "../../cli/shared.js";

export default command({ usage: "host-poison <url> <outdir>", desc: "Host-header/reset poisoning (9-vector canary reflection)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeHostPoison } = await import("../../domain/hostPoison.js");
const r = await probeHostPoison({ url, canaryHost: typeof flags["canary-host"] === "string" ? flags["canary-host"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, poisoned: r.poisoned.length, detail: r.poisoned.slice(0, 10), artifacts: r.artifacts });
return r.poisoned.length ? 0 : 1;
} });
