import { command } from "../../cli/shared.js";

export default command({ usage: "proto-pollute <url> <outdir>", desc: "prototype pollution vectors (__proto__/constructor, JSON body)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probePrototype } = await import("../../domain/protoPollute.js");
const r = await probePrototype({ url, method: typeof flags.method === "string" ? flags.method : undefined, bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, findings: r.findings.length, detail: r.findings, artifacts: r.artifacts });
return r.findings.length ? 0 : 1;
} });
