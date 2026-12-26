import { command } from "../../cli/shared.js";

export default command({ usage: "info-leak <baseUrl> <outdir>", desc: "information disclosure (paths/stack/banners/secrets)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeInfoLeak } = await import("../../domain/infoLeak.js");
const r = await probeInfoLeak({ baseUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, findings: r.findings.length, bySeverity: { high: r.findings.filter(f => f.severity === "high").length, medium: r.findings.filter(f => f.severity === "medium").length, low: r.findings.filter(f => f.severity === "low").length }, detail: r.findings.slice(0, 15), artifacts: r.artifacts });
return r.findings.length ? 0 : 1;
} });
