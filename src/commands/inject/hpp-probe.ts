import { command } from "../../cli/shared.js";

export default command({ usage: "hpp-probe <url> <outdir> --params a,b", desc: "HTTP parameter pollution (duplicate/array/comma strategies)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeHpp } = await import("../../domain/hppProbe.js");
const strList = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
const r = await probeHpp({ baseUrl: url, outputRoot: dir, params: strList(flags.params) ?? ["id", "q", "page", "redirect", "url"], expectedValue: typeof flags.expected === "string" ? flags.expected : undefined, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, findings: r.findings.length, detail: r.findings.slice(0, 10), artifacts: r.artifacts });
return r.findings.length ? 0 : 1;
} });
