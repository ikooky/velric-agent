import { command } from "../../cli/shared.js";

export default command({ usage: "reset-deep <requestUrl> <outdir> --body-template T --email E [--token T]", desc: "reset token shape/reuse/host-poison/alias depth", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
const [requestUrl, dir] = positional as [string, string, ...string[]];
if (typeof flags.email !== "string") { console.error("usage: velric-agent reset-deep <requestUrl> <outdir> --body-template T --email E [--token T]"); return 2; }
const { probeResetDeep } = await import("../../domain/resetDeep.js");
const r = await probeResetDeep({ requestUrl, bodyTemplate: String(flags["body-template"] ?? "{}"), email: flags.email, outputRoot: dir, token: typeof flags.token === "string" ? flags.token : undefined, submitUrl: typeof flags["submit-url"] === "string" ? flags["submit-url"] : undefined, loginUrl: typeof flags["login-url"] === "string" ? flags["login-url"] : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), headers: await jobj<Record<string, string>>(flags, "headers") });
out({ baseline: r.baseline, tokenShape: r.tokenShape, refererHosts: r.refererHosts, probes: r.probes, artifacts: r.artifacts });
return r.probes.some((p) => p.verdict === "reusable" || p.verdict === "predictable" || p.verdict === "poison-suspect") ? 0 : 1;
} });
