import { command } from "../../cli/shared.js";

export default command({ usage: "role-escalate <url> <outdir> --body-template {}", desc: "privilege escalation params (role field injection differential)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeRoleEscalation } = await import("../../domain/roleEscalate.js");
const strList3 = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
const r = await probeRoleEscalation({ url, method: typeof flags.method === "string" ? flags.method : undefined, bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, fields: strList3(flags.fields), outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), uniquify: flags.uniquify === true });
out({ probed: r.probed, findings: r.findings.length, detail: r.findings.slice(0, 15), artifacts: r.artifacts });
return r.findings.length ? 0 : 1;
} });
