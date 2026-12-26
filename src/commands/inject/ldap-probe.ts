import { command } from "../../cli/shared.js";

export default command({ usage: "ldap-probe <url> <outdir> --param uid", desc: "LDAP injection (wildcard/filter-widening/boolean-OR, row divergence)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeLdap } = await import("../../domain/ldapProbe.js");
const r = await probeLdap({ url, param: String(flags.param ?? "uid"), in: typeof flags.in === "string" ? (flags.in === "body" ? "body" : "query") : "query", method: typeof flags.method === "string" ? flags.method : undefined, bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, confirmed: r.confirmed.length, leads: r.leads.length, detail: [...r.confirmed, ...r.leads].slice(0, 10), artifacts: r.artifacts });
return r.confirmed.length ? 0 : 1;
} });
