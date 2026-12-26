import { command } from "../../cli/shared.js";

export default command({ usage: "role-matrix <reconRoot> <outdir> --roles[-file] JSON [--role-levels[-file] J] [--expectations[-file] J]", desc: "cross-role access matrix (judged by core/verdict; expectation reconciliation)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [reconRoot, dir] = positional as [string, string, ...string[]];
const roles = await jobj<Record<string, string>>(flags, "roles");
if (!roles) { console.error("usage: velric-agent role-matrix <reconRoot> <outdir> --roles[-file] JSON [--role-levels[-file] J] [--expectations[-file] J]"); return 2; }
const { probeRoleMatrix } = await import("../../domain/roleMatrix.js");
const r = await probeRoleMatrix({
  reconRoot, outputRoot: dir, roles,
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxEndpoints: num(flags["max-endpoints"]),
  roleLevels: await jobj<Record<string, number>>(flags, "role-levels"),
  expectations: await jobj<Record<string, readonly string[]>>(flags, "expectations"),
});
out(r);
// hit = a low-priv role allowed where a credentialed role is denied (escalation) or a declared expectation is violated.
return r.escalations.length || r.violations.length ? 0 : 1;
} });
