import { command } from "../../cli/shared.js";

export default command({ usage: "user-enum <url> <outdir> --mode login|register|reset --body-template T --known-user U --candidates a,b", desc: "account enumeration oracle (dual baseline)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];
if (typeof flags["known-user"] !== "string") { console.error("usage: velric-agent user-enum <url> <outdir> --mode login|register|reset --body-template T --known-user U --candidates a,b"); return 2; }
const { probeUserEnum } = await import("../../domain/userEnum.js");
const r = await probeUserEnum({ url, bodyTemplate: String(flags["body-template"] ?? "{}"), mode: (typeof flags.mode === "string" ? flags.mode : "login") as never, knownUser: flags["known-user"], candidates: jarr(flags, "candidates") ?? [], password: typeof flags.password === "string" ? flags.password : undefined, outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), headers: await jobj<Record<string, string>>(flags, "headers") });
out({ mode: r.mode, oracle: r.oracle, existing: r.existing, rows: r.rows, artifacts: r.artifacts });
return r.existing.length ? 0 : 1;
} });
