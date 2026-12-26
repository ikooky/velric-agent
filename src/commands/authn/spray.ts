import { command } from "../../cli/shared.js";

export default command({ usage: "spray <url> <outdir> --body-template T --users a,b --passwords p1,p2", desc: "lockout-aware password spray (per-user budget)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { sprayPasswords } = await import("../../domain/spray.js");
const r = await sprayPasswords({ url, bodyTemplate: String(flags["body-template"] ?? "{}"), users: jarr(flags, "users") ?? [], passwords: jarr(flags, "passwords") ?? [], maxPerUser: num(flags["max-per-user"]), delayMs: num(flags.delay), outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), headers: await jobj<Record<string, string>>(flags, "headers") });
out({ tried: r.tried, hits: r.hits, lockedUsers: r.lockedUsers, throttled: r.throttled, artifacts: r.artifacts });
return r.hits.some((h) => h.classification === "ok") ? 0 : 1;
} });
